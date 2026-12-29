"""Stage-agnostic duration, peak-memory, and output-dimension predictor (pure stdlib)."""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass, fields, is_dataclass
from decimal import Decimal
from enum import Enum
from math import exp, isfinite, log, sqrt
from pathlib import PurePath
from typing import Any, Literal

from .store import Store
from .types import StageRunRecord

MIN_HIST_RUNS = 3
MAX_HIST_RUNS = 64
_ZERO_USD = Decimal("0.00")
_RIDGE_LAMBDAS = (1e-6, 1e-3, 0.1, 1.0, 10.0)
_NUMERIC_STR_RE = re.compile(
    r"\A[+-]?(?:(?:0|[1-9]\d*)(?:\.\d*)?|\.\d+)(?:[eE][+-]?\d+)?\Z"
)
_SPECIAL_MARKER_KEYS = frozenset({"__input_slot__", "__symbolic__", "__model__"})


@dataclass(frozen=True)
class StagePrediction:
    """Predicted cold-run duration, peak memory, cost, and match provenance for a stage."""

    wall_s: float
    peak_vram_mb: int | None
    peak_rss_mb: int | None
    cost_usd: Decimal
    n_samples: int
    matched_by: Literal["runner_node", "gpu_model"]


@dataclass(frozen=True)
class _ExtractedFeatures:
    """Structurally separated continuous numeric features vs 0/1 categorical/null indicators."""

    numeric: dict[str, float]
    indicators: dict[str, float]


def _parse_numeric(value: Any) -> float | None:
    """Parse finite numeric scalars and canonical numeric strings, rejecting booleans."""
    if isinstance(value, bool):
        return None
    if isinstance(value, int | float | Decimal) or (
        isinstance(value, str) and bool(_NUMERIC_STR_RE.match(value))
    ):
        try:
            parsed = float(value)
        except OverflowError:
            return None
        return parsed if isfinite(parsed) else None
    return None


def _flatten_sequence(
    prefix: str,
    items: Sequence[Any] | set[Any] | frozenset[Any],
    numeric_out: dict[str, float],
) -> None:
    """Extract uniform length and numeric aggregate features for collections of any size 0..N."""
    numeric_out[f"{prefix}.__len__"] = float(len(items))
    numeric_buckets: dict[str, list[float]] = {}
    non_none_count = 0
    for item in items:
        if item is not None:
            non_none_count += 1
        sub_num: dict[str, float] = {}
        sub_ind: dict[str, float] = {}
        _flatten_features("", item, sub_num, sub_ind)
        for sub_key, sub_val in sub_num.items():
            if not sub_key.endswith(".__len__"):
                numeric_buckets.setdefault(sub_key.lstrip("."), []).append(sub_val)
    for leaf_key, values in sorted(numeric_buckets.items()):
        if leaf_key or len(values) == non_none_count:
            full_key = f"{prefix}.{leaf_key}" if leaf_key else prefix
            total = sum(values)
            if isfinite(total):
                numeric_out[f"{full_key}.__sum__"] = total
            numeric_out[f"{full_key}.__max__"] = max(values)


def _flatten_features(
    prefix: str,
    value: Any,
    numeric_out: dict[str, float],
    indicator_out: dict[str, float],
) -> None:
    """Recursively flatten arbitrary nested params/metadata into numeric & indicator features."""
    if isinstance(value, Enum):
        indicator_out[f"{prefix}={value.value}"] = 1.0
        value = value.value
    if value is None:
        indicator_out[f"{prefix}.__is_none__"] = 1.0
        return
    if isinstance(value, PurePath):
        indicator_out[f"{prefix}={value.as_posix()}"] = 1.0
        return
    if isinstance(value, bool):
        numeric_out[prefix] = float(value)
        return
    if (numeric := _parse_numeric(value)) is not None:
        numeric_out[prefix] = numeric
        return
    if isinstance(value, str):
        indicator_out[f"{prefix}={value}"] = 1.0
        return
    if isinstance(value, set | frozenset):
        _flatten_sequence(prefix, value, numeric_out)
        return
    if isinstance(value, Sequence) and not isinstance(value, bytes | bytearray):
        _flatten_sequence(prefix, value, numeric_out)
        return
    if isinstance(value, Mapping):
        if len(value) == 1:
            sole_key = str(next(iter(value)))
            if sole_key in _SPECIAL_MARKER_KEYS:
                if sole_key == "__model__":
                    indicator_out[f"{prefix}.__model__={value[sole_key]}"] = 1.0
                return
        numeric_out[f"{prefix}.__len__"] = float(len(value))
        for key, child in sorted(((str(k), v) for k, v in value.items()), key=lambda pair: pair[0]):
            _flatten_features(f"{prefix}.{key}", child, numeric_out, indicator_out)
        return
    if is_dataclass(value) and not isinstance(value, type):
        for dc_field in sorted(fields(value), key=lambda f: f.name):
            _flatten_features(
                f"{prefix}.{dc_field.name}",
                getattr(value, dc_field.name),
                numeric_out,
                indicator_out,
            )


def _extract_structured_features(
    semantic_params: Mapping[str, Any] | None = None,
    input_meta: Mapping[str, Any] | None = None,
    input_stats: Mapping[str, Mapping[str, int]] | None = None,
) -> _ExtractedFeatures:
    """Extract separated continuous numeric features and 0/1 categorical/null indicators."""
    numeric_out: dict[str, float] = {}
    indicator_out: dict[str, float] = {}
    for namespace, source in (("param", semantic_params), ("meta", input_meta)):
        if source:
            for key, value in sorted(
                ((str(k), v) for k, v in source.items()), key=lambda pair: pair[0]
            ):
                _flatten_features(f"{namespace}.{key}", value, numeric_out, indicator_out)
    if input_stats:
        for slot, stats_entry in sorted(input_stats.items()):
            for stat_key, stat_val in sorted(stats_entry.items()):
                if (parsed_stat := _parse_numeric(stat_val)) is not None:
                    numeric_out[f"input.{slot}.{stat_key}"] = parsed_stat
    return _ExtractedFeatures(
        numeric=dict(sorted(numeric_out.items())),
        indicators=dict(sorted(indicator_out.items())),
    )


def extract_features(
    semantic_params: Mapping[str, Any] | None = None,
    input_meta: Mapping[str, Any] | None = None,
    input_stats: Mapping[str, Mapping[str, int]] | None = None,
) -> dict[str, float]:
    """Extract stage-agnostic feature dict from params, input metadata, and explicit byte stats."""
    extracted = _extract_structured_features(semantic_params, input_meta, input_stats)
    return dict(sorted({**extracted.numeric, **extracted.indicators}.items()))


def _dot(left: Sequence[float], right: Sequence[float]) -> float:
    return sum(left_val * right_val for left_val, right_val in zip(left, right, strict=True))


def _cholesky_factor(matrix: list[list[float]]) -> list[list[float]] | None:
    """Factor a symmetric positive-definite matrix `A = L L^T` in `d^3 / 3` ops."""
    dim = len(matrix)
    lower = [[0.0] * dim for _ in range(dim)]
    for i in range(dim):
        row_i = lower[i]
        for j in range(i):
            row_j = lower[j]
            dot_ij = sum(row_i[k] * row_j[k] for k in range(j))
            row_i[j] = (matrix[i][j] - dot_ij) / row_j[j]
        diag_sq = matrix[i][i] - sum(row_i[k] * row_i[k] for k in range(i))
        if diag_sq <= 1e-15 or not isfinite(diag_sq):
            return None
        row_i[i] = sqrt(diag_sq)
    return lower


def _solve_lower(lower: list[list[float]], rhs: Sequence[float]) -> list[float]:
    """Forward substitution solving `L u = rhs`."""
    dim = len(lower)
    sol = [0.0] * dim
    for i in range(dim):
        row_i = lower[i]
        sol[i] = (rhs[i] - sum(row_i[k] * sol[k] for k in range(i))) / row_i[i]
    return sol


def _solve_spd(lower: list[list[float]], rhs: Sequence[float]) -> list[float]:
    """Solve `(L L^T) x = rhs` via forward then backward substitution."""
    dim = len(lower)
    u = _solve_lower(lower, rhs)
    x = [0.0] * dim
    for i in range(dim - 1, -1, -1):
        x[i] = (u[i] - sum(lower[k][i] * x[k] for k in range(i + 1, dim))) / lower[i][i]
    return x


def _spd_inverse_matrix(lower: list[list[float]]) -> list[list[float]]:
    """Compute exact SPD inverse `M = (L L^T)^{-1}` from Cholesky factor `L` in `O(d^3)` ops."""
    dim = len(lower)
    cols: list[list[float]] = []
    for start in range(dim):
        col = [0.0] * dim
        col[start] = 1.0 / lower[start][start]
        for i in range(start + 1, dim):
            row_i = lower[i]
            col[i] = -sum(row_i[k] * col[k] for k in range(start, i)) / row_i[i]
        cols.append(col)
    inv_m = [[0.0] * dim for _ in range(dim)]
    for i in range(dim):
        col_i = cols[i]
        inv_m[i][i] = sum(col_i[k] * col_i[k] for k in range(i, dim))
        for j in range(i + 1, dim):
            col_j = cols[j]
            val = sum(col_i[k] * col_j[k] for k in range(j, dim))
            inv_m[i][j] = val
            inv_m[j][i] = val
    return inv_m


def _safe_mean(values: Sequence[float]) -> float:
    """Compute float64 mean without intermediate sum overflow."""
    n = len(values)
    return sum(val / n for val in values)


def _safe_exp(log_value: float) -> float:
    """Exponentiate a log prediction with IEEE-754 semantics (NaN/inf -> NaN, overflow -> +inf)."""
    if not isfinite(log_value):
        return float("nan")
    try:
        return exp(log_value)
    except OverflowError:
        return float("inf")


def _fit_ridge_loo(
    feature_cols: list[list[float]],
    query_vec: list[float],
    targets: Sequence[float],
    *,
    log_target: bool,
) -> tuple[float, float | None]:
    """Fit centered standardized ridge via SPD Cholesky in `O(min(n, p)^3)` LOO MSE."""
    n_samples = len(targets)
    if n_samples <= 1:
        return float("inf"), None
    z_cols: list[list[float]] = []
    z_query: list[float] = []
    for col, query_val in zip(feature_cols, query_vec, strict=True):
        if not all(isfinite(val) for val in col):
            return float("inf"), None
        # Drop exact-constant columns before `_safe_mean` so multi-ULP drift cannot violate 1^T Z=0.
        if min(col) == max(col):
            continue
        mean = _safe_mean(col)
        raw_devs = [val - mean for val in col]
        # Second centering pass eliminates `1^T Z != 0` drift on large offsets (e.g., 1e14).
        dev_mean = _safe_mean(raw_devs)
        devs = [d - dev_mean for d in raw_devs]
        scale = max(abs(d) for d in devs)
        if not isfinite(scale):
            return float("inf"), None
        if scale <= 1e-12:
            continue
        scaled_rms = sqrt(sum((d / scale) ** 2 for d in devs) / n_samples)
        if not isfinite(scaled_rms) or scaled_rms <= 1e-12:
            return float("inf"), None
        z_col = [(d / scale) / scaled_rms for d in devs]
        # Two-step compensated subtraction matches `col` bit-for-bit when `mean + dev_mean == mean`.
        z_q = (((query_val - mean) - dev_mean) / scale) / scaled_rms
        if not (all(isfinite(v) for v in z_col) and isfinite(z_q)):
            return float("inf"), None
        z_cols.append(z_col)
        z_query.append(z_q)

    transformed_targets = [log(y) if log_target else y for y in targets]
    if not all(isfinite(y) for y in transformed_targets):
        return float("inf"), None
    # Preserve exact zero residuals on constant targets; else two-pass center so `1^T y_c == 0`.
    if min(transformed_targets) == max(transformed_targets):
        mean_y = transformed_targets[0]
        dev_mean_y = 0.0
        centered_targets = [0.0] * n_samples
    else:
        mean_y = _safe_mean(transformed_targets)
        if not isfinite(mean_y):
            return float("inf"), None
        raw_cent_y = [y - mean_y for y in transformed_targets]
        dev_mean_y = _safe_mean(raw_cent_y)
        if not isfinite(dev_mean_y):
            return float("inf"), None
        centered_targets = [c - dev_mean_y for c in raw_cent_y]
    inv_n = 1.0 / n_samples
    n_features = len(z_cols)
    if n_features == 0:
        sq_err = 0.0
        for raw_y, cent_y in zip(targets, centered_targets, strict=True):
            loo_trans = mean_y + (dev_mean_y - cent_y / (n_samples - 1))
            loo_pred = _safe_exp(loo_trans) if log_target else loo_trans
            err = raw_y - loo_pred
            sq_err += err * err
        base_y = mean_y + dev_mean_y
        pred_val = _safe_exp(base_y) if log_target else base_y
        mse = sq_err / n_samples
        return (mse, pred_val) if (isfinite(mse) and isfinite(pred_val)) else (float("inf"), None)

    # Overflow-safe scale-normalized target variance `Var(y_c) / c_max^2` (dimensionless, <= 1).
    c_max = max(abs(c) for c in centered_targets)
    if not isfinite(c_max):
        return float("inf"), None
    var_y_scale = 0.0 if c_max == 0.0 else sum((c / c_max) ** 2 for c in centered_targets) * inv_n

    z_rows = list(zip(*z_cols, strict=True))
    # Scale-normalized query direction prevents float64 overflow in `z_q` quadratic forms.
    q_scale = max((abs(v) for v in z_query), default=0.0)
    z_hat = [v / q_scale for v in z_query] if q_scale > 0.0 else [0.0] * n_features

    use_dual = n_features >= n_samples
    if use_dual:
        kernel = [[_dot(row_i, row_j) for row_j in z_rows] for row_i in z_rows]
        kq_hat = [_dot(row, z_hat) for row in z_rows]
        gram_matrix: list[list[float]] = []
        rhs_vector: list[float] = []
    else:
        gram_matrix = [[_dot(col_i, col_j) for col_j in z_cols] for col_i in z_cols]
        rhs_vector = [_dot(col, centered_targets) for col in z_cols]
        kernel = []
        kq_hat = []

    # Per-lambda candidates: `(loo_mse, query_pred, var_hat, bias_hat)`.
    # `min_sig_scale` & `min_tr_imh_sq` are tracked in transformed/design space independent of
    # raw-space `mse` / `query_pred` overflow. Dimensionless Gauss-Markov risk at `z_q`:
    #   R(lambda; z_q) / (c_max^2 * q_scale^2)
    #     = tau_eff_scale * ||alpha A z_hat||^2 + min_sig_scale * ||Z A z_hat||^2,
    # with `A = (Z^T Z + alpha I)^-1` (identical in primal & dual; primal is cancellation-free).
    candidates: list[tuple[float, float, float, float]] = []
    min_sig_scale = float("inf")
    min_tr_imh_sq = float("inf")
    for reg_lambda in _RIDGE_LAMBDAS:
        alpha = reg_lambda * n_samples
        if use_dual:
            reg_k = [
                [kernel[i][j] + (alpha if i == j else 0.0) for j in range(n_samples)]
                for i in range(n_samples)
            ]
            lower = _cholesky_factor(reg_k)
            if lower is None:
                continue
            inv_m = _spd_inverse_matrix(lower)
            # ||I - H||_F^2 = sum_{i,j} (alpha M_ij - 1/n)^2 (recorded before omh skip so
            # saturated designs remain detected even when lam=1e-6 has omh <= 1e-7).
            tr_imh_sq = sum(
                (alpha * inv_m[i][j] - inv_n) ** 2
                for i in range(n_samples)
                for j in range(n_samples)
            )
            if isfinite(tr_imh_sq) and tr_imh_sq < min_tr_imh_sq:
                min_tr_imh_sq = tr_imh_sq
            one_minus_h = [alpha * inv_m[i][i] - inv_n for i in range(n_samples)]
            if any(not (omh > 1e-7) for omh in one_minus_h):
                continue
            dual_c = _solve_spd(lower, centered_targets)
            centered_fit = [_dot(kernel[i], dual_c) for i in range(n_samples)]
            raw_query_pred = (
                mean_y + dev_mean_y
                if (c_max == 0.0 or q_scale == 0.0)
                else mean_y + (dev_mean_y + _dot(kq_hat, dual_c) * q_scale)
            )
            # Push-through: `Z A z_hat = (K + alpha I)^-1 Z z_hat`,
            # and `alpha A z_hat = z_hat - Z^T (Z A z_hat)`.
            wq_hat = _solve_spd(lower, kq_hat)
            rq_hat = [z_hat[j] - _dot(z_cols[j], wq_hat) for j in range(n_features)]
            var_hat = _dot(wq_hat, wq_hat)
            bias_hat = _dot(rq_hat, rq_hat)
        else:
            reg_g = [
                [gram_matrix[i][j] + (alpha if i == j else 0.0) for j in range(n_features)]
                for i in range(n_features)
            ]
            lower = _cholesky_factor(reg_g)
            if lower is None:
                continue
            b_rows = [_solve_lower(lower, row) for row in z_rows]
            hc_diags = [_dot(b_row, b_row) for b_row in b_rows]
            one_minus_h = [1.0 - inv_n - d_val for d_val in hc_diags]
            if any(not (omh > 1e-7) for omh in one_minus_h):
                if n_features == n_samples - 1:
                    inv_g = _spd_inverse_matrix(lower)
                    tr_skip = (alpha * alpha) * sum(v * v for row in inv_g for v in row)
                    if isfinite(tr_skip) and tr_skip < min_tr_imh_sq:
                        min_tr_imh_sq = tr_skip
                continue
            # Exact cancellation-free ||I_n - H||_F^2 = (n - 1 - p) + alpha^2 * ||A||_F^2
            # for centered Z (1^T Z = 0) and p <= n - 1 (p >= n uses the dual branch).
            inv_g = _spd_inverse_matrix(lower)
            tr_imh_sq = float(n_samples - 1 - n_features) + (alpha * alpha) * sum(
                v * v for row in inv_g for v in row
            )
            weights = _solve_spd(lower, rhs_vector)
            centered_fit = [_dot(weights, row) for row in z_rows]
            raw_query_pred = (
                mean_y + dev_mean_y
                if (c_max == 0.0 or q_scale == 0.0)
                else mean_y + (dev_mean_y + _dot(weights, z_hat) * q_scale)
            )
            aq_hat = _solve_spd(lower, z_hat)
            zaq_hat = [_dot(row, aq_hat) for row in z_rows]
            var_hat = _dot(zaq_hat, zaq_hat)
            bias_hat = (alpha * alpha) * _dot(aq_hat, aq_hat)

        squared_err_sum = 0.0
        in_sq_scale_sum = 0.0
        loo_t_sq_scale_sum = 0.0
        one_minus_h_sq_sum = 0.0
        for raw_y, trans_y, cent_y, fit_c, one_m_h in zip(
            targets, transformed_targets, centered_targets, centered_fit, one_minus_h, strict=True
        ):
            res_t = cent_y - fit_c
            loo_trans = trans_y - res_t / one_m_h
            loo_pred = _safe_exp(loo_trans) if log_target else loo_trans
            err = raw_y - loo_pred
            squared_err_sum += err * err
            if c_max > 0.0:
                res_s = res_t / c_max
                in_sq_scale_sum += res_s * res_s
                loo_s = res_s / one_m_h
                loo_t_sq_scale_sum += loo_s * loo_s
            one_minus_h_sq_sum += one_m_h * one_m_h

        # Floor tr((I - H)^2) by its exact diagonal lower bound sum((1 - h_i)^2) > 0.
        tr_imh_sq = max(tr_imh_sq, one_minus_h_sq_sum)
        if isfinite(tr_imh_sq) and tr_imh_sq < min_tr_imh_sq:
            min_tr_imh_sq = tr_imh_sq
        if c_max == 0.0:
            min_sig_scale = 0.0
        elif (
            isfinite(tr_imh_sq)
            and isfinite(in_sq_scale_sum)
            and isfinite(loo_t_sq_scale_sum)
        ):
            sig_scale = min(loo_t_sq_scale_sum * inv_n, in_sq_scale_sum / tr_imh_sq)
            if sig_scale < min_sig_scale:
                min_sig_scale = sig_scale
        mse = squared_err_sum * inv_n
        query_pred = _safe_exp(raw_query_pred) if log_target else raw_query_pred
        if not (
            isfinite(mse) and isfinite(query_pred) and isfinite(var_hat) and isfinite(bias_hat)
        ):
            continue
        candidates.append((mse, query_pred, var_hat, bias_hat))

    if not candidates:
        return float("inf"), None
    # Saturated (`rank(Z) == n - 1`, `min_tr_imh_sq < 0.5`) has zero residual dof, so
    # `in_sq / tr((I - H)^2)` confounds signal with noise; fall back to pure LOO MSE.
    if q_scale == 0.0 or c_max == 0.0 or not isfinite(min_sig_scale) or min_tr_imh_sq < 0.5:
        best_cand = min(candidates, key=lambda c: c[0])
        return best_cand[0], best_cand[1]

    # Unbiased empirical-Bayes signal variance: E[Var(y_c)] = p * tau^2 + ((n - 1) / n) * sigma^2.
    tau_eff_scale = (
        max(0.0, var_y_scale - ((n_samples - 1) * inv_n) * min_sig_scale) / n_features
    )
    best_cand = min(
        candidates,
        key=lambda c: (tau_eff_scale * c[3] + min_sig_scale * c[2], c[0]),
    )
    return best_cand[0], best_cand[1]


def _fit_best_model(
    active_specs: Sequence[tuple[list[float], float, bool]],
    targets: Sequence[float],
) -> tuple[float, float | None]:
    """Compare linear vs log-log power-law ridge; never clamp negative predictions to 0."""
    linear_cols = [col for col, _, _ in active_specs]
    linear_query = [q_val for _, q_val, _ in active_specs]
    lin_mse, lin_pred = _fit_ridge_loo(linear_cols, linear_query, targets, log_target=False)

    strictly_positive = min(targets) > 0.0
    pow_mse = float("inf")
    pow_pred: float | None = None
    log_flags = [
        (not is_ind) and min(col) > 0.0 and q_val > 0.0
        for col, q_val, is_ind in active_specs
    ]
    if strictly_positive and any(log_flags):
        power_cols = [
            [log(val) for val in col] if use_log else col
            for (col, _, _), use_log in zip(active_specs, log_flags, strict=True)
        ]
        power_query = [
            log(q_val) if use_log else q_val
            for (_, q_val, _), use_log in zip(active_specs, log_flags, strict=True)
        ]
        pow_mse, pow_pred = _fit_ridge_loo(power_cols, power_query, targets, log_target=True)

    # Prefer strictly positive power-law when it beats linear OR when linear extrapolates <= 0.
    lin_valid = isfinite(lin_mse) and lin_pred is not None
    pow_valid = (
        isfinite(pow_mse)
        and pow_pred is not None
        and (not strictly_positive or pow_pred > 0.0)
    )
    if lin_valid and strictly_positive and lin_pred is not None and lin_pred <= 0.0:
        if pow_valid:
            return pow_mse, pow_pred
        return float("inf"), None
    if pow_valid and (not lin_valid or pow_mse < lin_mse):
        return pow_mse, pow_pred
    if lin_valid:
        return lin_mse, lin_pred
    return float("inf"), None


def _col_varies(rows: Sequence[_ExtractedFeatures], indices: Sequence[int], key: str) -> bool:
    vals = [rows[i].numeric[key] for i in indices]
    return bool(vals) and (max(vals) - min(vals) > 1e-12)


def _active_indicators(
    rows: Sequence[_ExtractedFeatures], query_row: _ExtractedFeatures
) -> list[tuple[list[float], float, bool]]:
    n_samples = len(rows)
    ind_keys = sorted({key for row in rows for key in row.indicators})
    active: list[tuple[list[float], float, bool]] = []
    for key in ind_keys:
        col = [row.indicators.get(key, 0.0) for row in rows]
        nnz = sum(1 for val in col if val != 0.0)
        if 2 <= nnz < n_samples:
            active.append((col, query_row.indicators.get(key, 0.0), True))
    return active


def _predict_scalar(
    train_rows: Sequence[_ExtractedFeatures],
    targets: Sequence[float],
    query_row: _ExtractedFeatures,
) -> float | None:
    """Fail-closed scalar predictor: exact schema subset, zero magic cutoffs, zero 0-imputation."""
    n_total = len(train_rows)
    if n_total < MIN_HIST_RUNS:
        return None

    rows_with: dict[str, list[int]] = {}
    for idx, row in enumerate(train_rows):
        for key in row.numeric:
            rows_with.setdefault(key, []).append(idx)

    # Retain historical rows containing every continuous key from query_row observed in history.
    known_query_keys = [key for key in sorted(query_row.numeric) if key in rows_with]
    compat_indices = [
        idx
        for idx in range(n_total)
        if all(key in train_rows[idx].numeric for key in known_query_keys)
    ]
    if len(compat_indices) < MIN_HIST_RUNS:
        return None

    # Fail closed if schema filtering collapsed a varying query feature to a different constant.
    for key in known_query_keys:
        if _col_varies(train_rows, rows_with[key], key) and not _col_varies(
            train_rows, compat_indices, key
        ):
            collapsed_val = train_rows[compat_indices[0]].numeric[key]
            if abs(query_row.numeric[key] - collapsed_val) > 1e-12:
                return None

    # Fail closed if any continuous feature missing from query_row varied across compat_indices.
    compat_set = set(compat_indices)
    for key, key_indices in sorted(rows_with.items()):
        if key in query_row.numeric:
            continue
        present = [idx for idx in key_indices if idx in compat_set]
        if len(present) >= 2 and _col_varies(train_rows, present, key):
            return None

    sub_rows = [train_rows[idx] for idx in compat_indices]
    sub_targets = [targets[idx] for idx in compat_indices]
    if max(sub_targets) - min(sub_targets) <= 1e-12:
        return sub_targets[0]

    shared_numeric: list[tuple[list[float], float, bool]] = [
        ([row.numeric[key] for row in sub_rows], query_row.numeric[key], False)
        for key in known_query_keys
        if _col_varies(train_rows, compat_indices, key)
    ]
    active_specs = [*shared_numeric, *_active_indicators(sub_rows, query_row)]
    if not active_specs:
        mean_val = _safe_mean(sub_targets)
        return mean_val if isfinite(mean_val) else None
    best_mse, best_pred = _fit_best_model(active_specs, sub_targets)
    if not (isfinite(best_mse) and best_pred is not None and isfinite(best_pred)):
        return None
    return best_pred


def _query_cold_runs(
    store: Store,
    op: str,
    *,
    runner_node: str | None = None,
    gpu_model: str | None = None,
) -> list[StageRunRecord]:
    runs = store.query_stage_runs(
        exact_op=op,
        runner_node=runner_node,
        gpu_model=gpu_model,
        status="ok",
        limit=MAX_HIST_RUNS,
    )
    return [run for run in runs if run.wall_s >= 0.0]


def _predict_nested_mapping(
    train_rows: Sequence[_ExtractedFeatures],
    observed_dicts: Sequence[Mapping[str, Any]],
    query_row: _ExtractedFeatures,
) -> dict[str, Any]:
    """Recursively predict numeric & invariant leaf fields across historical output mappings."""
    predicted: dict[str, Any] = {}
    all_keys = sorted({str(key) for mapping in observed_dicts for key in mapping})
    for key in all_keys:
        paired = [
            (features, mapping[key])
            for features, mapping in zip(train_rows, observed_dicts, strict=True)
            if key in mapping
        ]
        if len(paired) < MIN_HIST_RUNS:
            continue
        sub_features = [features for features, _ in paired]
        values = [val for _, val in paired]
        if all(isinstance(val, Mapping) for val in values):
            nested = _predict_nested_mapping(sub_features, values, query_row)
            if nested:
                predicted[key] = nested
        else:
            parsed_nums = [num for val in values if (num := _parse_numeric(val)) is not None]
            if len(parsed_nums) == len(values):
                estimate = _predict_scalar(sub_features, parsed_nums, query_row)
                if estimate is None:
                    continue
                if min(parsed_nums) > 0.0 and estimate <= 0.0:
                    continue
                if min(parsed_nums) >= 0.0 and estimate < 0.0:
                    continue
                if all(type(val) is int for val in values):
                    predicted[key] = int(round(estimate))
                else:
                    predicted[key] = round(estimate, 4)
            elif len({(type(val), str(val)) for val in values}) == 1:
                predicted[key] = values[0]
    return predicted


def _predict_nonneg_int_metric(
    train_rows: Sequence[_ExtractedFeatures],
    runs: Sequence[StageRunRecord],
    metric: Literal["peak_vram_mb", "peak_rss_mb"],
    query_row: _ExtractedFeatures,
) -> int | None:
    pairs = [
        (row, float(val))
        for row, run in zip(train_rows, runs, strict=True)
        if (val := (run.peak_vram_mb if metric == "peak_vram_mb" else run.peak_rss_mb)) is not None
    ]
    if len(pairs) < MIN_HIST_RUNS:
        return None
    targets = [val for _, val in pairs]
    raw = _predict_scalar([row for row, _ in pairs], targets, query_row)
    if raw is None or raw < 0.0 or (min(targets) > 0.0 and raw <= 0.0):
        return None
    return int(round(raw))


def predict_stage_memory(
    store: Store,
    *,
    op: str,
    semantic_params: Mapping[str, Any] | None = None,
    input_meta: Mapping[str, Any] | None = None,
    input_stats: Mapping[str, Mapping[str, int]] | None = None,
) -> tuple[int | None, int | None]:
    """Predict hardware-invariant `(peak_vram_mb, peak_rss_mb)` across all cold runs of `op`."""
    runs = _query_cold_runs(store, op)
    if len(runs) < MIN_HIST_RUNS:
        return None, None
    train_rows = [
        _extract_structured_features(run.semantic_params, run.input_meta, run.input_stats)
        for run in runs
    ]
    query_row = _extract_structured_features(semantic_params, input_meta, input_stats)
    return (
        _predict_nonneg_int_metric(train_rows, runs, "peak_vram_mb", query_row),
        _predict_nonneg_int_metric(train_rows, runs, "peak_rss_mb", query_row),
    )


def predict_stage(
    store: Store,
    *,
    op: str,
    runner_node: str = "local",
    gpu_model: str = "",
    cost_usd_per_hour: Decimal = _ZERO_USD,
    semantic_params: Mapping[str, Any] | None = None,
    input_meta: Mapping[str, Any] | None = None,
    input_stats: Mapping[str, Mapping[str, int]] | None = None,
) -> StagePrediction | None:
    """Predict wall time, peak VRAM, peak RSS, and USD cost when >= 3 cold runs exist."""
    matched_by: Literal["runner_node", "gpu_model"] = "runner_node"
    runs = _query_cold_runs(store, op, runner_node=runner_node)
    if len(runs) < MIN_HIST_RUNS and gpu_model:
        runs = _query_cold_runs(store, op, gpu_model=gpu_model)
        matched_by = "gpu_model"
    if len(runs) < MIN_HIST_RUNS:
        return None

    train_rows = [
        _extract_structured_features(run.semantic_params, run.input_meta, run.input_stats)
        for run in runs
    ]
    query_row = _extract_structured_features(semantic_params, input_meta, input_stats)

    wall_targets = [run.wall_s for run in runs]
    raw_wall_s = _predict_scalar(train_rows, wall_targets, query_row)
    if raw_wall_s is None or raw_wall_s < 0.0 or (min(wall_targets) > 0.0 and raw_wall_s <= 0.0):
        return None
    pred_wall_s = round(raw_wall_s, 4)

    pred_vram_mb = _predict_nonneg_int_metric(train_rows, runs, "peak_vram_mb", query_row)
    pred_rss_mb = _predict_nonneg_int_metric(train_rows, runs, "peak_rss_mb", query_row)

    pred_cost = (
        cost_usd_per_hour * Decimal(str(pred_wall_s)) / Decimal(3600)
        if cost_usd_per_hour > _ZERO_USD
        else _ZERO_USD
    )
    return StagePrediction(
        wall_s=pred_wall_s,
        peak_vram_mb=pred_vram_mb,
        peak_rss_mb=pred_rss_mb,
        cost_usd=pred_cost,
        n_samples=len(runs),
        matched_by=matched_by,
    )


def predict_stage_outputs(
    store: Store,
    *,
    op: str,
    semantic_params: Mapping[str, Any] | None = None,
    input_meta: Mapping[str, Any] | None = None,
    input_stats: Mapping[str, Mapping[str, int]] | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, int]]]:
    """Predict output metadata and output payload stats for downstream `work plan` cascade."""
    runs = _query_cold_runs(store, op)
    if len(runs) < MIN_HIST_RUNS:
        return {}, {}

    train_rows = [
        _extract_structured_features(run.semantic_params, run.input_meta, run.input_stats)
        for run in runs
    ]
    query_row = _extract_structured_features(semantic_params, input_meta, input_stats)

    predicted_meta = _predict_nested_mapping(
        train_rows, [run.output_meta for run in runs], query_row
    )
    raw_stats = _predict_nested_mapping(
        train_rows, [run.output_stats for run in runs], query_row
    )
    predicted_stats = {
        slot: {stat_k: stat_v for stat_k, stat_v in slot_stats.items() if isinstance(stat_v, int)}
        for slot, slot_stats in raw_stats.items()
        if isinstance(slot_stats, Mapping)
    }
    return predicted_meta, predicted_stats
