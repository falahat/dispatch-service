"""Local execution (`LocalInProcExecutor`), target selection, and git dirty helpers."""

from __future__ import annotations

import ctypes
import dataclasses
import json
import math
import os
import pdb
import subprocess
import sys
import tempfile
import threading
import time
import uuid
from collections.abc import Callable, Iterable, Iterator, Mapping, Sequence
from collections.abc import Set as AbstractSet
from contextlib import AbstractContextManager, ExitStack, contextmanager, nullcontext
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any, Generic, Literal, TextIO, TypeVar, cast

from .config import (
    CloudRunTargetSpec,
    EnvLock,
    EnvLockEntry,
    EnvSpec,
    PlatformConfig,
    RoutingPolicy,
    git_revision_matches,
    load_client_config,
    validate_git_revision,
)
from .hashing import (
    canonical_json,
    compute_action_key,
    explain_key_diff,
    sha256_file,
    stage_code_digest,
)
from .models import ModelLockEntry, hash_manifest_dir, resolve_model_ref
from .overlay import resolve_git_toplevel, unverified_index_path, validate_committed_overlay
from .stage import (
    Stage,
    compute_handle_stats_map,
    compute_output_stats,
    extract_handles_with_paths,
    extract_input_meta,
    extract_output_meta,
    extract_stage_inputs,
    has_unpersisted_handle_under,
    materialize_stage_inputs,
    reconstruct_stage_output,
    serialize_stage_output,
    transform_models_in_args,
    use_output_dir,
)
from .store import LocalStore, Store, _validate_manifest, format_transfer_rate, safe_rmtree
from .types import (
    ActionRecord,
    ArtifactRef,
    BudgetExceededError,
    CacheHit,
    CasMissError,
    Dir,
    DirtyTreeError,
    EgressPolicy,
    File,
    IntegrityError,
    ModelRef,
    NoQualifiedTargetError,
    Provenance,
    Resources,
    StageRunRecord,
    SubmittedJob,
    format_bytes,
)

R = TypeVar("R")
_S = TypeVar("_S", bound=Store)
_ZERO = Decimal("0.00")
_CENT_USD = Decimal("0.01")
_MICRO_USD = Decimal("0.000001")
_YELLOW, _RESET = "\x1b[1;33m", "\x1b[0m"
_CACHED_SMI_INFO: tuple[str, str] | None = None
_SMI_UNAVAILABLE: bool = False
_GPU_THREAD_LOCKS_GUARD = threading.Lock()
_GPU_THREAD_LOCKS: dict[Path, threading.Lock] = {}


def quantize_usd(amount: Decimal, quantum: Decimal = _CENT_USD) -> Decimal:
    """Quantize a finite USD `Decimal`, preserving exact value if magnitude overflows precision."""
    if not amount.is_finite():
        raise ValueError(f"USD amount must be finite, got {amount!r}")
    try:
        return amount.quantize(quantum)
    except InvalidOperation:
        return amount


def compute_cost_usd(rate_per_hour: Decimal, wall_s: float) -> Decimal:
    """Compute micro-dollar-quantized USD cost for `wall_s` at `rate_per_hour`."""
    if rate_per_hour <= _ZERO or wall_s <= 0.0:
        return Decimal("0.000000")
    return quantize_usd(rate_per_hour * Decimal(str(wall_s)) / Decimal(3600), _MICRO_USD)


class _WinProcessMemoryCounters(ctypes.Structure):
    _fields_ = [
        ("cb", ctypes.c_ulong),
        ("PageFaultCount", ctypes.c_ulong),
        ("PeakWorkingSetSize", ctypes.c_size_t),
        ("WorkingSetSize", ctypes.c_size_t),
        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPagedPoolUsage", ctypes.c_size_t),
        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
        ("PagefileUsage", ctypes.c_size_t),
        ("PeakPagefileUsage", ctypes.c_size_t),
    ]


def _win_current_rss_bytes() -> int | None:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    get_proc = k32.GetCurrentProcess
    get_proc.argtypes = []
    get_proc.restype = ctypes.c_void_p
    try:
        get_mem = k32.K32GetProcessMemoryInfo
    except AttributeError:
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        get_mem = psapi.GetProcessMemoryInfo
    get_mem.argtypes = [
        ctypes.c_void_p,
        ctypes.POINTER(_WinProcessMemoryCounters),
        ctypes.c_ulong,
    ]
    get_mem.restype = ctypes.c_int
    pmc = _WinProcessMemoryCounters(cb=ctypes.sizeof(_WinProcessMemoryCounters))
    if not get_mem(get_proc(), ctypes.byref(pmc), pmc.cb):
        return None
    return max(0, int(pmc.WorkingSetSize))


def _sample_current_rss_bytes() -> int | None:
    """Sample current process RSS in bytes (`None` if OS probe is unavailable)."""
    if sys.platform == "win32":
        try:
            return _win_current_rss_bytes()
        except OSError:
            return None
    else:
        status_path = Path("/proc/self/status")
        if status_path.is_file():
            try:
                for line in status_path.read_text(encoding="utf-8").splitlines():
                    if line.startswith("VmRSS:"):
                        parts = line.split()
                        if len(parts) >= 2:
                            return max(0, int(parts[1]) * 1024)
            except (OSError, ValueError):
                return None
        try:
            proc = subprocess.run(
                ["ps", "-o", "rss=", "-p", str(os.getpid())],
                capture_output=True, text=True, timeout=1.0, check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                return max(0, int(proc.stdout.strip()) * 1024)
        except (OSError, subprocess.SubprocessError, ValueError):
            pass
        return None


class _RssPeakSampler:
    """Lightweight daemon sampler tracking peak current RSS during a single stage execution."""

    def __init__(self, interval_s: float = 0.05) -> None:
        self._interval_s = max(0.005, float(interval_s))
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self._peak_bytes: int | None = None

    def _record_sample(self) -> None:
        sample = _sample_current_rss_bytes()
        if sample is not None and (self._peak_bytes is None or sample > self._peak_bytes):
            self._peak_bytes = sample

    def _loop(self) -> None:
        while not self._stop.wait(self._interval_s):
            self._record_sample()

    def __enter__(self) -> _RssPeakSampler:
        self._record_sample()
        self._thread = threading.Thread(
            target=self._loop, name="work-rss-sampler", daemon=True
        )
        self._thread.start()
        return self

    def __exit__(self, *_exc: object) -> None:
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=1.0)
            self._thread = None
        self._record_sample()

    @property
    def peak_bytes(self) -> int | None:
        return self._peak_bytes

    @property
    def peak_mb(self) -> int | None:
        return None if self._peak_bytes is None else self._peak_bytes // (1024 * 1024)


def _reset_torch_vram_peak() -> None:
    """If `torch` is ALREADY loaded and CUDA is initialized, reset peak VRAM counters."""
    torch_mod = sys.modules.get("torch")
    if torch_mod is None:
        return
    cuda: Any = getattr(torch_mod, "cuda", None)
    if (
        cuda is None
        or not callable(getattr(cuda, "is_available", None))
        or not cuda.is_available()
    ):
        return
    is_init = getattr(cuda, "is_initialized", None)
    if callable(is_init) and not is_init():
        return
    if callable(reset_fn := getattr(cuda, "reset_peak_memory_stats", None)):
        reset_fn()


def _read_torch_vram_peak_mb() -> int | None:
    """If `torch` is ALREADY loaded and CUDA is initialized, read peak VRAM MB."""
    torch_mod = sys.modules.get("torch")
    if torch_mod is None:
        return None
    cuda: Any = getattr(torch_mod, "cuda", None)
    if (
        cuda is None
        or not callable(getattr(cuda, "is_available", None))
        or not cuda.is_available()
    ):
        return None
    is_init = getattr(cuda, "is_initialized", None)
    if callable(is_init) and not is_init():
        return None
    alloc_fn = getattr(cuda, "max_memory_allocated", None)
    res_fn = getattr(cuda, "max_memory_reserved", None)
    if not callable(alloc_fn) and not callable(res_fn):
        return None
    alloc_b = int(alloc_fn()) if callable(alloc_fn) else 0
    res_b = int(res_fn()) if callable(res_fn) else 0
    return max(0, max(alloc_b, res_b) // (1024 * 1024))


def _safe_read_torch_vram_peak_mb() -> int | None:
    """Read peak VRAM inside an error handler without ever masking the stage's original fault."""
    try:
        return _read_torch_vram_peak_mb()
    except Exception:
        return None


def _safe_probe_local_gpu_model(fallback: str) -> str:
    """Best-effort GPU model re-probe inside an error handler (never masks original fault)."""
    try:
        probed, _ = probe_local_gpu_info()
        return probed or fallback
    except Exception:
        return fallback


def probe_local_gpu_info() -> tuple[str, str]:
    """Return `(gpu_model, driver_version)` without importing `torch`, preserving driver_version."""
    global _CACHED_SMI_INFO, _SMI_UNAVAILABLE
    smi_name, smi_drv = "", ""
    if _CACHED_SMI_INFO is not None:
        smi_name, smi_drv = _CACHED_SMI_INFO
    elif not _SMI_UNAVAILABLE:
        try:
            proc = subprocess.run(
                ["nvidia-smi", "--query-gpu=name,driver_version", "--format=csv,noheader"],
                capture_output=True, text=True, timeout=2.0, check=False,
            )
            if proc.returncode == 0 and proc.stdout.strip():
                first = proc.stdout.strip().splitlines()[0]
                parts = [p.strip() for p in first.split(",", 1)]
                smi_name = parts[0] if parts else ""
                smi_drv = parts[1] if len(parts) > 1 else ""
                if smi_name or smi_drv:
                    _CACHED_SMI_INFO = (smi_name, smi_drv)
        except FileNotFoundError:
            _SMI_UNAVAILABLE = True
        except (OSError, subprocess.SubprocessError):
            # Transient error or timeout: never permanently cache an empty result.
            pass
    torch_mod = sys.modules.get("torch")
    if torch_mod is not None:
        cuda: Any = getattr(torch_mod, "cuda", None)
        is_init = getattr(cuda, "is_initialized", None) if cuda is not None else None
        if (
            cuda is not None
            and callable(getattr(cuda, "is_available", None))
            and cuda.is_available()
            and not (callable(is_init) and not is_init())
            and callable(getattr(cuda, "get_device_name", None))
        ):
            if torch_name := str(cuda.get_device_name(0)).strip():
                return torch_name, smi_drv
    return smi_name, smi_drv


@dataclass(frozen=True)
class TargetSpec:
    node: str
    lane: str
    tier: Literal["local", "lan", "cloud"]
    vram_mb: int = 0
    ram_mb: int = 0
    egress: EgressPolicy = "none"
    cost_usd_per_hour: Decimal = _ZERO
    idle: bool = True
    estimated_wall_s: float | None = None
    bucket: str = ""
    cas_prefix: str = ""
    transfer_wall_s: float | None = 0.0
    transfer_cost_usd: Decimal | None = _ZERO
    predicted_peak_vram_mb: int | None = None
    predicted_peak_rss_mb: int | None = None
    container_overhead_s: float = 0.0
    max_timeout_s: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.node, str) or not self.node.strip():
            raise ValueError(f"TargetSpec.node must be a non-empty str, got {self.node!r}")
        if not isinstance(self.lane, str) or not self.lane.strip():
            raise ValueError(f"TargetSpec.lane must be a non-empty str, got {self.lane!r}")
        if self.tier not in ("local", "lan", "cloud"):
            raise ValueError(f"Invalid TargetSpec.tier: {self.tier!r}")
        if not isinstance(self.idle, bool):
            raise ValueError(f"TargetSpec.idle must be bool, got {type(self.idle).__name__}")
        if (
            isinstance(self.container_overhead_s, bool)
            or not isinstance(self.container_overhead_s, int | float)
            or not math.isfinite(self.container_overhead_s)
            or self.container_overhead_s < 0
        ):
            raise ValueError("container_overhead_s must be finite and nonnegative")
        if self.max_timeout_s is not None and (
            not isinstance(self.max_timeout_s, int) or self.max_timeout_s < 60
        ):
            raise ValueError("max_timeout_s must be >= 60")
        for fname, ival in (("vram_mb", self.vram_mb), ("ram_mb", self.ram_mb)):
            if isinstance(ival, bool) or not isinstance(ival, int) or ival < 0:
                raise ValueError(f"TargetSpec.{fname} must be a non-negative int, got {ival!r}")
        for fname, opt_i in (
            ("predicted_peak_vram_mb", self.predicted_peak_vram_mb),
            ("predicted_peak_rss_mb", self.predicted_peak_rss_mb),
        ):
            if opt_i is not None and (
                isinstance(opt_i, bool) or not isinstance(opt_i, int) or opt_i < 0
            ):
                raise ValueError(
                    f"TargetSpec.{fname} must be a non-negative int or None, got {opt_i!r}"
                )
        if (
            not isinstance(self.cost_usd_per_hour, Decimal)
            or self.cost_usd_per_hour.is_nan()
            or self.cost_usd_per_hour.is_infinite()
            or self.cost_usd_per_hour < _ZERO
        ):
            raise ValueError(
                f"TargetSpec.cost_usd_per_hour must be finite >= 0, got {self.cost_usd_per_hour!r}"
            )
        if self.transfer_cost_usd is not None and (
            not isinstance(self.transfer_cost_usd, Decimal)
            or self.transfer_cost_usd.is_nan()
            or self.transfer_cost_usd.is_infinite()
            or self.transfer_cost_usd < _ZERO
        ):
            raise ValueError(
                "TargetSpec.transfer_cost_usd must be finite >= 0 or None, "
                f"got {self.transfer_cost_usd!r}"
            )
        if self.estimated_wall_s is not None and (
            isinstance(self.estimated_wall_s, bool)
            or not isinstance(self.estimated_wall_s, int | float)
            or not math.isfinite(float(self.estimated_wall_s))
            or float(self.estimated_wall_s) < 0.0
        ):
            raise ValueError(
                "TargetSpec.estimated_wall_s must be finite >= 0.0 or None, "
                f"got {self.estimated_wall_s!r}"
            )
        if self.transfer_wall_s is not None and (
            isinstance(self.transfer_wall_s, bool)
            or not isinstance(self.transfer_wall_s, int | float)
            or not math.isfinite(float(self.transfer_wall_s))
            or float(self.transfer_wall_s) < 0.0
        ):
            raise ValueError(
                "TargetSpec.transfer_wall_s must be finite >= 0.0 or None, "
                f"got {self.transfer_wall_s!r}"
            )

    def total_wall_s(self) -> float | None:
        """Return predicted compute + container overhead + WAN seconds, or `None`."""
        if self.estimated_wall_s is None or self.transfer_wall_s is None:
            return None
        return self.estimated_wall_s + self.container_overhead_s + self.transfer_wall_s

    def known_compute_usd(self) -> Decimal:
        """Known billable time, including container costs even when compute is cold."""
        seconds = (self.estimated_wall_s or 0.0) + self.container_overhead_s
        return self.cost_usd_per_hour * Decimal(str(seconds)) / Decimal(3600)

    def exact_total_cost_usd(self) -> Decimal | None:
        """Return unrounded predicted USD cost (compute + transfer), or `None` if UNKNOWN."""
        if self.transfer_cost_usd is None:
            return None
        if self.cost_usd_per_hour <= _ZERO:
            return self.transfer_cost_usd
        if self.estimated_wall_s is None:
            return None
        return self.known_compute_usd() + self.transfer_cost_usd

    def estimated_cost_usd(self) -> Decimal | None:
        """Return empirical predicted USD cost, `$0.00` for free targets, or `None` (UNKNOWN)."""
        exact = self.exact_total_cost_usd()
        if exact is None:
            return None
        return quantize_usd(exact)

    @classmethod
    def from_cloudrun_target(cls, spec: CloudRunTargetSpec) -> TargetSpec:
        return cls(
            node=spec.name,
            lane=spec.name,
            tier="cloud",
            vram_mb=spec.vram_mb,
            ram_mb=spec.ram_mb,
            egress=spec.egress,
            cost_usd_per_hour=spec.cost_usd_per_hour,
            idle=True,
            estimated_wall_s=None,
            bucket=spec.bucket,
            cas_prefix=spec.cas_prefix,
            max_timeout_s=spec.max_timeout_s,
        )


def _effective_memory_requirements(
    targets: Sequence[TargetSpec],
    *,
    predicted_peak_vram_mb: int | None = None,
    predicted_peak_rss_mb: int | None = None,
) -> tuple[int | None, int | None]:
    for fname, val in (
        ("predicted_peak_vram_mb", predicted_peak_vram_mb),
        ("predicted_peak_rss_mb", predicted_peak_rss_mb),
    ):
        if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < 0):
            raise ValueError(f"{fname} must be a non-negative int or None, got {val!r}")
    sibling_vram = max(
        (t.predicted_peak_vram_mb for t in targets if t.predicted_peak_vram_mb is not None),
        default=None,
    )
    sibling_rss = max(
        (t.predicted_peak_rss_mb for t in targets if t.predicted_peak_rss_mb is not None),
        default=None,
    )
    return (
        predicted_peak_vram_mb if predicted_peak_vram_mb is not None else sibling_vram,
        predicted_peak_rss_mb if predicted_peak_rss_mb is not None else sibling_rss,
    )


def describe_memory_disqualifications(
    resources: Resources,
    targets: Sequence[TargetSpec],
    *,
    predicted_peak_vram_mb: int | None = None,
    predicted_peak_rss_mb: int | None = None,
) -> tuple[str, ...]:
    """Return empirical peak-VRAM/RSS disqualification reasons for statically-qualified targets."""
    shared_vram, shared_rss = _effective_memory_requirements(
        targets,
        predicted_peak_vram_mb=predicted_peak_vram_mb,
        predicted_peak_rss_mb=predicted_peak_rss_mb,
    )
    vram_bad: list[tuple[str, int, int]] = []
    rss_bad: list[tuple[str, int, int]] = []
    for t in targets:
        if resources.gpu == "required" and (t.vram_mb <= 0 or t.vram_mb < resources.min_vram_mb):
            continue
        if (t.ram_mb > 0 and t.ram_mb < resources.min_ram_mb) or t.egress != resources.egress:
            continue
        req_vram = (
            predicted_peak_vram_mb
            if predicted_peak_vram_mb is not None
            else (t.predicted_peak_vram_mb if t.predicted_peak_vram_mb is not None else shared_vram)
        )
        req_rss = (
            predicted_peak_rss_mb
            if predicted_peak_rss_mb is not None
            else (t.predicted_peak_rss_mb if t.predicted_peak_rss_mb is not None else shared_rss)
        )
        if resources.gpu == "required" and req_vram is not None and req_vram > t.vram_mb:
            vram_bad.append((t.node, t.vram_mb, req_vram))
            continue
        if req_rss is not None and t.ram_mb > 0 and req_rss > t.ram_mb:
            rss_bad.append((t.node, t.ram_mb, req_rss))
    reasons: list[str] = []
    if vram_bad:
        req_v = max(v for _, _, v in vram_bad)
        nodes_s = ", ".join(f"{n} ({v}MB)" for n, v, _ in vram_bad)
        reasons.append(f"predicted peak VRAM {req_v}MB exceeds candidate VRAM: {nodes_s}")
    if rss_bad:
        req_r = max(r for _, _, r in rss_bad)
        nodes_s = ", ".join(f"{n} ({r}MB)" for n, r, _ in rss_bad)
        reasons.append(f"predicted peak RSS {req_r}MB exceeds candidate RAM: {nodes_s}")
    return tuple(reasons)


def select_target(
    resources: Resources,
    targets: Sequence[TargetSpec],
    *,
    budget_usd: Decimal | None = _ZERO,
    prefer_nodes: Sequence[str] = (),
    policy: RoutingPolicy = "cheapest",
    predicted_peak_vram_mb: int | None = None,
    predicted_peak_rss_mb: int | None = None,
    allow_unknown_transfer: bool = False,
) -> TargetSpec:
    """Filter by hard predicates, empirical memory bounds, & budget, then rank by `policy`.

    - `cheapest`: prefers `$0/hr` local/LAN targets, then lowest predicted total USD
      (`compute + transfer`) when predictions exist for all eligible paid targets, else lowest
      declared `cost_usd_per_hour` (then lowest transfer egress).
    - `fastest`: keeps only hardware-qualified targets fitting within `budget_usd` (so `--budget
      0.00` excludes all paid targets and stays 100% local), then ranks by lowest predicted total
      wall time (`estimated_wall_s + transfer_wall_s`) when all eligible candidates have empirical
      predictions. On cold stages without full predictions, never fabricates a duration; prefers
      highest `vram_mb` for GPU-required stages or highest `ram_mb` / lowest transfer / lowest
      `$/hr` deterministically.
    """
    if policy not in ("cheapest", "fastest"):
        raise ValueError(f"Invalid routing policy {policy!r}; expected 'cheapest' or 'fastest'")
    shared_vram, shared_rss = _effective_memory_requirements(
        targets,
        predicted_peak_vram_mb=predicted_peak_vram_mb,
        predicted_peak_rss_mb=predicted_peak_rss_mb,
    )
    mem_reasons = describe_memory_disqualifications(
        resources,
        targets,
        predicted_peak_vram_mb=predicted_peak_vram_mb,
        predicted_peak_rss_mb=predicted_peak_rss_mb,
    )
    qualified: list[TargetSpec] = []
    est_blocked = False
    min_timeout_blocked = False
    unknown_xfer_blocked = False
    for t in targets:
        if resources.gpu == "required" and (t.vram_mb <= 0 or t.vram_mb < resources.min_vram_mb):
            continue
        if (t.ram_mb > 0 and t.ram_mb < resources.min_ram_mb) or t.egress != resources.egress:
            continue
        req_vram = (
            predicted_peak_vram_mb
            if predicted_peak_vram_mb is not None
            else (t.predicted_peak_vram_mb if t.predicted_peak_vram_mb is not None else shared_vram)
        )
        req_rss = (
            predicted_peak_rss_mb
            if predicted_peak_rss_mb is not None
            else (t.predicted_peak_rss_mb if t.predicted_peak_rss_mb is not None else shared_rss)
        )
        if resources.gpu == "required" and req_vram is not None and req_vram > t.vram_mb:
            continue
        if req_rss is not None and t.ram_mb > 0 and req_rss > t.ram_mb:
            continue
        if budget_usd is not None:
            if t.transfer_cost_usd is None:
                if not allow_unknown_transfer or budget_usd <= _ZERO:
                    unknown_xfer_blocked = True
                    continue
                xfer_q = _ZERO
            else:
                xfer_q = quantize_usd(t.transfer_cost_usd)
            est = t.estimated_cost_usd()
            if est is not None and est > budget_usd:
                est_blocked = True
                continue
            if est is None and xfer_q > budget_usd:
                est_blocked = True
                continue
            if t.cost_usd_per_hour > _ZERO:
                compute_budget = budget_usd - xfer_q
                # Match the whole-second timeout before choosing the lane.
                seconds = (t.estimated_wall_s or 0.0) + t.container_overhead_s
                if (
                    (t.max_timeout_s is not None and seconds > t.max_timeout_s)
                    or Decimal(math.ceil(seconds)) * t.cost_usd_per_hour
                    > compute_budget * Decimal(3600)
                ):
                    est_blocked = True
                    continue
                min_60s_ok = (
                    compute_budget > _ZERO
                    and compute_budget * Decimal(3600) >= Decimal(60) * t.cost_usd_per_hour
                )
                if not min_60s_ok:
                    min_timeout_blocked = True
                    continue
        qualified.append(t)
    if not qualified:
        mem_suffix = f"; {'; '.join(mem_reasons)}" if mem_reasons else ""
        if budget_usd is not None and (
            est_blocked or min_timeout_blocked or unknown_xfer_blocked
        ):
            if unknown_xfer_blocked and not est_blocked and not min_timeout_blocked:
                raise BudgetExceededError(
                    f"Qualified targets have UNKNOWN transfer cost and cannot be verified "
                    f"within budget ${budget_usd:.2f}{mem_suffix}"
                )
            if (
                min_timeout_blocked
                and not est_blocked
                and not unknown_xfer_blocked
                and budget_usd > _ZERO
            ):
                raise BudgetExceededError(
                    f"Qualified targets exceed budget ${budget_usd:.2f} "
                    "(below minimum 60s Cloud Run timeout); pass --budget to authorize"
                    f"{mem_suffix}"
                )
            raise BudgetExceededError(
                f"Qualified targets exceed budget ${budget_usd:.2f}; pass --budget to authorize"
                f"{mem_suffix}"
            )
        raise NoQualifiedTargetError(
            f"No target satisfies {resources} (candidates: {[t.node for t in targets]})"
            f"{mem_suffix}"
        )

    rank, pref = {"local": 0, "lan": 1, "cloud": 2}, list(prefer_nodes)
    if policy == "fastest":
        # Stage timings exclude time waiting for the local GPU lock. Prefer an available
        # GPU, but never bypass the memory checks or spend money outside the budget.
        if resources.gpu == "required":
            qualified = [t for t in qualified if t.idle] or qualified
        all_predicted = all(t.total_wall_s() is not None for t in qualified)

        def _fastest_key(t: TargetSpec) -> tuple[Any, ...]:
            pref_idx = pref.index(t.node) if t.node in pref else len(pref)
            xfer_s_key = t.transfer_wall_s if t.transfer_wall_s is not None else float("inf")
            if all_predicted:
                tot_s = t.total_wall_s()
                tot_usd = t.exact_total_cost_usd()
                return (
                    tot_s if tot_s is not None else float("inf"),
                    0 if t.idle else 1,
                    pref_idx,
                    (0, tot_usd) if tot_usd is not None else (1, t.cost_usd_per_hour),
                    t.cost_usd_per_hour,
                    rank[t.tier],
                    t.node,
                )
            if resources.gpu == "required":
                return (
                    0 if t.idle else 1,
                    pref_idx,
                    -t.vram_mb,
                    -t.ram_mb,
                    xfer_s_key,
                    t.cost_usd_per_hour,
                    rank[t.tier],
                    t.node,
                )
            return (
                0 if t.idle else 1,
                pref_idx,
                -t.ram_mb,
                xfer_s_key,
                t.cost_usd_per_hour,
                rank[t.tier],
                t.node,
            )

        return min(qualified, key=_fastest_key)

    all_known_cost = all(t.exact_total_cost_usd() is not None for t in qualified)
    paid_all_predicted = all(
        t.exact_total_cost_usd() is not None
        for t in qualified
        if t.cost_usd_per_hour > _ZERO
    )

    def _cheapest_key(t: TargetSpec) -> tuple[Any, ...]:
        exact_usd = t.exact_total_cost_usd()
        pref_idx = pref.index(t.node) if t.node in pref else len(pref)
        xfer_s_key = t.transfer_wall_s if t.transfer_wall_s is not None else float("inf")
        if all_known_cost and exact_usd is not None:
            return (
                exact_usd,
                0 if t.cost_usd_per_hour <= _ZERO else 1,
                0 if t.idle else 1,
                pref_idx,
                rank[t.tier],
                t.cost_usd_per_hour,
                xfer_s_key,
                t.vram_mb,
                t.node,
            )
        use_pred = paid_all_predicted and t.cost_usd_per_hour > _ZERO and exact_usd is not None
        price_key = exact_usd if (use_pred and exact_usd is not None) else t.cost_usd_per_hour
        xfer_usd_key = (
            (0, t.transfer_cost_usd) if t.transfer_cost_usd is not None else (1, _ZERO)
        )
        return (
            0 if t.cost_usd_per_hour <= _ZERO else 1,
            0 if t.idle else 1,
            pref_idx,
            rank[t.tier],
            price_key,
            xfer_usd_key,
            t.cost_usd_per_hour,
            xfer_s_key,
            t.vram_mb,
            t.node,
        )

    return min(qualified, key=_cheapest_key)


def check_git_state(repo_root: Path) -> tuple[bool, str]:
    """Read HEAD and status together. Hidden index edits are never trusted."""
    git = ["git", "--no-replace-objects", "-C", str(repo_root)]
    try:
        records = subprocess.run(
            [*git, "status", "--porcelain=v2", "--branch", "--no-ahead-behind",
             "--untracked-files=all",
             "--ignore-submodules=none", "-z"],
            capture_output=True, check=True, encoding="utf-8", errors="surrogateescape",
        ).stdout.split("\0")
        prefix = "# branch.oid "
        oid = next((r.removeprefix(prefix) for r in records if r.startswith(prefix)), "")
        if len(oid) not in (40, 64):
            return True, ""
        dirty = any(r and not r.startswith("# ") for r in records)
        if not dirty:
            dirty = unverified_index_path(repo_root) is not None
        return dirty, validate_git_revision(oid)
    except (OSError, ValueError, subprocess.CalledProcessError):
        return True, ""


def ensure_clean_or_warn(
    *, repo_root: Path, clean_required: bool, image_revision: str = "",
    interactive: bool = True, identity_hex: str = "local", stderr: TextIO | None = None,
    env_spec: EnvSpec | None = None, lock_entry: EnvLockEntry | None = None,
) -> tuple[bool, str]:
    is_dirty, head_sha = check_git_state(repo_root)
    norm_rev = validate_git_revision(image_revision)
    if is_dirty:
        reason = "Dirty git tree detected (uncommitted changes or unverifiable checkout)"
    elif git_revision_matches(head_sha, norm_rev):
        return False, head_sha
    else:
        try:
            if env_spec is None or lock_entry is None or lock_entry.image_revision != norm_rev:
                raise ValueError("missing matching environment lock")
            validate_committed_overlay(repo_root, head_sha, env_spec, lock_entry)
        except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as exc:
            reason = (
                f"Git HEAD {head_sha[:12]} differs from image revision {norm_rev[:12]} "
                f"and its overlay is ineligible ({exc})"
            )
        else:
            return False, head_sha
    if clean_required:
        raise DirtyTreeError(f"Clean run refused (--clean): {reason}.")
    if interactive:
        out = stderr or sys.stderr
        out.write(
            f"{_YELLOW}WARNING: {reason} — routing Action Cache to "
            f"/ac/dirty/{identity_hex}/ (pass --clean in CI/release to fail closed).{_RESET}\n"
        )
        out.flush()
    return True, head_sha


def validate_clean_env(
    platform: PlatformConfig,
    env_name: str | None,
    *,
    env_lock: EnvLock | None,
    repo_root: Path,
    require_locked_revision: bool = False,
    identity_hex: str = "local",
    stderr: TextIO | None = None,
) -> str:
    """Enforce `--clean` git tree + `env.lock.json` parity for `env_name`; returns `head_sha`."""
    env_spec = platform.env_for(env_name)
    entry = env_lock.get(env_spec.name) if env_lock is not None else None
    if require_locked_revision:
        rev = entry.image_revision if entry is not None else ""
        if not rev:
            raise DirtyTreeError(
                f"Clean Cloud Run run (--clean) requires env {env_spec.name!r} with a "
                "non-empty image_revision in env.lock.json."
            )
    elif env_lock is not None:
        if entry is None:
            raise DirtyTreeError(
                f"Clean run refused (--clean): env {env_spec.name!r} not found in env.lock.json "
                f"(known: {sorted(env_lock.envs)})."
            )
        rev = entry.image_revision
    else:
        rev = ""
    _, head_sha = ensure_clean_or_warn(
        repo_root=repo_root,
        clean_required=True,
        image_revision=rev,
        env_spec=env_spec,
        lock_entry=entry,
        interactive=False,
        identity_hex=identity_hex,
        stderr=stderr,
    )
    return head_sha


class _DigestOnlyStore:
    """Stateless hashing adapter reusing `extract_stage_inputs` without disk copies."""

    def put_file(
        self,
        src: Path,
        *,
        media_type: str = "application/octet-stream",
        consume_src: bool = False,
    ) -> ArtifactRef:
        del consume_src
        p = Path(src)
        return ArtifactRef(sha256_file(p), p.stat().st_size, "blob", media_type)

    def put_dir(self, src: Path, *, consume_src: bool = False) -> ArtifactRef:
        del consume_src
        return ArtifactRef(
            hash_manifest_dir(Path(src)), 0, "manifest", "application/vnd.dispatch.manifest+json"
        )


@dataclass(frozen=True)
class _PreparedCall:
    is_dirty: bool
    env_compat_key: str
    head_sha: str
    resolved_args: dict[str, Any]
    cas_inputs: dict[str, dict[str, Any]]
    semantic_params: dict[str, Any]
    model_mounts: list[str]
    code_digest: str
    action_key: str
    code_files: dict[str, str]
    components: dict[str, Any]


class _BaseExecutor(Generic[_S]):
    store: _S
    models_lock: Mapping[str, ModelLockEntry]
    stderr: TextIO
    last_provenance: Provenance | None

    def _prepare(
        self, stage: Stage[Any, Any], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> _PreparedCall:
        raise NotImplementedError

    def _check_hit(self, prep: _PreparedCall) -> ActionRecord | None:
        raise NotImplementedError

    def _build_prep(
        self, stage: Stage[Any, Any], args: tuple[Any, ...], kwargs: dict[str, Any], *,
        env_compat_key: str, is_dirty: bool, head_sha: str,
        project_roots: Sequence[Path], models_root: Path | None,
        digest_only: bool = False,
    ) -> _PreparedCall:
        bound = stage.bind_arguments(*args, **kwargs)
        resolved, models = transform_models_in_args(
            bound, lambda ref: resolve_model_ref(ref, self.models_lock, models_root=models_root)
        )
        m_digests = {m.name: (m.digest or f"unpinned:{m.name}") for m in models}
        m_mounts = sorted({m.mount_path for m in models if m.mount_path})
        eff_store: Store = cast(Store, _DigestOnlyStore()) if digest_only else self.store
        cas_in, params, _ = extract_stage_inputs(resolved, stage.batch_size_params(), eff_store)
        code_d, code_f = stage_code_digest(
            stage.fn, data_files=stage.data_files,
            dynamic_modules=stage.dynamic_modules, project_roots=project_roots,
        )
        ak, comps = compute_action_key(
            op=stage.op, env_compat_key=env_compat_key, stage_code_digest=code_d,
            semantic_params=params,
            input_digests={s: str(d["address"]) for s, d in cas_in.items()},
            model_digests=m_digests, code_files=code_f,
        )
        return _PreparedCall(
            is_dirty, env_compat_key, head_sha, resolved, cas_in,
            params, m_mounts, code_d, ak, code_f, comps,
        )

    def _put_invocation(
        self, stage: Stage[Any, Any], params: Mapping[str, Any],
        wire_inputs: Mapping[str, Mapping[str, Any]], model_mounts: Sequence[str],
    ) -> ArtifactRef:
        in_out = {
            slot: (
                {"address": d["address"], "kind": d["kind"], "filename": d["filename"]}
                if d["kind"] == "blob" and d.get("filename")
                else {"address": d["address"], "kind": d["kind"]}
            )
            for slot, d in sorted(wire_inputs.items())
        }
        payload: dict[str, Any] = {
            "kind": "invocation/v0", "op": stage.op, "op_version": stage.op_version,
            "params": dict(params), "inputs": in_out,
        }
        if model_mounts:
            payload["models"] = list(model_mounts)
        return self.store.put_bytes(canonical_json(payload).encode(), media_type="application/json")

    def _record_invocation(
        self, stage: Stage[Any, Any], prep: _PreparedCall, job_id: str,
        wire_inputs: Mapping[str, Mapping[str, Any]], inv_addr: str, job_key: str = "",
    ) -> None:
        rec: dict[str, Any] = {
            "job_id": job_id, "action_key": prep.action_key, "invocation_address": inv_addr,
            "op": stage.op, "module": stage.fn.__module__, "qualname": stage.fn.__qualname__,
            "inputs": dict(wire_inputs), "semantic_params": prep.semantic_params,
            "models": prep.model_mounts, "dirty": prep.is_dirty,
        }
        if job_key:
            rec["job_key"] = job_key
        self.store.record_invocation(job_id, rec)

    def _put_action_record(
        self, stage: Stage[Any, Any], prep: _PreparedCall, inv_addr: str,
        outputs: dict[str, dict[str, Any]], meta: dict[str, Any], prov: Provenance,
        *,
        input_meta: Mapping[str, Any] | None = None,
        input_stats: Mapping[str, Mapping[str, int]] | None = None,
        output_stats: Mapping[str, Mapping[str, int]] | None = None,
    ) -> None:
        rec = ActionRecord(
            prep.action_key, inv_addr, stage.op, prep.env_compat_key, prep.code_digest,
            prep.semantic_params, prep.cas_inputs, outputs, meta, prov, prep.code_files,
            dict(input_meta or {}),
            {str(k): dict(v) for k, v in (input_stats or {}).items()},
            {str(k): dict(v) for k, v in (output_stats or {}).items()},
        )
        self.store.ac_put(rec, dirty=prep.is_dirty, components=prep.components)

    def _lookup_with_prov(
        self, stage: Stage[Any, R], prep: _PreparedCall
    ) -> tuple[R, Provenance] | None:
        if (record := self._check_hit(prep)) is None:
            return None
        val: R = reconstruct_stage_output(
            stage.return_type, record.outputs, record.meta, store=self.store
        )
        return val, dataclasses.replace(record.provenance, cached=True)

    def lookup(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]
    ) -> R | None:
        if (hit := self._lookup_with_prov(stage, self._prepare(stage, args, kwargs))) is None:
            return None
        self.last_provenance = hit[1]
        return hit[0]


@contextmanager
def _acquire_local_gpu_lock(lock_path: Path, *, blocking: bool = True) -> Iterator[None]:
    """Thread-safe and OS-kernel-backed cross-process exclusive lock for local GPU execution."""
    lock_path.parent.mkdir(parents=True, exist_ok=True)
    resolved = lock_path.resolve()
    with _GPU_THREAD_LOCKS_GUARD:
        thread_lock = _GPU_THREAD_LOCKS.setdefault(resolved, threading.Lock())
    with ExitStack() as stack:
        if not thread_lock.acquire(blocking=blocking):
            raise BlockingIOError("Local GPU is busy")
        stack.callback(thread_lock.release)
        fh = stack.enter_context(open(lock_path, "a+b"))
        if sys.platform == "win32":
            import msvcrt

            class _Overlapped(ctypes.Structure):
                _fields_ = [
                    ("Internal", ctypes.c_void_p),
                    ("InternalHigh", ctypes.c_void_p),
                    ("Offset", ctypes.c_uint32),
                    ("OffsetHigh", ctypes.c_uint32),
                    ("hEvent", ctypes.c_void_p),
                ]

            k32 = ctypes.WinDLL("kernel32", use_last_error=True)
            k32.LockFileEx.argtypes = [
                ctypes.c_void_p, ctypes.c_uint32, ctypes.c_uint32,
                ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
            ]
            k32.LockFileEx.restype = ctypes.c_int
            k32.UnlockFileEx.argtypes = [
                ctypes.c_void_p, ctypes.c_uint32,
                ctypes.c_uint32, ctypes.c_uint32, ctypes.c_void_p,
            ]
            k32.UnlockFileEx.restype = ctypes.c_int
            handle = msvcrt.get_osfhandle(fh.fileno())
            ov = _Overlapped()
            flags = 0x00000002 | (0 if blocking else 0x00000001)  # EXCLUSIVE | FAIL_IMMEDIATELY
            if not k32.LockFileEx(handle, flags, 0, 1, 0, ctypes.byref(ov)):
                err = ctypes.get_last_error()
                if not blocking and err == 33:  # ERROR_LOCK_VIOLATION
                    raise BlockingIOError("Local GPU is busy")
                raise ctypes.WinError(err)
            try:
                yield
            finally:
                k32.UnlockFileEx(handle, 0, 1, 0, ctypes.byref(ov))
        else:
            import fcntl

            fcntl.flock(fh.fileno(), fcntl.LOCK_EX | (0 if blocking else fcntl.LOCK_NB))
            try:
                yield
            finally:
                fcntl.flock(fh.fileno(), fcntl.LOCK_UN)


def probe_gpu_availability(
    candidates: tuple[TargetSpec, ...], lock_path: Path,
) -> tuple[TargetSpec, ...]:
    """Take a nonblocking snapshot of work's GPU lease, leaving cache eligibility intact."""
    if not lock_path.exists():
        return candidates
    try:
        with _acquire_local_gpu_lock(lock_path, blocking=False):
            return candidates
    except BlockingIOError:
        return tuple(
            dataclasses.replace(c, idle=False) if c.tier == "local" else c for c in candidates
        )


def _collect_unmaterialized_refs(val: Any) -> list[ArtifactRef]:
    """Collect CAS `ArtifactRef`s for input handles not already materialized on local disk."""
    if isinstance(val, File | Dir):
        if val.ref is None:
            return []
        if val._local_path is not None and (
            val._local_path.is_dir() if isinstance(val, Dir) else val._local_path.is_file()
        ):
            return []
        return [val.ref]
    out: list[ArtifactRef] = []
    if isinstance(val, list | tuple):
        for item in val:
            out.extend(_collect_unmaterialized_refs(item))
    elif isinstance(val, Mapping):
        for _, item in sorted(val.items(), key=lambda kv: str(kv[0])):
            out.extend(_collect_unmaterialized_refs(item))
    elif (
        dataclasses.is_dataclass(val)
        and not isinstance(val, type)
        and not isinstance(val, ModelRef)
    ):
        for f in dataclasses.fields(val):
            out.extend(_collect_unmaterialized_refs(getattr(val, f.name)))
    return out


class LocalInProcExecutor(_BaseExecutor[LocalStore]):
    """In-process local executor with `/ac/` caching, Early Cutoff, `--explain-miss`, `--pdb`."""

    def __init__(
        self, store: LocalStore, *, env_compat_key: str = "local",
        project_roots: Sequence[Path] = (),
        models_lock: Mapping[str, ModelLockEntry] | None = None,
        models_root: Path | None = None, dirty: bool | None = None,
        clean: bool = False,
        platform: PlatformConfig | None = None,
        env_lock: EnvLock | None = None,
        repo_root: Path | None = None,
        pinned_env: str | None = None,
        pinned_default_env: str | None = None,
        gpu_lock_path: Path | None = None,
        explain_miss: bool = False, pdb_on_error: bool = False, pdb_enter: bool = False,
        batch_scale: float | Decimal | None = None, bust_ops: set[str] | None = None,
        runner_node: str = "local",
        run_id_prefix: str | None = None,
        git_sha: str | None = None,
        cost_usd_per_hour: Decimal = _ZERO,
        release_backed_inputs: bool = False,
        on_hydrate_start: Callable[[AbstractSet[str]], None] | None = None,
        on_hydrate_end: Callable[[bool], None] | None = None,
        stderr: TextIO | None = None,
    ) -> None:
        if clean and dirty is True:
            raise ValueError("Cannot pass both clean=True and dirty=True")
        if clean and (platform is None or repo_root is None):
            raise ValueError(
                "LocalInProcExecutor(clean=True) requires both platform and repo_root"
            )
        self.store, self.env_compat_key = store, env_compat_key
        self.project_roots = tuple(Path(p).resolve() for p in project_roots)
        self.models_lock: Mapping[str, ModelLockEntry] = models_lock or {}
        self.models_root = Path(models_root) if models_root is not None else None
        self.clean = clean
        self.platform = platform
        self.env_lock = env_lock
        self.repo_root = Path(repo_root) if repo_root is not None else None
        if self.repo_root is not None and not (self.repo_root / ".git").exists():
            self.repo_root = resolve_git_toplevel(self.repo_root)
        self.pinned_env = pinned_env
        self.pinned_default_env = pinned_default_env
        self._explicit_dirty = dirty
        self.dirty = False if clean else (True if dirty is None else dirty)
        self.explain_miss = explain_miss
        self.pdb_on_error, self.pdb_enter = pdb_on_error, pdb_enter
        self.batch_scale, self.bust_ops = batch_scale, set(bust_ops or ())
        self.runner_node = runner_node or "local"
        self.run_id_prefix = run_id_prefix
        self.git_sha = git_sha
        self.cost_usd_per_hour = cost_usd_per_hour
        self.release_backed_inputs = release_backed_inputs
        self._on_hydrate_start = on_hydrate_start
        self._on_hydrate_end = on_hydrate_end
        self._keep_backed_refs: tuple[ArtifactRef, ...] = ()
        self.gpu_lock_path: Path = (
            Path(gpu_lock_path)
            if gpu_lock_path is not None
            else (
                load_client_config().local_cas_dir / "gpu.lock"
                if self.runner_node == "local"
                else Path(store.cas_dir) / "gpu.lock"
            )
        )
        self.stderr, self.last_provenance = stderr or sys.stderr, None
        self._state_lock = threading.Lock()
        self.run_count_by_op: dict[str, int] = {}
        self.prepared_stage_count: int = 0
        self.recorded_stage_runs: list[StageRunRecord] = []
        self._stage_seq: int = 0
        self._cached_git_sha: str | None = None

    def _next_run_key(self) -> tuple[str, int]:
        if self.run_id_prefix:
            with self._state_lock:
                seq = self._stage_seq
                self._stage_seq += 1
            return self.run_id_prefix, seq
        return f"local_{uuid.uuid4().hex[:16]}", 0

    def _resolve_git_sha(self, prep: _PreparedCall) -> str:
        if prep.head_sha:
            return prep.head_sha
        if self.git_sha is not None:
            return self.git_sha
        with self._state_lock:
            cached = self._cached_git_sha
        if cached is None:
            if self.repo_root is not None:
                _, computed = check_git_state(self.repo_root)
            else:
                computed = ""
            with self._state_lock:
                self._cached_git_sha = computed
            return computed
        return cached

    def _emit_stage_run(self, record: StageRunRecord) -> None:
        with self._state_lock:
            self.recorded_stage_runs.append(record)
        self.store.record_stage_run(record)

    def _validate_pinned_env(self, stage: Stage[Any, Any]) -> None:
        if self.pinned_env is None:
            return
        stage_env_name = stage.env or self.pinned_default_env or self.pinned_env
        if stage_env_name != self.pinned_env:
            raise NoQualifiedTargetError(
                f"Cannot run stage {stage.op!r} requiring env {stage_env_name!r} inside "
                f"single-container target {self.runner_node!r} pinned to env "
                f"{self.pinned_env!r}; use --target auto"
            )

    def _validate_stage_clean(self, stage: Stage[Any, Any]) -> str:
        if not self.clean:
            return ""
        if self.platform is None or self.repo_root is None:
            raise ValueError(
                "LocalInProcExecutor(clean=True) requires both platform and repo_root"
            )
        return validate_clean_env(
            self.platform,
            stage.env,
            env_lock=self.env_lock,
            repo_root=self.repo_root,
            require_locked_revision=False,
            identity_hex=self.store.identity_hex,
            stderr=self.stderr,
        )

    def _prepare(
        self,
        stage: Stage[Any, Any],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
        *,
        digest_only: bool = False,
    ) -> _PreparedCall:
        self._validate_pinned_env(stage)
        head_sha = self._validate_stage_clean(stage)
        spec = self.platform.env_for(stage.env) if self.platform is not None else None
        lock = self.env_lock.get(spec.name) if spec and self.env_lock is not None else None
        # Local Python is distinct from a baked image unless the caller explicitly
        # supplied its compatibility key. Invalidate both namespaces on lock changes.
        env_compat = self.env_compat_key
        if env_compat == "local" and lock is not None:
            env_compat = f"local:{lock.env_compat_key}"
        is_dirty = self.dirty
        if (
            not self.clean and self._explicit_dirty is not True and self.repo_root is not None
            and (self.repo_root / ".git").exists()
        ):
            if (lock and lock.image_revision) or self._explicit_dirty is False:
                is_dirty, head_sha = ensure_clean_or_warn(
                    repo_root=self.repo_root, clean_required=False, interactive=False,
                    env_spec=spec, lock_entry=lock,
                    image_revision=lock.image_revision if lock else "",
                )
        with self._state_lock:
            self.prepared_stage_count += 1
        return self._build_prep(
            stage, args, kwargs, env_compat_key=env_compat, is_dirty=is_dirty,
            head_sha=head_sha, project_roots=self.project_roots, models_root=self.models_root,
            digest_only=digest_only,
        )

    def set_keep_backed_refs(self, refs: Iterable[ArtifactRef]) -> None:
        """Protect typed `refs` (and local manifest children) from post-stage backed release."""
        with self._state_lock:
            self._keep_backed_refs = tuple(refs)

    def _collect_local_input_digests(
        self, cas_inputs: Mapping[str, Mapping[str, Any]], *, exclude_from: Any
    ) -> set[str]:
        digests: set[str] = set()
        for desc in cas_inputs.values():
            addr = desc.get("address")
            if not isinstance(addr, str):
                continue
            digests.add(addr)
            if desc.get("kind") == "manifest":
                if (children := self.store.expand_local_manifest_digests(addr)) is not None:
                    digests.update(children)
        with self._state_lock:
            keep_refs = self._keep_backed_refs
        protected: set[str] = set()
        seen_keep_manifests: set[str] = set()
        for ref in keep_refs:
            protected.add(ref.digest)
            if ref.kind == "manifest" and ref.digest not in seen_keep_manifests:
                seen_keep_manifests.add(ref.digest)
                if (
                    children := self.store.expand_local_manifest_digests(
                        ref.digest, ignore_corrupt=True
                    )
                ) is not None:
                    protected.update(children)
        for _, h in extract_handles_with_paths(exclude_from):
            if h.ref is None:
                continue
            protected.add(h.ref.digest)
            if h.ref.kind == "manifest":
                if (
                    children := self.store.expand_local_manifest_digests(h.ref.digest)
                ) is not None:
                    protected.update(children)
        return digests - protected

    def _has_output_entry(self, entry: Mapping[str, Any]) -> bool:
        addr = str(entry["address"])
        if not self.store.has_blob(addr):
            return False
        if str(entry.get("kind", "blob")) != "manifest":
            return True
        try:
            items = _validate_manifest(json.loads(self.store.get_bytes(addr).decode("utf-8")))
        except (CasMissError, IntegrityError, ValueError, UnicodeDecodeError):
            return False
        return all(self.store.has_blob(str(item["address"])) for item in items)

    def _check_hit(self, prep: _PreparedCall, *, touch: bool = True) -> ActionRecord | None:
        rec = self.store.ac_get(prep.action_key, dirty=prep.is_dirty, touch=touch)
        if rec is None:
            return None
        if not all(self._has_output_entry(e) for e in rec.outputs.values()):
            return None
        return rec

    def _run_with_prov(
        self,
        stage: Stage[Any, R],
        args: tuple[Any, ...],
        kwargs: dict[str, Any],
    ) -> tuple[R, Provenance]:
        prep = self._prepare(stage, args, kwargs)
        in_meta = extract_input_meta(prep.resolved_args)
        in_stats = compute_handle_stats_map(prep.resolved_args, reader=self.store)
        eff_git_sha = self._resolve_git_sha(prep)
        gpu_model, driver_ver = probe_local_gpu_info()
        cpu_count = os.cpu_count() or 0

        if stage.op not in self.bust_ops:
            if (hit := self._lookup_with_prov(stage, prep)) is not None:
                val_hit, prov_hit = hit
                self.last_provenance = prov_hit
                r_id, r_seq = self._next_run_key()
                self._emit_stage_run(
                    StageRunRecord(
                        run_id=r_id,
                        seq=r_seq,
                        ts_ms=int(time.time() * 1000),
                        action_key=prep.action_key,
                        op=stage.op,
                        status="cached",
                        runner_node=self.runner_node,
                        gpu_model=gpu_model,
                        cpu_count=cpu_count,
                        wall_s=0.0,
                        cost_usd=0.0,
                        peak_rss_mb=None,
                        peak_vram_mb=None,
                        dirty=prep.is_dirty,
                        git_sha=eff_git_sha,
                        semantic_params=prep.semantic_params,
                        input_meta=in_meta,
                        output_meta=extract_output_meta(val_hit),
                        input_stats=in_stats,
                        output_stats=compute_output_stats(val_hit, reader=self.store),
                    )
                )
                return val_hit, prov_hit
            if self.store.ac_get(prep.action_key, dirty=prep.is_dirty, touch=False) is not None:
                self.store.ac_invalidate(prep.action_key, dirty=prep.is_dirty)
        if self.explain_miss and (hist := self.store.ac_get_history(stage.op, limit=1)):
            if diffs := explain_key_diff(hist[0][1], prep.components):
                self.stderr.write(f"[miss {stage.op}] " + "; ".join(diffs) + "\n")
                self.stderr.flush()

        r_id, r_seq = self._next_run_key()
        inv_job_id = (
            f"{r_id}:{r_seq}" if self.run_id_prefix else f"local_{uuid.uuid4().hex[:12]}"
        )
        inv = self._put_invocation(stage, prep.semantic_params, prep.cas_inputs, prep.model_mounts)
        self._record_invocation(stage, prep, inv_job_id, prep.cas_inputs, inv.digest)
        exec_args = (
            stage.apply_batch_scale(prep.resolved_args, self.batch_scale)
            if self.batch_scale is not None else prep.resolved_args
        )
        work_dir = Path(tempfile.mkdtemp(prefix=f"work_{stage.op[:24]}_"))
        try:
            unmat_refs = (
                _collect_unmaterialized_refs(exec_args)
                if self.store.backing_dir is not None
                else []
            )
            needed_digests = (
                self.store.missing_ref_digests(unmat_refs) if unmat_refs else frozenset()
            )
            hyd_ok = False
            needs_hydration = bool(needed_digests)
            if needs_hydration and self._on_hydrate_start is not None:
                self._on_hydrate_start(needed_digests)
            try:
                hyd_t0 = time.monotonic()
                hyd_before = self.store.backing_stats()
                if needs_hydration:
                    self.store.prefetch_refs(unmat_refs)
                mat_args = materialize_stage_inputs(exec_args, self.store, work_dir / "inputs")
                hyd_after = self.store.backing_stats()
                hyd_ok = True
            finally:
                if needs_hydration and self._on_hydrate_end is not None:
                    self._on_hydrate_end(hyd_ok)
            dh_bytes = hyd_after.fg_hydrated_bytes - hyd_before.fg_hydrated_bytes
            dh_blobs = hyd_after.fg_hydrated_blobs - hyd_before.fg_hydrated_blobs
            if dh_bytes > 0:
                hyd_s = max(1e-6, time.monotonic() - hyd_t0)
                self.stderr.write(
                    f"[work] hydrate {stage.op}: {format_bytes(dh_bytes)} "
                    f"({dh_blobs} blob{'s' if dh_blobs != 1 else ''}) "
                    f"in {hyd_s:.1f}s ({format_transfer_rate(dh_bytes, hyd_s)}, "
                    f"via={hyd_after.transport})\n"
                )
                self.stderr.flush()
            res = stage.resolve_resources(mat_args)
            uses_gpu = res.gpu == "required"
            gpu_lock: AbstractContextManager[None] = (
                _acquire_local_gpu_lock(self.gpu_lock_path) if uses_gpu else nullcontext()
            )
            with gpu_lock:
                t0 = time.monotonic()
                rss_sampler = _RssPeakSampler()
                try:
                    if uses_gpu:
                        _reset_torch_vram_peak()
                    with rss_sampler, use_output_dir(work_dir / "outputs"):
                        try:
                            raw: R = (
                                cast(R, pdb.runcall(stage.fn, **mat_args))
                                if self.pdb_enter else stage.fn(**mat_args)
                            )
                        except Exception as exc:
                            if self.pdb_on_error:
                                pdb.post_mortem(exc.__traceback__)
                            raise
                except BaseException as exc:
                    wall_s = max(0.0, round(time.monotonic() - t0, 4))
                    peak_rss_mb = rss_sampler.peak_mb
                    peak_vram_mb = _safe_read_torch_vram_peak_mb() if uses_gpu else None
                    err_gpu_model = _safe_probe_local_gpu_model(gpu_model)
                    err_cost = float(compute_cost_usd(self.cost_usd_per_hour, wall_s))
                    self._emit_stage_run(
                        StageRunRecord(
                            run_id=r_id,
                            seq=r_seq,
                            ts_ms=int(time.time() * 1000),
                            action_key=prep.action_key,
                            op=stage.op,
                            status="error",
                            runner_node=self.runner_node,
                            gpu_model=err_gpu_model,
                            cpu_count=cpu_count,
                            wall_s=wall_s,
                            cost_usd=err_cost,
                            peak_rss_mb=peak_rss_mb,
                            peak_vram_mb=peak_vram_mb,
                            dirty=prep.is_dirty,
                            git_sha=eff_git_sha,
                            semantic_params=prep.semantic_params,
                            input_meta=in_meta,
                            input_stats=in_stats,
                            error_type=type(exc).__name__,
                            error_message=str(exc),
                        )
                    )
                    raise
                wall_s = max(0.0, round(time.monotonic() - t0, 4))
                peak_rss_mb = rss_sampler.peak_mb
                peak_vram_mb = _read_torch_vram_peak_mb() if uses_gpu else None
            gpu_model, driver_ver = probe_local_gpu_info()
            with self._state_lock:
                self.run_count_by_op[stage.op] = self.run_count_by_op.get(stage.op, 0) + 1
            inputs_dir = work_dir / "inputs"
            outputs_dir = work_dir / "outputs"
            if not has_unpersisted_handle_under(raw, inputs_dir):
                safe_rmtree(inputs_dir)
                if (
                    self.release_backed_inputs
                    and self.store.backing_dir is not None
                    and self.store.max_local_bytes is None
                    and not has_unpersisted_handle_under(raw, self.store.blobs_dir)
                ):
                    self.store.release_mirrored_blobs(
                        self._collect_local_input_digests(prep.cas_inputs, exclude_from=raw)
                    )
            outputs, meta = serialize_stage_output(
                raw, self.store, owned_output_dir=outputs_dir
            )
            val: R = reconstruct_stage_output(stage.return_type, outputs, meta, store=self.store)
            out_meta = extract_output_meta(val)
            out_stats = compute_output_stats(val, reader=self.store)
            cost_usd = float(compute_cost_usd(self.cost_usd_per_hour, wall_s))
            prov = Provenance(
                prep.action_key, stage.op, prep.env_compat_key, prep.code_digest,
                dirty=prep.is_dirty, runner_node=self.runner_node,
                gpu_model=gpu_model, driver_version=driver_ver,
                wall_s=wall_s, git_sha=eff_git_sha,
                peak_rss_mb=peak_rss_mb, peak_vram_mb=peak_vram_mb,
                cpu_count=cpu_count, cost_usd=cost_usd,
            )
            self._put_action_record(
                stage, prep, inv.digest, outputs, meta, prov,
                input_meta=in_meta, input_stats=in_stats, output_stats=out_stats,
            )
            self._emit_stage_run(
                StageRunRecord(
                    run_id=r_id,
                    seq=r_seq,
                    ts_ms=int(time.time() * 1000),
                    action_key=prep.action_key,
                    op=stage.op,
                    status="ok",
                    runner_node=self.runner_node,
                    gpu_model=gpu_model,
                    cpu_count=cpu_count,
                    wall_s=wall_s,
                    cost_usd=cost_usd,
                    peak_rss_mb=peak_rss_mb,
                    peak_vram_mb=peak_vram_mb,
                    dirty=prep.is_dirty,
                    git_sha=eff_git_sha,
                    semantic_params=prep.semantic_params,
                    input_meta=in_meta,
                    output_meta=out_meta,
                    input_stats=in_stats,
                    output_stats=out_stats,
                )
            )
            self.last_provenance = prov
            return val, prov
        finally:
            safe_rmtree(work_dir)

    def run(self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any]) -> R:
        return self._run_with_prov(stage, args, kwargs)[0]

    def submit(
        self, stage: Stage[Any, R], args: tuple[Any, ...], kwargs: dict[str, Any], *,
        job_key: str, budget_usd: Decimal | None = None,
        cost_estimate_usd: Decimal | None = None,
    ) -> CacheHit[R] | SubmittedJob[R]:
        val, prov = self._run_with_prov(stage, args, kwargs)
        return CacheHit(value=val, provenance=prov)
