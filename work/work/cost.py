"""General measured cost estimator for fetch-vs-recompute, upload-vs-skip, and stay-vs-move."""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from typing import Literal

from .types import ActionRecord

CostAction = Literal["fetch", "recompute", "upload", "skip", "stay", "move"]
_ZERO = Decimal("0.00")
_GB = Decimal("1000000000")


@dataclass(frozen=True)
class LinkProfile:
    bandwidth_mb_s: float
    egress_usd_per_gb: Decimal
    storage_usd_per_gb_month: Decimal = Decimal("0.02")

    def __post_init__(self) -> None:
        if self.bandwidth_mb_s <= 0.0:
            raise ValueError(f"bandwidth_mb_s must be > 0, got {self.bandwidth_mb_s}")
        if self.egress_usd_per_gb < _ZERO or self.storage_usd_per_gb_month < _ZERO:
            raise ValueError(f"LinkProfile rates must be >= 0: {self}")

    def transfer_s(self, num_bytes: int) -> float:
        return max(0, num_bytes) / (self.bandwidth_mb_s * 1e6)

    def egress_usd(self, num_bytes: int) -> Decimal:
        return (Decimal(max(0, num_bytes)) / _GB) * self.egress_usd_per_gb

    def storage_usd(self, num_bytes: int, *, months: Decimal = Decimal("1")) -> Decimal:
        return (Decimal(max(0, num_bytes)) / _GB) * self.storage_usd_per_gb_month * months

    def observe_transfer(
        self, bytes_transferred: int, elapsed_s: float, *, alpha: float = 0.3
    ) -> LinkProfile:
        if not (0.0 < alpha <= 1.0):
            raise ValueError(f"alpha must be in (0, 1], got {alpha}")
        if bytes_transferred <= 0 or elapsed_s <= 0.0:
            return self
        obs_mb_s = (bytes_transferred / 1e6) / elapsed_s
        bw = (1.0 - alpha) * self.bandwidth_mb_s + alpha * obs_mb_s
        return LinkProfile(bw, self.egress_usd_per_gb, self.storage_usd_per_gb_month)


DEFAULT_LINK_PROFILES: dict[str, LinkProfile] = {
    "local": LinkProfile(2000.0, _ZERO, _ZERO),
    "lan": LinkProfile(100.0, _ZERO, _ZERO),
    "cloud_same_region": LinkProfile(300.0, _ZERO, Decimal("0.02")),
    "wan": LinkProfile(4.0, Decimal("0.12"), Decimal("0.02")),
}


@dataclass(frozen=True)
class StageEstimate:
    compute_s: float
    compute_usd: Decimal
    output_bytes: int
    reuse_prob: float = 1.0

    def __post_init__(self) -> None:
        if self.compute_s < 0.0 or self.compute_usd < _ZERO or self.output_bytes < 0:
            raise ValueError(f"Negative values not allowed in StageEstimate: {self}")
        if not (0.0 <= self.reuse_prob <= 1.0):
            raise ValueError(f"reuse_prob must be in [0, 1], got {self.reuse_prob}")

    @classmethod
    def from_action_record(
        cls, record: ActionRecord, *, cost_usd_per_hour: Decimal = _ZERO, reuse_prob: float = 1.0
    ) -> StageEstimate:
        wall_s = max(0.0, float(record.provenance.wall_s))
        out_bytes = sum(
            max(
                0,
                int(e["payload_bytes"])
                if (e.get("kind") == "manifest" and e.get("payload_bytes") is not None)
                else int(e.get("size", 0)),
            )
            for e in record.outputs.values()
            if isinstance(e, Mapping)
        )
        usd = (
            cost_usd_per_hour * Decimal(str(wall_s)) / Decimal(3600)
            if cost_usd_per_hour > _ZERO
            else _ZERO
        )
        return cls(wall_s, usd, out_bytes, reuse_prob)


@dataclass(frozen=True)
class CostDecision:
    action: CostAction
    chosen_s: float
    alt_s: float
    chosen_usd: Decimal
    alt_usd: Decimal
    reason: str


def decide_fetch_vs_recompute(estimate: StageEstimate, link: LinkProfile) -> CostDecision:
    fetch_s = link.transfer_s(estimate.output_bytes)
    fetch_usd = link.egress_usd(estimate.output_bytes)
    comp_s, comp_usd = estimate.compute_s, estimate.compute_usd
    reason = f"fetch {fetch_s:.1f}s/${fetch_usd:.2f} vs recompute {comp_s:.1f}s/${comp_usd:.2f}"
    if fetch_s < comp_s and fetch_usd <= comp_usd:
        return CostDecision("fetch", fetch_s, comp_s, fetch_usd, comp_usd, reason)
    return CostDecision("recompute", comp_s, fetch_s, comp_usd, fetch_usd, reason)


def decide_upload_vs_skip(
    estimate: StageEstimate, link: LinkProfile, *, async_write: bool = True
) -> CostDecision:
    fetch_s = link.transfer_s(estimate.output_bytes)
    upload_s = 0.0 if async_write else fetch_s
    upload_usd = link.egress_usd(estimate.output_bytes) + link.storage_usd(estimate.output_bytes)
    rp = estimate.reuse_prob
    exp_saved_s = rp * (estimate.compute_s - fetch_s)
    exp_saved_usd = Decimal(str(rp)) * estimate.compute_usd
    up_total_s, skip_total_s = upload_s + rp * fetch_s, rp * estimate.compute_s
    reason = (
        f"upload {upload_s:.1f}s/${upload_usd:.2f} vs "
        f"expected savings {exp_saved_s:.1f}s/${exp_saved_usd:.2f}"
    )
    time_ok = fetch_s < estimate.compute_s and upload_s < exp_saved_s
    cost_ok = upload_usd < exp_saved_usd or (upload_usd == _ZERO and exp_saved_usd == _ZERO)
    if time_ok and cost_ok:
        return CostDecision("upload", up_total_s, skip_total_s, upload_usd, exp_saved_usd, reason)
    return CostDecision("skip", skip_total_s, up_total_s, exp_saved_usd, upload_usd, reason)


def decide_stay_vs_move(
    compute_here_s: float, compute_here_usd: Decimal,
    compute_there_s: float, compute_there_usd: Decimal,
    cold_start_s: float, input_bytes: int, link: LinkProfile, *, feasible_here: bool = True,
) -> CostDecision:
    move_s = compute_there_s + cold_start_s + link.transfer_s(input_bytes)
    move_usd = compute_there_usd + link.egress_usd(input_bytes)
    if not feasible_here:
        return CostDecision(
            "move", move_s, compute_here_s, move_usd, compute_here_usd,
            f"infeasible locally; move {move_s:.1f}s/${move_usd:.2f}",
        )
    reason = (
        f"stay {compute_here_s:.1f}s/${compute_here_usd:.2f} "
        f"vs move {move_s:.1f}s/${move_usd:.2f}"
    )
    if (move_s < compute_here_s and move_usd <= compute_here_usd) or (
        move_usd < compute_here_usd and move_s <= compute_here_s
    ):
        return CostDecision("move", move_s, compute_here_s, move_usd, compute_here_usd, reason)
    return CostDecision("stay", compute_here_s, move_s, compute_here_usd, move_usd, reason)
