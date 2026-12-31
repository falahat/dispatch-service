"""General measured cost estimator for fetch-vs-recompute, upload-vs-skip, and stay-vs-move."""

from __future__ import annotations

from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from decimal import Decimal
from math import isfinite
from statistics import median
from typing import Literal, Protocol

from .types import ActionRecord, ContainerIoStats

CostAction = Literal["fetch", "recompute", "upload", "skip", "stay", "move"]
_ZERO = Decimal("0.00")
_GB = Decimal("1000000000")
DEFAULT_CONTAINER_IO_MB_S = 60.0
_MIN_IO_TELEMETRY_SAMPLES = 2
_MIN_IO_BYTES_FOR_RATE = 10 * 1024 * 1024  # Ignore tiny blobs dominated by per-request latency.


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
class InputTransferSource:
    """Byte size and storage location of an input blob/dir for transfer-aware routing.

    `size_bytes=None` represents an unknown payload size (e.g. a directory manifest whose
    recursive entry sizes are unavailable), so cross-bucket/cross-region transfers report
    honest `None` (`UNKNOWN`) instead of fabricating a size from manifest JSON length.
    """

    size_bytes: int | None
    tier: Literal["local", "lan", "cloud"]
    bucket: str = ""
    cas_prefix: str = ""

    def __post_init__(self) -> None:
        if self.size_bytes is not None and (
            isinstance(self.size_bytes, bool)
            or not isinstance(self.size_bytes, int)
            or self.size_bytes < 0
        ):
            raise ValueError(
                "InputTransferSource.size_bytes must be a non-negative int or None, "
                f"got {self.size_bytes!r}"
            )
        if self.tier not in ("local", "lan", "cloud"):
            raise ValueError(f"Invalid InputTransferSource.tier: {self.tier!r}")


def estimate_transfer_cost(
    sources: Sequence[InputTransferSource],
    *,
    dst_tier: Literal["local", "lan", "cloud"],
    dst_bucket: str = "",
    dst_cas_prefix: str = "",
    link_profiles: Mapping[str, LinkProfile] = DEFAULT_LINK_PROFILES,
) -> tuple[float | None, Decimal | None]:
    """Compute `(transfer_wall_s, transfer_cost_usd)` to move `sources` to a destination target.

    Zero transfer penalty when source and destination share the same local tier or the same cloud
    bucket & normalized CAS prefix (e.g. `cloudrun-cpu` sharing `pose-bw-c1` with
    `cloudrun-blackwell`). Cross-bucket / cross-prefix cloud handoffs are modeled honestly as
    the local-bridged path (`GCS_src -> local WAN download -> GCS_dst WAN upload`).
    Returns `None` for any component that depends on an input with `size_bytes=None`.
    """
    total_s = 0.0
    total_usd = _ZERO
    wall_unknown = False
    usd_unknown = False
    for src in sources:
        if src.size_bytes is not None and src.size_bytes <= 0:
            continue
        if src.tier == "local" and dst_tier == "local":
            continue
        if src.tier == "cloud" and dst_tier == "cloud":
            same_bucket = bool(src.bucket and dst_bucket and src.bucket == dst_bucket)
            same_prefix = src.cas_prefix.strip("/") == dst_cas_prefix.strip("/")
            if same_bucket and same_prefix:
                continue
            # Cross-bucket / cross-prefix cloud handoff bridges through local client:
            # WAN download (egress billed) + WAN upload ($0.00 ingress).
            hops: tuple[tuple[LinkProfile, bool], ...] = (
                (link_profiles["wan"], True),
                (link_profiles["wan"], False),
            )
        elif src.tier in ("local", "lan") and dst_tier == "cloud":
            # WAN upload into GCS incurs transfer latency with $0.00 cloud ingress fee.
            hops = ((link_profiles["wan"], False),)
        elif src.tier == "cloud" and dst_tier in ("local", "lan"):
            hops = ((link_profiles["wan"], True),)
        else:
            hops = ((link_profiles["lan"], True),)
        for link, charge_egress in hops:
            if src.size_bytes is None:
                wall_unknown = True
                if charge_egress and link.egress_usd_per_gb > _ZERO:
                    usd_unknown = True
            else:
                total_s += link.transfer_s(src.size_bytes)
                if charge_egress:
                    total_usd += link.egress_usd(src.size_bytes)
    return (None if wall_unknown else total_s), (None if usd_unknown else total_usd)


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


class ContainerIoReader(Protocol):
    """Minimal read-only telemetry lookup interface for per-target container I/O calibration."""

    def query_container_io(
        self, *, runner_node: str | None = None, limit: int = 32
    ) -> list[ContainerIoStats]: ...


@dataclass(frozen=True)
class ContainerIoProfile:
    """Per-target container GCS hydration/mirror throughput (MB/s) and boot cold-start (s)."""

    read_mb_s: float = DEFAULT_CONTAINER_IO_MB_S
    write_mb_s: float = DEFAULT_CONTAINER_IO_MB_S
    cold_start_s: float = 0.0
    n_samples: int = 0

    def __post_init__(self) -> None:
        if not isfinite(self.read_mb_s) or self.read_mb_s <= 0.0:
            raise ValueError(f"read_mb_s must be finite > 0, got {self.read_mb_s!r}")
        if not isfinite(self.write_mb_s) or self.write_mb_s <= 0.0:
            raise ValueError(f"write_mb_s must be finite > 0, got {self.write_mb_s!r}")
        if not isfinite(self.cold_start_s) or self.cold_start_s < 0.0:
            raise ValueError(f"cold_start_s must be finite >= 0, got {self.cold_start_s!r}")
        if isinstance(self.n_samples, bool) or self.n_samples < 0:
            raise ValueError(f"n_samples must be >= 0, got {self.n_samples!r}")


@dataclass(frozen=True)
class ContainerOverheadEstimate:
    """Honest container-boundary cold-start, GCS hydration, and un-overlapped mirror cost."""

    cold_start_s: float
    hydrate_bytes: int
    hydrate_s: float
    mirror_bytes: int
    unoverlapped_mirror_s: float
    total_overhead_s: float
    overhead_usd: Decimal


def resolve_container_io_profile(
    store: ContainerIoReader | None,
    *,
    runner_node: str,
    configured_bandwidth_mb_s: float | None = None,
    configured_cold_start_s: float | None = None,
) -> ContainerIoProfile:
    """Resolve per-target GCS NIC throughput & cold start from telemetry, config, or defaults.

    Never fabricates a static `cold_start_s` when neither declared in `platform.toml` nor
    observed in durable container telemetry. Uses `DEFAULT_CONTAINER_IO_MB_S` (60 MB/s) for
    same-bucket container-to-GCS I/O until >= 2 large-transfer observations calibrate the link.
    """
    read_mb_s = (
        float(configured_bandwidth_mb_s)
        if configured_bandwidth_mb_s is not None
        else DEFAULT_CONTAINER_IO_MB_S
    )
    write_mb_s = read_mb_s
    cold_start_s = float(configured_cold_start_s) if configured_cold_start_s is not None else 0.0
    if store is None:
        return ContainerIoProfile(read_mb_s, write_mb_s, cold_start_s, n_samples=0)

    rows = store.query_container_io(runner_node=runner_node, limit=32)
    if not rows:
        return ContainerIoProfile(read_mb_s, write_mb_s, cold_start_s, n_samples=0)

    read_rates = [
        (r.hydrated_bytes / 1e6) / r.hydrate_s
        for r in rows
        if r.hydrated_bytes >= _MIN_IO_BYTES_FOR_RATE and r.hydrate_s > 0.0
    ]
    write_rates = [
        (r.mirrored_bytes / 1e6) / r.mirror_s
        for r in rows
        if r.mirrored_bytes >= _MIN_IO_BYTES_FOR_RATE and r.mirror_s > 0.0
    ]
    cold_obs = [r.cold_start_s for r in rows if r.cold_start_s > 0.0]

    if configured_bandwidth_mb_s is None:
        if len(read_rates) >= _MIN_IO_TELEMETRY_SAMPLES:
            read_mb_s = max(1.0, float(median(read_rates)))
        if len(write_rates) >= _MIN_IO_TELEMETRY_SAMPLES:
            write_mb_s = max(1.0, float(median(write_rates)))
        elif len(read_rates) >= _MIN_IO_TELEMETRY_SAMPLES:
            write_mb_s = read_mb_s
    if configured_cold_start_s is None and len(cold_obs) >= _MIN_IO_TELEMETRY_SAMPLES:
        cold_start_s = max(0.0, float(median(cold_obs)))
    return ContainerIoProfile(
        read_mb_s=round(read_mb_s, 3),
        write_mb_s=round(write_mb_s, 3),
        cold_start_s=round(cold_start_s, 3),
        n_samples=len(rows),
    )


def estimate_container_overhead(
    *,
    hydrate_bytes: int,
    stage_compute_s: Sequence[float],
    stage_output_bytes: Sequence[int],
    cost_usd_per_hour: Decimal,
    profile: ContainerIoProfile,
    stage_hydrate_bytes: Sequence[int] | None = None,
) -> ContainerOverheadEstimate:
    """Compute container cold-start, GCS hydration, and async-overlapped mirror flush overhead.

    When supplied, `stage_hydrate_bytes` gives the bytes first needed by each stage.
    The subgraph prefetcher reads them in order during prior compute. Only foreground
    stalls count as hydrate_s. Async writes drain during both compute and foreground
    reads. Only the remaining backlog blocks exit. Without a schedule, charge all
    reads upfront, e.g. if the working set exceeds the prefetch capacity.
    """
    if len(stage_compute_s) != len(stage_output_bytes):
        raise ValueError(
            "stage_compute_s and stage_output_bytes must have identical length "
            f"({len(stage_compute_s)} != {len(stage_output_bytes)})"
        )
    if hydrate_bytes < 0:
        raise ValueError(f"hydrate_bytes must be >= 0, got {hydrate_bytes}")
    if cost_usd_per_hour.is_nan() or cost_usd_per_hour.is_infinite() or cost_usd_per_hour < _ZERO:
        raise ValueError(f"cost_usd_per_hour must be finite >= 0, got {cost_usd_per_hour!r}")

    read_bps = profile.read_mb_s * 1e6
    write_bps = profile.write_mb_s * 1e6
    if stage_hydrate_bytes is not None and (
        len(stage_hydrate_bytes) != len(stage_compute_s)
        or any(b < 0 for b in stage_hydrate_bytes)
        or sum(stage_hydrate_bytes) != hydrate_bytes
    ):
        raise ValueError("stage_hydrate_bytes must partition hydrate_bytes across stages")
    hydrate_s = hydrate_bytes / read_bps if stage_hydrate_bytes is None else 0.0
    prefetch_s = 0.0

    backlog_s = 0.0
    total_mirror_bytes = 0
    for i, (comp_s, out_b) in enumerate(zip(stage_compute_s, stage_output_bytes, strict=True)):
        if out_b < 0:
            raise ValueError(f"stage_output_bytes entry must be >= 0, got {out_b}")
        if not isfinite(comp_s) or comp_s < 0.0:
            raise ValueError(f"stage_compute_s entry must be finite >= 0, got {comp_s!r}")
        stall_s = 0.0
        if stage_hydrate_bytes is not None:
            read_s = stage_hydrate_bytes[i] / read_bps
            stall_s = max(0.0, read_s - prefetch_s)
            hydrate_s += stall_s
            prefetch_s = max(0.0, prefetch_s - read_s) + comp_s
        backlog_s = max(0.0, backlog_s - comp_s - stall_s)
        if out_b > 0:
            total_mirror_bytes += out_b
            backlog_s += out_b / write_bps

    total_s = profile.cold_start_s + hydrate_s + backlog_s
    overhead_usd = (
        cost_usd_per_hour * Decimal(str(total_s)) / Decimal(3600)
        if cost_usd_per_hour > _ZERO and total_s > 0.0
        else _ZERO
    )
    return ContainerOverheadEstimate(
        cold_start_s=profile.cold_start_s,
        hydrate_bytes=hydrate_bytes,
        hydrate_s=hydrate_s,
        mirror_bytes=total_mirror_bytes,
        unoverlapped_mirror_s=backlog_s,
        total_overhead_s=total_s,
        overhead_usd=overhead_usd,
    )
