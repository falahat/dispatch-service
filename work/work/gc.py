"""Local CAS inspection (`cache_stat`) and mark-and-sweep GC (`plan_gc`/`apply_gc`)."""

from __future__ import annotations

import json
import os
import re
import stat
import time
from collections.abc import Iterable, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from .gcs import GcsCasClient, GcsObjectMeta
from .store import (
    GcIndexSnapshot,
    LocalStore,
    _unlink_force,
    _validate_manifest,
    safe_rmtree,
)
from .types import IntegrityError, format_bytes

__all__ = [
    "DEFAULT_GCS_GRACE_MS",
    "DEFAULT_GRACE_MS",
    "AgeBucket",
    "CacheStatReport",
    "GcPlan",
    "GcResult",
    "GcsCacheStatReport",
    "GcsGcPlan",
    "GcsGcResult",
    "apply_gc",
    "apply_gcs_gc",
    "cache_stat",
    "format_cache_stat",
    "format_gc_report",
    "format_gcs_cache_stat",
    "format_gcs_gc_report",
    "gcs_cache_stat",
    "parse_duration_ms",
    "parse_size_bytes",
    "plan_gc",
    "plan_gcs_gc",
]

DEFAULT_GRACE_MS = 10 * 60 * 1000  # 10 minutes: protects concurrent writes/temp staging.
DEFAULT_GCS_GRACE_MS = 60 * 60 * 1000  # 1 hour: protects in-flight Cloud Run jobs.
_MAX_MANIFEST_SNIFF_BYTES = 8 << 20
_HEX64_RE = re.compile(r"\A[0-9a-f]{64}\Z")
_DURATION_PART_RE = re.compile(r"(\d+(?:\.\d+)?)([smhdw])", re.IGNORECASE)
_SIZE_RE = re.compile(
    r"\A(\d+(?:\.\d+)?)\s*(b|k|kb|kib|m|mb|mib|g|gb|gib|t|tb|tib)?\Z", re.IGNORECASE
)

_DURATION_UNITS_MS: dict[str, Decimal] = {
    "s": Decimal(1000),
    "m": Decimal(60 * 1000),
    "h": Decimal(3600 * 1000),
    "d": Decimal(86400 * 1000),
    "w": Decimal(7 * 86400 * 1000),
}
_SIZE_UNITS_BYTES: dict[str, Decimal] = {
    "": Decimal(1),
    "b": Decimal(1),
    "k": Decimal(1024),
    "kb": Decimal(1024),
    "kib": Decimal(1024),
    "m": Decimal(1024**2),
    "mb": Decimal(1024**2),
    "mib": Decimal(1024**2),
    "g": Decimal(1024**3),
    "gb": Decimal(1024**3),
    "gib": Decimal(1024**3),
    "t": Decimal(1024**4),
    "tb": Decimal(1024**4),
    "tib": Decimal(1024**4),
}


def parse_duration_ms(raw: str) -> int:
    """Parse a positive duration string (e.g. `'30m'`, `'48h'`, `'7d'`, `'1d12h'`) into ms."""
    cleaned = raw.strip()
    if not cleaned:
        raise ValueError("Duration must be non-empty (e.g. '48h', '7d', '30m')")
    pos = 0
    total = Decimal(0)
    for match in _DURATION_PART_RE.finditer(cleaned):
        if match.start() != pos:
            raise ValueError(
                f"Invalid duration {raw!r}; expected e.g. '30m', '48h', '7d', '1d12h'"
            )
        pos = match.end()
        try:
            qty = Decimal(match.group(1))
        except InvalidOperation as exc:
            raise ValueError(f"Invalid duration {raw!r}") from exc
        total += qty * _DURATION_UNITS_MS[match.group(2).lower()]
    if pos != len(cleaned) or total <= 0:
        raise ValueError(
            f"Invalid duration {raw!r}; expected positive duration like '30m', '48h', '7d'"
        )
    ms = int(total)
    if ms < 1:
        raise ValueError(f"Duration {raw!r} resolved to < 1 ms")
    return ms


def parse_size_bytes(raw: str) -> int:
    """Parse a positive IEC size string (e.g. `'500M'`, `'20G'`, `'1.5TiB'`) into bytes."""
    cleaned = raw.strip()
    m = _SIZE_RE.match(cleaned)
    if m is None:
        raise ValueError(f"Invalid size {raw!r}; expected e.g. '500M', '20G', '20GiB'")
    try:
        qty = Decimal(m.group(1))
    except InvalidOperation as exc:
        raise ValueError(f"Invalid size {raw!r}") from exc
    if qty.is_nan() or qty.is_infinite() or qty <= 0:
        raise ValueError(f"Size must be > 0, got {raw!r}")
    unit = (m.group(2) or "").lower()
    num_bytes = int(qty * _SIZE_UNITS_BYTES[unit])
    if num_bytes < 1:
        raise ValueError(f"Size {raw!r} resolved to < 1 byte")
    return num_bytes


@dataclass(frozen=True, slots=True)
class _DiskBlob:
    digest: str
    path: Path
    size_bytes: int
    mtime_ms: int


@dataclass(frozen=True, slots=True)
class _StaleTemp:
    path: Path
    size_bytes: int
    mtime_ms: int


@dataclass(frozen=True, slots=True)
class _CacheUnit:
    kind: str  # "ac" or "run"
    key: Any  # (action_key, namespace) or run_id
    last_used_ms: int
    blobs: frozenset[str]
    remote_backed: bool = False


@dataclass(frozen=True, slots=True)
class _StoreInventory:
    blobs: dict[str, _DiskBlob]
    views: dict[str, Path]
    temps: tuple[_StaleTemp, ...]
    manifest_children: dict[str, tuple[str, ...]]
    snapshot: GcIndexSnapshot
    ref_digests: frozenset[str]
    ref_blobs: frozenset[str]
    ac_output_blobs: frozenset[str]
    run_output_blobs: frozenset[str]
    orphan_blobs: frozenset[str]
    blob_last_used_ms: dict[str, int]
    ac_units: tuple[_CacheUnit, ...]
    run_units: tuple[_CacheUnit, ...]
    broken_ac_keys: tuple[tuple[str, str], ...]
    broken_local_run_ids: tuple[str, ...]
    inv_records: tuple[tuple[str, str, int], ...]  # (job_id, invocation_address, created_ts)
    ac_clean_count: int
    ac_dirty_count: int


@dataclass(frozen=True, slots=True)
class AgeBucket:
    label: str
    blob_count: int
    size_bytes: int


@dataclass(frozen=True, slots=True)
class CacheStatReport:
    cas_dir: Path
    total_blobs: int
    total_blob_bytes: int
    views_count: int
    stale_temp_count: int
    stale_temp_bytes: int
    db_size_bytes: int
    ref_count: int
    pinned_ref_blobs: int
    pinned_ref_bytes: int
    evictable_blobs: int
    evictable_bytes: int
    ac_clean_count: int
    ac_dirty_count: int
    ac_output_bytes: int
    run_count: int
    run_output_bytes: int
    orphan_blobs: int
    orphan_bytes: int
    stage_run_count: int
    container_io_count: int
    evictable_age_buckets: tuple[AgeBucket, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "cas_dir": str(self.cas_dir),
            "total_blobs": self.total_blobs,
            "total_blob_bytes": self.total_blob_bytes,
            "views_count": self.views_count,
            "stale_temp_count": self.stale_temp_count,
            "stale_temp_bytes": self.stale_temp_bytes,
            "db_size_bytes": self.db_size_bytes,
            "ref_count": self.ref_count,
            "pinned_ref_blobs": self.pinned_ref_blobs,
            "pinned_ref_bytes": self.pinned_ref_bytes,
            "evictable_blobs": self.evictable_blobs,
            "evictable_bytes": self.evictable_bytes,
            "ac_clean_count": self.ac_clean_count,
            "ac_dirty_count": self.ac_dirty_count,
            "ac_output_bytes": self.ac_output_bytes,
            "run_count": self.run_count,
            "run_output_bytes": self.run_output_bytes,
            "orphan_blobs": self.orphan_blobs,
            "orphan_bytes": self.orphan_bytes,
            "stage_run_count": self.stage_run_count,
            "container_io_count": self.container_io_count,
            "evictable_age_buckets": [
                {"label": b.label, "blob_count": b.blob_count, "size_bytes": b.size_bytes}
                for b in self.evictable_age_buckets
            ],
        }


@dataclass(frozen=True, slots=True)
class GcPlan:
    cas_dir: Path
    unused_for_ms: int | None
    max_size_bytes: int | None
    grace_ms: int
    delete_blobs: tuple[str, ...]
    delete_views: tuple[Path, ...]
    surviving_view_blob_paths: tuple[Path, ...]
    delete_temps: tuple[Path, ...]
    delete_ac_keys: tuple[tuple[str, str], ...]
    delete_run_ids: tuple[str, ...]
    delete_invocation_ids: tuple[str, ...]
    reclaim_bytes: int
    remaining_bytes: int
    pinned_ref_count: int
    pinned_ref_bytes: int
    pinned_exceeds_max_size: bool


@dataclass(frozen=True, slots=True)
class GcResult:
    plan: GcPlan
    applied: bool
    deleted_blobs: int
    deleted_views: int
    deleted_temps: int
    deleted_ac_rows: int
    deleted_run_rows: int
    deleted_invocation_rows: int
    freed_bytes: int


def _dir_size_and_mtime_ms(path: Path) -> tuple[int, int]:
    """Compute recursive size and newest mtime (ms) for a temp file or directory."""
    try:
        st = path.lstat()
    except OSError:
        return 0, 0
    if not stat.S_ISDIR(st.st_mode):
        return st.st_size, st.st_mtime_ns // 1_000_000
    total = 0
    newest_ns = st.st_mtime_ns
    for root, _dirs, files in os.walk(path):
        root_p = Path(root)
        for fname in files:
            try:
                fst = (root_p / fname).lstat()
            except OSError:
                continue
            if stat.S_ISREG(fst.st_mode):
                total += fst.st_size
                if fst.st_mtime_ns > newest_ns:
                    newest_ns = fst.st_mtime_ns
    return total, newest_ns // 1_000_000


def _unshared_view_bytes(view_dir: Path) -> int:
    """Return bytes held by non-hardlinked (`st_nlink == 1`) files inside `view_dir`."""
    total = 0
    for root, _dirs, files in os.walk(view_dir):
        root_p = Path(root)
        for fname in files:
            try:
                fst = (root_p / fname).lstat()
            except OSError:
                continue
            if stat.S_ISREG(fst.st_mode) and fst.st_nlink == 1:
                total += fst.st_size
    return total


def _scan_disk_layout(
    store: LocalStore,
) -> tuple[dict[str, _DiskBlob], dict[str, Path], list[_StaleTemp]]:
    blobs: dict[str, _DiskBlob] = {}
    temps: list[_StaleTemp] = []
    if store.blobs_dir.is_dir():
        for entry in store.blobs_dir.iterdir():
            name = entry.name
            if name.startswith("."):
                sz, mt = _dir_size_and_mtime_ms(entry)
                temps.append(_StaleTemp(entry, sz, mt))
                continue
            if not entry.is_dir() or len(name) != 2:
                continue
            for fp in entry.iterdir():
                if fp.name.startswith("."):
                    sz, mt = _dir_size_and_mtime_ms(fp)
                    temps.append(_StaleTemp(fp, sz, mt))
                    continue
                if not _HEX64_RE.match(fp.name):
                    continue
                try:
                    st = fp.lstat()
                except OSError:
                    continue
                if stat.S_ISREG(st.st_mode):
                    digest = f"sha256:{fp.name}"
                    blobs[digest] = _DiskBlob(
                        digest=digest,
                        path=fp,
                        size_bytes=st.st_size,
                        mtime_ms=st.st_mtime_ns // 1_000_000,
                    )

    views: dict[str, Path] = {}
    views_dir = store.cas_dir / "views"
    if views_dir.is_dir():
        for entry in views_dir.iterdir():
            if entry.name.startswith("."):
                sz, mt = _dir_size_and_mtime_ms(entry)
                temps.append(_StaleTemp(entry, sz, mt))
                continue
            if entry.is_dir() and _HEX64_RE.match(entry.name):
                views[f"sha256:{entry.name}"] = entry
    return blobs, views, temps


def _parse_manifest_children(
    blobs: Mapping[str, _DiskBlob],
    manifest_hints: set[str],
    pinned_manifest_hints: set[str],
) -> dict[str, tuple[str, ...]]:
    children: dict[str, tuple[str, ...]] = {}
    for digest, blob in blobs.items():
        hinted = digest in manifest_hints
        if not hinted and blob.size_bytes > _MAX_MANIFEST_SNIFF_BYTES:
            continue
        try:
            if not hinted:
                with blob.path.open("rb") as fh:
                    head = fh.read(24)
                if not (
                    head.startswith(b'{"entries":')
                    or head.startswith(b'{"kind":"manifest/v0"')
                ):
                    continue
            raw = blob.path.read_bytes()
        except OSError as exc:
            if digest in pinned_manifest_hints:
                raise IntegrityError(f"Cannot read pinned manifest {digest}: {exc}") from exc
            continue
        try:
            parsed = json.loads(raw.decode("utf-8"))
            entries = _validate_manifest(parsed)
        except (UnicodeDecodeError, json.JSONDecodeError, ValueError) as exc:
            if digest in pinned_manifest_hints:
                raise IntegrityError(f"Pinned ref manifest {digest} is corrupted: {exc}") from exc
            continue
        children[digest] = tuple(dict.fromkeys(str(e["address"]) for e in entries))
    return children


def _expand_closure(
    roots: Iterable[str],
    blobs: Mapping[str, _DiskBlob],
    manifest_children: Mapping[str, tuple[str, ...]],
) -> tuple[frozenset[str], bool]:
    """Expand transitive manifest closure; returns `(present_digests, all_reachable_present)`."""
    present: set[str] = set()
    visited: set[str] = set()
    complete = True
    stack = list(roots)
    while stack:
        d = stack.pop()
        if d in visited:
            continue
        visited.add(d)
        if d not in blobs:
            complete = False
            continue
        present.add(d)
        if (kids := manifest_children.get(d)) is not None:
            stack.extend(kids)
    return frozenset(present), complete


def _is_remote_backed_run(manifest: Mapping[str, Any]) -> bool:
    target = str(manifest.get("target", "local"))
    bucket = str(manifest.get("bucket", ""))
    if target not in ("local", "auto") and bucket:
        return True
    for raw_o in manifest.get("outputs", ()):
        if isinstance(raw_o, Mapping):
            slot_tgt = str(raw_o.get("target", target))
            if slot_tgt not in ("local", "auto", ""):
                return True
    return False


def _build_inventory(store: LocalStore) -> _StoreInventory:
    snapshot = store.gc_snapshot()
    blobs, views, temps = _scan_disk_layout(store)

    manifest_hints: set[str] = set(views)
    pinned_manifest_hints: set[str] = set()
    for _uri, digest, mt, _u_ts, _a_ts in snapshot.ref_rows:
        if "manifest" in mt:
            manifest_hints.add(digest)
            pinned_manifest_hints.add(digest)

    parsed_ac: list[tuple[str, str, str, dict[str, Any], int, int | None]] = []
    for ak, ns, op, rec_j, u_ts, a_ts in snapshot.ac_rows:
        try:
            rec = json.loads(rec_j)
        except json.JSONDecodeError:
            rec = {}
        if isinstance(rec, dict):
            for section in ("outputs", "inputs"):
                sec = rec.get(section)
                if isinstance(sec, Mapping):
                    for entry in sec.values():
                        if isinstance(entry, Mapping) and entry.get("kind") == "manifest":
                            if isinstance(addr := entry.get("address"), str):
                                manifest_hints.add(addr)
        parsed_ac.append((ak, ns, op, rec if isinstance(rec, dict) else {}, u_ts, a_ts))

    parsed_runs: list[tuple[str, dict[str, Any], int, int | None]] = []
    for run_id, man_j, c_ts, a_ts in snapshot.run_rows:
        try:
            man = json.loads(man_j)
        except json.JSONDecodeError:
            man = {}
        if isinstance(man, dict):
            for raw_o in man.get("outputs", ()):
                if isinstance(raw_o, Mapping) and isinstance(ref := raw_o.get("ref"), Mapping):
                    if ref.get("kind") == "manifest" and isinstance(dg := ref.get("digest"), str):
                        manifest_hints.add(dg)
        parsed_runs.append((run_id, man if isinstance(man, dict) else {}, c_ts, a_ts))

    inv_records: list[tuple[str, str, int]] = []
    for job_id, inv_j, c_ts in snapshot.inv_rows:
        inv_addr = ""
        try:
            inv = json.loads(inv_j)
        except json.JSONDecodeError:
            inv = {}
        if isinstance(inv, dict):
            if isinstance(raw_a := inv.get("invocation_address"), str):
                inv_addr = raw_a
            inputs = inv.get("inputs")
            if isinstance(inputs, Mapping):
                for entry in inputs.values():
                    if isinstance(entry, Mapping) and entry.get("kind") == "manifest":
                        if isinstance(addr := entry.get("address"), str):
                            manifest_hints.add(addr)
        inv_records.append((job_id, inv_addr, c_ts))

    manifest_children = _parse_manifest_children(blobs, manifest_hints, pinned_manifest_hints)
    blob_last_used: dict[str, int] = {d: b.mtime_ms for d, b in blobs.items()}

    def _bump(digests: Iterable[str], ts_ms: int) -> None:
        for d in digests:
            if d in blob_last_used and ts_ms > blob_last_used[d]:
                blob_last_used[d] = ts_ms

    # 1. Pinned refs (GC roots — NEVER deleted by GC).
    ref_digests = frozenset(d for _, d, _, _, _ in snapshot.ref_rows)
    ref_blobs_set: set[str] = set()
    for _uri, digest, _mt, u_ts, a_ts in snapshot.ref_rows:
        closure, _ = _expand_closure((digest,), blobs, manifest_children)
        ref_blobs_set.update(closure)
        _bump(closure, max(u_ts, a_ts or 0))
    ref_blobs = frozenset(ref_blobs_set)

    # 2. Action cache units (live dependency is `outputs` closure; `updated_ts` also stamps inputs).
    ac_units: list[_CacheUnit] = []
    broken_ac_keys: list[tuple[str, str]] = []
    ac_output_blobs_set: set[str] = set()
    ac_clean_count = 0
    ac_dirty_count = 0
    for ak, ns, _op, rec, u_ts, a_ts in parsed_ac:
        if ns == "clean":
            ac_clean_count += 1
        else:
            ac_dirty_count += 1
        out_roots = [
            str(e["address"])
            for e in (rec.get("outputs") or {}).values()
            if isinstance(e, Mapping) and isinstance(e.get("address"), str)
        ]
        in_roots = [
            str(e["address"])
            for e in (rec.get("inputs") or {}).values()
            if isinstance(e, Mapping) and isinstance(e.get("address"), str)
        ]
        if isinstance(inv_a := rec.get("invocation_address"), str) and inv_a:
            in_roots.append(inv_a)
        # Stage execution at `u_ts` actually read `in_roots`; cache hits only touch outputs.
        if in_roots:
            in_closure, _ = _expand_closure(in_roots, blobs, manifest_children)
            _bump(in_closure, u_ts)
        ts = max(u_ts, a_ts or 0, snapshot.stage_run_max_ts.get(ak, 0))
        if not out_roots:
            ac_units.append(_CacheUnit("ac", (ak, ns), ts, frozenset()))
            continue
        out_closure, complete = _expand_closure(out_roots, blobs, manifest_children)
        if not complete:
            broken_ac_keys.append((ak, ns))
            continue
        ac_output_blobs_set.update(out_closure)
        _bump(out_closure, ts)
        ac_units.append(_CacheUnit("ac", (ak, ns), ts, out_closure))

    # 3. Run manifest units (local-only rows prune when outputs vanish; remote rows persist).
    run_units: list[_CacheUnit] = []
    broken_local_run_ids: list[str] = []
    run_output_blobs_set: set[str] = set()
    for run_id, man, c_ts, a_ts in parsed_runs:
        remote_backed = _is_remote_backed_run(man)
        out_roots = [
            str(ref["digest"])
            for raw_o in man.get("outputs", ())
            if isinstance(raw_o, Mapping)
            and isinstance(ref := raw_o.get("ref"), Mapping)
            and isinstance(ref.get("digest"), str)
        ]
        ts = max(c_ts, a_ts or 0)
        if not out_roots:
            run_units.append(_CacheUnit("run", run_id, ts, frozenset(), remote_backed))
            continue
        out_closure, complete = _expand_closure(out_roots, blobs, manifest_children)
        if not complete:
            if not remote_backed:
                broken_local_run_ids.append(run_id)
            elif out_closure:
                run_output_blobs_set.update(out_closure)
                _bump(out_closure, ts)
                run_units.append(_CacheUnit("run", run_id, ts, out_closure, True))
            continue
        run_output_blobs_set.update(out_closure)
        _bump(out_closure, ts)
        run_units.append(_CacheUnit("run", run_id, ts, out_closure, remote_backed))

    referenced = ref_blobs | ac_output_blobs_set | run_output_blobs_set
    orphan_blobs = frozenset(d for d in blobs if d not in referenced)

    return _StoreInventory(
        blobs=blobs,
        views=views,
        temps=tuple(temps),
        manifest_children=manifest_children,
        snapshot=snapshot,
        ref_digests=ref_digests,
        ref_blobs=ref_blobs,
        ac_output_blobs=frozenset(ac_output_blobs_set),
        run_output_blobs=frozenset(run_output_blobs_set),
        orphan_blobs=orphan_blobs,
        blob_last_used_ms=blob_last_used,
        ac_units=tuple(ac_units),
        run_units=tuple(run_units),
        broken_ac_keys=tuple(broken_ac_keys),
        broken_local_run_ids=tuple(broken_local_run_ids),
        inv_records=tuple(inv_records),
        ac_clean_count=ac_clean_count,
        ac_dirty_count=ac_dirty_count,
    )


def cache_stat(store: LocalStore, *, now_ms: int | None = None) -> CacheStatReport:
    """Inspect local CAS disk usage, ref pins, evictable cache breakdown, and age histogram."""
    eff_now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    inv = _build_inventory(store)

    def _sum_bytes(digests: Iterable[str]) -> int:
        return sum(inv.blobs[d].size_bytes for d in digests if d in inv.blobs)

    evictable = [d for d in inv.blobs if d not in inv.ref_blobs]
    hour_ms = 3600 * 1000
    day_ms = 24 * hour_ms
    buckets_spec: tuple[tuple[str, int, int | None], ...] = (
        ("< 1h", 0, hour_ms),
        ("1h - 24h", hour_ms, day_ms),
        ("1d - 7d", day_ms, 7 * day_ms),
        ("> 7d", 7 * day_ms, None),
    )
    age_buckets: list[AgeBucket] = []
    for label, lo_ms, hi_ms in buckets_spec:
        cnt, total_b = 0, 0
        for d in evictable:
            age = max(0, eff_now - inv.blob_last_used_ms[d])
            if age >= lo_ms and (hi_ms is None or age < hi_ms):
                cnt += 1
                total_b += inv.blobs[d].size_bytes
        age_buckets.append(AgeBucket(label, cnt, total_b))

    return CacheStatReport(
        cas_dir=store.cas_dir,
        total_blobs=len(inv.blobs),
        total_blob_bytes=sum(b.size_bytes for b in inv.blobs.values()),
        views_count=len(inv.views),
        stale_temp_count=len(inv.temps),
        stale_temp_bytes=sum(t.size_bytes for t in inv.temps),
        db_size_bytes=inv.snapshot.db_size_bytes,
        ref_count=len(inv.snapshot.ref_rows),
        pinned_ref_blobs=len(inv.ref_blobs),
        pinned_ref_bytes=_sum_bytes(inv.ref_blobs),
        evictable_blobs=len(evictable),
        evictable_bytes=_sum_bytes(evictable),
        ac_clean_count=inv.ac_clean_count,
        ac_dirty_count=inv.ac_dirty_count,
        ac_output_bytes=_sum_bytes(inv.ac_output_blobs),
        run_count=len(inv.snapshot.run_rows),
        run_output_bytes=_sum_bytes(inv.run_output_blobs),
        orphan_blobs=len(inv.orphan_blobs),
        orphan_bytes=_sum_bytes(inv.orphan_blobs),
        stage_run_count=inv.snapshot.stage_run_count,
        container_io_count=inv.snapshot.container_io_count,
        evictable_age_buckets=tuple(age_buckets),
    )


def plan_gc(
    store: LocalStore,
    *,
    unused_for_ms: int | None = None,
    max_size_bytes: int | None = None,
    grace_ms: int = DEFAULT_GRACE_MS,
    now_ms: int | None = None,
) -> GcPlan:
    """Compute a read-only GC plan respecting ref pins, manifest closures, and grace window."""
    if unused_for_ms is None and max_size_bytes is None:
        raise ValueError("work cache gc requires --unused-for <dur> and/or --max-size <size>")
    if unused_for_ms is not None and unused_for_ms <= 0:
        raise ValueError(f"unused_for_ms must be > 0, got {unused_for_ms}")
    if max_size_bytes is not None and max_size_bytes <= 0:
        raise ValueError(f"max_size_bytes must be > 0, got {max_size_bytes}")
    if grace_ms < 0:
        raise ValueError(f"grace_ms must be >= 0, got {grace_ms}")

    eff_now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    inv = _build_inventory(store)

    # Hard-pinned blobs: all `ref://` closures + anything modified within the grace window.
    grace_roots = [d for d, b in inv.blobs.items() if (eff_now - b.mtime_ms) < grace_ms]
    grace_blobs, _ = _expand_closure(grace_roots, inv.blobs, inv.manifest_children)
    hard_pinned = inv.ref_blobs | grace_blobs

    surviving_units: list[_CacheUnit] = [*inv.ac_units, *inv.run_units]
    delete_blobs: set[str] = set()

    # Pass 1: age expiration (--unused-for).
    if unused_for_ms is not None:
        cutoff_ms = eff_now - unused_for_ms
        surviving_units = [u for u in surviving_units if u.last_used_ms >= cutoff_ms]
        unit_pinned: set[str] = set()
        for u in surviving_units:
            unit_pinned.update(u.blobs)
        kept = hard_pinned | unit_pinned
        for d in inv.blobs:
            if d not in kept and inv.blob_last_used_ms[d] < cutoff_ms:
                delete_blobs.add(d)

    # Pass 2: LRU size ceiling (--max-size).
    pinned_exceeds = False
    if max_size_bytes is not None:
        surviving_bytes = sum(
            b.size_bytes for d, b in inv.blobs.items() if d not in delete_blobs
        )
        if surviving_bytes > max_size_bytes:
            # First drop unpinned orphan blobs oldest-first.
            unit_refcount: dict[str, int] = {}
            for u in surviving_units:
                for d in u.blobs:
                    unit_refcount[d] = unit_refcount.get(d, 0) + 1
            unowned = [
                d
                for d in inv.blobs
                if d not in delete_blobs and d not in hard_pinned and unit_refcount.get(d, 0) == 0
            ]
            unowned.sort(key=lambda d: (inv.blob_last_used_ms[d], d))
            for d in unowned:
                if surviving_bytes <= max_size_bytes:
                    break
                delete_blobs.add(d)
                surviving_bytes -= inv.blobs[d].size_bytes

            # Then evict oldest-used cache units (ac / run) atomically by manifest closure.
            if surviving_bytes > max_size_bytes:
                ordered = sorted(
                    surviving_units,
                    key=lambda u: (u.last_used_ms, 0 if u.kind == "run" else 1, str(u.key)),
                )
                kept_after_lru: list[_CacheUnit] = []
                for idx, u in enumerate(ordered):
                    if surviving_bytes <= max_size_bytes:
                        kept_after_lru.extend(ordered[idx:])
                        break
                    # Skip units whose blobs are all hard-pinned (evicting them frees 0 bytes).
                    if not u.blobs or u.blobs <= hard_pinned:
                        kept_after_lru.append(u)
                        continue
                    for d in u.blobs:
                        rem = unit_refcount.get(d, 0) - 1
                        unit_refcount[d] = rem
                        if rem <= 0 and d not in hard_pinned and d not in delete_blobs:
                            delete_blobs.add(d)
                            surviving_bytes -= inv.blobs[d].size_bytes
                surviving_units = kept_after_lru
        if surviving_bytes > max_size_bytes:
            pinned_exceeds = True

    # Ensure zero dangling pointers across action_cache, local runs, invocations, and views.
    surviving_ac_keys = {u.key for u in surviving_units if u.kind == "ac"}
    surviving_run_ids = {u.key for u in surviving_units if u.kind == "run"}
    delete_ac_keys: set[tuple[str, str]] = set(inv.broken_ac_keys)
    for u in inv.ac_units:
        if u.key not in surviving_ac_keys or (u.blobs & delete_blobs):
            delete_ac_keys.add(u.key)

    delete_run_ids: set[str] = set(inv.broken_local_run_ids)
    for u in inv.run_units:
        if u.remote_backed:
            # Keep tiny remote-backed run rows so `work pull <run_id>` can re-fetch from GCS.
            continue
        if u.key not in surviving_run_ids or (u.blobs & delete_blobs):
            delete_run_ids.add(str(u.key))

    surviving_blob_set = {d for d in inv.blobs if d not in delete_blobs}
    delete_inv_ids: list[str] = []
    for job_id, inv_addr, c_ts in inv.inv_records:
        if (eff_now - c_ts) < grace_ms:
            continue
        expired_by_age = unused_for_ms is not None and c_ts < (eff_now - unused_for_ms)
        missing_blob = bool(inv_addr) and inv_addr not in surviving_blob_set
        if expired_by_age or missing_blob:
            delete_inv_ids.append(job_id)

    delete_views: list[Path] = []
    surviving_view_blob_paths: set[Path] = set()
    unshared_view_reclaim = 0
    for manifest_digest, view_path in sorted(inv.views.items()):
        kids = inv.manifest_children.get(manifest_digest, ())
        manifest_missing = manifest_digest not in surviving_blob_set
        child_deleted = any(k in delete_blobs or k not in surviving_blob_set for k in kids)
        if manifest_missing or child_deleted:
            delete_views.append(view_path)
            unshared_view_reclaim += _unshared_view_bytes(view_path)
            for k in kids:
                if k in surviving_blob_set:
                    surviving_view_blob_paths.add(inv.blobs[k].path)

    delete_temps = tuple(
        sorted(t.path for t in inv.temps if (eff_now - t.mtime_ms) >= grace_ms)
    )
    stale_temp_reclaim = sum(
        t.size_bytes for t in inv.temps if (eff_now - t.mtime_ms) >= grace_ms
    )
    reclaim_bytes = (
        sum(inv.blobs[d].size_bytes for d in delete_blobs)
        + stale_temp_reclaim
        + unshared_view_reclaim
    )
    remaining_bytes = sum(inv.blobs[d].size_bytes for d in surviving_blob_set)
    pinned_ref_bytes = sum(
        inv.blobs[d].size_bytes for d in inv.ref_blobs if d in inv.blobs
    )

    return GcPlan(
        cas_dir=store.cas_dir,
        unused_for_ms=unused_for_ms,
        max_size_bytes=max_size_bytes,
        grace_ms=grace_ms,
        delete_blobs=tuple(sorted(delete_blobs)),
        delete_views=tuple(delete_views),
        surviving_view_blob_paths=tuple(sorted(surviving_view_blob_paths)),
        delete_temps=delete_temps,
        delete_ac_keys=tuple(sorted(delete_ac_keys)),
        delete_run_ids=tuple(sorted(delete_run_ids)),
        delete_invocation_ids=tuple(sorted(delete_inv_ids)),
        reclaim_bytes=reclaim_bytes,
        remaining_bytes=remaining_bytes,
        pinned_ref_count=len(inv.snapshot.ref_rows),
        pinned_ref_bytes=pinned_ref_bytes,
        pinned_exceeds_max_size=pinned_exceeds,
    )


def apply_gc(store: LocalStore, plan: GcPlan) -> GcResult:
    """Execute a `GcPlan` in crash-safe order: SQLite -> views -> blobs & temps."""
    # 1. Remove evicted SQLite pointers first so an interrupted run never leaves dangling hits.
    ac_del, run_del, inv_del = store.gc_delete_rows(
        ac_keys=plan.delete_ac_keys,
        run_ids=plan.delete_run_ids,
        invocation_ids=plan.delete_invocation_ids,
    )

    # 2. Remove views holding hardlinks before unlinking blobs so disk blocks are freed.
    deleted_views = 0
    freed_view_bytes = 0
    for view_dir in plan.delete_views:
        if view_dir.exists():
            freed_view_bytes += _unshared_view_bytes(view_dir)
            safe_rmtree(view_dir)
            deleted_views += 1
    # Restore read-only mode on any surviving blobs whose hardlinked view was removed.
    for blob_p in plan.surviving_view_blob_paths:
        try:
            os.chmod(blob_p, 0o444)
        except OSError:
            pass

    # 3. Unlink evicted blobs and prune empty fanout directories.
    deleted_blobs = 0
    freed_blob_bytes = 0
    touched_fanouts: set[Path] = set()
    for digest in plan.delete_blobs:
        bp = store.blob_path(digest)
        try:
            sz = bp.stat().st_size
        except FileNotFoundError:
            continue
        _unlink_force(bp)
        store._invalidate_verified_local(digest)
        deleted_blobs += 1
        freed_blob_bytes += sz
        touched_fanouts.add(bp.parent)
    for fanout in touched_fanouts:
        try:
            fanout.rmdir()
        except OSError:
            pass

    # 4. Remove stale temp files/directories.
    deleted_temps = 0
    freed_temp_bytes = 0
    for tp in plan.delete_temps:
        if not tp.exists():
            continue
        sz, _ = _dir_size_and_mtime_ms(tp)
        if tp.is_dir():
            safe_rmtree(tp)
        else:
            _unlink_force(tp)
        deleted_temps += 1
        freed_temp_bytes += sz

    return GcResult(
        plan=plan,
        applied=True,
        deleted_blobs=deleted_blobs,
        deleted_views=deleted_views,
        deleted_temps=deleted_temps,
        deleted_ac_rows=ac_del,
        deleted_run_rows=run_del,
        deleted_invocation_rows=inv_del,
        freed_bytes=freed_blob_bytes + freed_view_bytes + freed_temp_bytes,
    )


def _format_duration_short(ms: int) -> str:
    secs = ms / 1000.0
    if secs >= 86400 and secs % 86400 == 0:
        return f"{int(secs // 86400)}d"
    if secs >= 3600 and secs % 3600 == 0:
        return f"{int(secs // 3600)}h"
    if secs >= 60 and secs % 60 == 0:
        return f"{int(secs // 60)}m"
    return f"{secs:g}s"


def format_cache_stat(report: CacheStatReport) -> str:
    """Format a human-readable `work cache stat` summary."""
    total_disk = report.total_blob_bytes + report.stale_temp_bytes
    temp_part = (
        f", {report.stale_temp_count} temp(s)" if report.stale_temp_count > 0 else ""
    )
    lines = [
        f"CAS directory: {report.cas_dir}",
        (
            f"Total on disk: {format_bytes(total_disk)} "
            f"({report.total_blobs} blobs, {report.views_count} views{temp_part}, "
            f"{format_bytes(report.db_size_bytes)} index)"
        ),
        "",
        "Breakdown:",
        (
            f"  Pinned ref:// assets (protected): {format_bytes(report.pinned_ref_bytes):>10}  "
            f"({report.ref_count} refs, {report.pinned_ref_blobs} blobs)"
        ),
        (
            f"  Evictable cache (unpinned):       {format_bytes(report.evictable_bytes):>10}  "
            f"({report.evictable_blobs} blobs)"
        ),
        (
            f"    Action cache outputs:           {format_bytes(report.ac_output_bytes):>10}  "
            f"({report.ac_clean_count} clean, {report.ac_dirty_count} dirty)"
        ),
        (
            f"    Run outputs:                    {format_bytes(report.run_output_bytes):>10}  "
            f"({report.run_count} runs)"
        ),
        (
            f"    Unreferenced orphans:           {format_bytes(report.orphan_bytes):>10}  "
            f"({report.orphan_blobs} blobs)"
        ),
        (
            f"  Telemetry (protected):            "
            f"{report.stage_run_count} stage runs, {report.container_io_count} container I/O"
        ),
    ]
    if report.stale_temp_count > 0:
        lines.append(
            f"  Temp files:                       {format_bytes(report.stale_temp_bytes):>10}  "
            f"({report.stale_temp_count} item(s))"
        )
    lines.append("")
    lines.append("Evictable cache by last-used age:")
    for bucket in report.evictable_age_buckets:
        lines.append(
            f"  {bucket.label:<10} {format_bytes(bucket.size_bytes):>10}  "
            f"({bucket.blob_count} blobs)"
        )
    return "\n".join(lines) + "\n"


def format_gc_report(plan: GcPlan, *, result: GcResult | None = None) -> str:
    """Format a dry-run preview or applied summary for `work cache gc`."""
    policy_parts: list[str] = []
    if plan.unused_for_ms is not None:
        policy_parts.append(f"unused > {_format_duration_short(plan.unused_for_ms)}")
    if plan.max_size_bytes is not None:
        policy_parts.append(f"max-size {format_bytes(plan.max_size_bytes)}")
    policy_s = ", ".join(policy_parts)

    has_work = bool(
        plan.delete_blobs
        or plan.delete_views
        or plan.delete_temps
        or plan.delete_ac_keys
        or plan.delete_run_ids
        or plan.delete_invocation_ids
    )
    applied = result is not None and result.applied
    header = "GC complete:" if applied else "Dry-run preview (pass --apply to delete):"
    lines = [
        header,
        f"  CAS directory: {plan.cas_dir}",
        f"  Policy:        {policy_s}",
    ]
    if not has_work:
        lines.append("  Action:        nothing to delete")
    elif applied:
        assert result is not None
        lines.append(
            f"  Freed:         {format_bytes(result.freed_bytes)} "
            f"({result.deleted_blobs} blobs, {result.deleted_views} views, "
            f"{result.deleted_temps} temps)"
        )
        lines.append(
            f"  Pruned index:  {result.deleted_ac_rows} action_cache, "
            f"{result.deleted_run_rows} runs, {result.deleted_invocation_rows} invocations"
        )
    else:
        lines.append(
            f"  Would free:    {format_bytes(plan.reclaim_bytes)} "
            f"({len(plan.delete_blobs)} blobs, {len(plan.delete_views)} views, "
            f"{len(plan.delete_temps)} temps)"
        )
        lines.append(
            f"  Would prune:   {len(plan.delete_ac_keys)} action_cache, "
            f"{len(plan.delete_run_ids)} runs, {len(plan.delete_invocation_ids)} invocations"
        )
    rem_lbl = "Remaining:" if applied else "Would keep:"
    lines.append(
        f"  {rem_lbl:<14} {format_bytes(plan.remaining_bytes)} "
        f"({format_bytes(plan.pinned_ref_bytes)} pinned by {plan.pinned_ref_count} ref:// assets; "
        "telemetry untouched)"
    )
    if plan.pinned_exceeds_max_size and plan.max_size_bytes is not None:
        grace_note = (
            f" and recent (<{_format_duration_short(plan.grace_ms)}) blobs"
            if plan.grace_ms > 0
            else ""
        )
        lines.append(
            f"  Note:          remaining size exceeds {format_bytes(plan.max_size_bytes)} because "
            f"ref:// pins{grace_note} are protected; use `work asset rm` to unpin refs."
        )
    return "\n".join(lines) + "\n"


# ---------------------------------------------------------------------------
# Remote Cloud Run GCS CAS inspection & mark-and-sweep GC
# ---------------------------------------------------------------------------


@dataclass(frozen=True, slots=True)
class GcsCacheStatReport:
    target_name: str
    bucket: str
    cas_prefix: str
    total_objects: int
    total_bytes: int
    blob_count: int
    blob_bytes: int
    ac_clean_count: int
    ac_dirty_count: int
    ac_bytes: int
    run_object_count: int
    run_bytes: int
    tmp_count: int
    tmp_bytes: int
    other_count: int
    other_bytes: int
    age_buckets: tuple[AgeBucket, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "target_name": self.target_name,
            "bucket": self.bucket,
            "cas_prefix": self.cas_prefix,
            "total_objects": self.total_objects,
            "total_bytes": self.total_bytes,
            "blob_count": self.blob_count,
            "blob_bytes": self.blob_bytes,
            "ac_clean_count": self.ac_clean_count,
            "ac_dirty_count": self.ac_dirty_count,
            "ac_bytes": self.ac_bytes,
            "run_object_count": self.run_object_count,
            "run_bytes": self.run_bytes,
            "tmp_count": self.tmp_count,
            "tmp_bytes": self.tmp_bytes,
            "other_count": self.other_count,
            "other_bytes": self.other_bytes,
            "age_buckets": [
                {"label": b.label, "blob_count": b.blob_count, "size_bytes": b.size_bytes}
                for b in self.age_buckets
            ],
        }


@dataclass(frozen=True, slots=True)
class GcsGcPlan:
    target_name: str
    bucket: str
    cas_prefix: str
    unused_for_ms: int | None
    max_size_bytes: int | None
    grace_ms: int
    delete_ac_objects: tuple[str, ...]
    delete_run_objects: tuple[str, ...]
    delete_blob_objects: tuple[str, ...]
    delete_temp_objects: tuple[str, ...]
    reclaim_bytes: int
    remaining_bytes: int
    grace_protected_bytes: int
    pinned_exceeds_max_size: bool


@dataclass(frozen=True, slots=True)
class GcsGcResult:
    plan: GcsGcPlan
    applied: bool
    deleted_ac_objects: int
    deleted_run_objects: int
    deleted_blob_objects: int
    deleted_temp_objects: int
    freed_bytes: int


@dataclass(frozen=True, slots=True)
class _GcsUnit:
    kind: str  # "ac" or "run"
    unit_id: str
    object_names: tuple[str, ...]
    updated_ms: int
    blobs: frozenset[str]
    is_grace: bool


def _classify_gcs_relpath(rel: str) -> tuple[str, str]:
    """Return `(category, detail)` for an object path relative to `<cas_prefix>/`."""
    if rel.startswith("blobs/sha256/"):
        parts = rel.split("/")
        if len(parts) == 4 and len(parts[2]) == 2 and _HEX64_RE.match(parts[3]):
            return "blob", f"sha256:{parts[3]}"
        return "other", rel
    if rel.startswith("ac/clean/"):
        return "ac_clean", rel
    if rel.startswith("ac/dirty/"):
        return "ac_dirty", rel
    if rel.startswith("runs/"):
        parts = rel.split("/")
        if len(parts) >= 3 and parts[1]:
            return "run", parts[1]
        return "other", rel
    if rel.startswith("tmp_compose/"):
        return "tmp", rel
    return "other", rel


def _extract_wire_handles(node: Any, out_digests: set[str], out_manifests: set[str]) -> None:
    """Recursively collect `ArtifactRef` digests from encoded `RunSpec` JSON payloads."""
    if isinstance(node, list):
        for item in node:
            _extract_wire_handles(item, out_digests, out_manifests)
        return
    if not isinstance(node, Mapping):
        return
    if node.get("__work_type__") == "handle" and isinstance(ref := node.get("ref"), Mapping):
        if isinstance(dg := ref.get("digest"), str):
            out_digests.add(dg)
            if ref.get("kind") == "manifest":
                out_manifests.add(dg)
        return
    for val in node.values():
        _extract_wire_handles(val, out_digests, out_manifests)


def _extract_gcs_json_refs(
    kind: str,
    rel_name: str,
    raw: bytes,
    *,
    include_inputs: bool,
) -> tuple[set[str], set[str], bool]:
    """Parse a GCS `ac/*` or `runs/*` JSON; returns `(digests, manifest_digests, valid)`."""
    try:
        parsed = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return set(), set(), False
    if not isinstance(parsed, Mapping):
        return set(), set(), False

    digests: set[str] = set()
    manifests: set[str] = set()
    if kind == "ac":
        if parsed.get("kind") != "action_record/v0":
            return set(), set(), False
        outputs = parsed.get("outputs")
        if isinstance(outputs, Mapping):
            for entry in outputs.values():
                if isinstance(entry, Mapping) and isinstance(addr := entry.get("address"), str):
                    digests.add(addr)
                    if entry.get("kind") == "manifest":
                        manifests.add(addr)
        if include_inputs:
            inputs = parsed.get("inputs")
            if isinstance(inputs, Mapping):
                for entry in inputs.values():
                    if isinstance(entry, Mapping) and isinstance(addr := entry.get("address"), str):
                        digests.add(addr)
                        if entry.get("kind") == "manifest":
                            manifests.add(addr)
        return digests, manifests, True

    if rel_name.endswith("/result.json"):
        for raw_o in parsed.get("outputs", ()):
            if isinstance(raw_o, Mapping) and isinstance(ref := raw_o.get("ref"), Mapping):
                if isinstance(dg := ref.get("digest"), str):
                    digests.add(dg)
                    if ref.get("kind") == "manifest":
                        manifests.add(dg)
        stage_outs = parsed.get("stage_outputs")
        if isinstance(stage_outs, Mapping):
            for entry in stage_outs.values():
                if isinstance(entry, Mapping) and isinstance(addr := entry.get("address"), str):
                    digests.add(addr)
                    if entry.get("kind") == "manifest":
                        manifests.add(addr)
        return digests, manifests, True

    if rel_name.endswith("/request.json") and include_inputs:
        _extract_wire_handles(parsed.get("inputs"), digests, manifests)
        _extract_wire_handles(parsed.get("steps"), digests, manifests)
        for field in ("dirty_bundle_ref", "committed_bundle_ref"):
            if isinstance(bundle := parsed.get(field), Mapping):
                if isinstance(dg := bundle.get("digest"), str):
                    digests.add(dg)
                    if bundle.get("kind") == "manifest":
                        manifests.add(dg)
        return digests, manifests, True

    return digests, manifests, True


def _fetch_gcs_objects_parallel(
    cas_client: GcsCasClient,
    object_names: Iterable[str],
    *,
    max_workers: int = 16,
) -> dict[str, bytes]:
    names = list(dict.fromkeys(object_names))
    if not names:
        return {}
    out: dict[str, bytes] = {}
    workers = min(max(1, max_workers), len(names))
    if workers <= 1:
        for obj in names:
            if (raw := cas_client.transport.read_bytes(cas_client.bucket, obj)) is not None:
                out[obj] = raw
        return out
    with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="work-gcs-stat") as pool:
        futs = {
            obj: pool.submit(cas_client.transport.read_bytes, cas_client.bucket, obj)
            for obj in names
        }
        try:
            for obj, fut in futs.items():
                if (raw := fut.result()) is not None:
                    out[obj] = raw
        except BaseException:
            for pending in futs.values():
                pending.cancel()
            raise
    return out


def gcs_cache_stat(
    cas_client: GcsCasClient,
    *,
    target_name: str,
    now_ms: int | None = None,
) -> GcsCacheStatReport:
    """Inspect a Cloud Run target's GCS `<cas_prefix>/` via a single metadata list call."""
    eff_now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    prefix = f"{cas_client.cas_prefix}/"
    metas = cas_client.list_cas_objects_meta()

    blob_cnt = blob_b = 0
    ac_clean_cnt = ac_dirty_cnt = ac_b = 0
    run_cnt = run_b = 0
    tmp_cnt = tmp_b = 0
    other_cnt = other_b = 0

    for meta in metas:
        rel = meta.name[len(prefix):] if meta.name.startswith(prefix) else meta.name
        cat, _ = _classify_gcs_relpath(rel)
        if cat == "blob":
            blob_cnt += 1
            blob_b += meta.size_bytes
        elif cat == "ac_clean":
            ac_clean_cnt += 1
            ac_b += meta.size_bytes
        elif cat == "ac_dirty":
            ac_dirty_cnt += 1
            ac_b += meta.size_bytes
        elif cat == "run":
            run_cnt += 1
            run_b += meta.size_bytes
        elif cat == "tmp":
            tmp_cnt += 1
            tmp_b += meta.size_bytes
        else:
            other_cnt += 1
            other_b += meta.size_bytes

    hour_ms = 3600 * 1000
    day_ms = 24 * hour_ms
    buckets_spec: tuple[tuple[str, int, int | None], ...] = (
        ("< 1h", 0, hour_ms),
        ("1h - 24h", hour_ms, day_ms),
        ("1d - 7d", day_ms, 7 * day_ms),
        ("> 7d", 7 * day_ms, None),
    )
    age_buckets: list[AgeBucket] = []
    for label, lo_ms, hi_ms in buckets_spec:
        cnt, total_b = 0, 0
        for meta in metas:
            age = max(0, eff_now - meta.updated_ms)
            if age >= lo_ms and (hi_ms is None or age < hi_ms):
                cnt += 1
                total_b += meta.size_bytes
        age_buckets.append(AgeBucket(label, cnt, total_b))

    return GcsCacheStatReport(
        target_name=target_name,
        bucket=cas_client.bucket,
        cas_prefix=cas_client.cas_prefix,
        total_objects=len(metas),
        total_bytes=sum(m.size_bytes for m in metas),
        blob_count=blob_cnt,
        blob_bytes=blob_b,
        ac_clean_count=ac_clean_cnt,
        ac_dirty_count=ac_dirty_cnt,
        ac_bytes=ac_b,
        run_object_count=run_cnt,
        run_bytes=run_b,
        tmp_count=tmp_cnt,
        tmp_bytes=tmp_b,
        other_count=other_cnt,
        other_bytes=other_b,
        age_buckets=tuple(age_buckets),
    )


def plan_gcs_gc(
    cas_client: GcsCasClient,
    *,
    target_name: str,
    unused_for_ms: int | None = None,
    max_size_bytes: int | None = None,
    grace_ms: int = DEFAULT_GCS_GRACE_MS,
    now_ms: int | None = None,
    max_workers: int = 16,
) -> GcsGcPlan:
    """Compute a reference-safe, read-only GC plan for a GCS `<cas_prefix>/` store."""
    if unused_for_ms is None and max_size_bytes is None:
        raise ValueError("work cache gc requires --unused-for <dur> and/or --max-size <size>")
    if unused_for_ms is not None and unused_for_ms <= 0:
        raise ValueError(f"unused_for_ms must be > 0, got {unused_for_ms}")
    if max_size_bytes is not None and max_size_bytes <= 0:
        raise ValueError(f"max_size_bytes must be > 0, got {max_size_bytes}")
    if grace_ms < 0:
        raise ValueError(f"grace_ms must be >= 0, got {grace_ms}")

    eff_now = int(time.time() * 1000) if now_ms is None else int(now_ms)
    prefix = f"{cas_client.cas_prefix}/"
    metas = cas_client.list_cas_objects_meta()

    blob_objs: dict[str, GcsObjectMeta] = {}
    ac_objs: list[GcsObjectMeta] = []
    run_groups: dict[str, list[GcsObjectMeta]] = {}
    tmp_objs: list[GcsObjectMeta] = []
    other_bytes = 0

    for meta in metas:
        rel = meta.name[len(prefix):] if meta.name.startswith(prefix) else meta.name
        cat, detail = _classify_gcs_relpath(rel)
        if cat == "blob":
            blob_objs[detail] = meta
        elif cat in ("ac_clean", "ac_dirty"):
            ac_objs.append(meta)
        elif cat == "run":
            run_groups.setdefault(detail, []).append(meta)
        elif cat == "tmp":
            tmp_objs.append(meta)
        else:
            other_bytes += meta.size_bytes

    cutoff_ms = (eff_now - unused_for_ms) if unused_for_ms is not None else None
    delete_ac_objs: set[str] = set()
    delete_run_objs: set[str] = set()

    # Select metadata objects that survive Pass 1 (or all when only --max-size is set).
    kept_ac_metas: list[GcsObjectMeta] = []
    for meta in ac_objs:
        is_grace = (eff_now - meta.updated_ms) < grace_ms
        if cutoff_ms is not None and meta.updated_ms < cutoff_ms and not is_grace:
            delete_ac_objs.add(meta.name)
        else:
            kept_ac_metas.append(meta)

    kept_run_groups: list[tuple[str, list[GcsObjectMeta], int, bool]] = []
    for run_id, grp in sorted(run_groups.items()):
        grp_ts = max(m.updated_ms for m in grp)
        is_grace = (eff_now - grp_ts) < grace_ms
        if cutoff_ms is not None and grp_ts < cutoff_ms and not is_grace:
            delete_run_objs.update(m.name for m in grp)
        else:
            kept_run_groups.append((run_id, grp, grp_ts, is_grace))

    # Fetch surviving metadata JSONs in parallel to resolve referenced blob & manifest closures.
    to_fetch: list[str] = [m.name for m in kept_ac_metas]
    for _rid, grp, _ts, is_grace in kept_run_groups:
        for m in grp:
            if m.name.endswith("/result.json") or (is_grace and m.name.endswith("/request.json")):
                to_fetch.append(m.name)
    meta_bodies = _fetch_gcs_objects_parallel(cas_client, to_fetch, max_workers=max_workers)

    raw_units: list[tuple[str, str, tuple[str, ...], int, set[str], bool]] = []
    manifest_digests: set[str] = set()
    for meta in kept_ac_metas:
        is_grace = (eff_now - meta.updated_ms) < grace_ms
        raw = meta_bodies.get(meta.name)
        if raw is None:
            continue
        digests, manifests, valid = _extract_gcs_json_refs(
            "ac", meta.name, raw, include_inputs=is_grace
        )
        if not valid:
            if not is_grace:
                delete_ac_objs.add(meta.name)
            continue
        manifest_digests.update(m for m in manifests if m in blob_objs)
        raw_units.append(("ac", meta.name, (meta.name,), meta.updated_ms, digests, is_grace))

    for run_id, grp, grp_ts, is_grace in kept_run_groups:
        digests_run: set[str] = set()
        valid_any = True
        for m in grp:
            if m.name not in meta_bodies:
                continue
            d_set, m_set, ok = _extract_gcs_json_refs(
                "run", m.name, meta_bodies[m.name], include_inputs=is_grace
            )
            if not ok and m.name.endswith("/result.json"):
                valid_any = False
            digests_run.update(d_set)
            manifest_digests.update(md for md in m_set if md in blob_objs)
        if not valid_any and not is_grace:
            delete_run_objs.update(m.name for m in grp)
            continue
        raw_units.append(
            ("run", run_id, tuple(sorted(m.name for m in grp)), grp_ts, digests_run, is_grace)
        )

    # Fetch manifest JSON blobs in parallel to expand transitive child blobs.
    manifest_children: dict[str, tuple[str, ...]] = {}
    if manifest_digests:
        m_obj_to_digest = {blob_objs[d].name: d for d in manifest_digests}
        m_bodies = _fetch_gcs_objects_parallel(
            cas_client, m_obj_to_digest.keys(), max_workers=max_workers
        )
        for obj_name, m_digest in m_obj_to_digest.items():
            raw_m = m_bodies.get(obj_name)
            if raw_m is None:
                continue
            try:
                entries = _validate_manifest(json.loads(raw_m.decode("utf-8")))
            except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
                continue
            manifest_children[m_digest] = tuple(
                dict.fromkeys(str(e["address"]) for e in entries)
            )

    def _expand_gcs(roots: Iterable[str]) -> frozenset[str]:
        present: set[str] = set()
        visited: set[str] = set()
        stack = list(roots)
        while stack:
            d = stack.pop()
            if d in visited:
                continue
            visited.add(d)
            if d not in blob_objs:
                continue
            present.add(d)
            if (kids := manifest_children.get(d)) is not None:
                stack.extend(kids)
        return frozenset(present)

    hard_pinned_blobs: set[str] = {
        d for d, m in blob_objs.items() if (eff_now - m.updated_ms) < grace_ms
    }
    blob_last_used: dict[str, int] = {d: m.updated_ms for d, m in blob_objs.items()}
    surviving_units: list[_GcsUnit] = []
    for kind, uid, obj_names, ts, roots, is_grace in raw_units:
        closure = _expand_gcs(roots)
        for d in closure:
            if ts > blob_last_used[d]:
                blob_last_used[d] = ts
        if is_grace:
            hard_pinned_blobs.update(closure)
        surviving_units.append(_GcsUnit(kind, uid, obj_names, ts, closure, is_grace))

    # Pass 1: evict blobs older than cutoff that are not pinned by any surviving unit/grace.
    delete_blob_digests: set[str] = set()
    if cutoff_ms is not None:
        unit_blobs: set[str] = set()
        for u in surviving_units:
            unit_blobs.update(u.blobs)
        kept_blobs = hard_pinned_blobs | unit_blobs
        for d in blob_objs:
            if d not in kept_blobs and blob_last_used[d] < cutoff_ms:
                delete_blob_digests.add(d)

    delete_temp_objs = tuple(
        sorted(m.name for m in tmp_objs if (eff_now - m.updated_ms) >= grace_ms)
    )
    kept_temp_bytes = sum(
        m.size_bytes for m in tmp_objs if (eff_now - m.updated_ms) < grace_ms
    )

    # Pass 2: LRU size cap (--max-size).
    pinned_exceeds = False
    obj_sizes: dict[str, int] = {m.name: m.size_bytes for m in metas}
    if max_size_bytes is not None:
        surviving_bytes = (
            sum(m.size_bytes for d, m in blob_objs.items() if d not in delete_blob_digests)
            + sum(m.size_bytes for m in ac_objs if m.name not in delete_ac_objs)
            + sum(
                m.size_bytes
                for grp in run_groups.values()
                for m in grp
                if m.name not in delete_run_objs
            )
            + kept_temp_bytes
            + other_bytes
        )
        if surviving_bytes > max_size_bytes:
            unit_refcount: dict[str, int] = {}
            for u in surviving_units:
                for d in u.blobs:
                    unit_refcount[d] = unit_refcount.get(d, 0) + 1
            unowned = [
                d
                for d in blob_objs
                if d not in delete_blob_digests
                and d not in hard_pinned_blobs
                and unit_refcount.get(d, 0) == 0
            ]
            unowned.sort(key=lambda d: (blob_last_used[d], d))
            for d in unowned:
                if surviving_bytes <= max_size_bytes:
                    break
                delete_blob_digests.add(d)
                surviving_bytes -= blob_objs[d].size_bytes

            if surviving_bytes > max_size_bytes:
                ordered = sorted(
                    surviving_units,
                    key=lambda u: (u.updated_ms, 0 if u.kind == "run" else 1, u.unit_id),
                )
                for u in ordered:
                    if surviving_bytes <= max_size_bytes:
                        break
                    if u.is_grace:
                        continue
                    if u.kind == "ac":
                        delete_ac_objs.update(u.object_names)
                    else:
                        delete_run_objs.update(u.object_names)
                    surviving_bytes -= sum(obj_sizes.get(n, 0) for n in u.object_names)
                    for d in u.blobs:
                        rem = unit_refcount.get(d, 0) - 1
                        unit_refcount[d] = rem
                        if (
                            rem <= 0
                            and d not in hard_pinned_blobs
                            and d not in delete_blob_digests
                        ):
                            delete_blob_digests.add(d)
                            surviving_bytes -= blob_objs[d].size_bytes
        if surviving_bytes > max_size_bytes:
            pinned_exceeds = True

    delete_blob_objects = tuple(sorted(blob_objs[d].name for d in delete_blob_digests))
    all_del_names = (
        delete_ac_objs
        | delete_run_objs
        | set(delete_blob_objects)
        | set(delete_temp_objs)
    )
    reclaim_bytes = sum(obj_sizes.get(n, 0) for n in all_del_names)
    total_bytes = sum(m.size_bytes for m in metas)
    remaining_bytes = max(0, total_bytes - reclaim_bytes)
    grace_protected_bytes = sum(
        blob_objs[d].size_bytes for d in hard_pinned_blobs if d in blob_objs
    )

    return GcsGcPlan(
        target_name=target_name,
        bucket=cas_client.bucket,
        cas_prefix=cas_client.cas_prefix,
        unused_for_ms=unused_for_ms,
        max_size_bytes=max_size_bytes,
        grace_ms=grace_ms,
        delete_ac_objects=tuple(sorted(delete_ac_objs)),
        delete_run_objects=tuple(sorted(delete_run_objs)),
        delete_blob_objects=delete_blob_objects,
        delete_temp_objects=delete_temp_objs,
        reclaim_bytes=reclaim_bytes,
        remaining_bytes=remaining_bytes,
        grace_protected_bytes=grace_protected_bytes,
        pinned_exceeds_max_size=pinned_exceeds,
    )


def apply_gcs_gc(
    cas_client: GcsCasClient, plan: GcsGcPlan, *, max_workers: int = 16
) -> GcsGcResult:
    """Execute a `GcsGcPlan` in crash-safe order: AC/run JSONs first, then blobs & temps."""
    del_ac = cas_client.delete_cas_objects(plan.delete_ac_objects, max_workers=max_workers)
    del_runs = cas_client.delete_cas_objects(plan.delete_run_objects, max_workers=max_workers)
    del_blobs = cas_client.delete_cas_objects(plan.delete_blob_objects, max_workers=max_workers)
    del_temps = cas_client.delete_cas_objects(plan.delete_temp_objects, max_workers=max_workers)
    return GcsGcResult(
        plan=plan,
        applied=True,
        deleted_ac_objects=del_ac,
        deleted_run_objects=del_runs,
        deleted_blob_objects=del_blobs,
        deleted_temp_objects=del_temps,
        freed_bytes=plan.reclaim_bytes,
    )


def format_gcs_cache_stat(report: GcsCacheStatReport) -> str:
    """Format a human-readable `work cache stat --target <name>` summary."""
    lines = [
        f"GCS target:    {report.target_name} (gs://{report.bucket}/{report.cas_prefix}/)",
        f"Total in CAS:  {format_bytes(report.total_bytes)} ({report.total_objects} objects)",
        "",
        "Breakdown (weights/ and telemetry/ untouched):",
        f"  Blobs:       {format_bytes(report.blob_bytes):>10}  ({report.blob_count} objects)",
        (
            f"  Action cache:{format_bytes(report.ac_bytes):>10}  "
            f"({report.ac_clean_count} clean, {report.ac_dirty_count} dirty)"
        ),
        (
            f"  Runs:        {format_bytes(report.run_bytes):>10}  "
            f"({report.run_object_count} objects)"
        ),
    ]
    if report.tmp_count > 0:
        lines.append(
            f"  Compose tmp: {format_bytes(report.tmp_bytes):>10}  ({report.tmp_count} objects)"
        )
    if report.other_count > 0:
        lines.append(
            f"  Other:       {format_bytes(report.other_bytes):>10}  ({report.other_count} objects)"
        )
    lines.append("")
    lines.append("Objects by updated age:")
    for bucket in report.age_buckets:
        lines.append(
            f"  {bucket.label:<10} {format_bytes(bucket.size_bytes):>10}  "
            f"({bucket.blob_count} objects)"
        )
    return "\n".join(lines) + "\n"


def format_gcs_gc_report(plan: GcsGcPlan, *, result: GcsGcResult | None = None) -> str:
    """Format a dry-run preview or applied summary for `work cache gc --target <name>`."""
    policy_parts: list[str] = []
    if plan.unused_for_ms is not None:
        policy_parts.append(f"unused > {_format_duration_short(plan.unused_for_ms)}")
    if plan.max_size_bytes is not None:
        policy_parts.append(f"max-size {format_bytes(plan.max_size_bytes)}")
    policy_s = ", ".join(policy_parts)

    has_work = bool(
        plan.delete_ac_objects
        or plan.delete_run_objects
        or plan.delete_blob_objects
        or plan.delete_temp_objects
    )
    applied = result is not None and result.applied
    header = "GCS GC complete:" if applied else "GCS dry-run preview (pass --apply to delete):"
    lines = [
        header,
        f"  Target:        {plan.target_name} (gs://{plan.bucket}/{plan.cas_prefix}/)",
        f"  Policy:        {policy_s}",
    ]
    if not has_work:
        lines.append("  Action:        nothing to delete")
    elif applied:
        assert result is not None
        lines.append(
            f"  Freed:         {format_bytes(result.freed_bytes)} "
            f"({result.deleted_blob_objects} blobs, {result.deleted_ac_objects} ac, "
            f"{result.deleted_run_objects} run objs, {result.deleted_temp_objects} temps)"
        )
    else:
        lines.append(
            f"  Would free:    {format_bytes(plan.reclaim_bytes)} "
            f"({len(plan.delete_blob_objects)} blobs, {len(plan.delete_ac_objects)} ac, "
            f"{len(plan.delete_run_objects)} run objs, {len(plan.delete_temp_objects)} temps)"
        )
    rem_lbl = "Remaining:" if applied else "Would keep:"
    lines.append(
        f"  {rem_lbl:<14} {format_bytes(plan.remaining_bytes)} "
        f"(weights/ and telemetry/ untouched)"
    )
    if plan.pinned_exceeds_max_size and plan.max_size_bytes is not None:
        lines.append(
            f"  Note:          remaining size exceeds {format_bytes(plan.max_size_bytes)} because "
            f"recent (<{_format_duration_short(plan.grace_ms)}) in-flight objects are protected."
        )
    return "\n".join(lines) + "\n"
