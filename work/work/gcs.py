"""Content-addressed GCS CAS + AC client and injectable transports (SDK + `gcloud`/WSL)."""

from __future__ import annotations

import hashlib
import importlib
import json
import os
import re
import subprocess
import tempfile
import threading
import uuid
import weakref
from collections.abc import Mapping, Sequence
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any, Protocol, Self, runtime_checkable

from .config import _validate_gcp_ident, _validate_gcs_prefix
from .gcs_http import (
    GcsHttpTransport as GcsHttpTransport,
)
from .gcs_http import (
    GcsObjectMeta as GcsObjectMeta,
)
from .gcs_http import (
    _parse_gcs_timestamp_ms as _parse_gcs_timestamp_ms,
)
from .gcs_http import (
    _validate_list_args as _validate_list_args,
)
from .gcs_http import (
    resolve_gcloud_command as resolve_gcloud_command,
)
from .hashing import canonical_json, sha256_bytes, sha256_file
from .io import check_manifest_relpath, walk_regular_files
from .store import (
    LocalStore,
    _entry_target,
    _replace_path_retry,
    _unlink_force,
    _validate_manifest,
    safe_rmtree,
)
from .types import ActionRecord, ArtifactRef, CasMissError, IntegrityError, validate_digest

_OCTET = "application/octet-stream"
_MANIFEST_MT = "application/vnd.dispatch.manifest+json"
_RUN_ID_RE = re.compile(r"\A[A-Za-z0-9][A-Za-z0-9_-]{0,63}\Z")
_IDENT_RE = re.compile(r"\A[a-zA-Z0-9_-]{1,64}\Z")
_WIN_DRIVE_RE = re.compile(r"\A(?P<drive>[A-Za-z]):[\\/](?P<rest>.*)\Z")


def validate_run_id(run_id: str) -> str:
    if not isinstance(run_id, str) or not _RUN_ID_RE.match(run_id):
        raise ValueError(f"Invalid run_id: {run_id!r}")
    return run_id


def validate_identity(identity_hex: str) -> str:
    ident = identity_hex or "local"
    if not _IDENT_RE.match(ident):
        raise ValueError(f"Invalid identity_hex: {identity_hex!r}")
    return ident


def _win_to_wsl_path(path: Path | str) -> str:
    """Convert an absolute Windows drive path (`C:\\a\\b`) to a WSL `/mnt/c/a/b` path."""
    raw = str(path)
    m = _WIN_DRIVE_RE.match(raw) or _WIN_DRIVE_RE.match(os.path.abspath(raw))
    if m is None:
        raise ValueError(f"Cannot convert non-drive Windows path to WSL path: {path!r}")
    drive = m.group("drive").lower()
    rest = m.group("rest").replace("\\", "/").lstrip("/")
    return f"/mnt/{drive}/{rest}" if rest else f"/mnt/{drive}"


_GS_URI_RE = re.compile(r"gs://\S+", re.IGNORECASE)
_NO_SUCH_OBJ_PATH_RE = re.compile(r"(?<=No such object:\s)\S+", re.IGNORECASE)
_GS_OBJECT_DNE_RE = re.compile(
    r"gs://[^/\s]+/\S+\s+(?:does not exist\b|not found(?:\s*:\s*404\b\.?|\b(?!\s*:\s*\d)))",
    re.IGNORECASE,
)
_GCS_INFRA_ERR_RE = re.compile(
    r"\b(bucket|project|account|credentials?|distribution|python\d*"
    r"|command not found|executable)\b"
    r"|(?:^|[\s:/])(?:gcloud|wsl):",
    re.IGNORECASE,
)
_GCS_NOT_FOUND_RE = re.compile(
    r"(one or more urls matched no objects|matched no objects|no urls matched"
    r"|notfoundexception\s*:\s*404"
    r"|\b(?:http\s*error|status(?:\s*code)?)\s*[:=]?\s*404\b"
    r"|\b404\s+no such object\b|\bno such object\b"
    r"|\bobject\b[^\n]*\bdoes not exist\b)",
    re.IGNORECASE,
)
_GCS_PRECOND_RE = re.compile(
    r"(preconditionexception|precondition\s*failed|at least one of the pre-conditions"
    r"|\b(?:http\s*error|status(?:\s*code)?)\s*[:=]?\s*412\b|\b412\s+precondition\b)",
    re.IGNORECASE,
)


def is_gcs_not_found(stderr: str) -> bool:
    sanitized = _NO_SUCH_OBJ_PATH_RE.sub("", _GS_URI_RE.sub("", stderr))
    if _GCS_INFRA_ERR_RE.search(sanitized):
        return False
    return bool(_GCS_NOT_FOUND_RE.search(sanitized) or _GS_OBJECT_DNE_RE.search(stderr))


def _is_precondition_failed(stderr: str) -> bool:
    sanitized = _GS_URI_RE.sub("", stderr)
    if _GCS_INFRA_ERR_RE.search(sanitized):
        return False
    return bool(_GCS_PRECOND_RE.search(sanitized))


@runtime_checkable
class _ClosableTransport(Protocol):
    def close(self) -> None: ...


@runtime_checkable
class GcsGcTransport(Protocol):
    """Optional metadata-listing and delete surface required for GCS CAS inspection/GC."""

    def list_objects_meta(self, bucket: str, prefix: str) -> list[GcsObjectMeta]: ...
    def delete_object(self, bucket: str, object_path: str) -> bool: ...


class GcsTransport(Protocol):
    """Injectable transport boundary for GCS CAS/AC reads and writes."""

    def exists(self, bucket: str, object_path: str) -> bool: ...
    def read_bytes(self, bucket: str, object_path: str) -> bytes | None: ...
    def write_bytes(
        self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
    ) -> bool: ...
    def upload_file(
        self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
    ) -> bool: ...
    def download_file(self, bucket: str, object_path: str, dest: Path) -> None: ...
    def list_objects(self, bucket: str, prefix: str) -> list[str]: ...


class GoogleCloudStorageTransport:
    """Native `google-cloud-storage` Python transport (used when installed)."""

    def __init__(self, client: Any | None = None, *, project: str | None = None) -> None:
        gcs_mod: Any = importlib.import_module("google.cloud.storage")
        exc_mod: Any = importlib.import_module("google.api_core.exceptions")
        valid_proj = _validate_gcp_ident("project", project) if project is not None else None
        self._client: Any = (
            client
            if client is not None
            else (
                gcs_mod.Client(project=valid_proj)
                if valid_proj is not None
                else gcs_mod.Client()
            )
        )
        self._not_found: type[Exception] = exc_mod.NotFound
        self._precond: type[Exception] = exc_mod.PreconditionFailed

    def _blob(self, bucket: str, object_path: str) -> Any:
        return self._client.bucket(bucket).blob(object_path)

    def exists(self, bucket: str, object_path: str) -> bool:
        return bool(self._blob(bucket, object_path).exists())

    def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
        try:
            return bytes(self._blob(bucket, object_path).download_as_bytes())
        except self._not_found:
            return None

    def write_bytes(
        self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
    ) -> bool:
        try:
            self._blob(bucket, object_path).upload_from_string(
                data, if_generation_match=(0 if if_not_exists else None)
            )
            return True
        except self._precond:
            return False

    def upload_file(
        self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
    ) -> bool:
        try:
            self._blob(bucket, object_path).upload_from_filename(
                str(Path(src)), if_generation_match=(0 if if_not_exists else None)
            )
            return True
        except self._precond:
            return False

    def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
        dest_p = Path(dest)
        dest_p.parent.mkdir(parents=True, exist_ok=True)
        try:
            self._blob(bucket, object_path).download_to_filename(str(dest_p))
        except self._not_found as exc:
            raise CasMissError(f"gs://{bucket}/{object_path}") from exc

    def list_objects(self, bucket: str, prefix: str) -> list[str]:
        norm = _validate_list_args(bucket, prefix)
        return sorted(str(blob.name) for blob in self._client.list_blobs(bucket, prefix=norm))

    def list_objects_meta(self, bucket: str, prefix: str) -> list[GcsObjectMeta]:
        norm = _validate_list_args(bucket, prefix)
        by_name: dict[str, GcsObjectMeta] = {}
        for blob in self._client.list_blobs(bucket, prefix=norm):
            name = str(blob.name)
            if not name.startswith(norm):
                continue
            sz = int(blob.size or 0)
            dt = getattr(blob, "updated", None) or getattr(blob, "time_created", None)
            ts_ms = max(0, int(dt.timestamp() * 1000)) if dt is not None else 0
            by_name[name] = GcsObjectMeta(name=name, size_bytes=sz, updated_ms=ts_ms)
        return [by_name[k] for k in sorted(by_name)]

    def delete_object(self, bucket: str, object_path: str) -> bool:
        try:
            self._blob(bucket, object_path).delete()
            return True
        except self._not_found:
            return False


class GcloudCliTransport:
    """Zero-dependency `gcloud storage` transport with Windows WSL fallback."""

    def __init__(
        self,
        *,
        gcloud_prefix: Sequence[str] | None = None,
        uses_wsl: bool | None = None,
        project: str | None = None,
    ) -> None:
        self._prefix = tuple(gcloud_prefix) if gcloud_prefix is not None else None
        self._uses_wsl = uses_wsl
        self._project = _validate_gcp_ident("project", project) if project is not None else None

    def _cmd_base(self) -> tuple[tuple[str, ...], bool]:
        if self._prefix is None or self._uses_wsl is None:
            self._prefix, self._uses_wsl = resolve_gcloud_command()
        return self._prefix, self._uses_wsl

    def _storage_cmd(self, subcmd: str) -> tuple[list[str], bool]:
        prefix, uses_wsl = self._cmd_base()
        cmd = [*prefix, "storage", subcmd]
        if self._project is not None:
            cmd.extend(["--project", self._project])
        return cmd, uses_wsl

    def _uri(self, bucket: str, object_path: str) -> str:
        clean = object_path.lstrip("/")
        if not bucket or not clean or ".." in clean.split("/"):
            raise ValueError(f"Invalid GCS URI parts: bucket={bucket!r}, object={object_path!r}")
        return f"gs://{bucket}/{clean}"

    def exists(self, bucket: str, object_path: str) -> bool:
        cmd, _ = self._storage_cmd("ls")
        proc = subprocess.run(
            [*cmd, "--", self._uri(bucket, object_path)],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode == 0:
            return True
        if is_gcs_not_found(proc.stderr):
            return False
        raise RuntimeError(f"gcloud storage ls failed ({proc.returncode}): {proc.stderr.strip()}")

    def read_bytes(self, bucket: str, object_path: str) -> bytes | None:
        cmd, _ = self._storage_cmd("cat")
        proc = subprocess.run(
            [*cmd, "--", self._uri(bucket, object_path)],
            capture_output=True, check=False,
        )
        if proc.returncode == 0:
            return proc.stdout
        err = proc.stderr.decode("utf-8", errors="replace")
        if is_gcs_not_found(err):
            return None
        raise RuntimeError(f"gcloud storage cat failed ({proc.returncode}): {err.strip()}")

    def write_bytes(
        self, bucket: str, object_path: str, data: bytes, *, if_not_exists: bool = False
    ) -> bool:
        with tempfile.TemporaryDirectory(prefix="work_gcs_put_") as td:
            tmp = Path(td) / "payload.bin"
            tmp.write_bytes(data)
            return self.upload_file(tmp, bucket, object_path, if_not_exists=if_not_exists)

    def upload_file(
        self, src: Path, bucket: str, object_path: str, *, if_not_exists: bool = False
    ) -> bool:
        cmd, uses_wsl = self._storage_cmd("cp")
        local = _win_to_wsl_path(Path(src).resolve()) if uses_wsl else str(Path(src).resolve())
        if if_not_exists:
            cmd.append("--if-generation-match=0")
        cmd.extend(["--", local, self._uri(bucket, object_path)])
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        if proc.returncode == 0:
            return True
        if if_not_exists and _is_precondition_failed(proc.stderr):
            return False
        raise RuntimeError(
            f"gcloud storage cp upload failed ({proc.returncode}): {proc.stderr.strip()}"
        )

    def download_file(self, bucket: str, object_path: str, dest: Path) -> None:
        cmd, uses_wsl = self._storage_cmd("cp")
        dest_p = Path(dest).resolve()
        dest_p.parent.mkdir(parents=True, exist_ok=True)
        local = _win_to_wsl_path(dest_p) if uses_wsl else str(dest_p)
        uri = self._uri(bucket, object_path)
        proc = subprocess.run(
            [*cmd, "--", uri, local],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode == 0:
            return
        if is_gcs_not_found(proc.stderr):
            raise CasMissError(uri)
        raise RuntimeError(
            f"gcloud storage cp download failed ({proc.returncode}): {proc.stderr.strip()}"
        )

    def list_objects(self, bucket: str, prefix: str) -> list[str]:
        norm = _validate_list_args(bucket, prefix)
        target_uri = f"gs://{bucket}/{norm}**" if norm else f"gs://{bucket}/**"
        cmd, _ = self._storage_cmd("ls")
        proc = subprocess.run(
            [*cmd, "--", target_uri], capture_output=True, text=True, check=False
        )
        if proc.returncode != 0:
            if is_gcs_not_found(proc.stderr):
                return []
            raise RuntimeError(
                f"gcloud storage ls failed ({proc.returncode}): {proc.stderr.strip()}"
            )
        base = f"gs://{bucket}/"
        out: list[str] = []
        for raw_line in proc.stdout.splitlines():
            line = raw_line.strip()
            if not line.startswith(base) or line.endswith((":", "/")):
                continue
            obj = line[len(base):]
            if obj.startswith(norm):
                out.append(obj)
        return sorted(set(out))

    def list_objects_meta(self, bucket: str, prefix: str) -> list[GcsObjectMeta]:
        norm = _validate_list_args(bucket, prefix)
        target_uri = f"gs://{bucket}/{norm}**" if norm else f"gs://{bucket}/**"
        cmd, _ = self._storage_cmd("ls")
        proc = subprocess.run(
            [*cmd, "--json", "--", target_uri], capture_output=True, text=True, check=False
        )
        if proc.returncode != 0:
            if is_gcs_not_found(proc.stderr):
                return []
            raise RuntimeError(
                f"gcloud storage ls --json failed ({proc.returncode}): {proc.stderr.strip()}"
            )
        raw = json.loads(proc.stdout or "[]")
        by_name: dict[str, GcsObjectMeta] = {}
        for item in raw if isinstance(raw, list) else ():
            if not isinstance(item, Mapping) or item.get("type") != "cloud_object":
                continue
            meta = item.get("metadata")
            if not isinstance(meta, Mapping) or not isinstance(meta.get("name"), str):
                continue
            name = str(meta["name"])
            if not name.startswith(norm):
                continue
            sz = int(meta.get("size") or 0)
            ts_ms = _parse_gcs_timestamp_ms(
                meta.get("updated") or meta.get("timeCreated"), f"gs://{bucket}/{name}"
            )
            by_name[name] = GcsObjectMeta(name=name, size_bytes=sz, updated_ms=ts_ms)
        return [by_name[k] for k in sorted(by_name)]

    def delete_object(self, bucket: str, object_path: str) -> bool:
        cmd, _ = self._storage_cmd("rm")
        proc = subprocess.run(
            [*cmd, "--", self._uri(bucket, object_path)],
            capture_output=True, text=True, check=False,
        )
        if proc.returncode == 0:
            return True
        if is_gcs_not_found(proc.stderr):
            return False
        raise RuntimeError(f"gcloud storage rm failed ({proc.returncode}): {proc.stderr.strip()}")


def default_gcs_transport(
    *, project: str | None = None, env: Mapping[str, str] | None = None
) -> GcsTransport:
    """Return canonical direct HTTPS GCS transport, honoring explicit ADC env without fallbacks."""
    eff_env: Mapping[str, str] = os.environ if env is None else env
    if eff_env.get("GOOGLE_APPLICATION_CREDENTIALS", "").strip():
        return GoogleCloudStorageTransport(project=project)
    return GcsHttpTransport(project=project, env=eff_env)


# Parallel branches (and different GPU targets sharing a CAS) can see the same
# miss simultaneously. Serialize only the existence check and write for that object.
_upload_mutex = threading.Lock()
_uploads: weakref.WeakValueDictionary[tuple[str, str], threading.Lock] = (
    weakref.WeakValueDictionary()
)


def _upload_lock(bucket: str, obj: str) -> threading.Lock:
    with _upload_mutex:
        return _uploads.setdefault((bucket, obj), threading.Lock())


class GcsCasClient:
    """Content-addressed GCS CAS + AC client matching `LocalStore(backing_dir=...)` layout."""

    def __init__(
        self,
        bucket: str,
        cas_prefix: str = "staging/cas",
        *,
        telemetry_prefix: str = "telemetry/runs",
        transport: GcsTransport | None = None,
        project: str | None = None,
    ) -> None:
        self.bucket = bucket
        self.cas_prefix = _validate_gcs_prefix("cas_prefix", cas_prefix)
        self.telemetry_prefix = _validate_gcs_prefix("telemetry_prefix", telemetry_prefix)
        self.project = project
        self.transport = (
            transport if transport is not None else default_gcs_transport(project=project)
        )

    def blob_object(self, digest: str) -> str:
        h = validate_digest(digest)
        return f"{self.cas_prefix}/blobs/sha256/{h[:2]}/{h}"

    def ac_object(self, action_key: str, *, dirty: bool, identity_hex: str) -> str:
        key_hex, ident = validate_digest(action_key), validate_identity(identity_hex)
        if dirty:
            return f"{self.cas_prefix}/ac/dirty/{ident}/{key_hex}.json"
        return f"{self.cas_prefix}/ac/clean/{key_hex}.json"

    def run_object(self, run_id: str, relname: str) -> str:
        return f"{self.cas_prefix}/runs/{validate_run_id(run_id)}/{check_manifest_relpath(relname)}"

    def has_blob(self, digest: str) -> bool:
        return self.transport.exists(self.bucket, self.blob_object(digest))

    def put_bytes(self, data: bytes, *, media_type: str = _OCTET) -> ArtifactRef:
        digest = sha256_bytes(data)
        obj = self.blob_object(digest)
        with _upload_lock(self.bucket, obj):
            if not self.transport.exists(self.bucket, obj):
                self.transport.write_bytes(self.bucket, obj, data, if_not_exists=True)
        return ArtifactRef(digest, len(data), "blob", media_type)

    def put_file(self, src: Path, *, media_type: str = _OCTET) -> ArtifactRef:
        p = Path(src)
        digest, size = sha256_file(p), p.stat().st_size
        obj = self.blob_object(digest)
        with _upload_lock(self.bucket, obj):
            if not self.transport.exists(self.bucket, obj):
                self.transport.upload_file(p, self.bucket, obj, if_not_exists=True)
        return ArtifactRef(digest, size, "blob", media_type)

    def put_dir(self, src: Path) -> ArtifactRef:
        if not (p := Path(src)).is_dir():
            raise NotADirectoryError(f"put_dir requires a directory: {src}")
        entries = [
            {"path": rel, "address": (r := self.put_file(fp)).digest, "size": r.size_bytes}
            for rel, fp in walk_regular_files(p)
        ]
        manifest = {"kind": "manifest/v0", "entries": sorted(entries, key=lambda e: str(e["path"]))}
        validated = _validate_manifest(manifest)
        payload_bytes = sum(int(e["size"]) for e in validated)
        file_count = len(validated)
        ref = self.put_bytes(canonical_json(manifest).encode("utf-8"), media_type=_MANIFEST_MT)
        return ArtifactRef(
            ref.digest,
            ref.size_bytes,
            "manifest",
            _MANIFEST_MT,
            payload_bytes=payload_bytes,
            file_count=file_count,
        )

    def _upload_pinned_blob(
        self, digest: str, local_store: LocalStore
    ) -> None:
        obj = self.blob_object(digest)
        with _upload_lock(self.bucket, obj):
            if self.has_blob(digest):
                return
            with local_store.pin_blob(digest) as local_p:
                if sha256_file(local_p) != digest:
                    raise IntegrityError(
                        f"Local CAS blob corrupted before GCS upload: expected {digest}"
                    )
                self.transport.upload_file(local_p, self.bucket, obj, if_not_exists=True)

    def upload_from_local_store(
        self, ref: ArtifactRef, local_store: LocalStore, *, max_workers: int = 4
    ) -> ArtifactRef:
        """Ensure `ref` (and manifest child blobs in parallel) exist in GCS CAS from `local_store`."""
        if isinstance(max_workers, bool) or max_workers < 1:
            raise ValueError(f"max_workers must be >= 1, got {max_workers!r}")
        if ref.kind == "manifest":
            if self.has_blob(ref.digest):
                return ref
            raw_manifest = local_store.get_bytes(ref.digest)
            child_digests: list[str] = []
            seen: set[str] = set()
            for item in _validate_manifest(json.loads(raw_manifest.decode("utf-8"))):
                b_digest = str(item["address"])
                if b_digest not in seen:
                    seen.add(b_digest)
                    child_digests.append(b_digest)
            workers = min(max_workers, len(child_digests))
            if workers <= 1:
                for b_digest in child_digests:
                    self._upload_pinned_blob(b_digest, local_store)
            else:
                with ThreadPoolExecutor(
                    max_workers=workers, thread_name_prefix="work-gcs-push"
                ) as pool:
                    futs = [
                        pool.submit(self._upload_pinned_blob, b_digest, local_store)
                        for b_digest in child_digests
                    ]
                    try:
                        for fut in futs:
                            fut.result()
                    except BaseException:
                        for pending in futs:
                            pending.cancel()
                        raise
            self.put_bytes(raw_manifest, media_type=_MANIFEST_MT)
            return ref
        self._upload_pinned_blob(ref.digest, local_store)
        return ref

    def download_to_local_store(
        self, ref: ArtifactRef, local_store: LocalStore, *, max_workers: int = 4
    ) -> ArtifactRef:
        """Hydrate `ref` (and missing manifest child blobs in parallel) into `local_store`."""
        if ref.kind == "manifest":
            raw_manifest = (
                local_store.get_bytes(ref.digest)
                if local_store.has_blob(ref.digest)
                else self.get_bytes(ref.digest)
            )
            entries = _validate_manifest(json.loads(raw_manifest.decode("utf-8")))
            missing: list[ArtifactRef] = []
            seen_digests: set[str] = set()
            for item in entries:
                b_digest = str(item["address"])
                if b_digest not in seen_digests and not local_store.has_blob(b_digest):
                    seen_digests.add(b_digest)
                    missing.append(ArtifactRef(b_digest, int(item["size"]), "blob"))
            if missing:
                staging = Path(tempfile.mkdtemp(prefix=".gcs_hyd_", dir=local_store.blobs_dir))

                def _fetch_and_store(idx: int, child_ref: ArtifactRef) -> None:
                    dl = self.download_blob(child_ref, staging / f"blob_{idx}")
                    put_ref = local_store.put_file(dl, consume_src=True)
                    if put_ref.digest != child_ref.digest:
                        raise IntegrityError(
                            f"Hydrated blob digest mismatch: expected {child_ref.digest}, "
                            f"got {put_ref.digest}"
                        )
                    _unlink_force(dl)

                try:
                    workers = min(max(1, max_workers), len(missing))
                    if workers == 1:
                        for idx, child_ref in enumerate(missing):
                            _fetch_and_store(idx, child_ref)
                    else:
                        with ThreadPoolExecutor(
                            max_workers=workers, thread_name_prefix="work-gcs-pull"
                        ) as pool:
                            futs = [
                                pool.submit(_fetch_and_store, idx, child_ref)
                                for idx, child_ref in enumerate(missing)
                            ]
                            for fut in futs:
                                fut.result()
                finally:
                    safe_rmtree(staging)
            if not local_store.has_blob(ref.digest):
                m_ref = local_store.put_bytes(raw_manifest, media_type=_MANIFEST_MT)
                if m_ref.digest != ref.digest:
                    raise IntegrityError(
                        f"Hydrated manifest digest mismatch: expected {ref.digest}, "
                        f"got {m_ref.digest}"
                    )
            return ArtifactRef(
                ref.digest,
                len(raw_manifest),
                "manifest",
                _MANIFEST_MT,
                payload_bytes=sum(int(e["size"]) for e in entries),
                file_count=len(entries),
            )

        if not local_store.has_blob(ref.digest):
            staging = Path(tempfile.mkdtemp(prefix=".gcs_hyd_", dir=local_store.blobs_dir))
            try:
                dl = self.download_blob(ref, staging / "blob")
                put_ref = local_store.put_file(dl, media_type=ref.media_type, consume_src=True)
                if put_ref.digest != ref.digest:
                    raise IntegrityError(
                        f"Hydrated blob digest mismatch: expected {ref.digest}, "
                        f"got {put_ref.digest}"
                    )
            finally:
                safe_rmtree(staging)
        return ref

    def get_bytes(self, digest: str) -> bytes:
        data = self.transport.read_bytes(self.bucket, self.blob_object(digest))
        if data is None:
            raise CasMissError(digest)
        if sha256_bytes(data) != digest:
            raise IntegrityError(f"GCS CAS blob corrupted for {digest}")
        return data

    def download_blob(self, ref: ArtifactRef, dest: Path) -> Path:
        dest_p = Path(dest)
        dest_p.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest_p.with_name(f".{dest_p.name}.dl.{os.getpid()}.{uuid.uuid4().hex}")
        try:
            self.transport.download_file(self.bucket, self.blob_object(ref.digest), tmp)
            h, size = hashlib.sha256(), 0
            with tmp.open("rb") as fh:
                for chunk in iter(lambda: fh.read(1 << 20), b""):
                    h.update(chunk)
                    size += len(chunk)
            if "sha256:" + h.hexdigest() != ref.digest:
                raise IntegrityError(f"Downloaded GCS blob checksum mismatch for {ref.digest}")
            if size != ref.size_bytes:
                raise IntegrityError(
                    f"Downloaded GCS blob size mismatch for {ref.digest}: "
                    f"expected {ref.size_bytes}, got {size}"
                )
            _replace_path_retry(tmp, dest_p)
            return dest_p
        except BaseException:
            _unlink_force(tmp)
            raise

    def download_dir(
        self,
        ref: ArtifactRef,
        dest: Path,
        *,
        local_store: LocalStore | None = None,
        max_workers: int = 4,
    ) -> Path:
        if local_store is not None:
            self.download_to_local_store(ref, local_store, max_workers=max_workers)
            return local_store.export_output(ref, dest)
        entries = _validate_manifest(json.loads(self.get_bytes(ref.digest).decode("utf-8")))
        dest_p = Path(dest)
        dest_p.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(tempfile.mkdtemp(prefix=".gcs_mat_", dir=dest_p.parent))
        try:
            workers = min(max(1, max_workers), max(1, len(entries)))
            if workers == 1:
                for item in entries:
                    self.download_blob(
                        ArtifactRef(str(item["address"]), int(item["size"]), "blob"),
                        _entry_target(staging, str(item["path"])),
                    )
            else:
                with ThreadPoolExecutor(
                    max_workers=workers, thread_name_prefix="work-gcs-dir"
                ) as pool:
                    futs = [
                        pool.submit(
                            self.download_blob,
                            ArtifactRef(str(item["address"]), int(item["size"]), "blob"),
                            _entry_target(staging, str(item["path"])),
                        )
                        for item in entries
                    ]
                    for fut in futs:
                        fut.result()
            safe_rmtree(dest_p)
            _replace_path_retry(staging, dest_p)
            return dest_p
        except BaseException:
            safe_rmtree(staging)
            raise

    def export_output(
        self,
        ref: ArtifactRef,
        dest: Path,
        *,
        local_store: LocalStore | None = None,
        max_workers: int = 4,
    ) -> Path:
        if local_store is not None:
            self.download_to_local_store(ref, local_store, max_workers=max_workers)
            return local_store.export_output(ref, dest)
        if ref.kind == "manifest":
            return self.download_dir(ref, dest, max_workers=max_workers)
        return self.download_blob(ref, dest)

    def ac_get(
        self, action_key: str, *, dirty: bool = False, identity_hex: str = "local"
    ) -> ActionRecord | None:
        for is_dirty in ([True, False] if dirty else [False]):
            obj = self.ac_object(action_key, dirty=is_dirty, identity_hex=identity_hex)
            if (raw_bytes := self.transport.read_bytes(self.bucket, obj)) is None:
                continue
            try:
                raw = json.loads(raw_bytes.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                raise IntegrityError(f"Malformed GCS AC JSON at {obj}: {exc}") from exc
            if not isinstance(raw, Mapping) or raw.get("kind") != "action_record/v0":
                raise IntegrityError(f"Invalid GCS ActionRecord schema at {obj}")
            rec = ActionRecord.from_dict(raw)
            if rec.action_key != action_key:
                raise IntegrityError(
                    f"GCS AC key mismatch: expected {action_key}, got {rec.action_key}"
                )
            return rec
        return None

    def ac_put(
        self, record: ActionRecord, *, dirty: bool = False, identity_hex: str = "local"
    ) -> None:
        obj = self.ac_object(record.action_key, dirty=dirty, identity_hex=identity_hex)
        payload = canonical_json(record.to_dict()).encode("utf-8")
        self.transport.write_bytes(self.bucket, obj, payload, if_not_exists=not dirty)

    def write_json(self, object_path: str, payload: Mapping[str, Any]) -> None:
        data = (json.dumps(dict(payload), indent=2, sort_keys=True) + "\n").encode("utf-8")
        self.transport.write_bytes(self.bucket, object_path, data, if_not_exists=False)

    def read_json(self, object_path: str) -> dict[str, Any] | None:
        if (raw := self.transport.read_bytes(self.bucket, object_path)) is None:
            return None
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise IntegrityError(f"Malformed JSON at {object_path}: {exc}") from exc
        if not isinstance(parsed, dict):
            raise IntegrityError(f"Expected JSON object at {object_path}")
        return parsed

    def telemetry_object(self, run_id: str) -> str:
        return f"{self.telemetry_prefix}/{validate_run_id(run_id)}.json"

    def write_telemetry(self, run_id: str, payload: Mapping[str, Any]) -> str:
        obj = self.telemetry_object(run_id)
        data = (json.dumps(dict(payload), indent=2, sort_keys=True) + "\n").encode("utf-8")
        self.transport.write_bytes(self.bucket, obj, data, if_not_exists=True)
        return obj

    def read_telemetry(self, run_id: str) -> dict[str, Any] | None:
        return self.read_json(self.telemetry_object(run_id))

    def list_telemetry_run_ids(self) -> list[str]:
        prefix = f"{self.telemetry_prefix}/"
        run_ids: list[str] = []
        for obj in self.transport.list_objects(self.bucket, prefix):
            if not obj.startswith(prefix) or not obj.endswith(".json"):
                continue
            rel = obj[len(prefix):-5]
            if "/" not in rel and _RUN_ID_RE.match(rel):
                run_ids.append(rel)
        return sorted(set(run_ids))

    def _require_gc_transport(self) -> GcsGcTransport:
        if not isinstance(self.transport, GcsGcTransport):
            raise TypeError(
                f"GCS transport {type(self.transport).__name__} does not support "
                "metadata listing / deletion"
            )
        return self.transport

    def _validate_cas_delete_object(self, object_path: str) -> str:
        clean = object_path.lstrip("/")
        cas_pfx = f"{self.cas_prefix}/"
        if not clean.startswith(cas_pfx) or ".." in clean.split("/"):
            raise ValueError(
                f"Refusing GCS delete outside cas_prefix {cas_pfx!r}: {object_path!r}"
            )
        for protected in ("weights/", "telemetry/", f"{self.telemetry_prefix}/"):
            if clean.startswith(protected):
                raise ValueError(
                    f"Refusing GCS delete inside protected prefix {protected!r}: {object_path!r}"
                )
        return clean

    def list_cas_objects_meta(self) -> list[GcsObjectMeta]:
        gc_tr = self._require_gc_transport()
        return gc_tr.list_objects_meta(self.bucket, f"{self.cas_prefix}/")

    def delete_cas_object(self, object_path: str) -> bool:
        gc_tr = self._require_gc_transport()
        clean = self._validate_cas_delete_object(object_path)
        return gc_tr.delete_object(self.bucket, clean)

    def delete_cas_objects(
        self, object_paths: Sequence[str], *, max_workers: int = 16
    ) -> int:
        if isinstance(max_workers, bool) or max_workers < 1:
            raise ValueError(f"max_workers must be >= 1, got {max_workers!r}")
        if not object_paths:
            return 0
        gc_tr = self._require_gc_transport()
        cleaned = [self._validate_cas_delete_object(p) for p in object_paths]
        workers = min(max_workers, len(cleaned))
        if workers <= 1:
            return sum(1 for obj in cleaned if gc_tr.delete_object(self.bucket, obj))
        with ThreadPoolExecutor(max_workers=workers, thread_name_prefix="work-gcs-gc") as pool:
            futs = [pool.submit(gc_tr.delete_object, self.bucket, obj) for obj in cleaned]
            try:
                return sum(1 for fut in futs if fut.result())
            except BaseException:
                for pending in futs:
                    pending.cancel()
                raise

    def close(self) -> None:
        if isinstance(self.transport, _ClosableTransport):
            self.transport.close()

    def __enter__(self) -> Self:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()
