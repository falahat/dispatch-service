"""The app-side CAS client: authenticated, streaming, verify-on-read/write.

Speaks the PEP's blob surface (contracts/CAS.md): ``GET/HEAD/PUT
/blobs/sha256/<hex>`` with Biscuit + proof-of-possession headers. Every request
signs the canonical string ``cas/v0 <METHOD> <path> <nonce> <ts>`` with the
credential's Ed25519 key (PyNaCl, or the ``cryptography`` package where PyNaCl is
absent), so a stolen token alone is useless.

Address rules enforced here (the artifacts contract):

* validate address shape before any use;
* verify-on-read — every GET re-hashes and compares (trust lives in the
  address, not the store);
* verify-on-write is the PEP/store's job, but ``put`` computes the address
  from the bytes it sends, so a mismatch is impossible by construction.

Blobs can be large (episode audio), so file transfers stream in both
directions; whole-blob buffering happens only in the convenience byte APIs.
A file of 1 MiB or more is uploaded only when the store lacks it, and folder
files move 8 at a time. ``transferred`` counts the bytes each way.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import os
import re
import secrets
import shutil
import ssl
import tempfile
import threading
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from pathlib import Path
from typing import Any, NoReturn, cast
from urllib.parse import urlsplit

_ADDRESS_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_IDENTITY_RE = re.compile(r"^[0-9a-f]{1,128}$")
_CHUNK = 1 << 20  # 1 MiB streaming chunk
_CHECK_FIRST = 1 << 20  # files this large are looked up before they are sent
_MAX_AC_BYTES = 1 << 20  # 1 MiB Action Cache JSON cap (contracts/CAS.md)
_PARALLEL = 8  # folder files in flight at once
_MAX_MANIFEST_ENTRIES = 65536  # artifacts contract
_MAX_PATH_BYTES = 512  # artifacts contract


class CasError(Exception):
    """A CAS request failed. ``status`` is the HTTP status (0 = transport)."""

    def __init__(self, status: int, message: str):
        super().__init__(f"cas: {status}: {message}")
        self.status = status
        self.message = message


class CasAuthError(CasError):
    """The PEP denied the request (401/403)."""


class CasNotFound(CasError):
    """The blob does not exist (404)."""


class CasConflictError(CasError):
    """The target entry already exists or is in conflict (409)."""


class CasIntegrityError(CasError):
    """Fetched bytes did not hash to the requested address (verify-on-read)."""

    def __init__(self, address: str):
        super().__init__(0, f"integrity: bytes do not match {address}")


def compute_address(data: bytes) -> str:
    """The canonical CAS address of a byte string."""
    return "sha256:" + hashlib.sha256(data).hexdigest()


def validate_address(address: str) -> str:
    """Validate an address's shape (an address is data, never a path fragment).

    Returns the 64-hex digest. Raises ``ValueError`` on a malformed address.
    """
    if not isinstance(address, str) or not _ADDRESS_RE.match(address):
        raise ValueError(f"malformed CAS address: {address!r}")
    return address[len("sha256:") :]


@dataclass(frozen=True)
class Credential:
    """An identity's credential: the Biscuit token, the Ed25519 public key it
    binds (hex), and the 32-byte private seed proving possession (base64).
    Matches the runner's on-disk ``cred.json``."""

    biscuit: str
    pubkey_hex: str
    seed_b64: str

    @classmethod
    def load(cls, path: str | Path) -> Credential:
        """Load a credential file: ``{"biscuit", "pubkey_hex", "seed_b64"}``."""
        raw = json.loads(Path(path).read_text(encoding="utf-8"))
        try:
            cred = cls(
                biscuit=str(raw["biscuit"]),
                pubkey_hex=str(raw["pubkey_hex"]),
                seed_b64=str(raw["seed_b64"]),
            )
        except KeyError as e:
            raise ValueError(f"credential file {path}: missing {e}") from None
        if not cred.biscuit or not cred.pubkey_hex or not cred.seed_b64:
            raise ValueError(f"credential file {path}: incomplete")
        return cred


class _PopSigner:
    """Signs canonical request strings with the credential's Ed25519 seed."""

    def __init__(self, cred: Credential):
        seed = base64.b64decode(cred.seed_b64)
        if len(seed) != 32:
            raise ValueError("credential seed must be 32 bytes")
        self._sign = _ed25519(seed)
        self._cred = cred

    def headers(self, method: str, path: str) -> dict[str, str]:
        """The auth headers for one request (fresh nonce + timestamp)."""
        nonce = base64.b64encode(secrets.token_bytes(16)).decode("ascii")
        ts = int(time.time() * 1000)
        canonical = f"cas/v0 {method} {path} {nonce} {ts}"
        sig = self._sign(canonical.encode("utf-8"))
        return {
            "X-Dispatch-Biscuit": self._cred.biscuit,
            "X-Dispatch-Pubkey": self._cred.pubkey_hex,
            "X-Dispatch-Nonce": nonce,
            "X-Dispatch-Ts": str(ts),
            "X-Dispatch-Pop": base64.b64encode(sig).decode("ascii"),
        }


def _ed25519(seed: bytes) -> Callable[[bytes], bytes]:
    """Signs with the seed through PyNaCl, or through ``cryptography`` where PyNaCl is
    absent (system Pythons often carry only the latter); Ed25519 signatures are the same."""
    try:
        from nacl.signing import SigningKey
    except ImportError:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

        return Ed25519PrivateKey.from_private_bytes(seed).sign
    key = SigningKey(seed)
    return lambda message: key.sign(message).signature


class CasClient:
    """A client for the PEP's CAS surface.

    ``base_url`` is the PEP's CAS address, e.g. ``http://pep:8443`` or
    ``https://cas.example.com``. Each request opens a fresh connection (blob
    transfers are long; connection reuse buys little and complicates retry
    semantics), so one client may serve several threads.

    ``transferred`` counts bytes: ``uploaded`` (sent), ``already_stored``
    (files the store already held, not sent) and ``downloaded`` (received).
    """

    def __init__(
        self,
        base_url: str,
        credential: Credential,
        timeout: float = 300.0,
        *,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        parts = urlsplit(base_url)
        if parts.scheme not in ("http", "https") or not parts.netloc or not parts.hostname:
            raise ValueError(
                f"cas base_url must be http:// or https:// host[:port], got {base_url!r}"
            )
        self._scheme = parts.scheme
        self._host = parts.hostname
        self._port = parts.port or (443 if parts.scheme == "https" else 80)
        self._timeout = timeout
        self._ssl_context = ssl_context
        self._signer = _PopSigner(credential)
        self._counted = threading.Lock()
        self.transferred = {"uploaded": 0, "already_stored": 0, "downloaded": 0}

    def _count(self, key: str, size: int) -> None:
        with self._counted:
            self.transferred[key] += size

    # --- connections ---

    def _conn(self) -> http.client.HTTPConnection:
        if self._scheme == "https":
            return http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=self._timeout,
                context=self._ssl_context,
            )
        return http.client.HTTPConnection(self._host, self._port, timeout=self._timeout)

    @staticmethod
    def _blob_path(address: str) -> str:
        return f"/blobs/sha256/{validate_address(address)}"

    @staticmethod
    def _ac_path(key_hex: str, *, namespace: str = "clean", identity: str | None = None) -> str:
        if not isinstance(key_hex, str) or not _HEX64_RE.match(key_hex):
            raise ValueError(f"malformed action cache key: {key_hex!r}")
        if namespace == "clean":
            if identity is not None:
                raise ValueError("identity is only valid for namespace='dirty'")
            return f"/ac/clean/{key_hex}"
        if namespace == "dirty":
            if not isinstance(identity, str) or not _IDENTITY_RE.match(identity):
                raise ValueError(
                    f"dirty namespace requires lowercase hex identity (1..128), got {identity!r}"
                )
            return f"/ac/dirty/{identity}/{key_hex}"
        raise ValueError(f"invalid action cache namespace: {namespace!r}")

    @staticmethod
    def _raise_for(status: int, body: str) -> NoReturn:
        if status in (401, 403):
            raise CasAuthError(status, body)
        if status == 404:
            raise CasNotFound(status, body)
        if status == 409:
            raise CasConflictError(status, body)
        raise CasError(status, body)

    # --- reads ---

    def head(self, address: str) -> int | None:
        """Blob existence check. Returns its size, or ``None`` when absent."""
        path = self._blob_path(address)
        conn = self._conn()
        try:
            conn.request("HEAD", path, headers=self._signer.headers("HEAD", path))
            resp = conn.getresponse()
            resp.read()
            if resp.status == 404:
                return None
            if resp.status != 200:
                self._raise_for(resp.status, resp.reason or "")
            length = resp.getheader("Content-Length")
            return int(length) if length is not None else 0
        finally:
            conn.close()

    def get(self, address: str) -> bytes:
        """Fetch a blob fully into memory, verifying on read."""
        h = hashlib.sha256()
        chunks: list[bytes] = []

        def collect(block: bytes) -> None:
            h.update(block)
            chunks.append(block)

        self._stream_get(address, collect)
        if "sha256:" + h.hexdigest() != address:
            raise CasIntegrityError(address)
        return b"".join(chunks)

    def get_to_file(self, address: str, dest: str | Path) -> int:
        """Stream a blob to ``dest``, verifying on read.

        Writes to a temp sibling and renames only after the hash checks out, so
        a partial or corrupt fetch is never visible at ``dest``. Returns the
        byte count.
        """
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_name(f"{dest.name}.{secrets.token_hex(6)}.casfetch")
        h = hashlib.sha256()
        total = 0
        try:
            with tmp.open("wb") as fh:

                def sink(b: bytes) -> None:
                    nonlocal total
                    h.update(b)
                    fh.write(b)
                    total += len(b)

                self._stream_get(address, sink)
            if "sha256:" + h.hexdigest() != address:
                raise CasIntegrityError(address)
            os.replace(tmp, dest)
            return total
        finally:
            tmp.unlink(missing_ok=True)

    def _stream_get(self, address: str, sink: Callable[[bytes], None]) -> None:
        path = self._blob_path(address)
        conn = self._conn()
        try:
            conn.request("GET", path, headers=self._signer.headers("GET", path))
            resp = conn.getresponse()
            if resp.status != 200:
                body = resp.read(4096).decode("utf-8", "replace")
                self._raise_for(resp.status, body)
            while True:
                chunk = resp.read(_CHUNK)
                if not chunk:
                    break
                self._count("downloaded", len(chunk))
                sink(chunk)
        finally:
            conn.close()

    # --- writes ---

    def put(self, data: bytes) -> str:
        """Store bytes; returns their address. Idempotent (same bytes, same
        address, PUT of an existing blob is a no-op)."""
        address = compute_address(data)
        path = self._blob_path(address)
        headers = self._signer.headers("PUT", path)
        headers["Content-Length"] = str(len(data))
        conn = self._conn()
        try:
            conn.request("PUT", path, body=data, headers=headers)
            resp = conn.getresponse()
            body = resp.read(4096).decode("utf-8", "replace")
            if resp.status not in (200, 201):
                self._raise_for(resp.status, body)
            self._count("uploaded", len(data))
            return address
        finally:
            conn.close()

    def put_file(self, src: str | Path, sha256_hex: str | None = None) -> str:
        """Stream a file into the CAS; returns its address.

        ``sha256_hex`` (when the caller already knows the content hash, as the
        app does for episode audio) skips the pre-hash pass; the PEP/store still
        verifies on write, so a wrong claim is rejected, never stored. Any file
        of 1 MiB or more checks ``HEAD`` first and skips upload when the store
        already holds it with the same byte size.
        """
        return self._put_sized(Path(src), sha256_hex)[0]

    def _put_sized(self, src: Path, sha256_hex: str | None) -> tuple[str, int]:
        """``put_file`` that also returns the byte count the store verified."""
        size = src.stat().st_size
        if sha256_hex is None:
            h = hashlib.sha256()
            with src.open("rb") as fh:
                for chunk in iter(lambda: fh.read(_CHUNK), b""):
                    h.update(chunk)
            sha256_hex = h.hexdigest()
        address = f"sha256:{sha256_hex}"
        path = self._blob_path(address)  # validates shape
        if size >= _CHECK_FIRST and self.head(address) == size:
            self._count("already_stored", size)
            return address, size
        headers = self._signer.headers("PUT", path)
        headers["Content-Length"] = str(size)
        conn = self._conn()
        try:
            with src.open("rb") as fh:
                conn.request("PUT", path, body=fh, headers=headers)
                resp = conn.getresponse()
                body = resp.read(4096).decode("utf-8", "replace")
                if resp.status not in (200, 201):
                    self._raise_for(resp.status, body)
            self._count("uploaded", size)
            return address, size
        finally:
            conn.close()

    def put_json(self, obj: Any) -> str:
        """Store an object as canonical JSON (sorted keys, tight separators) —
        the app-side canonicalization SHOULD that keeps invocation addresses
        stable across rebuilds. Returns the address."""
        data = json.dumps(obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return self.put(data)

    def get_json(self, address: str) -> Any:
        """Fetch + verify a blob and parse it as JSON."""
        return json.loads(self.get(address).decode("utf-8"))

    # --- action cache (/ac/clean/<hex>, /ac/dirty/<id>/<hex>) ---

    def ac_head(
        self,
        key_hex: str,
        *,
        namespace: str = "clean",
        identity: str | None = None,
    ) -> bool:
        """Action Cache existence probe. Returns ``True`` on 200, ``False`` on 404."""
        path = self._ac_path(key_hex, namespace=namespace, identity=identity)
        conn = self._conn()
        try:
            conn.request("HEAD", path, headers=self._signer.headers("HEAD", path))
            resp = conn.getresponse()
            resp.read()
            if resp.status == 404:
                return False
            if resp.status != 200:
                self._raise_for(resp.status, resp.reason or "")
            return True
        finally:
            conn.close()

    def ac_get(
        self,
        key_hex: str,
        *,
        namespace: str = "clean",
        identity: str | None = None,
    ) -> dict[str, Any] | None:
        """Fetch an Action Cache JSON entry, or ``None`` when absent (404)."""
        path = self._ac_path(key_hex, namespace=namespace, identity=identity)
        conn = self._conn()
        try:
            conn.request("GET", path, headers=self._signer.headers("GET", path))
            resp = conn.getresponse()
            if resp.status == 404:
                resp.read()
                return None
            if resp.status != 200:
                body = resp.read(4096).decode("utf-8", "replace")
                self._raise_for(resp.status, body)
            raw = resp.read(_MAX_AC_BYTES + 1)
            if len(raw) > _MAX_AC_BYTES:
                raise CasError(413, f"action cache entry exceeds {_MAX_AC_BYTES} bytes")
            self._count("downloaded", len(raw))
        finally:
            conn.close()
        try:
            parsed = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise CasError(0, f"invalid action cache JSON: {exc}") from exc
        if not isinstance(parsed, dict):
            raise CasError(0, "action cache entry is not a JSON object")
        return cast(dict[str, Any], parsed)

    def ac_put(
        self,
        key_hex: str,
        payload: dict[str, Any],
        *,
        namespace: str = "clean",
        identity: str | None = None,
    ) -> None:
        """Store an Action Cache JSON entry.

        Clean entries are write-once at the PEP (409 raises :class:`CasConflictError`).
        """
        path = self._ac_path(key_hex, namespace=namespace, identity=identity)
        if not isinstance(payload, dict):
            raise TypeError("action cache payload must be a JSON object")
        data = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        headers = self._signer.headers("PUT", path)
        headers["Content-Length"] = str(len(data))
        headers["Content-Type"] = "application/json"
        conn = self._conn()
        try:
            conn.request("PUT", path, body=data, headers=headers)
            resp = conn.getresponse()
            body = resp.read(4096).decode("utf-8", "replace")
            if resp.status not in (200, 201):
                self._raise_for(resp.status, body)
            self._count("uploaded", len(data))
        finally:
            conn.close()

    # --- folders (manifest/v0) ---

    def put_folder(self, src: str | Path) -> str:
        """Store a folder's regular files and a ``manifest/v0`` naming them,
        sorted by path; returns the manifest's address, for a ``manifest`` input.

        Links and special files raise ``ValueError`` before anything uploads, so
        a manifest names exactly the folder's own files.
        """
        files = sorted(_regular_files(Path(src), ""))
        if len(files) > _MAX_MANIFEST_ENTRIES:
            raise ValueError(f"{src}: more than {_MAX_MANIFEST_ENTRIES} files")
        with ThreadPoolExecutor(_PARALLEL) as pool:
            stored = list(pool.map(lambda item: self._put_sized(item[1], None), files))
        entries = [
            {"path": rel, "address": address, "size": size}
            for (rel, _), (address, size) in zip(files, stored, strict=True)
        ]
        return self.put_json({"kind": "manifest/v0", "entries": entries})

    def get_folder(self, address: str, dest: str | Path) -> int:
        """Fetch a manifest and every file it names into the new folder ``dest``;
        returns the file count.

        The tree is built in a temp sibling and renamed to ``dest`` only after
        every path is checked and every file verified, so ``dest`` never holds a
        partial tree or a file placed outside it.
        """
        dest = Path(dest)
        if dest.exists():
            raise FileExistsError(f"{dest} already exists")
        entries = _manifest_entries(self.get_json(address))
        dest.parent.mkdir(parents=True, exist_ok=True)
        staging = Path(
            tempfile.mkdtemp(prefix=dest.name + ".", suffix=".casfetch", dir=dest.parent)
        )
        try:
            placed: dict[Path, dict[str, Any]] = {}
            for entry in entries:
                target = _entry_target(staging, entry["path"])
                if target in placed:
                    raise ValueError(f"manifest names {entry['path']!r} twice")
                placed[target] = entry

            def fetch(item: tuple[Path, dict[str, Any]]) -> None:
                target, entry = item
                if self.get_to_file(entry["address"], target) != entry["size"]:
                    raise ValueError(f"manifest size of {entry['path']!r} is wrong")

            with ThreadPoolExecutor(_PARALLEL) as pool:
                for _ in pool.map(fetch, placed.items()):
                    pass
            os.rename(staging, dest)
        except BaseException:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        return len(entries)


def _check_relative_path(rel: object) -> str:
    """The artifacts contract's path rule: relative, at most 512 bytes, with no
    ``..`` segment, backslash or control character."""
    if (
        not isinstance(rel, str)
        or not rel
        or len(rel.encode("utf-8")) > _MAX_PATH_BYTES
        or rel.startswith("/")
        or "\\" in rel
        or any(ord(c) < 0x20 for c in rel)
        or ".." in rel.split("/")
    ):
        raise ValueError(f"path not allowed in a manifest: {rel!r}")
    return rel


def _regular_files(folder: Path, prefix: str) -> Iterator[tuple[str, Path]]:
    """Every regular file under ``folder`` as (manifest path, file path)."""
    with os.scandir(folder) as listing:
        for item in listing:
            rel = _check_relative_path(prefix + item.name)
            if item.is_symlink():
                raise ValueError(f"{item.path} is a link")
            if item.is_dir(follow_symlinks=False):
                yield from _regular_files(Path(item.path), rel + "/")
            elif item.is_file(follow_symlinks=False):
                yield rel, Path(item.path)
            else:
                raise ValueError(f"{item.path} is not a regular file")


def _manifest_entries(manifest: Any) -> list[dict[str, Any]]:
    """The entries of a fetched ``manifest/v0``, shape-checked fail-closed."""
    if (
        not isinstance(manifest, dict)
        or set(manifest) != {"kind", "entries"}
        or manifest["kind"] != "manifest/v0"
        or not isinstance(manifest["entries"], list)
        or len(manifest["entries"]) > _MAX_MANIFEST_ENTRIES
    ):
        raise ValueError("not a manifest/v0")
    entries: list[dict[str, Any]] = manifest["entries"]
    for entry in entries:
        if (
            not isinstance(entry, dict)
            or set(entry) != {"path", "address", "size"}
            or type(entry["size"]) is not int
            or entry["size"] < 0
        ):
            raise ValueError(f"malformed manifest entry: {entry!r}")
        validate_address(entry["address"])
    return entries


def _entry_target(root: Path, rel: object) -> Path:
    """Where a manifest entry lands under ``root``: the contract's path rule,
    then a containment check on the joined path, as defense in depth."""
    parts = _check_relative_path(rel).split("/")
    base = os.path.abspath(root)
    target = os.path.normpath(os.path.join(base, *parts))
    if target == base or os.path.commonpath([base, target]) != base:
        raise ValueError(f"manifest path leaves the folder: {rel!r}")
    return Path(target)
