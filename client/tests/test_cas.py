"""CAS client tests against a stub PEP that enforces the real auth contract:
it rebuilds the canonical string from the request and verifies the Ed25519 PoP
signature, verifies hashes on write, and replays the PEP's status codes."""

import base64
import hashlib
import http.client
import json
import ssl
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from nacl.exceptions import BadSignatureError
from nacl.signing import SigningKey, VerifyKey

from dispatch_client.cas import (
    CasAuthError,
    CasClient,
    CasConflictError,
    CasIntegrityError,
    CasNotFound,
    Credential,
    _ed25519,
    compute_address,
    validate_address,
)


class StubPep(ThreadingHTTPServer):
    """A minimal PEP: PoP-verified blob + Action Cache store in dicts."""

    def __init__(self, verify_key: VerifyKey):
        super().__init__(("127.0.0.1", 0), _Handler)
        self.blobs: dict[str, bytes] = {}
        self.ac_clean: dict[str, bytes] = {}
        self.ac_dirty: dict[tuple[str, str], bytes] = {}
        self.requests: list[tuple[str, str]] = []
        self.verify_key = verify_key
        self.corrupt_reads = False  # when True, GET returns flipped bytes


class _Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server: StubPep

    def _deny(self, status, msg, *, send_body: bool = True):
        body = msg.encode()
        self.send_response(status)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if send_body:
            self.wfile.write(body)

    def _authed(self):
        """Rebuild the canonical string and verify the PoP, like the real PEP."""
        try:
            nonce = self.headers["X-Dispatch-Nonce"]
            ts = self.headers["X-Dispatch-Ts"]
            sig = base64.b64decode(self.headers["X-Dispatch-Pop"])
            if not self.headers.get("X-Dispatch-Biscuit"):
                return False
            canonical = f"cas/v0 {self.command} {self.path} {nonce} {ts}"
            self.server.verify_key.verify(canonical.encode(), sig)
            return True
        except (KeyError, ValueError, TypeError, BadSignatureError):
            return False

    def _hexaddr(self):
        prefix = "/blobs/sha256/"
        if not self.path.startswith(prefix):
            return None
        rest = self.path[len(prefix) :]
        return rest if len(rest) == 64 else None

    def _ac_target(self):
        if self.path.startswith("/ac/clean/"):
            rest = self.path[len("/ac/clean/") :]
            if len(rest) == 64:
                return ("clean", rest)
        elif self.path.startswith("/ac/dirty/"):
            parts = self.path[len("/ac/dirty/") :].split("/")
            if len(parts) == 2 and parts[0] and len(parts[1]) == 64:
                return ("dirty", (parts[0], parts[1]))
        return None

    def do_GET(self):
        self.server.requests.append(("GET", self.path))
        if not self._authed():
            return self._deny(401, "unauthenticated")
        ac = self._ac_target()
        if ac is not None:
            ns, key = ac
            store = self.server.ac_clean if ns == "clean" else self.server.ac_dirty
            if key not in store:
                return self._deny(404, "not_found")
            data = store[key]
            self.send_response(200)
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)
            return
        hexaddr = self._hexaddr()
        if hexaddr is None or hexaddr not in self.server.blobs:
            return self._deny(404, "not_found")
        data = self.server.blobs[hexaddr]
        if self.server.corrupt_reads:
            data = b"X" + data[1:] if data else b"X"
        self.send_response(200)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def do_HEAD(self):
        self.server.requests.append(("HEAD", self.path))
        if not self._authed():
            return self._deny(401, "unauthenticated", send_body=False)
        ac = self._ac_target()
        if ac is not None:
            ns, key = ac
            store = self.server.ac_clean if ns == "clean" else self.server.ac_dirty
            if key not in store:
                return self._deny(404, "not_found", send_body=False)
            self.send_response(200)
            self.send_header("Content-Length", str(len(store[key])))
            self.end_headers()
            return
        hexaddr = self._hexaddr()
        if hexaddr is None or hexaddr not in self.server.blobs:
            return self._deny(404, "not_found", send_body=False)
        self.send_response(200)
        self.send_header("Content-Length", str(len(self.server.blobs[hexaddr])))
        self.end_headers()

    def do_PUT(self):
        self.server.requests.append(("PUT", self.path))
        if not self._authed():
            return self._deny(401, "unauthenticated")
        length = int(self.headers.get("Content-Length", "-1"))
        if length < 0:
            return self._deny(400, "content_length_required")
        ac = self._ac_target()
        if ac is not None:
            data = self.rfile.read(length)
            ns, key = ac
            if ns == "clean":
                if key in self.server.ac_clean:
                    return self._deny(409, "already_exists")
                self.server.ac_clean[key] = data
                return self._deny(201, "ok")
            created = key not in self.server.ac_dirty
            self.server.ac_dirty[key] = data
            return self._deny(201 if created else 200, "ok")
        hexaddr = self._hexaddr()
        if hexaddr is None:
            return self._deny(404, "not_found")
        data = self.rfile.read(length)
        if hashlib.sha256(data).hexdigest() != hexaddr:
            return self._deny(400, "hash_mismatch")
        created = hexaddr not in self.server.blobs
        self.server.blobs[hexaddr] = data
        self._deny(201 if created else 200, "ok")

    def log_message(self, *args):
        pass


@pytest.fixture()
def pep():
    key = SigningKey.generate()
    server = StubPep(key.verify_key)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    cred = Credential(
        biscuit="stub-biscuit",
        pubkey_hex=key.verify_key.encode().hex(),
        seed_b64=base64.b64encode(key.encode()).decode(),
    )
    client = CasClient(f"http://127.0.0.1:{server.server_address[1]}", cred)
    yield server, client
    server.shutdown()
    server.server_close()


def test_signs_alike_without_pynacl(monkeypatch):
    # Where PyNaCl is absent the client signs through the cryptography package instead.
    pytest.importorskip("cryptography")
    seed, message = bytes(range(32)), b"cas/v0 GET /blobs/sha256/00 bm9uY2U= 1"
    expected = SigningKey(seed).sign(message).signature
    monkeypatch.setitem(sys.modules, "nacl.signing", None)
    assert _ed25519(seed)(message) == expected


def test_put_get_roundtrip(pep):
    _, client = pep
    addr = client.put(b"hello cas")
    assert addr == compute_address(b"hello cas")
    assert client.get(addr) == b"hello cas"
    assert client.head(addr) == len(b"hello cas")


def test_put_idempotent(pep):
    _, client = pep
    a1 = client.put(b"same bytes")
    a2 = client.put(b"same bytes")
    assert a1 == a2


def test_get_missing_raises_not_found(pep):
    _, client = pep
    missing = "sha256:" + "0" * 64
    with pytest.raises(CasNotFound):
        client.get(missing)
    assert client.head(missing) is None


def test_verify_on_read_rejects_corruption(pep):
    server, client = pep
    addr = client.put(b"important data")
    server.corrupt_reads = True
    with pytest.raises(CasIntegrityError):
        client.get(addr)


def test_bad_signature_is_denied(pep):
    server, _ = pep
    # A client with a DIFFERENT key than the one the server trusts.
    other = SigningKey.generate()
    cred = Credential(
        biscuit="stub-biscuit",
        pubkey_hex=other.verify_key.encode().hex(),
        seed_b64=base64.b64encode(other.encode()).decode(),
    )
    rogue = CasClient(f"http://127.0.0.1:{server.server_address[1]}", cred)
    with pytest.raises(CasAuthError):
        rogue.put(b"anything")


def test_file_streaming_roundtrip(pep, tmp_path):
    _, client = pep
    src = tmp_path / "audio.bin"
    payload = bytes(range(256)) * 4096  # 1 MiB
    src.write_bytes(payload)
    known_hex = hashlib.sha256(payload).hexdigest()

    addr = client.put_file(src, sha256_hex=known_hex)
    assert addr == f"sha256:{known_hex}"

    dest = tmp_path / "fetched.bin"
    n = client.get_to_file(addr, dest)
    assert n == len(payload)
    assert dest.read_bytes() == payload


def test_get_to_file_never_leaves_partial(pep, tmp_path):
    server, client = pep
    addr = client.put(b"will corrupt")
    server.corrupt_reads = True
    dest = tmp_path / "out.bin"
    with pytest.raises(CasIntegrityError):
        client.get_to_file(addr, dest)
    assert not dest.exists()
    assert list(tmp_path.glob("out.bin*.casfetch")) == []


def test_put_file_wrong_claimed_hash_rejected(pep, tmp_path):
    _, client = pep
    src = tmp_path / "f.bin"
    src.write_bytes(b"actual bytes")
    from dispatch_client.cas import CasError

    with pytest.raises(CasError):
        client.put_file(src, sha256_hex="ab" * 32)  # a lie; store verifies


def test_put_json_is_canonical(pep):
    _, client = pep
    a1 = client.put_json({"b": 1, "a": [2, 3]})
    a2 = client.put_json({"a": [2, 3], "b": 1})
    assert a1 == a2
    assert client.get_json(a1) == {"a": [2, 3], "b": 1}


def test_folder_roundtrip(pep, tmp_path):
    _, client = pep
    files = {"frame-1.bin": b"first", "frame-0.bin": b"zeroth", "maps/n1.bin": b"normals"}
    src = tmp_path / "frames"
    (src / "maps").mkdir(parents=True)
    for rel, data in files.items():
        (src / rel).write_bytes(data)

    address = client.put_folder(src)
    manifest = client.get_json(address)
    assert manifest["kind"] == "manifest/v0"
    assert [e["path"] for e in manifest["entries"]] == sorted(files)

    dest = tmp_path / "fetched"
    assert client.get_folder(address, dest) == len(files)
    fetched = {
        p.relative_to(dest).as_posix(): p.read_bytes() for p in dest.rglob("*") if p.is_file()
    }
    assert fetched == files
    assert [p.name for p in tmp_path.iterdir() if p.name.endswith(".casfetch")] == []


def test_validate_address_rejects_garbage():
    for bad in ["", "sha256:", "sha256:XYZ", "sha256:" + "A" * 64, "../../etc", None]:
        with pytest.raises((ValueError, TypeError)):
            validate_address(bad)  # type: ignore[arg-type]


def test_json_roundtrip_preserves_bytes(pep):
    _, client = pep
    obj = {
        "kind": "invocation/v0",
        "op": "transcribe",
        "op_version": 1,
        "params": {"model": "large-v3", "diarize": True},
        "inputs": {"audio": {"address": "sha256:" + "0" * 64, "kind": "blob"}},
    }
    addr = client.put_json(obj)
    raw = client.get(addr)
    assert json.loads(raw) == obj
    # Canonical form: rebuilding the same object yields the same address.
    assert client.put_json(json.loads(raw)) == addr


def test_https_url_parsing_and_connection():
    key = SigningKey.generate()
    cred = Credential(
        biscuit="stub-biscuit",
        pubkey_hex=key.verify_key.encode().hex(),
        seed_b64=base64.b64encode(key.encode()).decode(),
    )
    ctx = ssl.create_default_context()
    default_https = CasClient("https://cas.example.com", cred, ssl_context=ctx)
    conn = default_https._conn()
    try:
        assert isinstance(conn, http.client.HTTPSConnection)
        assert conn.host == "cas.example.com"
        assert conn.port == 443
    finally:
        conn.close()

    custom_https = CasClient("https://cas.example.com:8443", cred)
    conn2 = custom_https._conn()
    try:
        assert isinstance(conn2, http.client.HTTPSConnection)
        assert conn2.host == "cas.example.com"
        assert conn2.port == 8443
    finally:
        conn2.close()

    for bad in ("ftp://cas.example.com", "https://", "https://:443", "cas.example.com:8443"):
        with pytest.raises(ValueError):
            CasClient(bad, cred)


def test_head_before_put_dedup_with_prehashed_sha256(pep, tmp_path):
    server, client = pep
    src = tmp_path / "large.bin"
    payload = bytes(range(256)) * 4096  # 1 MiB (>= _CHECK_FIRST)
    src.write_bytes(payload)
    known_hex = hashlib.sha256(payload).hexdigest()

    # First upload: HEAD misses, then PUT stores the blob.
    addr1 = client.put_file(src, sha256_hex=known_hex)
    assert addr1 == f"sha256:{known_hex}"
    assert server.requests == [
        ("HEAD", f"/blobs/sha256/{known_hex}"),
        ("PUT", f"/blobs/sha256/{known_hex}"),
    ]
    assert client.transferred["uploaded"] == len(payload)
    assert client.transferred["already_stored"] == 0

    # Second upload with pre-hashed sha256_hex: HEAD hits, PUT is skipped!
    server.requests.clear()
    addr2 = client.put_file(src, sha256_hex=known_hex)
    assert addr2 == addr1
    assert server.requests == [("HEAD", f"/blobs/sha256/{known_hex}")]
    assert client.transferred["uploaded"] == len(payload)
    assert client.transferred["already_stored"] == len(payload)


def test_ac_clean_roundtrip_and_write_once_conflict(pep):
    _, client = pep
    key_hex = "a" * 64
    entry = {"kind": "action_result/v0", "outputs": {"out": {"address": "sha256:" + "b" * 64}}}

    assert client.ac_head(key_hex) is False
    assert client.ac_get(key_hex) is None

    client.ac_put(key_hex, entry)
    assert client.ac_head(key_hex) is True
    assert client.ac_get(key_hex) == entry

    # Clean namespace is write-once: second PUT returns 409 -> CasConflictError.
    with pytest.raises(CasConflictError) as exc:
        client.ac_put(key_hex, entry)
    assert exc.value.status == 409


def test_ac_dirty_roundtrip_and_namespace_isolation(pep):
    _, client = pep
    key_hex = "c" * 64
    ident_a = "deadbeef01"
    ident_b = "deadbeef02"
    entry_a = {"v": 1, "who": "a"}
    entry_a2 = {"v": 2, "who": "a"}

    assert client.ac_head(key_hex, namespace="dirty", identity=ident_a) is False
    assert client.ac_get(key_hex, namespace="dirty", identity=ident_a) is None

    client.ac_put(key_hex, entry_a, namespace="dirty", identity=ident_a)
    assert client.ac_head(key_hex, namespace="dirty", identity=ident_a) is True
    assert client.ac_get(key_hex, namespace="dirty", identity=ident_a) == entry_a
    # Clean and other dirty identities do not see ident_a's entry.
    assert client.ac_head(key_hex, namespace="clean") is False
    assert client.ac_get(key_hex, namespace="dirty", identity=ident_b) is None

    # Dirty entries can be updated by their owner.
    client.ac_put(key_hex, entry_a2, namespace="dirty", identity=ident_a)
    assert client.ac_get(key_hex, namespace="dirty", identity=ident_a) == entry_a2


@pytest.mark.parametrize(
    ("key_hex", "namespace", "identity"),
    [
        ("not-hex", "clean", None),
        ("A" * 64, "clean", None),
        ("a" * 63, "clean", None),
        ("a" * 64, "clean", "deadbeef"),
        ("a" * 64, "dirty", None),
        ("a" * 64, "dirty", ""),
        ("a" * 64, "dirty", "DEADBEEF"),
        ("a" * 64, "dirty", "../escape"),
        ("a" * 64, "dirty", "a" * 129),
        ("a" * 64, "other", None),
    ],
)
def test_ac_rejects_invalid_arguments(pep, key_hex, namespace, identity):
    _, client = pep
    with pytest.raises(ValueError):
        client.ac_head(key_hex, namespace=namespace, identity=identity)
    with pytest.raises(ValueError):
        client.ac_get(key_hex, namespace=namespace, identity=identity)
    with pytest.raises(ValueError):
        client.ac_put(key_hex, {"ok": True}, namespace=namespace, identity=identity)


def test_ac_get_enforces_1mib_cap(pep):
    from dispatch_client.cas import CasError

    server, client = pep
    key_hex = "d" * 64
    oversized = b'{"pad":"' + b"x" * ((1 << 20) + 64) + b'"}'
    server.ac_clean[key_hex] = oversized
    with pytest.raises(CasError) as exc:
        client.ac_get(key_hex)
    assert exc.value.status == 413


def test_get_to_file_concurrent_unique_temp_files(pep, tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    _, client = pep
    payload = b"concurrent-fetch-payload-" * 2048
    addr = client.put(payload)
    dest = tmp_path / "shared.bin"

    def fetch(_i: int) -> int:
        return client.get_to_file(addr, dest)

    with ThreadPoolExecutor(max_workers=4) as pool:
        sizes = list(pool.map(fetch, range(4)))
    assert sizes == [len(payload)] * 4
    assert dest.read_bytes() == payload
    assert list(tmp_path.glob("shared.bin*.casfetch")) == []
