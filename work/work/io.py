"""Deterministic archive serializers for Early Cutoff and shared regular-file walker."""

from __future__ import annotations

import importlib
import io
import json
import os
import tarfile
import uuid
import zipfile
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any, cast

FIXED_ZIP_DATE_TIME: tuple[int, int, int, int, int, int] = (1980, 1, 1, 0, 0, 0)
_UNIX_FILE_ATTR = 0o644 << 16
_MAX_PATH_BYTES = 512


def check_manifest_relpath(rel: object) -> str:
    """Validate a manifest relative POSIX path (no leading `/`, `..`, backslash, or control)."""
    if (
        not isinstance(rel, str)
        or not rel
        or len(rel.encode("utf-8")) > _MAX_PATH_BYTES
        or rel.startswith("/")
        or "\\" in rel
        or any(ord(c) < 0x20 for c in rel)
        or ".." in rel.split("/")
    ):
        raise ValueError(f"Unsafe relative path: {rel!r}")
    return rel


def walk_regular_files(root: Path, *, prune_git: bool = False) -> list[tuple[str, Path]]:
    """Return sorted `(rel_posix, abs_path)` for all regular files under `root`, rejecting links."""
    entries: list[tuple[str, Path]] = []

    def _visit(directory: Path, prefix: str) -> None:
        with os.scandir(directory) as listing:
            children = sorted(listing, key=lambda e: e.name)
        for item in children:
            if prune_git and item.name == ".git":
                continue
            rel = check_manifest_relpath(f"{prefix}{item.name}")
            if item.is_symlink():
                raise ValueError(f"Symlink not allowed: {item.path}")
            if item.is_dir(follow_symlinks=False):
                _visit(Path(item.path), f"{rel}/")
            elif item.is_file(follow_symlinks=False):
                entries.append((rel, Path(item.path)))
            else:
                raise ValueError(f"Non-regular file not allowed: {item.path}")

    _visit(Path(root), "")
    entries.sort(key=lambda item: item[0])
    return entries


_NpWriter = Callable[[io.BytesIO, Any], None]
_NpReader = Callable[[io.BytesIO], Any]


def _numpy_io() -> tuple[type[Any], _NpWriter, _NpReader] | None:
    try:
        np_mod: Any = importlib.import_module("numpy")
        fmt_mod: Any = importlib.import_module("numpy.lib.format")
    except ImportError:
        return None
    w = cast(Callable[..., None], fmt_mod.write_array)
    r = cast(Callable[..., Any], fmt_mod.read_array)
    return (
        cast(type[Any], np_mod.ndarray),
        lambda b, a: w(b, a, allow_pickle=False),
        lambda b: r(b, allow_pickle=False),
    )


def save_npz(path: Path, arrays: Mapping[str, Any], *, compress: bool = False) -> Path:
    """Write a deterministic `.npz` ZIP archive with sorted keys and fixed timestamp."""
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}")
    np_io, comp = _numpy_io(), (zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED)
    try:
        with zipfile.ZipFile(tmp, mode="w", compression=comp) as zf:
            for key in sorted(arrays):
                if not key or "/" in key or "\\" in key or ".." in key:
                    raise ValueError(f"Invalid archive key: {key!r}")
                val = arrays[key]
                if np_io is not None and isinstance(val, np_io[0]):
                    buf = io.BytesIO()
                    np_io[1](buf, val)
                    arcname, payload = f"{key}.npy", buf.getvalue()
                elif isinstance(val, (bytes, bytearray, memoryview)):
                    arcname, payload = f"{key}.bin", bytes(val)
                else:
                    arcname = f"{key}.json"
                    payload = json.dumps(
                        val, sort_keys=True, separators=(",", ":"), allow_nan=False
                    ).encode("utf-8")
                zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE_TIME)
                zi.compress_type, zi.create_system, zi.external_attr = comp, 3, _UNIX_FILE_ATTR
                zf.writestr(zi, payload)
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dest


def load_npz(path: Path) -> dict[str, Any]:
    """Read back an archive written by `save_npz`."""
    np_io, result = _numpy_io(), dict[str, Any]()
    with zipfile.ZipFile(Path(path), mode="r") as zf:
        for name in sorted(zf.namelist()):
            raw = zf.read(name)
            if name.endswith(".npy"):
                if np_io is None:
                    raise RuntimeError("numpy is required to load .npy entries")
                result[name[:-4]] = np_io[2](io.BytesIO(raw))
            elif name.endswith(".bin"):
                result[name[:-4]] = raw
            elif name.endswith(".json"):
                result[name[:-5]] = json.loads(raw.decode("utf-8"))
            else:
                result[name] = raw
    return result


def save_tar(path: Path, root: Path) -> Path:
    """Write a deterministic uncompressed `.tar` (sorted POSIX paths, mtime=0, uid/gid=0)."""
    if not (src_root := Path(root)).is_dir():
        raise NotADirectoryError(f"save_tar root is not a directory: {src_root}")
    files, dest = walk_regular_files(src_root), Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}")
    try:
        with tarfile.open(tmp, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for rel_posix, fp in files:
                info = tarfile.TarInfo(name=rel_posix)
                info.size, info.mtime, info.uid, info.gid = fp.stat().st_size, 0, 0, 0
                info.uname, info.gname, info.mode, info.type = "", "", 0o644, tarfile.REGTYPE
                with fp.open("rb") as fh:
                    tf.addfile(info, fileobj=fh)
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dest
