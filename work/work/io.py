"""Deterministic archive serializers for Early Cutoff.

Standard `np.savez()` embeds wall-clock ZIP timestamps and default `tar` embeds
`mtime`/uid/inode order, breaking Early Cutoff across identical runs. These helpers
guarantee byte-for-byte reproducibility across machines and timestamps.
"""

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


def _numpy_writer() -> tuple[type[Any], Callable[[io.BytesIO, Any], None]] | None:
    """Return `(ndarray_type, write_array)` if numpy is installed, else `None`."""
    try:
        np_mod: Any = importlib.import_module("numpy")
        fmt_mod: Any = importlib.import_module("numpy.lib.format")
    except ImportError:
        return None
    ndarray_cls = cast(type[Any], np_mod.ndarray)
    raw_write = cast(Callable[..., None], fmt_mod.write_array)

    def _write(buf: io.BytesIO, arr: Any) -> None:
        raw_write(buf, arr, allow_pickle=False)

    return ndarray_cls, _write


def _numpy_reader() -> Callable[[io.BytesIO], Any] | None:
    try:
        fmt_mod: Any = importlib.import_module("numpy.lib.format")
    except ImportError:
        return None
    raw_read = cast(Callable[..., Any], fmt_mod.read_array)
    return lambda buf: raw_read(buf, allow_pickle=False)


def save_npz(path: Path, arrays: Mapping[str, Any], *, compress: bool = False) -> Path:
    """Write a deterministic `.npz` ZIP archive with sorted keys and fixed timestamp.

    Supports `numpy.ndarray` via `numpy.lib.format.write_array` when numpy is installed,
    plus deterministic raw-bytes (`.bin`) and canonical JSON (`.json`) fallback for
    minimal environments without numpy.
    """
    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}")
    np_support = _numpy_writer()
    compression = zipfile.ZIP_DEFLATED if compress else zipfile.ZIP_STORED

    try:
        with zipfile.ZipFile(tmp, mode="w", compression=compression) as zf:
            for key in sorted(arrays.keys()):
                if not key or "/" in key or "\\" in key or ".." in key:
                    raise ValueError(f"Invalid archive key: {key!r}")
                val = arrays[key]
                if np_support is not None and isinstance(val, np_support[0]):
                    buf = io.BytesIO()
                    np_support[1](buf, val)
                    arcname = f"{key}.npy"
                    payload = buf.getvalue()
                elif isinstance(val, (bytes, bytearray, memoryview)):
                    arcname = f"{key}.bin"
                    payload = bytes(val)
                else:
                    arcname = f"{key}.json"
                    payload = json.dumps(
                        val, sort_keys=True, separators=(",", ":"), allow_nan=False
                    ).encode("utf-8")

                zi = zipfile.ZipInfo(filename=arcname, date_time=FIXED_ZIP_DATE_TIME)
                zi.compress_type = compression
                zi.create_system = 3  # Unix — identical headers across Windows & Linux
                zi.external_attr = _UNIX_FILE_ATTR
                zf.writestr(zi, payload)
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dest


def load_npz(path: Path) -> dict[str, Any]:
    """Read back an archive written by `save_npz`."""
    np_read = _numpy_reader()
    result: dict[str, Any] = {}
    with zipfile.ZipFile(Path(path), mode="r") as zf:
        for name in sorted(zf.namelist()):
            raw = zf.read(name)
            if name.endswith(".npy"):
                if np_read is None:
                    raise RuntimeError("numpy is required to load .npy entries")
                result[name[:-4]] = np_read(io.BytesIO(raw))
            elif name.endswith(".bin"):
                result[name[:-4]] = raw
            elif name.endswith(".json"):
                result[name[:-5]] = json.loads(raw.decode("utf-8"))
            else:
                result[name] = raw
    return result


def _walk_regular_files(root: Path) -> list[tuple[str, Path]]:
    """Collect `(rel_posix, abs_path)` sorted by POSIX path, rejecting symlinks."""
    entries: list[tuple[str, Path]] = []

    def _visit(directory: Path, prefix: str) -> None:
        with os.scandir(directory) as listing:
            children = sorted(listing, key=lambda e: e.name)
        for item in children:
            if item.is_symlink():
                raise ValueError(f"Symlink not allowed in deterministic tar: {item.path}")
            rel = f"{prefix}{item.name}"
            if item.is_dir(follow_symlinks=False):
                _visit(Path(item.path), f"{rel}/")
            elif item.is_file(follow_symlinks=False):
                entries.append((rel, Path(item.path)))
            else:
                raise ValueError(f"Non-regular file not allowed in deterministic tar: {item.path}")

    _visit(root, "")
    entries.sort(key=lambda item: item[0])
    return entries


def save_tar(path: Path, root: Path) -> Path:
    """Write a deterministic uncompressed `.tar` from `root`.

    Sorts relative POSIX paths, zeroes `mtime`/`uid`/`gid`, clears `uname`/`gname`,
    fixes mode to `0o644`, and rejects symlinks.
    """
    src_root = Path(root)
    if not src_root.is_dir():
        raise NotADirectoryError(f"save_tar root is not a directory: {src_root}")
    files = _walk_regular_files(src_root)

    dest = Path(path)
    dest.parent.mkdir(parents=True, exist_ok=True)
    tmp = dest.with_name(f".{dest.name}.tmp.{os.getpid()}.{uuid.uuid4().hex}")

    try:
        with tarfile.open(tmp, mode="w", format=tarfile.GNU_FORMAT) as tf:
            for rel_posix, file_path in files:
                info = tarfile.TarInfo(name=rel_posix)
                info.size = file_path.stat().st_size
                info.mtime = 0
                info.uid = 0
                info.gid = 0
                info.uname = ""
                info.gname = ""
                info.mode = 0o644
                info.type = tarfile.REGTYPE
                with file_path.open("rb") as fh:
                    tf.addfile(info, fileobj=fh)
        os.replace(tmp, dest)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise
    return dest
