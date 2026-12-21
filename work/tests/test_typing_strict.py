"""Static `mypy --strict` + runtime tests for Flyte-style handles and multi-output stages."""

from __future__ import annotations

from collections.abc import Sequence
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Annotated

import pytest

import work
from work import (
    AckDisposition,
    ArtifactRef,
    BatchSize,
    CacheHit,
    Dir,
    File,
    LocalInProcExecutor,
    LocalStore,
    Model,
    ModelRef,
    NotMaterializedError,
    Provenance,
    Resources,
    SubmittedJob,
    parse_gpu_spec,
    stage,
    use_executor,
    workflow,
)


@dataclass(frozen=True)
class ViewsMeta:
    num_views: int
    width: int


@dataclass(frozen=True)
class DepthMeta:
    num_maps: int


@dataclass(frozen=True)
class BakeOutputs:
    glb: File[None]
    blueprint_svg: File[None]
    hdr_exposure: float
    tile_count: int


def size_depth(views: Dir[ViewsMeta], *, scale: float = 1.0) -> Resources:
    n = views.meta.num_views if views.meta is not None else 100
    return Resources(
        min_ram_mb=4096 + 10 * n, gpu="required", min_vram_mb=2048 + int(20 * n * scale)
    )


@stage(gpu="6g")
def ingest_frames(video: File[None], *, max_frames: int = 8) -> Dir[ViewsMeta]:
    out = work.output_dir()
    data = video.path.read_bytes()
    for i in range(max_frames):
        (out / f"frame_{i:02d}.bin").write_bytes(data + bytes([i]))
    return Dir.from_path(out, meta=ViewsMeta(num_views=max_frames, width=1920), filename="views")


@stage(resources=size_depth)
def estimate_depth(
    views: Dir[ViewsMeta],
    *,
    model: ModelRef = Model("moge2-vitl-normal"),
    batch_size: Annotated[int, BatchSize(min=1)] = 8,
    scale: float = 1.0,
) -> Dir[DepthMeta]:
    out = work.output_dir()
    count = len(list(views.path.glob("frame_*.bin")))
    marker = model.name if model._local_path is None else model.path.read_text(encoding="utf-8")
    (out / "summary.txt").write_text(f"{count}:{batch_size}:{scale}:{marker}", encoding="utf-8")
    return Dir.from_path(out, meta=DepthMeta(num_maps=count), filename="depth")


@stage(gpu="6g")
def bake_room(
    views: Dir[ViewsMeta],
    depth: Dir[DepthMeta],
    *,
    optional_mask: File[None] | None = None,
) -> BakeOutputs:
    out = work.output_dir()
    glb_path = out / "world_raw.glb"
    svg_path = out / "blueprint.svg"
    extra = optional_mask.path.read_text(encoding="utf-8") if optional_mask is not None else "none"
    v_count = views.meta.num_views if views.meta is not None else 0
    d_count = depth.meta.num_maps if depth.meta is not None else 0
    glb_path.write_bytes(f"GLB:{v_count}:{d_count}:{extra}".encode())
    svg_path.write_text(f"<svg>{v_count}</svg>", encoding="utf-8")
    return BakeOutputs(
        glb=File.from_path(glb_path),
        blueprint_svg=File.from_path(svg_path),
        hdr_exposure=1.25,
        tile_count=4,
    )


@stage
def split_chunks(src: File[None], *, count: int = 2) -> list[File[ViewsMeta]]:
    out = work.output_dir()
    raw = src.path.read_bytes()
    results: list[File[ViewsMeta]] = []
    for i in range(count):
        p = out / f"chunk_{i}.dat"
        p.write_bytes(raw + f":{i}".encode())
        results.append(File.from_path(p, meta=ViewsMeta(num_views=i + 1, width=640)))
    return results


@stage
def concat_chunks(chunks: Sequence[File[ViewsMeta]]) -> File[None]:
    out = work.output_dir()
    p = out / "merged.dat"
    p.write_bytes(b"|".join(c.path.read_bytes() for c in chunks))
    return File.from_path(p)


@stage
def maybe_emit(flag: bool) -> File[ViewsMeta] | None:
    if not flag:
        return None
    out = work.output_dir()
    p = out / "opt.txt"
    p.write_text("present", encoding="utf-8")
    return File.from_path(p, meta=ViewsMeta(num_views=3, width=320))


@workflow
def sample_pipeline(video: File[None], *, max_frames: int = 3) -> BakeOutputs:
    views: Dir[ViewsMeta] = ingest_frames.run(video, max_frames=max_frames)
    depth: Dir[DepthMeta] = estimate_depth.run(views, batch_size=8)
    return bake_room.run(views, depth)


def test_parse_gpu_spec_and_handles(tmp_path: Path) -> None:
    res = parse_gpu_spec("6g")
    assert res == Resources(gpu="required", min_vram_mb=6144, mode="shared")
    assert parse_gpu_spec("8g:exclusive") == Resources(
        gpu="required", min_vram_mb=8192, mode="exclusive"
    )
    assert parse_gpu_spec(None) == Resources(gpu="none", min_vram_mb=0)

    lazy_file: File[ViewsMeta] = File(
        ref=ArtifactRef(digest="sha256:" + "a" * 64, size_bytes=12, kind="blob"),
        filename="sample.pdb",
        meta=ViewsMeta(num_views=5, width=1024),
    )
    with pytest.raises(NotMaterializedError):
        _ = lazy_file.path

    folder = tmp_path / "frames"
    folder.mkdir()
    (folder / "f0.bin").write_bytes(b"ok")
    d: Dir[ViewsMeta] = Dir.from_path(folder, meta=ViewsMeta(num_views=1, width=128))
    assert (d / "f0.bin").read_bytes() == b"ok"


def test_direct_pytest_call_and_cached_pipeline(tmp_path: Path) -> None:
    vid = tmp_path / "apt_walk.mov"
    vid.write_bytes(b"fake-video-bytes")
    video_handle: File[None] = File.from_path(vid)

    # 1. Direct in-process call (zero CAS / zero executor).
    direct_views: Dir[ViewsMeta] = ingest_frames(video_handle, max_frames=2)
    assert direct_views.meta == ViewsMeta(num_views=2, width=1920)
    assert (direct_views / "frame_00.bin").is_file()

    # 2. Cached execution via LocalInProcExecutor + multi-output BakeOutputs + .lookup()/.submit().
    store = LocalStore(tmp_path / "cas")
    executor = LocalInProcExecutor(store, dirty=True)
    with use_executor(executor):
        assert ingest_frames.lookup(video_handle, max_frames=3) is None
        out1: BakeOutputs = sample_pipeline(video_handle, max_frames=3)
        assert out1.glb.filename == "world_raw.glb"
        assert out1.blueprint_svg.filename == "blueprint.svg"
        assert out1.hdr_exposure == 1.25
        assert out1.tile_count == 4
        assert executor.run_count_by_op[ingest_frames.op] == 1
        assert executor.run_count_by_op[estimate_depth.op] == 1
        assert executor.run_count_by_op[bake_room.op] == 1

        # Second run hits /ac/ across all 3 stages!
        out2: BakeOutputs = sample_pipeline(video_handle, max_frames=3)
        assert out2 == out1
        assert executor.run_count_by_op[ingest_frames.op] == 1
        assert executor.run_count_by_op[estimate_depth.op] == 1
        assert executor.run_count_by_op[bake_room.op] == 1

        # Lookup returns unmaterialized handle with preserved typed meta!
        looked_up: Dir[ViewsMeta] | None = ingest_frames.lookup(video_handle, max_frames=3)
        assert looked_up is not None
        assert looked_up.meta == ViewsMeta(num_views=3, width=1920)
        with pytest.raises(NotMaterializedError):
            _ = looked_up.path

        # BatchSize is exempted from ActionKey: changing batch_size=2 still hits cache!
        d_hit: Dir[DepthMeta] | None = estimate_depth.lookup(looked_up, batch_size=2)
        assert d_hit is not None
        assert d_hit.meta == DepthMeta(num_maps=3)

        # Dynamic resource estimator inspects ViewsMeta!
        bound = estimate_depth.bind_arguments(looked_up, batch_size=8, scale=1.0)
        res = estimate_depth.resolve_resources(bound)
        assert res.min_vram_mb == 2048 + 20 * 3

        # BatchSize scaling clamps to min=1!
        scaled = estimate_depth.apply_batch_scale(bound, "0.5")
        assert scaled["batch_size"] == 4
        scaled_min = estimate_depth.apply_batch_scale(bound, "0.01")
        assert scaled_min["batch_size"] == 1

        # .submit() returns typed CacheHit[BakeOutputs] | SubmittedJob[BakeOutputs]
        outcome: CacheHit[BakeOutputs] | SubmittedJob[BakeOutputs] = bake_room.submit(
            looked_up, d_hit, job_key="job-1", budget_usd=Decimal("0.00")
        )
        assert isinstance(outcome, CacheHit)
        prov: Provenance = outcome.provenance
        assert prov.cached is True
        assert outcome.value.glb.filename == "world_raw.glb"


def test_sequence_and_optional_roundtrip(tmp_path: Path) -> None:
    src = tmp_path / "input.bin"
    src.write_bytes(b"hello")
    store = LocalStore(tmp_path / "cas")
    executor = LocalInProcExecutor(store, dirty=True)

    with use_executor(executor):
        chunks: list[File[ViewsMeta]] = split_chunks.run(File.from_path(src), count=3)
        assert len(chunks) == 3
        assert [c.filename for c in chunks] == ["chunk_0.dat", "chunk_1.dat", "chunk_2.dat"]
        assert [c.meta for c in chunks] == [
            ViewsMeta(num_views=1, width=640),
            ViewsMeta(num_views=2, width=640),
            ViewsMeta(num_views=3, width=640),
        ]
        merged: File[None] = concat_chunks.run(chunks)
        mat = merged.materialize(store, tmp_path / "mat")
        assert mat.path.read_bytes() == b"hello:0|hello:1|hello:2"

        none_res: File[ViewsMeta] | None = maybe_emit.run(False)
        assert none_res is None
        some_res: File[ViewsMeta] | None = maybe_emit.run(True)
        assert some_res is not None
        assert some_res.meta == ViewsMeta(num_views=3, width=320)
        assert AckDisposition.PERSISTED.value == "persisted"


def test_nested_models_mixed_seq_slot_collision_and_raw_wire_file_none(tmp_path: Path) -> None:
    from work.hashing import sha256_bytes
    from work.stage import _slot_key, extract_stage_inputs, reconstruct_stage_output

    @dataclass(frozen=True)
    class NestedSpec:
        img: File[None]
        model: ModelRef
        tag: str

    @stage
    def process_items(items: list[NestedSpec], mixed: list[object]) -> File[None]:
        out = work.output_dir() / "res.txt"
        out.write_text(
            f"{len(items)}:{items[0].model.name}:{items[0].tag}:{mixed[1]}", encoding="utf-8"
        )
        return File.from_path(out)

    # 1. Long / non-ASCII slot keys get collision-free hash suffix <= 64 chars.
    k1 = _slot_key("very_long_nested_prefix_" + "a" * 50 + "_one")
    k2 = _slot_key("very_long_nested_prefix_" + "a" * 50 + "_two")
    assert len(k1) <= 64 and len(k2) <= 64 and k1 != k2
    assert k1.isascii() and k2.isascii()

    # 2. list[DataclassWithFile], nested ModelRef, and mixed-sequence scalars all stay distinct!
    f = tmp_path / "img.bin"
    f.write_bytes(b"img-bytes")
    store = LocalStore(tmp_path / "cas")
    h = File.from_path(f)

    spec_a = NestedSpec(img=h, model=Model("moge2"), tag="alpha")
    spec_b = NestedSpec(img=h, model=Model("moge2"), tag="alpha")
    inputs1, params1, models1 = extract_stage_inputs(
        {"items": [spec_a], "mixed": [h, "scalar-1", 42]}, {}, store
    )
    _, params2, _ = extract_stage_inputs(
        {"items": [spec_b], "mixed": [h, "scalar-2", 42]}, {}, store
    )
    assert len(inputs1) == 2
    assert any(m.name == "moge2" for m in models1.values())
    assert params1 != params2  # Mixed-sequence scalar difference MUST affect semantic_params!

    # 3. Raw-wire File[None] MUST coerce non-empty ActionResult.Meta to None (never leak a dict)!
    digest = sha256_bytes(b"wire-bytes")
    raw_handle = reconstruct_stage_output(
        File[None],
        {"out": {"address": digest, "size": 10, "kind": "blob"}},
        {"extra_estimator_hint": 999},
    )
    assert isinstance(raw_handle, File)
    assert raw_handle.meta is None
