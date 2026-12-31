# Cloud Run fast paths

## Clean source overlays

Build the image from a trusted clean commit, bake its full Git ID into
`WORK_IMAGE_REVISION`, and ship the same SDK, `platform.toml` and dependency lockfiles on both sides.
Pin the image digest and revision together with `work env lock`. For pip-based
environments declare `lockfiles = ["worker/base.lock", "worker/app.lock"]`
under the environment in `platform.toml`. Otherwise the SDK uses the uv lock
slice. Rebuild when the environment or native code changes.

`--clean` admits regular Python sources under the declared code roots from a
clean descendant of the baked revision with matching ABI, dependency hash and
cache epoch. The pin itself may change after the bake. The SDK packages Git blobs
in a deterministic tar, records deletions, and verifies the bundle digest and
baked revision on replay. Older workers reject these versioned requests.
Uncommitted or ineligible changes cannot publish clean entries.

Clean overlays require repository-root imports. A nested source path such as
`<repo>/src` on the import path could select stale image code or leave absolute
imports out of the AST closure. Rebuild those images at the requested revision.

Only trusted submitters should have write access to requests and cache objects.
Python overlays execute code. Declare dynamic imports and data files on stages
so changes to those inputs participate in action keys.

## Staging large weights

Use the returned path. It can be the original mount when scratch is tight.

```python
from work.gcs_http import backing_gcs_from_env, stage_weight

backend = backing_gcs_from_env()
try:
    path = stage_weight(mounted, scratch / mounted.name, backend=backend,
                        headroom_bytes=512 * 1024**2)
    load_model(path)
finally:
    if backend is not None:
        backend.close()
```

Share a backend across concurrent loads and close it after callers finish.
Deployment supplies the bucket, `MODELS_ROOT` and `WORK_WEIGHTS_PREFIX`.
Ranges share a 16-thread pool and pin one object generation. Transport failures
can use the mounted copy. Size, integrity and cancellation errors propagate.
Pass `expected_sha256="sha256:..."` for a known file digest. For an object
without a mount use `backend.download_object(object_path, dst, size=nbytes)`.

## Planning

Use `work plan ... --target auto --policy fastest --budget 10` to inspect
placement and task caps. Unknown runtimes use the cold routing policy.
Parallel estimates use the longest branch and the serialized local GPU work.
The local busy signal tracks SDK GPU leases. Other programs may also use the GPU.
