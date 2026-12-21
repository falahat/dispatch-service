# dispatch-compute-py

Zero-dependency Python 3.11+ compute container runtime for the dispatch-service
[invoke contract](../contracts/INVOKE.md).

## Entry point

```sh
INVOKE_ADDR=127.0.0.1:8080 python -I -m dispatch_compute_py --module my_app.compute --op my_op
```

Enable opt-in per-op warm workers (for model-heavy services such as `easy-podcast`):

```sh
INVOKE_ADDR=127.0.0.1:8080 python -I -m dispatch_compute_py \
    --module my_app.compute --op transcribe,embed --warm --idle-evict-s 120
```

## Execution modes

- **Default (`SubprocessRunner`)**: spawns a fresh isolated `python -I -m dispatch_compute_py._worker`
  subprocess per job, enforcing `deadline_ts` and returning `500 {"error_class": "timeout", ...}` on
  expiry.
- **Dirty overlays (`dirty=true`)**: strictly resolves `inputs["work_code"]` inside `workdir` (never
  falling back to `/app/src`), sets `PYTHONPATH=<code_dir>` and `PYTHONNOUSERSITE=1`, and always
  runs in a fresh isolated subprocess — bypassing `ModelHost` warm pools completely.
- **Opt-in warm pool (`ModelHost`)**: keeps one warm worker subprocess per op (capped at
  `max_warm_ops=1` by default; evicting old ops before spawning new ones), reaps idle workers after
  `idle_evict_s` so GPU VRAM returns to `0`, and reports `vram_reclaimable_mb` in `GET /healthz`.
