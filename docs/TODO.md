# TODO

> Role: backlog (requests from consuming applications that the plane does not serve yet)
> Status: open
> Updated when: a request is built, dropped or added

## Long multi-step GPU pipelines (pose-estimation)

pose-estimation turns phone videos into a textured body mesh through a chain of GPU
steps: surface prep, body fit, head fit, texture bake. It runs on three GPU machines (an
L4 cloud VM, bigboi, a laptop) with a shell scheduler per machine and no queue.

The plane already covers these parts:
- script steps as installed commands with `--no-deadline`, logs and progress
  (`contracts/COMMAND.md`);
- folder inputs and outputs as `manifest/v0`;
- one command that uploads inputs, runs a step, streams its log and fetches its outputs
  (`dispatchctl run`, `client/README.md`);
- placement by declared GPU memory, exclusive and MPS modes, and a starvation guard
  (`contracts/WIRE.md`, GPU placement; `contracts/COMMAND.md`, GPUs);
- the CAS rate of 64 GiB/min per identity (`PEP_MAX_BYTES_PER_MIN`) and blobs up to
  8 GiB (`PEP_MAX_BLOB_BYTES`);
- worker setup through `deploy/remote-runner/`.

Each contract change below bumps the contract version and cites its rows in
[DISPATCH_PLANE.md](DISPATCH_PLANE.md).

### Resume from a checkpoint (tracked for later)
- Now: a failed or expired lease requeues the job as `attempt+1`, which starts again
  from its inputs (`contracts/states.json`). Progress belongs to the current attempt
  (`contracts/COMMAND.md`).
- Need: a fit runs about an hour. Google advises Cloud Run GPU tasks of an hour or less
  (the limit is 12 h), and a spot VM can stop at any time. A command can already `runner cas put` a checkpoint and name it
  in `invoke-progress.json`. Give the next attempt the previous attempt's last progress
  object, so it fetches that checkpoint and continues.

### Spot VM / pull-plane cloud GPU workers on demand (tracked for later)
- Now: direct push-only Cloud Run Jobs (outbound-only via `work/`, with no plane
  credentials and `$0.00` default budget cap) cover on-demand Cloud Run GPU tasks
  without exposing home machines to the internet. Pull-plane workers remain installed
  ahead of time (`deploy/README.md`).
- Need (only if spot VMs or pull-plane cloud workers are later required):
  - The owner, 2026-11-19: "Under no cicrcumstance can bigboi be open to the internet.
    Why would your design need bigboi to be addressible/accessible FROM the worker
    jobs?" So a cloud task never connects to the plane or the tailnet. A runner at home
    drives it outbound: it uploads the job's inputs to a private bucket, starts the task
    through Google's API, downloads the outputs and deletes the bucket copy. The task
    holds no plane credential and touches only its bucket.
  - Cloud stays off without explicit per-task permission.

## Work SDK & Cloud Run backlog (tracked for later)

### Optional `[targets.cloudrun-cpu]` target in `us-central1` (tracked for later)
- Declare a CPU-only Cloud Run target (`vram_mb = 0`) sharing the same regional bucket
  (e.g. `pose-bw-c1`) with `cloudrun-blackwell` so `gpu="none"` stages (such as
  `room_sfm_ba` CPU `pycolmap`) run off-GPU with free same-region GCS handoff once
  split out of GPU stages. The unified workflow DAG optimizer (`work.graph_plan`) now
  automatically coalesces contiguous same-target Cloud Run stages into one container
  (`RunSpec.steps`) when hydration/cold-start overhead outweighs splitting, and splits
  long CPU stages onto `cloudrun-cpu` when compute savings exceed container overhead.

### Empirical peak-VRAM, duration & container I/O calibration on production workloads (tracked for later)
- Validate and calibrate empirical peak-VRAM / duration predictions (`stage_runs`),
  per-target GCS NIC throughput / cold-start latency (`container_io`), and static stage
  `min_vram_mb` floors against real production telemetry in `telemetry/runs/` (e.g.
  high-view-count inputs such as 642-view `da3_window=64` peaking at `23.68 GiB`) as
  cold-run history accumulates.
