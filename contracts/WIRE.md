# Wire contract v0 — dispatcher ⇄ runner ⇄ app

Normative. Schemas: [`schemas/wire.schema.json`](schemas/wire.schema.json) bind; this prose
explains. States: [`states.json`](states.json). Artifacts (invocation, manifest, action
result): [`ARTIFACTS.md`](ARTIFACTS.md). MUST/SHOULD per RFC 2119.

## Framing, versioning, strictness

- Transport: length-prefixed JSON frames (`trust_core.wire`), UTF-8, one JSON object per
  frame: `{"v": "0.11", "type": "<message>", "id": "<request-id>", "body": {...}}`.
  Responses echo `id`. `id` is a client-chosen unique string per in-flight request.
- **Connection preamble:** first frame MUST be `hello`; the server replies `hello_ok`, or
  `error{version_mismatch}` and closes. All components are co-deployed, so a version
  mismatch is a **hard error** (a misconfiguration), not a negotiated mixed-version state.
  After `hello`, frames with an unknown `type` or schema-invalid `body` → `error{invalid}`
  (fail-closed; unknown fields are rejected).
- **Surfaces.** *Runner surface*: tailnet TCP, **terminated by the in-path Rust PEP/PDP**
  (the single verify engine — it also fronts the CAS); the PEP forwards pre-authenticated
  frames to the dispatcher over loopback. The dispatcher parses **no credential** and holds
  no auth crypto — it trusts the PEP-attached verified identity and applies only live-state
  authz (lease fencing). *App/admin surface*: Unix domain socket (filesystem permissions are
  the access control; loopback TCP fallback where AF_UNIX is absent); no PoP, no PEP.
- **Auth binding (PEP, runner + CAS surfaces).** Each request rides Biscuit + PoP: the
  canonical request string is `dispatch/v0 <type> <sha256(body-bytes)> <nonce> <ts>`, signed
  by the runner keypair; the Biscuit MUST carry `right("<type>")` and, where the verb names
  a lane, `lane("<lane>")`. The PEP verifies signature + PoP + freshness + revocation +
  static right/lane policy, and owns the **durable** single-use nonce store. Denials are
  logged as first-class outcomes. There is exactly one verify implementation (Rust), in one
  place; the dispatcher never re-verifies.

## Identifiers and scalars

| Name | Form | Notes |
|---|---|---|
| `job_id` | `j_` + ULID (26 Crockford-base32 chars) | server-assigned, time-sortable |
| `lease_id` | `l_` + ULID | **fencing token** — see Leases |
| `job_key` | app string ≤ 256 bytes | idempotency key; unique among **live** jobs |
| `address` | `sha256:` + 64 lowercase hex | see ARTIFACTS.md |
| `lane` | `[a-z0-9-]{1,32}` | routing key |
| `attempt` | int ≥ 1 | server-truth |
| timestamps | int, ms since epoch, **server clock only** | field suffix `_ts` |
| `error_class` | `oom · timeout · rate_limit · network · bad_input · integrity · fatal · unknown` | closed enum |

## Job states

`AWAITING_APPROVAL · REJECTED · QUEUED · RUNNING · PERSISTING · SUCCEEDED · FAILED ·
CANCELLED`. The transition table in [`states.json`](states.json) is exhaustive: **any
transition not listed is illegal, and the dispatcher's tests assert it cannot occur.**
Terminal: `SUCCEEDED, FAILED, REJECTED, CANCELLED`. (No DAG states — `depends_on` is a
non-goal; the app's reconciler decides what jobs exist.)

## Leases (fencing)

A grant creates a lease: `{lease_id, ttl_s, deadline_ts}`. `complete`/`fail`/`release` MUST
present the `lease_id`; a mismatch (superseded, expired, or foreign) → `error{not_leaseholder}`
and **no state change** — stale leaseholders are fenced by token, not by identity guesswork.
`heartbeat` carrying the `lease_id` renews it. Sweep: an expired lease re-queues the job with
`attempt+1` (a silent death is presumed a crash — this is what catches crash-loops via the
poison cap) unless `attempt ≥ policy.max_attempts` → `FAILED(fatal)`.

A lease outlives the connection it was granted on. A runner whose connection dropped (a PEP
or dispatcher restart) sends its `complete`, `fail` or `release` again over a new one; a
repeat of one that already landed changes nothing.

A grant that never left the dispatcher is undone (`undelivered`, D19): when the runner's
connection closed, or the reply could not be written, before the grant was sent, the job is
`QUEUED` again on the same attempt and release count, and its timeline keeps no row for the
claim. A job whose cancellation was requested meanwhile keeps its lease, whose expiry ends
it (D15). A long-poll whose connection has closed claims nothing more. A grant the
dispatcher did send belongs to its runner, read or not: its lease runs out as usual.

## Runner surface

| Verb | Body → Reply | Semantics |
|---|---|---|
| `hello` | `{contract:"0.11", runner:{id, version, node, lanes[], capacity}}` → `hello_ok {server_ts, heartbeat_interval_s, min_wait_s, max_wait_s}` | introduces the runner (fleet row upsert); `runner.id` = its public-key fingerprint. |
| `lease` | `{lanes[], wait_s, gpus[]?, ram_free_mb?}` → `grant {job, lease}` \| `empty {reason?: backpressure\|drained, retry_after_s?}` | **long-poll**: blocks up to `wait_s` (clamped to server bounds; at most 5 s when `gpus` is present) until a job is runnable. An `empty` that names `retry_after_s` (backpressure, the rate cap) comes at once, and the runner waits that long before its next `lease`. A `lease` that fails, its reply an `error` or its connection lost, waits before the runner reconnects to ask again, as does a reconnect that fails: 1 s, doubled after each failure in a row, up to 30 s. Atomic claim: oldest runnable job in a requested lane (`next_attempt_at ≤ now`) that the offered GPUs and `ram_free_mb` admit (see GPU placement) and that is pinned to no other node than this runner's (`policy.node`), honoring `policy.prefer_nodes` when a preferred node is online, selecting the lane by round-robin over the runner's open lanes so one lane's backlog can't starve another, lane concurrency cap ok, runner not quarantined and heard from within two `heartbeat_interval_s` (see Silence), per-runner rate cap ok, lane not in inbox backpressure. `gpus[] = {index, uuid, total_mb, free_mb, processes}`. `job = {job_id, job_key, lane, invocation_address, attempt, expected_wall_s?, log_offset?, hints{batch_scale?, ...}, gpu?{index, uuid, memory_mb, mode}}`; `log_offset` is where this attempt's command log continues (see below). |
| `heartbeat` | `{status:{node, lanes[], capacity, gpu?, vram_free_mb?, current_job_id?}, lease_id?}` → `beat_ok {directives[]}` | sent on its own connection, working or idle, every `heartbeat_interval_s` as that connection's `hello_ok` gave it; renews the named lease; the reply is the **only steering channel**: directives are `abandon {job_id}` (stop work now; job was cancelled or you are quarantined), `drain` (finish, take no more leases, exit), `throttle {lease_after_ts}`. |
| `complete` | `{lease_id, job_id, attempt, action_result}` → `ok` | compute + `cas.put` done → `PERSISTING`; pushes to the app subscription. Idempotent per `(job_id, attempt)`: exact replay → `ok`; divergent replay → `error{conflict}`. |
| `fail` | `{lease_id, job_id, attempt, error_class, message ≤ 4 KiB}` → `ok` | compute failed. Attempt burned; the job's declared policy maps `error_class` → retriable (backoff) or terminal. A job whose cancellation was requested is terminal whatever the class (D15). Idempotent per `(job_id, attempt)`. |
| `release` | `{lease_id, job_id, reason: cas_unreachable \| cas_miss \| integrity \| wrong_hardware \| shipping \| interrupted}` → `ok` | "could not start / could not ship" — back to `QUEUED`, **attempt unchanged**, `release_count+1`; the cap depends on the reason's class: `cas_unreachable`/`shipping`/`interrupted` are INFRASTRUCTURE (bounded generously, so a self-clearing outage cannot dead-letter healthy work), while `integrity`/`wrong_hardware`/`cas_miss` use `policy.release_cap`. At the cap → `FAILED`, carrying the reason: `input_evicted` for `cas_miss` (the app re-stages the blob and re-enqueues), else `unstartable:<reason>`. `integrity` additionally raises a loud telemetry event. Rate-limited and quarantine-scored. |

## App surface (UDS)

| Verb | Body → Reply | Semantics |
|---|---|---|
| `enqueue` | `{jobs[1..256]: {job_key, lane, invocation_address, policy?, cost_estimate_usd?}}` → `{results[]: {job_key, job_id, created}}` | **Idempotent on live `job_key`**: an existing live job → its `job_id`, `created=false`, all other fields ignored. Priced jobs (`cost_estimate_usd > 0`) reserve against the budget and park in `AWAITING_APPROVAL`; reserve failure → per-job `error{budget}`. Terminal jobs do not block re-use of their `job_key`. A lane with `cost_usd_per_hour` in plane.toml is metered: each attempt's server wall time (claim to complete/fail) times the rate is added to the job's ledger cost and to spend; on contract 0.11, `cost_estimate_usd > 0` is ALSO allowed on a metered lane as an upfront cap reservation + `AWAITING_APPROVAL` gate (the reservation is released on settlement while actual `metered_cents` stays booked as `spent`). |
| `subscribe` | `{}` → stream of `completion {job_id, job_key, lane, attempt, action_result, completed_ts}` | the push subscription. On connect: every `PERSISTING` job is delivered oldest-first, then live events. **One active subscription**: a new `subscribe` wins; the old connection receives `takeover {}` and is closed. No cursor exists — `PERSISTING` is the inbox, `ack` empties it. |
| `job` / `wait` | `{job_id}` → `job_result` | app-only direct lookup / independent blocking wait, using the same `job_view` schema as `jobs`. With `wait_for_executor=true`, waits include persistence acknowledgement and confirmed cancellation cleanup; otherwise they return at PERSISTING or a terminal state. No completion-subscription takeover. |
| `lookup` | `{submission_key}` → `job_result` | exact lookup of an accepted submission, including live-key deduplication onto another job. Unknown submissions return `gone`; this never submits work. |
| `logs` | `{job_id, after, wait}` → `log_result {entries:[{offset,address,size}], next_offset, done}` | app-only ordered CAS log chunks, at most 32 per reply. Cursor is zero or an acknowledged chunk end. Wait blocks for bytes or execution settlement on its own connection. |
| `ack` | `{job_id, disposition: persisted \| rejected, reason?}` → `ok` | `persisted` → `SUCCEEDED` (unpins the job's CAS blobs for GC); `rejected` (parse says the output is garbage) → `FAILED(bad_output)`, dead-lettered. Idempotent; only valid from `PERSISTING`. |
| `approve` / `reject` | `{job_id, author, reason}` → `ok` | the priced-job gate; append-only approval facts; `reject` → `REJECTED` and releases the reservation. |
| `cancel` | `{job_id, reason}` → `ok` | any non-terminal → `CANCELLED`. `RUNNING` → the runner learns via an `abandon` directive; `PERSISTING` → removed from the inbox; CAS pins released. |
| `jobs` | `{filter?: {state?, lane?, job_key_prefix?}, page?}` → `{jobs[], next_page?}` | read view. `job` rows include the full attempt/release timeline (the dead-letter view is `jobs{state: FAILED}`). |
| `fleet` / `budget` | `{}` → snapshots | fleet: `runners[]`, per-runner health, lanes, quarantine state, `held` (its node is held), recent RTF, and `gpus`, the GPU reading from the runner's latest `lease` since the dispatcher started; `online` is true while the runner was heard, by its `hello` or a heartbeat, within two `heartbeat_interval_s`: a runner not online is granted nothing (D20). `holds[]` lists each held machine, `{node, reason?, since_ts}`, oldest first. budget: cap, reserved, spent, per-job ledger. |
| `drain` / `resume` | `{runner_id}` → `ok` | app-only worker lifecycle. Drain atomically refuses new leases, signals clean runner exit and waits for existing RUNNING work to settle without cancellation or a deadline. Resume opens admission. Unknown runners return `gone`. A disconnected caller leaves the drain in place. |
| `hold` / `unhold` | `{node, reason?}` / `{node}` → `ok` | app-only machine hold, by the `node` runners give at `hello`. Hold refuses new leases to every runner of that node, connected now or later; they stay connected, heartbeat and wait in the long-poll as if no work were queued. It then waits for the node's RUNNING work to settle, without cancellation or a deadline. Unhold opens admission at once. Holding a node no runner has named is allowed. A disconnected caller leaves the hold in place. |
| `stats` | `{window_s?}` → `{server_ts, window_s, jobs[]: {lane, state, count}, attempts[]: {lane, outcome, count}, recent_failures[]: {lane, error_class?, reason?, count}, oldest_queued_age_s}` | the drain-health snapshot (read-only). `attempts` counts settled events (`ended_ts` set) within the trailing window (default 900s, capped 7d) — in-flight `claimed` rows are excluded; `recent_failures` groups `fail` rows by (lane, class, reason), worst first, top 10. Activity ≠ progress: these counts are what the 2026-07 drain-collapse hid. |
| `sweep` | `{}` → `{recovered, expired, gc_candidates, pruned}` | runs the timer pass on demand (tests / `dispatchctl`); `pruned` counts terminal jobs deleted by the retention window (0 when no TTL is set). |
| `ref_put` / `ref_get` / `ref_ls` / `ref_rm` | `{uri, digest, media_type?}` / `{uri}` / `{prefix?}` / `{uri}` → `ok` / `ref_result` / `refs_result` / `ok` | app-only mutable human-friendly asset pointers (`uri -> sha256`), stored inside `dispatcherd`'s own SQLite WAL DB (zero split-brain with job state). |

## Server rules (cross-cutting)

- **Time**: all `*_ts` values are stamped by the dispatcher's clock. Client-supplied times
  are never stored as truth.
- **Backpressure**: per lane, `count(PERSISTING) > watermark` → `lease` returns
  `empty{backpressure}` for that lane until drained.
- **Quarantine**: `should_quarantine` (dispatch-kit rule) requires failing evidence from the
  runner **plus** ≥ 1 of those jobs succeeding on a *different* runner (≥ 2 witnesses — a
  single-runner lane can never starve itself). Quarantined runners still heartbeat; their
  `lease` gets `empty`.
- **Silence**: a runner the dispatcher has not heard from, by its `hello` or a `heartbeat`,
  for two `heartbeat_interval_s` is granted nothing. Its `lease` waits like an idle
  runner's, granting nothing until the runner is heard again, and ends `empty` at its
  deadline (D20). A runner can vanish without its connections closing, since a relay in
  front of the PEP (Tailscale Serve) holds them open, so its heartbeat is the sign it is
  still there.
- **Hints**: on retry after `fail{oom}`, the grant SHOULD carry `hints.batch_scale` halved
  from the failed attempt (floor per lane policy) — the error-class → sizing feedback loop.
- **Errors**: `error {code, message, retryable}` with closed codes: `unauthenticated ·
  forbidden · version_mismatch · invalid · not_leaseholder · gone · conflict · budget ·
  backpressure · rate_limited · internal`.

## Policy block (dispatcher-enforced only)

```
policy: {
  max_attempts:  1..20   (default 3),
  backoff_class: quick | standard | long   (default standard),
  error_class_overrides?: { <error_class>: terminal | retriable },
  expected_wall_s?: int,        # per-job wall budget: the runner bounds a job's runtime at a
                                # generous multiple of this (a tighter backstop than the flat
                                # MaxJobDuration); rides the grant to the runner
  priority?: 0..9 (default 5),  # lower first within a lane
  release_cap?: 1..20 (default 5),
  gpu?: {                       # absent: the job never receives a GPU
    memory_mb: int ≥ 1,         # the most GPU memory (MiB) the job will use
    mode?: shared | mps | exclusive   (default shared)
  },
  node?: string,                # run only on the runners whose hello names this node; the
                                # app sets it from the job's local artifacts (D11)
  prefer_nodes?: string[],      # ordered preferred nodes (e.g. free local/LAN)
  min_ram_mb?: int              # minimum free host RAM (MiB) required
}
```
Staleness (`on_drift`) is **deliberately absent** — it is reconciler (app) policy, enforced
app-side by digest comparison + `cancel`; the dispatcher never evaluates domain freshness.

## GPU placement

A runner offers its GPUs with each `lease`, read on its machine at that moment: device
index, UUID, total and free memory, and the number of compute processes (the MPS server not
counted). A runner that offers none, or whose GPUs are all taken, is granted only jobs
without `policy.gpu`. For each offered GPU the dispatcher adds up the `memory_mb` of the
RUNNING jobs it placed there, because a job that just started may not have allocated yet.

- `shared` and `mps` jobs fit a GPU while that sum plus their own `memory_mb` is at most
  the GPU's total less `gpu_reserve_mb` (plane.toml, default 1024), and their `memory_mb`
  is at most the GPU's free memory. `mps` only tells the runner to join the machine's MPS
  daemon when it answers.
- `exclusive` jobs need a GPU with no RUNNING job of the plane's and no compute process;
  a GPU holding an `exclusive` job takes nothing else.
- Of the GPUs that fit, the grant names the one with the most free memory in `job.gpu`.
- A GPU job that has waited `gpu_starve_after_s` (default 1200) since it became runnable
  starts first wherever it fits. Until it starts, the GPUs a runner asking for work in its
  lane could place it on, once they drain, take no other new GPU job; a job pinned to a
  node holds back only that node's GPUs.
- The runner enforces the placement: it shows the job only the granted GPU and passes
  `memory_mb` and `mode` on (see `COMMAND.md`).

Command workers may include `log:{offset,address,size}` and an opaque `progress`
JSON object (at most 16 KiB) in a live-lease heartbeat. `job` / `wait` expose the
latest `progress` for the current attempt; its meaning belongs to the application.

An enqueue entry may carry an opaque `submission_key` of at most 256 UTF-8 bytes.
The dispatcher atomically binds it to the canonical job, whether created or deduplicated.
The binding remains through terminal completion until that job's retention expires.
Repeating the same submission returns that job; changing its request returns `conflict`.
`job_key` still identifies live equivalent work. Applications can resolve a lost enqueue
reply with `lookup`, without replaying the request or maintaining another execution ID.
`job`, `jobs`, `wait` and `lookup` share one projection, including progress and results.
The signed heartbeat binds this CAS address to the current lease and runner.
Chunks are contiguous, 1–1,048,576 bytes; exact replay is idempotent, so a runner
resends a chunk whose `beat_ok` it never received exactly as it sent it. `beat_ok`
returns `log_offset`, the acknowledged byte end. A job keeps one log across its
attempts: the grant's `log_offset` is where its earlier attempts' log ends, and the
new attempt's first chunk starts there (D16). The runner flushes all chunks before
`complete`, and before the `fail` a command reports, sending a chunk whose `beat_ok`
did not come once more over a new connection. A log it still cannot ship does not
hold back the result: the job completes or fails without the rest of its log rather
than running again. Result node/version come from the authenticated fleet row.

With `wait_for_executor=true`, running cancellation sets `cancel_requested` and
retains the lease while the executor receives `abandon`, cleans up, and completes.
A job with `cancel_requested` never runs again: a `fail`, a `release` or a lost lease
ends it `FAILED`, whatever its class, release count or attempts left (D15).
The app persists the canceled result; `ack(persisted)` then enters CANCELLED.
PERSISTING cancellation retains the inbox until acknowledgement. Other cancellation
behavior is unchanged. A crashed worker fails by lease loss, never confirms cleanup.
