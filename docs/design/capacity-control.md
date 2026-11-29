# Capacity control

drumsd admits a create, capture or fork only if the host can hold what the new envs will **grow** to, not just what
they take at the moment they start. drums-pool routes each new env to the host that keeps the most headroom, and
decides when the fleet needs more or fewer hosts. Code: `crates/drumsd-core/src/capacity.rs` (the model),
`crates/drumsd/src/manager/capacity_api.rs` (sampling, admission, `GET /v1/capacity`),
`crates/drums-pool/src/capacity.rs` (routing and scaling).

## Why

In a training run (FreeCAD desktops, forked in groups of 8 at step 4, one host with a 440 GB state tmpfs), the
state store filled mid-run and 51 episodes failed with `/screenshot did not return a PNG`. The older admission
checked the store's free space when each fork started, and charged each child a fixed 256 MiB. Each FreeCAD env
grows to about 8 GB of state once it runs: its copy of the 3.1 GB writable layer, the restore's working copy, and
the files it writes. A dozen groups admitted while their envs were small then outgrew the store together. A check of
free space *now* cannot see growth that has not happened yet.

## Model (per host)

For every resource r (memory, state store, CPU):

* `est_r(t)` is the footprint of one env of template t. The template is the installed image, or the saved state at
  the root of its lineage; a fork's children are envs of their parent's template. The estimate is measured:
  * the p95 of the peak usage of the last `window` (50) envs of t that ended, smoothed by an EWMA (`ewma_alpha` 0.3);
  * until `min_samples` (10) have ended, the largest of the `default_est`, any peak seen so far, and
    `layer_growth_factor` (2.5) × the writable layer the template's envs copy;
  * raised at once to the usage of any live env that is already above it.
* `used_r` is what the host measures now: MemTotal − MemAvailable, statvfs of the state store, and the CPU rate of
  the live envs.
* `reserved_r` is growth already promised. For every admitted env it is `max(0, est_r − current_r)`, kept for as long
  as the env lives. Requests that are still building add `k × est_r` plus their capture.
* A request for k envs (a fork into 8: k = 8, plus its capture) is admitted iff, for every r,
  `used_r + reserved_r + k × est_r ≤ cap_r × (1 − headroom_r)`. The default headroom is 10 % for memory, 15 % for
  the state store and 10 % for CPU (CPU capacity is cores × `cpu_overcommit`).
* Otherwise drumsd answers 429 `insufficient_capacity`, naming the binding resource, the need, the free amount, the
  shortfall and how many envs would fit now. Nothing is started. Every refusal is logged as an event and kept in
  `/v1/capacity` → `recent_refusals`.

Decisions are made one at a time, so two concurrent requests never count the same free space.

### Departures from the first sketch, and why

* **Reservation lasts as long as the env, not as long as the request.** In the incident the request-time check
  admitted envs correctly when they started. The failure came minutes later as they grew.
* **A layer-based prior for unmeasured templates.** With only a default estimate (2 GiB), a cold burst of FreeCAD
  forks is admitted on the default's terms. The trace test below overfills the store this way (peak 805 GiB) even
  with lifetime reservations. drumsd already measures the layer size each new env copies. 2.5× that layer covers the
  measured FreeCAD env, which peaks at 8.2 GB from a 3.1 GB layer (2.6×), within the 15 % headroom.
* **Live envs above the estimate raise it immediately.** Otherwise the estimate could only grow after 10 envs of the
  template had ended.

## Clients

A 429 means "wait and retry". The Python SDK (0.4.0) already retries every 429 with jittered backoff for up to
`RetryPolicy.max_wait_s` (60 s by default) before it raises `Overloaded`. That covers forks as well as creates. A
wait longer than that reaches the caller, which should back off and ask again. The replay driver does this for both
creates and forks. drumsd does not yet send `Retry-After` with `insufficient_capacity`; that is a follow-up.

## Pool

* Each host reports its model in `/v1/health` → `capacity`.
* Routing: a new env goes to the host with the largest min over resources of `(free_r − (placed + 1) × est_r) / limit_r`
  among hosts that would admit it. `placed` counts envs the pool placed there that the host has not reported yet.
  A host that would refuse is skipped (`pool_place_blocked_total{reason="capacity"}`), and the create waits in the
  queue until some host can take it.
* Scaling (`scale` in the pool config; off by default):
  * Projected utilization is `(used + reserved + queued × est) / cap` per resource, over hosts that take new envs.
    Hosts still booting count as one average host each.
  * Scale up when projected utilization stays above 80 % for 2 min, or on any `insufficient_capacity` refusal.
  * Scale up early when the queue is growing fast enough that it would cross 100 % within `boot_lead_s`.
  * Scale down (drain, then release once empty) when utilization stays below 40 % for 15 min with nothing queued.
  * `max_hosts` and `budget_usd_per_hour` are respected, and a host ordered and still booting suppresses another
    order. `up_command` and `down_command` carry out the actions. Without them the decisions are logged only.
* `GET /v1/capacity` (also `/pool/v1/capacity`) shows each host's model, fleet totals, projected utilization,
  admit-able envs per template, the queue by template, the scaler's state and its last decisions.

## Tests

* `drumsd-core` `capacity::tests`:
  * estimates: the default before 10 samples, the measured p95 after, outliers, EWMA, the layer prior, and live
    envs raising the estimate;
  * admission: the refusal names the resource and shortfall; reservations last as long as the env; the binding
    resource is chosen correctly;
  * `d_p2_5_replay_trace_never_overfills_the_state_store`: 12 FreeCAD groups (fork into 8) arriving together on a
    440 GB store, envs growing from 0.5 to 8 GB. The older check peaks at 805 GiB, so it overfills. Capacity
    control peaks at 336 GiB (limit 374); 56 envs waited and all 96 ran.
* `drums-pool` `capacity::tests`: routing by min-headroom; scale up only after the sustained window, at once on a
  refusal, and early for boot lead time; max_hosts and budget holds; scale down only after a sustained low with an
  empty queue.
* The replay on a real host is in [Validation](#validation).

## Validation

The incident replayed on a real host: one r8i.16xlarge (495 GiB RAM), state tmpfs 440 GB, 8 GiB per env, the same
release install and FreeCAD 1.1.4 base state as the training host.

* Workload: the training run's steps 3 and 4. That is 12 FreeCAD groups (6 per step, started together, the steps
  one after the other): a create from the state, 4 recorded turns, a fork into 7, then each env's own recorded
  turns (2,315 turns in all), a screenshot after every turn, the CAD checker, and close.
* The actions are the run's: each recorded model response, converted to pyautogui code by OSWorld's own parser.
  Think time per turn is the run's mean, 2.8 s.
* 429s on create or fork are waited out and retried by the client.

| drumsd | episodes failed | failed screenshots | fork refusals (insufficient_capacity) | state peak (of 440 GiB) | host memory peak (of 495 GiB) | wall |
|---|---|---|---|---|---|---|
| release 0.4.3 (the incident's binary, sha256 828f5120) | **17 / 96** | 17 | – | **440.0** (full) | 468.7 GiB | 361 s |
| this branch, `capacity.enabled: false` (admission charging the source layer only) | **16 / 96** | 16 | – | **440.0** (full) | 470.1 GiB | 361 s |
| this branch, capacity on, estimates learned within the run (cold start) | **0 / 96** | 0 | 41 (21 state, 20 memory) | 303.4 | 328.9 GiB | 490 s |

* Every failure in the first two rows is the incident's error: `drumsd HTTP 502: /screenshot did not return a PNG`.
* With capacity on, nothing failed. 41 fork requests were refused and waited (the SDK retried them, and the driver
  saw 2 that outlasted the SDK's 60 s). The cost is 129 s more wall time (+36 %) for the 96 episodes, spent queueing.
* The FreeCAD estimate was measured during the run from 89 ended envs: about 11.7 GiB of state per env at p95,
  including the restore's working copy, more than the 8 GB first assumed.
* Raw data (per-episode lines, 5 s state and memory samples, `/v1/capacity` after each arm) is kept with the
  training program's records (raw/p3-capacity).
