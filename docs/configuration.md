# Configuration

drumsd reads one JSON file (`/etc/drums/drumsd.json`, written by the installer; `drumsd serve --config PATH`). The
fields, from [`crates/drumsd/src/config.rs`](../crates/drumsd/src/config.rs). "Required" fields have no default.

| field | default | meaning |
|---|---|---|
| `listen` | `"127.0.0.1:7070"` | address the API binds to; a non-loopback address needs `allow_remote` |
| `allow_remote` | `false` | allow a non-loopback `listen` (token-protected, not encrypted: use a tunnel or a private network) |
| `token_file` | required | file holding the API bearer token (32+ characters, mode 0600); drumsd refuses to start without it |
| `state_dir` | required | the runtime's state directory (`slot<N>/` directories; the RAM-backed tmpfs) |
| `journal_dir` | required | drumsd's own records: slot and checkpoint JSON plus `events.jsonl` |
| `lower` | required | read-only lower layer of every slot (the attached OSWorld image) |
| `image_sha256` | required | sha256 of that image, checked against checkpoints |
| `py_src` | required | checkout of the runtime's Python side (`sharedos_rootfs`, used for the capture verb) |
| `py_config` | required | `SHAREDOS_ROOTFS_CONFIG` for those verbs |
| `python` | `null` | Python interpreter for them (default: `/usr/bin/python3`) |
| `criu` | required | the drums-criu binary (template servers, restores, dumps) |
| `vcpus` | required | `cpu.max` of each slot, in vCPUs |
| `memory_mib` | required | `memory.max` of each slot |
| `swap_mib` | `0` | `memory.swap.max` per slot; 0 = none (needs host swap to matter) |
| `procview_dir` | `"/run/drums/procview"` | mount of the per-env memory/CPU view (`drumsd procview`); checkpoints that bind it are restored with those binds |
| `port_base` | required | guest-server port of slot N is `port_base + N` |
| `guest_port` | `5000` | the guest server's port inside the desktop |
| `extra_ports` | `[]` | more forwarders, as `[host_base, guest_port]` pairs; slot N listens on `host_base + N` |
| `slot_range` | `[100, 2000]` | slot numbers drumsd allocates from (inclusive start, exclusive end) |
| `max_concurrent_restores` | `4` | restores in flight at once (the installer sets 3/8 of the vCPUs, at least 4) |
| `natural_exits` | `[]` | process names that exit by themselves after a restore (not counted by the alive gate) |
| `alive_after_s` | `5.0` | seconds after ready before the `alive_after_resume` gate is judged |
| `max_attempts` | `3` | restore attempts per create/reset (only failures before any restored task ran are retried) |
| `warm_upper` | `true` | prepare the next upper layer in the background instead of copying on the critical path |
| `async_kill` | `true` | two leaf cgroups per slot: a reset kills the old tree without waiting and restores into the other |
| `netns_fast` | `true` | restore with `--empty-ns net` and let the hook bring `lo` up, instead of CRIU's ip/iptables restore |
| `restore_cpu_boost` | `true` | lift `cpu.max` while CRIU restores (no restored task runs yet) and put it back at pre-resume |
| `restore_cpu_weight` | `10000` | `cpu.weight` of a slot from restore start to the end of task setup, and of a capture's parent during its dump; 0 = off |
| `prefork_max_age_s` | `120.0` | a prefork (`POST /v1/slots/{id}/prefork`) nobody claimed within this many seconds is discarded |
| `prefork_quiesce_window_s` | `0.1` | quiet window a prefork's capture waits for |
| `daemon_cpu_weight` | `1000` | `cpu.weight` drumsd writes on its own cgroup at start; 0 = leave it |
| `resident_capture_verb` | `true` | captures run through resident `capture serve` workers instead of one Python process each |
| `incremental_capture` | `true` | dump only the pages written since the environment's last base (`--track-mem`, `--prev-images-dir`) |
| `incremental_max_depth` | `8` | longest parent chain of incremental captures before the next capture is a full dump |
| `nested_pidns` | `false` | pass `--nested-pidns` on restore (sandboxed apps that nest pid/user/net namespaces) |
| `criu_log_level` | `3` | CRIU log level for dumps, restores and template servers (3 or 4) |
| `crash_watch` | `true` | the `no_app_crash` gate: watch kernel process events for crash-signal exits; drumsd refuses to start if it cannot open the watch |
| `crash_env_defects` | the image's known defects | `[{"process", "reason", "link"}]`: a crash of one of these exact processes is the host's, never the agent's, and is labelled `env_defect:<process>` ([validity.md](validity.md)); `[]` turns it off |
| `osw` | `null` | OSWorld task setup and checkers (block below); without it, tasks and `verify` are unavailable |
| `enforce_step_arg_limit` | `false` | refuse (400 `step_arg_too_long`) an action or task over the step-argument limit (see API); off, it is recorded only |
| `host_usd_per_hour` | `0.0` | the host's price, for the cost metrics; 0 = cost not reported |
| `quiesce` | block below | capture readiness |
| `admission` | block below | admission control for create, capture and fork |
| `forgotten_dir` | `null` | where records of destroyed envs, deleted states and rejected dumps go; default `<parent of journal_dir>/forgotten` |
| `forgotten_max_gib` | `null` | a cap over every kept record of both classes, oldest first; unset = none (setting it can delete failure records) |
| `retention` | block below | what is kept of a destroyed env, and the per-class caps |
| `forgotten_warn_gib` | `50.0` | `/v1/health` warns when full records exceed this |
| `state_min_free_mib` | `1024` | restores and captures are refused (`state_dir_full`) below this much free space in the state dir |
| `state_warn_free_pct` | `15.0` | `/v1/health` warns when the state dir's free space falls below this percentage |
| `lease` | block below | defaults for reaping unused envs and saved states |

`lease` (a request's `idle_timeout_s` / `ttl_s` override these; `null` or 0 turns a limit off):

| field | default | meaning |
|---|---|---|
| `env_idle_timeout_s` | `1800` | an env with no API request naming it for this long is destroyed |
| `env_ttl_s` | `null` | an env is destroyed this long after it was created |
| `state_idle_timeout_s` | `1800` | a saved state with no env made from it for this long is deleted |
| `state_ttl_s` | `null` | a saved state is deleted this long after it was made (once no env made from it exists) |
| `reap_interval_s` | `15.0` | how often the reaper looks |

`retention`:

| field | default | meaning |
|---|---|---|
| `mode` | `"failures_full"` | `failures_full`: failed, invalid, quarantined and rejected envs keep a full `.tar.zst`, valid ones a small summary; `keep_all`: every env keeps a full archive |
| `summary_max_gib` | `2` | summaries beyond this are deleted, oldest first; `null` = no cap |
| `full_max_gib` | `null` | full records beyond this are deleted, oldest first; unset = failure records are never pruned |

`quiesce` (before every capture the tree must be quiescent, and the dump must match it):

| field | default | meaning |
|---|---|---|
| `window_s` | `1.0` | no task leaving, no process or thread starting or exiting for this long |
| `timeout_s` | `30.0` | give up (`not_quiescent`) after this long |
| `poll_ms` | `50` | sampling interval when the window is sampled |
| `max_attempts` | `3` | dumps tried within `timeout_s` when a dump is rejected |
| `confirm_s` | `0.0` | hold the new checkpoint this long after the dump started before the source check; 0 = check at once |
| `events` | `true` | prove the window from kernel process events when they cover it, so an already-quiet tree is captured at once |

`admission` (a refusal is HTTP 429, code `overloaded`; nothing is started):

| field | default | meaning |
|---|---|---|
| `enabled` | `true` | off: everything is admitted |
| `min_available_pct` | `8.0` | `MemAvailable` that must remain after the admitted work, as a percent of `MemTotal`... |
| `min_available_mib` | `4096` | ...and at least this many MiB |
| `env_mib` | `1024` | expected memory of one new env |
| `capture_mib` | `2048` | expected memory of one capture |
| `max_memory_psi_some_avg10` | `10.0` | refuse while `/proc/pressure/memory` `some avg10` is above this |
| `min_state_free_mib` | `8192` | free space the state tmpfs must keep after the admitted work |

`osw`:

| field | default | meaning |
|---|---|---|
| `python` | required | Python of the OSWorld venv |
| `helper` | required | `drums_osw.py` (setup, evaluate, stage) |
| `osworld_dir` | required | the OSWorld checkout at the pinned commit |
| `cache_dir` | required | shared download cache (`<cache>/<task id>/...`) |
| `uid`, `gid` | required | the helper runs as this user, never root |
| `setup_timeout_s` | `600` | task setup deadline |
| `eval_timeout_s` | `600` | checker deadline |
| `client_password` | `"password"` | sudo password of the image's user (OSWorld's `client_password`), used by trusted provisioning only |
| `verifiers_dir` | `null` | lab verifiers (`NAME.py`, root-owned); default `/etc/drums/verifiers` ([docs/custom-tasks.md](custom-tasks.md)) |
| `assets_dir` | `null` | the only host directory a task's `upload_file` step may read; default `/var/lib/drums/assets` |
| `out_of_band_reads` | `false` | lab verifiers' file reads come from the env's own root, read by drumsd while the episode is frozen ([design/out-of-band-reads.md](design/out-of-band-reads.md)); off until the adversarial host suite passes |
| `oob_max_bytes` | `67108864` | the most bytes one out-of-band read returns; a bigger file is the agent's failure |
| `oob_max_files` | `20000` | the most files one out-of-band scan lists; more is the agent's failure |
| `oob_freeze_s` | `10` | how long the freeze before a read may take; past it the read fails (the agent's if a task of its episode is in uninterruptible sleep, else the host's) |

`verifiers` (uploaded lab verifiers and the sandbox they run in; [docs/design/verifier-sandbox.md](design/verifier-sandbox.md)), every field optional:

| field | default | meaning |
|---|---|---|
| `store_dir` | `/var/lib/drums/verifiers` | uploaded verifiers, one `<sha256>.py` each (root-owned) |
| `max_bytes` | `1048576` | largest upload |
| `uid`, `gid` | `65534` | the unprivileged identity a checker runs as (the installer creates `drums-verify`); 0 is refused |
| `python` | `osw.python` | the checker's Python (the checker venv) |
| `ro_paths` | `/usr`, `/lib*`, `/bin`, `/sbin`, `/etc/ld.so.cache`, `/etc/localtime`, `/etc/alternatives` + the venv | what a checker sees, read-only |
| `cgroup_parent` | `<slot pool scope>/drums-verify` | holds one cgroup per checker call |
| `run_dir` | `/run/drums/verifiers` | where each call's (empty) root directory is made |
| `sandbox_named` | `false` | also run verifiers named by file (`/etc/drums/verifiers`) in the sandbox |
| `budget` | wall 90 s (task `deadline_s` up to `max_wall_s` 600), `cpu_s` 60, `cpus` 1, `memory_mib` 1024, `pids` 64, `tmp_mib` 256, `read_bytes` 256 MiB, `requests` 10000, `verdict_bytes` 1 MiB | per checker call |
