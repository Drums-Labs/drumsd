# Changelog

Releases are tagged `vX.Y.Z` on this repository (the Cargo crate version, 0.4.3 in v0.2.2, is the internal line the daemon
came from and is not aligned with the release tags). Entries say what changed, correctness first, then security,
then performance, then pins.

## Unreleased

**Install**
- **The installer works on Ubuntu 24.04 images newer than its package snapshot.** AWS's image of 2026-12-18 has newer
  builds of packages that must match pinned ones exactly, and the install stopped with "held broken packages". When the
  pins do not fit the host's image, the same packages now come from the current Ubuntu archive, never older than the
  pin, and the install log names each one that differs (`install/apt-follow.sh`).

**Correctness**
- **Out-of-band reads: a socket at the read path is the agent's error, not the host's.** The reader resolves the path
  with `O_PATH`, refuses anything that is not a regular file as the agent's (`not_regular`), and only then re-opens
  the same inode to read it. Before, opening a socket failed with ENXIO and was reported as a host error, which would
  have let an agent turn a failing attempt into an infrastructure error. A device node is now never opened. Found by
  the new adversarial suite (`crates/drumsd-linux/tests/oob_adversarial.rs`, `tests/host/oob_adversarial_host.py`).
  The flag stays off.
- **Known env image defects: `crash_env_defects`.** A crash of a listed process is the host's (`invalid_by: "host"`),
  never the agent's. Each entry names the exact process (kernel comm), a reason and the link that tracks the fix.
  verify names it (`env_defects`: `env_defect:<process>`, reason, link) and the audit lists it. The default lists
  `gnome-control-c`: Settings segfaults at launch in `osworld-ubuntu`, with no UPower daemon (#62).
- **Verify says whose an invalid episode is: `invalid_by` ("agent" or "host").** An app crash attributed to the
  episode's tree between its first action and the start of verify is the agent's. It should be scored as a failed
  attempt, not dropped or retried. Every other cause is the host's. drumsd records each episode's first action time
  for this (`first_action` in the slot record). See docs/validity.md.
- **Reward audit, `expect_only`: a fork child keeps its parent's start state.** Before this, an env made from a saved
  state (every fork child) had no recorded start state, so its verify always said `scope_unchecked`. The start state's
  key now travels with the saved state, and envs made from it inherit it. Records written before this still load.
- **Reward audit: scope mode `expect_only`.** It checks every side effect against a declared expected set
  (`docs/reward-audit.md`).
  - The whole home folder is scanned by default, app state included.
  - The start state is recorded on the host at the end of each episode's setup. drumsd passes the helper a key per env
    and process tree.
  - Any change, creation or deletion outside `expected` is `scope_violation`. No recorded start state is
    `scope_unchecked`.
- **Every restore of the image checkpoint starts with the same home folder.** Bring-up dumped the origin a second
  after activating Nautilus. After each restore, Nautilus then finished starting and exited, and GNOME Shell's
  startup timer removed its marker file. Both wrote into the home folder: the file manager's tags folder and the GVfs
  metadata journal. So two restores of one checkpoint differed there. Bring-up now waits for the session to settle
  before the dump: Nautilus has exited on its own, the marker is gone, and the home folder is unchanged for 10 s.
  `bringup.json` records how long that took. A host picks this up when its checkpoint is provisioned again.
- **Only merged main is released and installed.**
  - `make-release.sh` fetches `origin/main` and refuses a commit that is not on it. The drumsd bundle now carries that
    main as `release-main` next to the release head, and `check-release.py` checks the commit is on it.
  - `install.sh` refuses a release whose commit is not on its bundled main. The check runs before anything is checked
    out, so a refused install changes nothing on the host.
  - Overrides: `make-release.sh --allow-unmerged REASON` marks the release `UNMERGED`, and
    `install.sh --allow-unmerged-release REASON` installs it. Both are for test machines, and both are announced in the
    output. The install override is also recorded in `/var/lib/drums/unmerged-release.txt`.
  - `install/on-main.sh` is the shared check.
- **Running `install.sh` again keeps the host's config.** It used to rewrite `/etc/drums/drumsd.json` and
  `rootfs-config.json` from its template, so upgrading a tuned host reset its restore permits and price, and pointed
  `lower` back at the bare base image, dropping any image layer. It now keeps every existing setting. Only the keys
  that name the release's own files are updated (`install/host_config.py`), and the log names each change.
  `--regenerate-config` brings back the old behaviour. Image layers are part of the install: with
  `/etc/drums/image-layer.env`, `install/attach-layer.sh` attaches the layer before the root is inspected, and
  `drums-image-layer.service` attaches it again after a reboot.
- **Every read of an env's verdict names an OOM kill since the last step.** The `no_oom_kill` gate was judged at a
  step, at verify, at capture and when the episode ended, but `GET /v1/slots/{id}` and `GET /v1/slots/{id}/gates`
  (the SDK's `refresh()`, `valid()` and `wait_valid()`) and the alive gate's verdict checked app crashes only, and a
  step whose action failed returned before either check. An env whose app the OOM killer took after the last step or
  during the task's setup read `valid` there until its next step or verify (verify itself was right). Each of these
  now runs both checks. The OOM counter is the slot cgroup's, so it is not read as the episode's while a restore
  makes the next episode or the env is destroyed (its slot number can belong to a newer env), and the gate is added
  once when several readers see the kill at the same time. `tests/host/oom_host.py` has a case for it (D).
- **A checker that runs past its deadline is a checker error, even when it catches the timeout.** The deadline
  (`evaluator.deadline_s`, 90 s by default) raises `CheckerTimeout` inside the checker, and a checker that catches
  exceptions swallows it: `verifiers/drums_t6.py` reads any exception as an unreadable file and returns 0. So a slow
  checker came back as a score of 0 with error class `none`, the audit's recheck timed out the same way and agreed,
  and nothing flagged it. docs/reward-audit.md says a checker over its deadline is "a checker error of class
  `timeout`, never a score"; `with_deadline` now holds to that by remembering that the alarm fired and raising
  `CheckerTimeout` after the checker returns, or raises something else, past its deadline. `osw/tests` covers a
  checker that returns 0, one with a bare `except:` and one that raises another error after catching the timeout.

**Security**
- **A task's download URLs are fetched from public addresses only.** The host fetches a task's `download` and
  `cloud_file` URLs outside every env's firewall and copies the file into the desktop, and any API client can send a
  task. They went to `urllib.request.urlopen`, which also opened `file:` paths on the host, the cloud metadata service,
  loopback (drumsd's own API and the env guest servers) and the private network. `osw/drums_osw.py` `fetch` now
  allows http and https only, refuses a name when any of its addresses is not public (IPv4-mapped, NAT64 and 6to4
  addresses are judged by the IPv4 address they carry), checks every redirect the same way, and ignores proxy
  variables. Each connection resolves its name once and connects to the address it checked: checking a name and then
  letting the HTTP client resolve it again would let a name that answers a public address first and a private one
  second (DNS rebinding) through. A refused URL fails the setup at once and is not retried. `osw/tests/test_osw_fetch.py`
  covers `file:`, loopback, a rebinding name, a name with one private address, redirects and the address ranges.

- **Releases are signed with cosign 3, and `verify-release.sh` reads its bundle with cosign 3 or 2.4+.** The release
  workflow moves from `sigstore/cosign-installer` 3.7.0 (cosign 2.4.1, the last cosign 2 line) to 4.1.4 (cosign
  3.1.5). cosign 3 writes the protobuf Sigstore bundle, and cosign 2 reads a bundle in the old format unless given
  `--new-bundle-format`, so the cosign 2.x that `docs/install.md` asked for failed on it ("bundle does not contain cert
  for verification") and `verify-release.sh --require-signature` refused a good release. The script now passes
  `--new-bundle-format` to cosign 2.4 and later, uses cosign 3's default, and refuses a cosign older than 2.4 with the
  reason. Checked with the real cosign 2.2.4, 2.4.1 and 3.1.5 against a bundle cosign 3 wrote; `docs/install.md` now
  asks for cosign 3 (or 2.4+).

**Reliability**
- **drums-pool: a create whose client gives up no longer jams the queue.** A create that waits for capacity holds a
  ticket in the pool's queue, and only the ticket at the head may place. The ticket left the queue when the create was
  placed or hit its deadline, but not when its request was dropped because the client timed out or disconnected while
  it waited (the wait can last up to `queue_timeout_s`, 900 s by default). Once such a ticket reached the head, no
  create could be placed again: every one behind it waited out its deadline and got 503, and warm slots stopped
  refilling, until the pool was restarted. A create dropped after it was placed kept its host's in-flight place the
  same way, and a host that collected `max_inflight_per_host` (16) of them took no new env until it was declared dead.
  Both are now given back however the create ends. Two tests in `crates/drums-pool/src/pool.rs` drop a create at each
  point; both fail without this change.
- **A trainer killed mid-reset no longer leaves its env stuck in `resetting`.** hyper drops a handler's future when
  its HTTP/1 client disconnects, so an operation whose client died (`kill -9`, an OOM-killed or preempted trainer)
  stopped wherever it was. After the transient state was journaled, the env stayed `creating`, `resetting`,
  `capturing` or `destroying` until drumsd restarted, and the lease reaper skips transient envs. A dropped reset
  still finished its restore in the background, so a full desktop kept running that nobody could use or reap. Every
  request except GET, HEAD and the `quiescent` wait now runs in its own task and finishes without its client; the
  admission guard and the lease's touch at the end go with it. `docs/lifecycle.md` says so, an API test kills a
  client mid-request (it fails with the layer removed), and `tests/host/v042_host.py` has a `kill9_mid_reset` case.

## v0.2.2, 2026-11-24

**Release packaging**
- **A release can no longer ship another repository's history.** v0.2.1's tarball carried
  `sources/drums-lab.bundle`, the full history of a private repository, and no `LICENSE` or `NOTICE`. Do not use
  v0.2.1; install v0.2.2 or later. `install/make-release.sh` now ships `LICENSE`, `NOTICE` and
  `THIRD_PARTY_LICENSES` and runs `install/check-release.py` on the tarball it wrote, deleting it when the check
  refuses. The check allows only the expected top-level entries, exactly the drumsd and drums-criu bundles (drumsd's
  anchored to this repository's root commit, drums-criu's to upstream CRIU v4.3), one SDK wheel and a matching
  `SHA256SUMS`, and refuses keys, internal paths, internal host names and account ids in any file, in the wheel and
  in the bundles' history. `release.yml` runs it again before upload; CI runs `install/tests/test_check_release.py`.
- **The release builds the current SDK.** `install/build_wheel.py` builds drums-sdk 0.3 and later (distribution
  `drums-sdk`, package `drums`, `mcp_tools.json` package data, the `drums` console script, PEP 639 licence and
  `License-File`). The release's wheel is `sdk/drums_sdk-0.4.0-py3-none-any.whl`; its `drums/` files are identical to
  the PyPI 0.4.0 wheel. The installer and host-test commands take `sdk/drums*.whl`.
- `release.yml` can build while drums-criu or drums-python-sdk is private: tag builds use an optional read-only
  `RELEASE_SOURCES_TOKEN` (CONTRIBUTING.md#releases); pull requests use the default token.
- Pins: drums-sdk `v0.4.0` (`cb45935`); drums-criu unchanged (`dd8c05657`). Crate version 0.4.3.

**Installer**
- **Installs on the current stock Ubuntu 24.04 AMI.** The 2026-11-20 AMI ships libc6 2.39-0ubuntu8.12, newer than the
  release's apt snapshot (20261029T000000Z, libc6-dev 2.39-0ubuntu8.9). libc6-dev depends on libc6 of exactly its own
  version, and apt does not downgrade an essential package it was not asked for, so v0.2.1's `install.sh` stopped
  with "held broken packages". When the host's libc6 is newer than the snapshot's libc6-dev, `install.sh` now installs
  libc6-dev and libc-dev-bin at exactly the host's libc6 version from the host's own Ubuntu archive
  (`install/libc-follow.sh`); everything else still comes from the snapshot and is checked against the pins. On a
  host whose libc6 matches the snapshot nothing changes. The apt install log now keeps apt's unmet-dependency lines
  (`-q`, not `-qq`), so the reason for a failure shows up in it. Test: `install/tests/test_libc_follow.sh`.

**Runtime**
- **Signed releases, verified before install**. `.github/workflows/release.yml` builds the tarball with
  `install/make-release.sh`, writes its `.sha256`, signs it with Sigstore keyless (GitHub OIDC, no long-lived key) and
  attaches tarball, `.sha256`, `.sigstore.json` and `install/verify-release.sh` to a draft release on a `v*` tag; a pull
  request that touches `install/` only builds it. `install/verify-release.sh [--require-signature]` checks the checksum
  and the signing identity (this repository's release.yml on a `v*` tag); `install.sh` runs it on the tarball next to the
  unpacked directory and takes `--require-signature`; that in-tarball run detects corruption only (a tampered tarball
  can carry a tampered checker), so proof of origin is the separately downloaded `verify-release.sh`, run before
  unpacking (docs/install.md). In the same pass it installs the hash-pinned lab verifier and the
  `drums-verify` user (below); `install/tests/test_install_one_pass.sh` checks that order.
- **Clients can upload their own checker, and it runs confined** (design: `docs/design/verifier-sandbox.md`).
  `POST /v1/verifiers` stores a lab verifier by the sha256 of its bytes (1 MiB cap, UTF-8; `GET`/`DELETE
  /v1/verifiers/{sha256}`). A task names it with `evaluator.verifier_sha256`; create and task load answer 422
  `verifier_missing` when the host lacks it. Such a checker never runs as a host process: each call (first score,
  recheck, redundant checker) is a fresh `drumsd verifier-sandbox`: new mount, network, pid, ipc, uts and cgroup
  namespaces, a read-only `pivot_root`ed root from an allow list, no network at all, uid `drums-verify` with
  `no_new_privs`, a seccomp filter, and a cgroup with wall, CPU, memory, pid, disk, read and request budgets. It
  reaches the desktop only through drumsd (`ctx.read_file`, `ctx.run`), so its code is unchanged. Every verdict now
  carries `checker.verifier_sha256` (named verifiers report the hash of the file that ran) and, when sandboxed,
  `checker.sandbox` (seconds, CPU-seconds, peak memory). Verifiers named by file keep today's host-side path unless
  `verifiers.sandbox_named` is set. Tests: `crates/drumsd/tests/verifier_sandbox.rs` (network, writes outside /tmp,
  the host token, escalation, a fork bomb, CPU, wall, memory and disk budgets), run as root in CI.
- **The release ships the factory's lab verifier.** `verifiers/drums_t6.py` (drums-verifiers `abd9755`), pinned by
  sha256 in `install/lock.json`; the installer checks it, installs it as `/etc/drums/verifiers/drums_t6.py` and seeds
  the verifier store, so a fresh host scores the factory's tasks without an operator step.
- **The step-argument limit, stated once**: 8,192 characters per command string, 256 argv items, 16,384
  characters of pyautogui code, the same for actions and for task setup and postconfig steps
  (`drumsd_core::limits`, README "Step-argument limit"). `enforce_step_arg_limit` (default off, today's behaviour)
  refuses an over-limit action or task with 400 `step_arg_too_long` and `field`, `limit`, `length`, `unit` in the
  body; off, drumsd records `step_arg_over_limit` events and the `drumsd_step_arg_over_limit_total` counter.
- **drums-lab is dissolved into this repo.** The runtime's Python side (`sharedos_rootfs` and the three packages it
imports: `sharedos_spike`, `drumsbench`, `osworld_smoke`) now lives in `python/`, copied byte-for-byte from drums-lab
`f17644b` (the commit `install/lock.json` pinned); the package names are unchanged so every `python3 -m sharedos_rootfs.*`
invocation and `py_src` import keeps working. `install.sh` no longer fetches a drums-lab bundle: `PYTHONPATH` (and
`drumsd.json` `py_src`) is `$O/src/drumsd/python`, `install/boot.sh` follows, `install/bringup.py` takes `--py-src`
(default: its checkout's `python/`; `--lab` still accepted), `install/make-release.sh` ships `python/` instead of
`sources/drums-lab.bundle` and no longer takes `DRUMS_LAB`, and `install/lock.json` has no `sources.drums-lab` entry.
Not carried over: `sharedos_rootfs/criu_patch/` (already drums-criu `7b46284`), the lock-restore briefs, `host/install_criu.sh`
(upstream CRIU; drumsd builds drums-criu) and `oci_reference` (the benchmark's control arm). The earlier drums-lab history is kept
in a private archive. Tests: `python/tests` (285 passed, 2 skipped on
Ubuntu 24.04; see `python/README.md`).
- Repository: README, `docs/install.md` (was `QUICKSTART.md`), `docs/architecture.md`, `docs/release-notes/` (the
  RC1 and v0.2.0 notes, from the root), `SECURITY.md`, `CODE_OF_CONDUCT.md`, issue and PR templates, Dependabot,
  CI (`cargo fmt --check`, `cargo clippy -D warnings`, the non-root `cargo test`, shellcheck, the Python tests).
  `rustfmt.toml` and a format-only pass over the workspace; clippy-clean under `-D warnings` (dead helpers removed
  from `drums-pool`, no behaviour change). `docs/security.md` describes the per-env uid ranges and the tenant
  boundary as the code has them.

## v0.2.1, 2026-11-12

**Reliability** (R2-3 Firecracker study 2026-11-12 and T1-fixed 2026-11-09; both at drumsd 12d1cff = v0.2.0)
- **A concurrent create no longer fails on a sibling's half-copied `service-plan.json`.** A new slot directory got
  the origin's records with `fs::copy`, which creates the file empty and fills it afterwards; every create in flight
  scans every `slot<N>/service-plan.json` to pick a free uid range (hardened profile), so with eight creates at once
  one scan read a sibling's plan between its creation and its fill and that create failed: `env s101-2 down:
  /var/lib/drums/state/slot103/service-plan.json: EOF while parsing a value` (host A, rung 8, one of eight). The
  records are now written under a temporary name and renamed into place (`slotfs::copy_complete`), and the range scan
  gives a plan that does not parse up to 500 ms to become whole before it fails (`idrange::PLAN_SETTLE`). The same
  create path serves `POST /v1/slots` from the gateway.
- **The cgroup gate no longer counts a process that exited during its scan as outside the slot's cgroup.** The
  membership scan compared `cgroup_path(p) != slot` and `state(p) != 'Z'`; both are true for a pid whose /proc entries
  were gone by the time they were read, so a short-lived process of the restored desktop ending during the scan (slow
  on a 256-env host) counted as outside the cgroup. That is the likeliest reading of the two "gate cgroup failed"
  quarantines (T1-fixed host B s251, R2-3 host B s201-2: init in the right cgroup, right oom_score_adj, the failing
  field cut off the reason). A read that fails is not an observation; a candidate stray is read again 50 ms
  later and counts only if it is still alive, still in the namespace and still outside. The isolation gate had the
  same fix (L32a) already. The detail now starts with `failed: [...]`, the checks that failed, and lists the strays'
  names and cgroups.
- **A quarantine reason keeps the whole gate detail** (up to 4000 characters, `GATE_DETAIL_CHARS`), not its first
  300: the cgroup gate's JSON was cut before the field that said which check failed. The full detail was always in
  the record's `gates`.
- **A 409 from a quarantined env says why and what to do.** The body of `wrong_state` from a quarantined slot carries
  `reason` (the quarantine reason) and `next` (release then reset, or destroy and create a new env). A quarantined env
  is never restored into again by itself; the R2-3 harness sent 10,325 resets to one in 50 s and got the same 409
  each time. Clients that loop on a slot must read the state (SDK and gateway follow-ups are in the issue).

## v0.2.0, 2026-11-11

The first tagged release: the November 2026 branches (reliability, per-env uid ranges, the reward audit, crash
attribution, event-based quiescence, incremental capture and prefork, the multi-host pool, the Android and Windows
pools) merged into one build on top of RC1. How they were combined and what collided:
[docs/release-notes/v0.2.0-integration.md](docs/release-notes/v0.2.0-integration.md). The entries below are the
branches' own.

### sota/t6-crash-attr, 2026-11-09

**Correctness**
- **One unattributed crash no longer invalidates every running episode.** The crash watch read the dead process's
  cgroup from /proc after the kernel's exit event. When the process and its parent had both been reaped by then, it
  called the crash unattributed and failed `no_app_crash` for every episode on the host. In T6 checker validation that
  invalidated 279 child episodes in one run, Chrome-less tasks included, and made acceptance depend on concurrency.
  A census of the slots' cgroups (every 200 ms, kept 10 s) now attributes such a crash to the slot it ran in. A crash
  that still cannot be placed counts only against episodes whose tree ran Chrome at that moment. Verify reports it to
  the others in `crash_not_counted`. With no fresh census, or no Chrome anywhere, it still fails every running
  episode. `/v1/health` `crash_watch.attributed` counts how each crash was placed.
- **Fewer crashes to attribute: a teardown freezes the tree before `cgroup.kill`.** `cgroup.kill` sends SIGKILL to
  one task after another. A Chrome thread that saw its peer die first hit a CHECK and died of SIGTRAP before its own
  SIGKILL arrived, and its whole tree was reaped within milliseconds. In T6 this was the source of the crashes that no
  one could attribute. drumsd now writes `cgroup.freeze` = 1 before the kill (a frozen task runs no user code; a fatal
  signal still ends it). It thaws the cgroup once it is empty, and again in `ensure_slot_leaves`, so a restore never
  lands in a frozen leaf.

### RC1, 2026-10-31

Release candidate 1: one build of the pieces that were on separate branches
([docs/release-notes/rc1.md](docs/release-notes/rc1.md) lists every commit), and
no new features beyond the profile switch below.
- **Envs run in the hardened profile by default** ([docs/security.md](docs/security.md)). Each desktop runs in its own
  user namespace (root in it is host uid 100000), with no_new_privs, an 18-capability bounding set, a seccomp blocklist
  and a metadata firewall. drumsd restores such checkpoints on the idmapped image view with `userxattr` and the host
  device binds. A branch gets its origin's directory access. The installer pins `uidmap` and `python3-seccomp` and
  delegates `root:100000:6553600` in `/etc/subuid` and `/etc/subgid`. `--trusted-unhardened` (`"harden": false`) is
  the opt-out, for hosts that run only trusted code. Hardened is the default.
- **The per-env memory/CPU view (from 0.5) is opt-in:** `--procview` ([docs/procview.md](docs/procview.md)).
- **From 0.5:** one template-server start at a time (concurrent creates after a reinstall failed); per-gate
  state-hash timing; `--swap-mib`.
- **drums-criu rc1:** fix/userns-slot (dump/restore of a slot in its own user namespace) plus fix/pkeys (memory
  protection keys).
- **drums-lab rc1:** harness/reset-failures and harness/oom-inotify (reset, capture and restore failures under load;
  template servers protected from the OOM killer).

### fork-chrome-crash (on daily-use; SDK 0.2.5), 2026-10-31

**Correctness**
- **Fork children restored Chrome without its memory protection keys.** Chrome 130 keeps memory under protection key 1
  (PartitionAlloc thread isolation). CRIU dropped each VMA's key and the mm's allocated keys, so in a restored
  Chrome the next `pkey_mprotect(..., 1)` failed with EINVAL and Chrome crashed on the check (SIGILL, "Can't open this
  page"): every fork child on a multi-field form submit. drums-criu `fix/pkeys` keeps the keys (each VMA's key, the
  allocated keys, PKRU); a plain restore of the same checkpoint crashed the same way before.
- **New gate `no_app_crash`:** a process of the env that dies of a crash signal (SIGSEGV, SIGILL, SIGBUS, SIGFPE,
  SIGABRT, SIGTRAP, SIGSYS) makes the episode invalid with a named reason, from the kernel's process events (attributed
  by cgroup). Fail closed: dropped events, an unattributed crash, a stopped watch, or an episode that started before
  the watch (envs adopted after a drumsd restart finish their current episode invalid) are invalid too. A fork or save
  of a crashed env passes the crash on to every env made from it. `crash_watch` in drumsd.json (default on);
  `/v1/health` `crash_watch`; metric `drumsd_app_crashes_total`.

**Security**
- **No privilege escalation for the agent.** In an env the desktop user is in no administrator group (`sudo`, `admin`,
  `wheel`, `lxd`, `docker`; the image put it in `sudo` and `lxd` with OSWorld's published password), and every
  process it drives has `no_new_privs`. drums-lab `daily-use`; the runtime sources change, so the installer
  re-provisions the image's origin.
- **Trusted provisioning:** a setup or postconfig step whose command runs `sudo` is run by drumsd in the env (as the
  user, with sudo for that step only), never by the agent; a one-time capability per helper call
  (`/provision/{token}/setup/execute`). OSWorld e0df059f's folder is created again.
- Tasks that need the agent itself to act as root are refused with `TaskUnsupported` (422 `task_unsupported`) and
  marked `"supported": false` in `GET /v1/tasks`: 5812b315, 94d95f96, b6781586.
- **`upload_file` reads only under `/var/lib/drums/assets`** (symlinks resolved; `osw.assets_dir`). Before, a task
  could copy any host file the checker user could read (e.g. `/etc/drums/drumsd.json`) into a desktop.

### daily-use (on 0.4.2), 2026-10-31

What an outside lab's own (non-OSWorld) tasks needed.
- **Lab verifiers:** a task's evaluator may be `{"func": "drums_verifier", "verifier": NAME, "function": FN,
  "options": {...}}`. drumsd scores the episode with FN from `/etc/drums/verifiers/NAME.py`: plain Python, run on the
  host as the unprivileged checker user, reading the desktop through `ctx.read_file` / `ctx.run`. Only root-owned files
  that nobody else can write are loaded. A task names a verifier and never carries code. Exceptions and non-numeric
  returns are checker errors, never scores. `info` returns in the reward's `checker` block. Before this, such a task
  failed at setup (`AttributeError: ... no attribute 'drums_verifier'`).
- The installer creates `/etc/drums/verifiers` (root, 0755); `osw.verifiers_dir` in drumsd.json overrides it.
- New doc `docs/custom-tasks.md`: the task format, the setup steps and who runs them, host files for setup, lab
  verifiers, one-time setup via a saved state.

## 0.4.2 (SDK 0.2.4), 2026-10-30 (internal line, before the v0.2 tags)

A patch release: fixes for what an outside user hit with 0.4.1. Same pins: drums-lab 15e29e4, drums-criu fbbd7c20a,
OSWorld 044bc339.

**Correctness**
- A quarantined env's episode is invalid everywhere. Before, `verify()` returned `valid=False` while the verdict said
  `valid` with no failed gate, strict `verify()` raised a self-contradictory message, the checker still ran, and
  `/v1/metrics` counted the episode as valid. Now the episode gets the failed gate `not_quarantined` (its detail names
  the reason), the verdict is `invalid`, the checker is not run (`score` None, `checker_skipped`), the reward carries
  `invalid_reasons`, and the metrics move a valid episode that is later quarantined (or OOM-killed) to `invalid`.
- `no_oom_kill` also covers the task setup and the time after the last step (from 0.5).

**Cleanup**
- Leases: envs and saved states nobody uses are reaped by drumsd (default 30 min idle; `idle_timeout=` and `ttl=` on
  create, fork and save; `lease` in drumsd.json). Metric `drumsd_lease_reaped_total`, counts in health and metrics.
- The SDK closes the envs a client created when the process exits (atexit), on SIGTERM/SIGHUP (only over default
  handlers), and at the end of `with drums.connect() as client:`. `connect(..., close_on_exit=False)` turns it off.
- `fork()` returns a `ForkResult`: the same list of children, plus `.state` (the saved state it made) and
  `.checkpoint`; also `env.last_state`. `fork(n, keep_state=False)` deletes that state when its last env closes.
  `with env.fork(n) as kids:` closes the children. `env.last_fork` still works and is deprecated.
- Retention (from 0.5): envs that ended valid keep a few-KB summary instead of a full archive (summaries capped at
  2 GiB); failed and invalid ones keep the full archive.
- Template-server logs live in their saved state's directory and leave the RAM-backed state dir with it; leftovers of
  0.4.1 are packed to disk when drumsd starts.
- Reboots (from 0.5): `drums-boot.service` and `drums-origin.service` bring the host back after a stop/start; the
  installer is idempotent and reuses the built CRIU. Envs left down or quarantined by the reboot no longer block
  re-provisioning the lost origin (409 "used by envs").

**API and SDK**
- Any operation on a destroyed env is HTTP 410 `env_gone` (SDK `EnvGone`, a `NotFound`); `DELETE` on it returns its
  record with 200; `env.close()` on it is a no-op. Wrong-state errors carry `code: "wrong_state"`; unknown ids are 404
  `not_found`.
- `drums.env()` (the 0.1 entry point) defaults to the installed image `osworld-ubuntu` (it was `clean`, which no
  install has).
- Docstrings name both vocabularies: env = slot, saved state = checkpoint, fork = branch, save = capture.

**Install and docs**
- The release tarball ships README, QUICKSTART, host requirements, the action and observation reference, the validity
  model, the lifecycle guide, examples, the OpenAPI spec and this changelog.
- The installer prints a progress line every 30 s during long steps, never prints the API token (it names
  `/etc/drums/token`), and explains that its CRIU sha256 differs per build.
- `/v1/metrics` says that its cost includes idle time since the window started (`cost_note`).

**Not changed**
- No new features beyond these. The per-env resource view (BPF/FUSE) of 0.5 is not included.
