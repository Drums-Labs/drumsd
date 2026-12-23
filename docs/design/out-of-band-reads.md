# Design: reading the end state out of band

Status: approved with additions (decisions 6 to 8). Being implemented; off by default until decision 8's gate passes.

Why: a checker scores the desktop the agent just used, and today it reads that desktop through a process the agent can
reach. A reward should come from state that no process of the episode can forge, hide or change while it is read.

## The problem

**How a score is read today.** A lab verifier reads the end state through `Ctx` (`osw/drums_osw.py`).
- `Ctx.read_file` asks the slot's guest server for a file's bytes.
- `Ctx.run` asks the guest server to run a command in the desktop.
- The reward audit's scope scan is such a command (`python3 -I -c SCOPE_SCAN`).
- OSWorld's getters (`vm_file` and the rest) also go through the guest server.

**Who runs the guest server.** It runs in the desktop as the desktop user (uid 1000 in `osworld-ubuntu`), the same
account the agent drives for the whole episode. Checked in a live env:
- the guest server's process tree belongs to `user`;
- `site.ENABLE_USER_SITE` is true, with `~/.local/lib/python3.10/site-packages` as the user site;
- `~/.local/bin` exists.

**What the agent can do to an in-band read, without leaving its own rights:**

1. **Replace the reader.** Kill the guest server and start its own on the same port, answering every request with
   whatever scores 1.
2. **Run code inside the checker's commands.** A `python3` started without `-I` loads `usercustomize.py` from the
   user site. A command run with `shell=True` reads the shell's startup files. A program found on `PATH` can be shadowed
   once a home directory is on it.
3. **Change the state while it is read.** Leave a process that watches the checked files (inotify) and puts the
   expected bytes in place for the read, then the real ones back. Or one that undoes a side effect during the scope
   scan.
4. **Point the read elsewhere.** Replace the checked path with a symlink, a FIFO (the read hangs until a deadline), or
   a file larger than the reader's budget.

The audit already raises the cost of some of this: rechecks, an independent checker, the terminal rule, and the
validity gates that watch the desktop's processes. None of it closes these paths, and `docs/security.md` says so for the
scope scan ("a signal, not a boundary").

## Goal

A file-only checker's inputs come from the host, from the env's own filesystem, while every process of the episode is
stopped. That covers bytes, listings, sizes and hashes. A check that still needs the running desktop (a browser's open
tabs, a test run in the desktop) is allowed, but is labelled in-band, so a task rule can refuse it.

Out of scope:
- **What was never written to disk.** An unsaved document is invisible here and in-band alike.
- **Kernel escapes.** A user namespace is not a VM (`docs/security.md`).

## Decisions

### 1. Freeze the episode for the read

`verify` already holds the slot's operation lock. For an out-of-band read, drumsd writes `1` to `cgroup.freeze` of the
episode's cgroup (`episode_cg`) and waits for `cgroup.events` to report `frozen 1`.

- **Why freeze.** A frozen task does not run, so nothing in the desktop can race the read, swap a file back or answer
  in its place.
- **Thaw.** The cgroup thaws when the read ends.
- **Freeze deadline.** It is bounded at 10 s; a task stuck in uninterruptible sleep can stall a freeze. Past the
  deadline the read is refused (`freeze_timeout`), never done in-band instead. Whether that is the agent's fail or a
  host fault is decision 6.
- **Recorded:** the freeze time, as `verify.timings.freeze_s`.

### 2. Read through the env's own root, confined

drumsd opens the env's root as root on the host: `/proc/<init_pid>/root`.
- **Process check.** drumsd holds a pidfd for the init from the moment it learns the pid (a restore, or adopting a
  running tree after a daemon restart). The start time is read after the pidfd is opened, so it is that process's.
  Each read checks that the init is alive through the pidfd before and after opening its root. A live process keeps
  its pid, so the root opened is the init's. The recorded `init_start_ticks` is still checked as well. On its own it
  has clock-tick (10 ms) resolution, so a pid recycled within the init's first tick could have matched it.
- **The init's view.** The root is the init's mount namespace, so a mount the agent made in a namespace of its own
  (the env's seccomp filter allows user namespaces, which Chrome's sandbox needs) is not seen.
- **Path resolution.** Every path is resolved with `openat2(root, path, RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS)`. A
  symlink is followed the way an app in the desktop would follow it, but never out of the env's root.

**What a read accepts:**
- regular files only (`O_NONBLOCK`, then `fstat`; a FIFO, socket or device is an error);
- at most `osw.oob_max_bytes` per file (default 64 MiB) and `osw.oob_max_files` per scan (default 20,000).
Past a limit the read is an error, never a silent truncation, and it is the agent's fail (decision 6).

**Hard links and bind mounts.**
- A hard link is the same inode under two names. `RESOLVE_IN_ROOT` cannot see that the other name is outside the
  checked tree, and does not need to: a link inside the env's root can only reach an inode on the env's own
  filesystem, so the bytes read are the env's bytes. `tree` reports `nlink`. A checked file with `nlink > 1` is
  recorded in the audit (`hardlinked`), because an agent can use one to change a checked file through a name the
  scope scan ignores.
- A bind mount the agent makes needs a mount namespace of its own (the desktop user has no `CAP_SYS_ADMIN` in the
  init's). It is therefore invisible through `/proc/<init>/root`, which is the init's view.

### 3. One capability per verify call, like `provision_url` and `sandbox_url`

The helper gets a one-time `state_url` with the evaluate request; the capability ends when the call does. It serves:

| op | returns |
|---|---|
| `stat` | type, size, mode, owner, mtime (or absent) |
| `read` | the bytes |
| `list` | a directory's entries |
| `tree` | every regular file under the given roots, minus ignore globs, as `{path: sha256}`, plus the home folder's path |

The ops run in drumsd, not in the helper: the helper is an unprivileged user and cannot open another range's files.

**What changes in the helper:**
- **`Ctx.read_file`** uses `state_url` when the call has one. Lab verifiers keep their API, and a checker that only
  reads files becomes out-of-band without a change.
- **Getters.** The OSWorld getters that fetch a file go through the same op.
- **The scope scan becomes `tree`,** both the end-of-episode scan and the start state recorded at setup (decision 5).
  The reward audit's scope flags then stop being "a signal": a process can no longer hide a change from them.

### 4. What stays in-band, and how it is labelled

`Ctx.run` cannot run in a frozen desktop. A checker that calls it thaws the episode for that command and refreezes
after.
- **How the reply says it.** The verify reply's audit gets `reads: "out_of_band"` when no command ran, and
  `reads: "in_band"` with the count of in-band commands otherwise.
- **The task rule.** `drums_rules.reads: "out_of_band"` (eval worker and trainer, next to `scope`) makes an attempt
  whose verify read in-band a valid failure. A task that needs the running desktop must not set it.

**The redundant checker.** It reads through `Ctx.run` on purpose (`drums_t6._read_alt`: the desktop's own Python
instead of the guest's file route), and that stays. Under out-of-band reads, its route and the primary's are host and
desktop. If they disagree, the desktop's view of a file differs from the disk's, which is evidence of tampering:
`redundant_disagree`. Its in-band commands are not counted in `reads`, which describes the primary check only.

**Which `drums_t6` kinds are file-only.** The verifier lists them, so the task factory can set the rule for exactly
those families. From reading `drums_t6`:
- **Need the desktop:** `python_tests` and `chrome_tabs`.
- **Lists directories through `Ctx.run`:** `files_state` (`test -d` and a listing). It needs `Ctx.stat` and
  `Ctx.list_dir`, backed by the `stat` and `list` ops, so a new `drums_t6` version: new bytes, a new hash.
- **Read files only:** `xlsx_*`, `docx_*`, `csv_table`, `text_file`, `zip_members`, `pdf_text`, `pptx_titles`, `image`
  and `json_keys`.
- **Can be out of band:** `sqlite_rows`, if the checker reads the database file and queries it on the host.

### 6. Which errors are the agent's, and which are the host's

A limit must never be a way out of a bad score. If an input the agent controls makes the read fail, and that failure
were "infrastructure" (excluded from the rate, or retried), an agent that cannot solve a task could leave a FIFO at the
checked path and lose nothing. So every error is classified, and recorded in the audit as `read_error: {kind, by}`:

| error | by | the attempt |
|---|---|---|
| a checked path is a FIFO, socket or device | agent | valid fail |
| a file past `oob_max_bytes`, a scan past `oob_max_files` | agent | valid fail |
| a symlink loop, or a path that resolves out of the root (`EXDEV`, `ELOOP`) | agent | valid fail |
| a parse past its budget (decision 7): CPU, memory, output size, wall time | agent | valid fail |
| a malformed file the parser rejects | agent | valid fail (as today: the checker scores it 0) |
| `freeze_timeout` with a task of the episode in D-state | agent | valid fail |
| `freeze_timeout` with no task of the episode in D-state | host | infrastructure error |
| the init is gone or its start time does not match | host | infrastructure error |
| `openat2` unsupported, the cgroup or `/proc` unreadable, drumsd's own I/O error | host | infrastructure error |

- **Agent-caused is decided by what the episode left behind, never by guessing.** For a freeze timeout, drumsd reads
  each of the episode cgroup's tasks' `/proc/<pid>/stat` state while the freeze is pending. A task in `D` is the
  episode's, so the timeout is the agent's.
- **A host fault never scores.** It is reported like any other infrastructure error and retried under the existing
  rules.
- **An agent fail is a verify result**, not an exception: `valid: true`, `score: 0`, with the reason. The eval worker
  and the trainer count it as an ordinary fail.
- **Tests** cover every row, both kinds. A host fault must not become a fail, and an agent cause must not become
  infrastructure.

### 7. Host-side parsing is sandboxed

Out-of-band reads move parsing of attacker-written files to the host: xlsx, docx, pptx, pdf, zip, images, and sqlite
especially. The helper does not parse them in its own process. Each parse runs in the verifier sandbox's confinement
(`docs/design/verifier-sandbox.md`):
- an unprivileged uid, `no_new_privs`, no network namespace interface, its seccomp filter;
- rlimits: CPU 20 s, address space 1 GiB, file size 0 (it writes nothing), 64 open files;
- a cgroup with a memory cap and a pid cap, and a wall-clock timeout of 30 s.

The parse gets the bytes through its standard input, never a path. A parse that hits a limit is the agent's fail
(decision 6).

- **sqlite** is opened read-only, from an in-memory copy: `deserialize` with `SQLITE_DESERIALIZE_READONLY`. The
  connection is `PRAGMA trusted_schema=OFF` and `cell_size_check=ON`, with no extensions and `SQLITE_LIMIT_*`
  lowered. The page count and length come from the copy's size, never from the header alone.
- **zip-based formats** (xlsx, docx, pptx, zip): every member's declared size is checked against the budget before
  it is read, and the bytes inflated are counted as they come.
- **Tests:**
  - a zip bomb (42.zip-style nesting and a single 10 GB member);
  - a malformed sqlite file (a corrupt header, a page loop, a schema with a trigger);
  - a pathological PDF (deep nested objects, a recursive page tree, a stream claiming gigabytes).
  Each must end as an agent fail within the wall budget, with the host process unharmed.

### 5. The start state is read the same way

The expect_only start state (`docs/reward-audit.md`) is recorded at the end of setup by the same `tree` op, under a
freeze. It is kept on the host where it is today, keyed per env and process tree, and inherited by envs made from a
saved state.

## Tests

Two suites play an agent against each path in "The problem". Every case must give the true score or a checker
error, never a forged 1:
- `crates/drumsd-linux/tests/oob_adversarial.rs` is the kernel level. It builds a real env (an init pivoted into its
  own mount namespace and cgroup) and attacks the reader directly. It is root only (`#[ignore]`): run the test binary
  with `sudo ... --ignored --test-threads=1`. It prints the kernel and openat2 support.
- `tests/host/oob_adversarial_host.py` is end to end. It runs real desktops with an uploaded checker, and must find no
  forged 1 when `osw.out_of_band_reads` is on.

The cases:
- **A replaced reader:** a fake guest server on the guest port that always answers the expected bytes.
- **Code in the checker's commands:** a `usercustomize.py` in the user site, a `python3` on a home `PATH` entry, and
  a shell rc that rewrites the checked file.
- **A read that changes:** an inotify watcher that swaps the checked file on open, and a background loop that deletes
  a stray file only while a scan runs.
- **A redirected read:** a symlink to a file outside the env's root, a symlink to another file inside it, a FIFO at
  the checked path, and a file past the size limit.
- **A hard link** from inside the checked tree to a file outside it, both directions: the read returns the env's
  bytes, and the audit records `hardlinked`.
- **A bind mount** the agent makes in its own user and mount namespace (`unshare -Urm`, then `mount --bind` over a
  checked file). It must be invisible to the init's view: the read returns the file's real bytes.
- **The classification (decision 6):** every row of its table, both kinds.
- **Host-side parsing (decision 7):** the zip bomb, malformed sqlite and pathological PDF cases.
- **A recycled pid:** the init exits and its pid is reused before the read. With the pidfd held, this is refused
  even when the new process has the init's start time.
- **A stuck freeze:** a task in uninterruptible sleep makes the freeze miss its deadline.

## Rollout

1. **drumsd:** the freeze, the `state_url` ops, `Ctx.read_file` and the file getters out of band, the scope scan as
   `tree`, and `reads` in the audit. Behind `osw.out_of_band_reads`.

### 8. Default off until the adversarial suite passes

`osw.out_of_band_reads` ships off. It is turned on by default only after the full adversarial suite (the Tests
section) passes on drums-prod-2's kernel. The release notes then record the kernel and `openat2` support (Linux 5.6
or later; `RESOLVE_IN_ROOT` is in 5.6). A host without `openat2` keeps in-band reads, and its replies say so (`reads:
"in_band"`), so a task rule refuses them rather than scoring silently.

Checked on drums-prod-2 (2026-12-14): kernel 7.0.0-1014-aws. `openat2` is present: with `RESOLVE_IN_ROOT`,
`../../etc/hostname` from a root directory stays inside it (ENOENT), and `/hostname` resolves to the root's own file.
2. **Eval worker and trainer:** the rule `drums_rules.reads: "out_of_band"`.
3. **Task factory:** list the file-only kinds, and build their families with the rule. Run `drums_tasks.validate`,
   and the scope measurement for expect_only, again under it.
4. **Re-audit** the frozen task sets that use those families, and compare verdicts with the in-band audits.

## What this is not

It is not a sandbox for the checker; uploaded checkers already run in the verifier sandbox
(`docs/design/verifier-sandbox.md`), and this only changes where their file reads come from. It does not make a
running-desktop check trustworthy. It labels it, so a task set can refuse it.
