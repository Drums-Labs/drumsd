# Reward audit

Every `POST /v1/slots/{id}/verify` reply (the SDK's `Reward`) carries an `audit` block that says how far this one
reward can be trusted. It is measured on the rollout, never assumed, and it never changes `score` or `valid`: a
trainer decides what to do with a flagged reward (drop it, down-weight it, or log it).

```python
r = env.verify()
r.score, r.valid          # as before
r.trusted                 # True only for a valid episode with a score and no audit flag (None on an older drumsd)
r.audit_flags             # e.g. ["scope_violation"]
r.audit["recheck"]        # {"ran": True, "score": 1.0, "agree": True, "seconds": 0.05}
```

| check | what runs | flag |
|---|---|---|
| checker | the first call's seconds and error class (`none`, `exception`, `timeout`, `bad_return`, `helper_failed`) | `checker_crash`, `checker_timeout` |
| recheck | the same checker a second time on the same state. Lab verifiers always; OSWorld evaluators only when they have no `postconfig` (whose actions could change the state) | `nondeterministic` |
| redundant | an independent checker the task declares: `evaluator.redundant = {"verifier", "function", "options"}` (options default to the primary's) | `redundant_disagree` |
| scope | the files under `evaluator.scope.roots` (scanned in the desktop as the desktop user, sha256 each) compared with `scope.manifest` (`{absolute path: sha256}` of the start state); a change, deletion or new file that no `scope.allow` glob covers | `scope_violation` (or `scope_unchecked` if the scan failed) |
| episode | the gate verdict and quarantine state | `invalid_episode`, `checker_skipped` |

- Each checker call has a deadline (`evaluator.deadline_s`, default 90 s; drumsd's own `osw.eval_timeout_s` still
  bounds the whole call). Over the deadline is a checker error of class `timeout`, never a score.
- The scope scan is a reward-hacking **signal**, not a security boundary: it runs with the desktop user's rights and
  ignores LibreOffice lock files and `__pycache__`.
- `reads`: `out_of_band` when every file the checker read came from drumsd's out-of-band reader and it ran no
  command in the desktop, else `in_band` (with `in_band`, the count of in-band calls). `read_error`: the first read the
  agent's input broke ([design/out-of-band-reads.md](design/out-of-band-reads.md)).
- Metrics: `drumsd_audit_total{trusted}`, `drumsd_audit_flag_total{flag}`, `drumsd_oob_reads_total{op,error_by}`.

### Scope mode `expect_only`: every side effect

`evaluator.scope = {"mode": "expect_only", "expected": [globs], "ignore": [globs], "roots": [paths]}` checks every
change the episode made, not only those under a few task folders. What it covers:

- **Roots.** It scans the whole home folder by default (`roots` defaults to `["~"]`). That includes app state: desktop
  settings (`~/.config/dconf`), browser profiles, office settings, recent files and the trash.
- **Start state.** The start state is scanned at the end of the task's setup, on this episode. It is kept on the host
  in the OSWorld helper's cache directory, keyed by env and process tree, so nothing in the desktop can change it. A
  restore whose setup runs again records a new one. An env made from a saved state (a fork child, or `from_state`)
  starts with the start state of the env the state was saved from: the diff covers everything since that setup,
  including what happened before the save. Start states older than two days are pruned, so an env made from an
  older saved state is `scope_unchecked`. A task can give `manifest` instead.
- **Violations.** Every file changed, created or deleted since the start that no `expected` glob covers is a
  violation: `scope_violation`.
- **No start state.** If no start state was recorded (an older drumsd, or a setup scan that failed), the result is
  `scope_unchecked`.
- **Ignored paths.** `~/.cache`, LibreOffice lock files and `__pycache__` are always ignored. A task adds its own
  `ignore` globs: measured runtime files that its apps rewrite on every run.
- **`~`** in roots and globs is the desktop user's home.
- **The reply.** It lists the diff counts (`diff`) and the paths outside the expected set (`changed`, `created`,
  `deleted`, up to 50 each). It also gives `expected_unchanged`, the expected globs that saw no change. That one is
  informational: whether the task was done is the checker's call.
- **`allow`** is accepted as a synonym of `expected`. A scope without `mode` works as before.
