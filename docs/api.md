# HTTP API

Every route except `GET /healthz` needs `Authorization: Bearer <token>`. The full schema is
[`api/openapi.json`](../api/openapi.json), also served at `GET /openapi.json`. The SDK's env, saved state, fork and save
are this API's slot, checkpoint, branch and capture.

## Step-argument limit

One limit for an action (`POST /v1/slots/{id}/step`) and for a task's setup and postconfig
steps (`config`, `evaluator.postconfig`): a command string (a `command` given as a string, or one element of a
`command` list) is at most **8,192 characters**, a `command` list at most **256** elements, and pyautogui code at most
**16,384 characters**. These are the Drums gateway's numbers (Drums Cloud refuses an action over them today). Write a
larger file in chunks (the task factory writes 8,000 base64 characters per step). With `enforce_step_arg_limit`,
drumsd refuses an over-limit action or task with 400 and a body that names it:
`{"error": "action.command.5 is 60000 characters; the step-argument limit is 8192 characters ...", "code":
"step_arg_too_long", "field": "action.command.5", "limit": 8192, "length": 60000, "unit": "characters"}`. Without it
(the default, today's behaviour) the request goes ahead and the event log records `step_arg_over_limit`.

## Routes

| route | what it does |
|---|---|
| `GET /healthz` | liveness, no auth |
| `GET /v1/health` | host health: slots by state, template servers, admission, crash watch, state dir and record space, warnings |
| `GET /v1/metrics` · `POST /v1/metrics/reset` | aggregate metrics for the current window (latency, episodes by verdict, failures, cost) · start a new window |
| `GET /metrics` | the same as Prometheus text |
| `GET /openapi.json` | this API's schema |
| `GET /v1/checkpoints` · `POST /v1/checkpoints` | list checkpoints (installed images and saved states) · adopt a checkpoint made outside drumsd |
| `GET /v1/checkpoints/{id}` · `DELETE /v1/checkpoints/{id}` | one checkpoint · delete a saved state (`installed=true` for an image) |
| `GET /v1/slots` · `POST /v1/slots` | list envs (live ones by default) · create one from an image or saved state, optionally on a task |
| `GET /v1/slots/{id}` · `DELETE /v1/slots/{id}` | the slot record · destroy it (idempotent; a destroyed slot answers 410 `env_gone` elsewhere) |
| `POST /v1/slots/{id}/reset` | kill the tree and restore the checkpoint again: a new episode |
| `POST /v1/slots/{id}/step` | run an action in the desktop (pyautogui code or an action dict) |
| `GET /v1/slots/{id}/screenshot` | a 1920x1080 PNG of the desktop |
| `GET /v1/slots/{id}/gates` | the gate report of the current episode |
| `POST /v1/slots/{id}/capture` | save: dump the running env into a new checkpoint |
| `POST /v1/slots/{id}/branch` | fork: restore N children from the env's state |
| `POST /v1/slots/{id}/prefork` | dump ahead of time so a later fork of the same state is a restore only |
| `POST /v1/slots/{id}/quiescent` | wait until the tree is quiescent (what capture waits for) |
| `POST /v1/slots/{id}/task` | load an OSWorld or custom task into a running env |
| `POST /v1/slots/{id}/verify` | run the task's checker: score, validity, audit |
| `GET /v1/slots/{id}/metrics` | per-slot metrics |
| `POST /v1/slots/{id}/quarantine` · `POST /v1/slots/{id}/release` | take an env out of service with a reason · release it (then reset) |
| `GET /v1/tasks` · `GET /v1/tasks/{id}` | the OSWorld tasks the host knows, with their supported flag · one task |
| `GET /v1/verifiers` · `POST /v1/verifiers` | the uploaded lab verifiers · upload one (body: the Python source, `?name=` optional): stored by sha256 |
| `GET /v1/verifiers/{sha256}` · `DELETE /v1/verifiers/{sha256}` | one verifier's record · remove it |
| `POST /provision/{token}/setup/execute` | internal: one task setup step that needs root, run by drumsd as trusted provisioning, never by the agent |
| `POST /provision/{token}/verifier` | internal: one sandboxed checker call for the OSWorld helper of a running verify |

## Versions

`GET /v1/health` reports `version`, the Cargo crate version (`0.4.3` in release v0.2.2). That is the internal runtime
line the daemon came from, not the release tag. Releases are tagged `vX.Y.Z` on this repository, with matching
drums-criu and SDK tags; see [CHANGELOG.md](../CHANGELOG.md).
