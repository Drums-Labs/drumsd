# Bring your own computer image (profile `oci`)

A Docker/OCI image whose own start brings up an X11 desktop (Xvfb + a window manager, under supervisord or similar)
can be a Drums template: drumsd restores desktops from a CRIU checkpoint of that image's running desktop, as it does
for the OSWorld image. This page covers how, what is kept, what differs from `docker run`, and what to do when an
image does not checkpoint.

Proven on AgentEnv's `desktop-benchlab` computer (ubuntu-24.04 + XFCE + supervisord + cua-driver + two apps).

## What runs

- **The image, unchanged.** `sharedos_rootfs.oci import` flattens the image (a `docker save` or OCI archive, or
  `--docker REF`) layer by layer with the OCI whiteout rules into one ext4 file (fixed UUID and timestamps, so the
  same image gives the same bytes and sha256). It is mounted read-only (`oci attach`, sha256 checked) as the
  slots' lower layer, idmapped like the OSWorld image.
- **The image's own start.** Its `Entrypoint` + `Cmd`, as its `User` (root or the desktop user), in its `WorkingDir`,
  with its `Env`, then the template's `oci.env`, then Drums' own variables. Drums waits for the X socket of the
  image's `DISPLAY`.
- **A Drums guest shim** on the guest port (5000), from the image's own `python3` (standard library only, passed as
  `-c` text; nothing is added to the image). It serves the OSWorld guest routes drumsd and the SDKs use
  (`/platform`, `/screenshot`, `/execute`, `/file`, `/setup/launch`, `/setup/upload`, ...) as the desktop user, so
  drumsd's step, screenshot, exec and state-hash gate work. Screenshots come from libX11 through ctypes. When the
  image has no pyautogui, a small compatible module that drives xdotool is put on the commands' PYTHONPATH.
- **Optional: a root exec channel** (`oci.root_exec_port`), the same shim as root in the image's WorkingDir. It
  answers only a bearer token from a root-only host file, and the token sits in that process's environment only.
  This is `docker exec` for harnesses that need root (AgentEnv writes its clock config through it).
- **Optional: a control-token proxy** (`oci.control_proxy`, below).
- **Readiness probes** (`oci.ready`): loopback HTTP URLs that must answer (status < 500) before provisioning
  succeeds, e.g. the image service's card.

All of it runs in the usual Drums slot: its own namespaces, cgroup limits, hardened profile (user namespace, no new
privileges, capability bounding set, seccomp).

## Making templates

```
# once per image
python3 -m sharedos_rootfs.oci import --docker IMAGE@sha256:... --out /var/lib/drums-byo/NAME
sudo install/byo_bringup.py prepare --import-record /var/lib/drums-byo/NAME.json --mount /mnt/byo-NAME \
    --rootfs-config /etc/drums/rootfs-config-byo.json --drumsd-config /etc/drums/drumsd.json \
    --ready-http http://127.0.0.1:18765/.well-known/agent-env.json \
    --root-exec-port 5001 --extra-port 18765 --control-proxy 18766:18765
sudo systemctl restart drumsd
# once per deploy environment (a JSON object of the variables the image's start must see)
sudo install/byo_bringup.py template --id NAME-v1 --slot 1 --env-json v1.json \
    --drumsd-config /etc/drums/drumsd.json --record bringup-v1.json --agentenv-ready 18765
```

`template` provisions the slot cold, waits for the shim, the probes and (with `--agentenv-ready`) AgentEnv's
computer-ready status, then snapshots, adopts the checkpoint and checks one desktop from it against every gate.
Each step's seconds go to `--record`.

drumsd hashes the runtime sources when it starts. After changing `sharedos_rootfs`, restart drumsd before making
templates.

## What differs from `docker run`, and why

| | `docker run` | Drums template |
|---|---|---|
| Deploy environment | read by the image's start, per container | **baked into the template**: one template per distinct environment (the AgentEnv provider picks the template whose `template_env` equals the deploy's baked keys and refuses any other) |
| AgentEnv control token | per deploy, in the start's environment | the start gets a **template-only** token; the control proxy admits each deploy's own (below) |
| Network | bridge + egress | **none**: the slot's netns has only `lo`. The image's egress proxy and clock follower run but reach nothing (the follower's failure is a warning in AgentEnv) |
| Go services | MPTCP where the kernel has it | `GODEBUG=multipathtcp=0`: CRIU cannot dump MPTCP sockets |
| `/etc/hosts`, `/etc/resolv.conf`, `/etc/hostname`, `/.dockerenv` | written by Docker | `/etc/hosts` gets localhost when the image has none; `/etc/mtab` -> `/proc/mounts`; hostname from the image's `/etc/hostname` (else `drums-desktop`); no resolv.conf, no `.dockerenv` |
| Device nodes in layers | created | skipped (counted in the import record); `/dev` is the slot's |
| Open TCP connections at snapshot | n/a | closed on restore (`--tcp-close`): clients reconnect (AgentEnv's do) |
| Clocks | real | a restored desktop's processes resume at restore time: wall clock jumps forward from the snapshot |
| A fork | n/a | children inherit the parent's state, including a deploy token admitted in it |

### The control-token proxy

An AgentEnv computer's driver reads its control-token digest from the environment once, when it starts, and from
then on guards its framework routes with it. A restored desktop keeps the template's process, so it cannot take a
new deploy's token. With `oci.control_proxy {listen, upstream, token_file}`:

- the image's start gets `AGENTENV_CONTROL_TOKEN_SHA256` of a template-only token (from the root-only `token_file`);
- a root proxy on `listen` (the port drumsd forwards; `upstream` is not forwarded) passes every request through
  unchanged, except one whose bearer token hashes to the digest in `/run/drums-control/sha256`: its Authorization
  header is replaced with the template's token;
- the AgentEnv provider writes the deploy's digest there through the root channel after every create and reset
  (`control_digest_path`, `port_map = {18765 = 18766}`);
- inside the desktop, an nft rule sends non-root connections to `upstream` on any local address to the proxy, so a
  task's own code that calls the driver on `127.0.0.1:18765` with the deploy token works as under Docker.

The driver keeps its own semantics: its card and MCP answer anyone, and its framework routes refuse any other
token. With no digest written yet, they refuse everything, so a missed admission fails closed. Neither the template
token nor the root channel's token can be read by the desktop user. The nft rule is applied before the slot drops
`CAP_NET_ADMIN`. It travels with the checkpoint as `netns.nft`, and drumsd's restore hook replays it into the fresh
namespace of a `netns_fast` restore, which CRIU would otherwise leave empty.

## CRIU fidelity on the AgentEnv image

Measured on c8i.4xlarge with drumsd from this branch:

- **cua-driver survives restore.** After create, reset and fork, AgentEnv's computer-ready check passes every
  check: display 1920x1080, capture, the pinned cua-driver executable, "66 tools, as pinned", app benchlab, app
  bench-sentinel.
- **The apps survive restore.** benchlab and bench-sentinel are Python apps with no Electron. benchlab-solve
  mb-10/mb-11/ir-01 pass through AgentEnv on restored desktops (see the run record).
- **Electron is not exercised by this image.** Chromium-based apps on the OSWorld image restore under the same
  CRIU build (Chrome layer, #148), but an Electron app in a BYO image is untested here. Expect the same constraints
  as Chrome: GPU off (Drums sets `LIBGL_ALWAYS_SOFTWARE`), sandbox namespaces inside the tree, no open external
  connections.
- **Snapshotting MPTCP sockets fails.** CRIU refuses them (`inet: Unsupported proto 262`). The profile turns MPTCP
  off for Go programs; a non-Go program that opens MPTCP sockets on purpose cannot be checkpointed.

## Measured (AgentEnv `desktop-benchlab`, f48408d1)

One c8i.4xlarge (16 vCPU, 32 GiB) running drumsd from this branch. The AgentEnv orchestrator runs on another host
in the same VPC and reaches it through an SSH tunnel. Docker numbers are from the same orchestrator with local
Docker on a c8i.24xlarge (96 vCPU).

| | Drums (16 vCPU) | AgentEnv local Docker (96 vCPU) |
|---|---|---|
| benchlab-solve mb-10, mb-11, ir-01, x3 | 9/9 passed | 9/9 passed |
| task time per trial, p50 (range) | 19.4 s (19.0-19.5) | 23.1 s (22.6-23.7, one outlier of 152 s) |
| wall per trial, p50 | 23.7 s | 27.6 s |
| desktop deploy step (`env`) | 0.6 s | 4.4 s (one run's log) |
| template: cold start to fully ready / snapshot | 4-9 s / about 2.2 s | n/a |
| create / reset / fork, one desktop | 0.21-0.26 s / 0.20 s / 1.8 s | n/a |
| N=100 desktops up at once, Docker's ready check (xfwm4 + xfdesktop + X socket) | all 100 within 7.1 s (p50 4.9 s) | all 100 within 12.4 s (p50 10.1 s) |
| N=100, all gates valid (drumsd's 5 s alive window included) | 12.2 s | n/a |
| N=100 reset to ready (Docker: remove and start again) | 5.4 s | 18.8 s |
| idle memory per desktop | about 79 MiB (cgroup) | n/a |

The task time is bounded by the grader container, which runs on local Docker in both cases (its `pack` step takes
about 17.5 s). Of the desktop's own steps, the deploy (`env`) takes 0.6 s on Drums against 4.4 s on Docker.

## When an image does not checkpoint

drumsd serves only checkpointed desktops. If `template` fails at `snapshot` for an image (the dump log names the
resource), the options are, in order:

1. Turn the feature off in the template's environment, as the profile does for Go's MPTCP.
2. Keep that process out of the template and start it after restore. Not built yet.
3. Cold boot. `template --record` reports `cold_start_s`, the image's start to fully ready in a Drums slot (4-9 s
   for the AgentEnv image on c8i.4xlarge), but drumsd has no cold-boot desktop API. Such an image stays on its
   harness's container provider (AgentEnv local Docker) until one exists.
