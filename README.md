# drumsd

[![CI](https://github.com/Drums-Labs/drumsd/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Drums-Labs/drumsd/actions/workflows/ci.yml)

drumsd runs hundreds of isolated Linux desktops on one server for training and evaluating computer-use agents. It's
the host daemon behind [Drums](https://drums.run), and you can run it on your own machine.

Most setups boot one VM per desktop. drumsd boots the desktop once, checkpoints it with
[CRIU](https://github.com/Drums-Labs/drums-criu), and restores each environment from that checkpoint into its own
namespaces, cgroup and copy-on-write root. Creating, resetting or forking a desktop is a restore, not a boot, so
Chrome or LibreOffice come back where they were in seconds and the environments share the image's memory. Every
episode carries a validity verdict, so a reward from a broken desktop never reaches your trainer.

## Requirements

A fresh Ubuntu 24.04 x86_64 host with cgroup v2, 16 vCPU, 32 GiB RAM, a 150 GiB disk, and outbound HTTPS during the
install. More detail, and how many environments fit: [docs/host-requirements.md](docs/host-requirements.md).

## Install

Download `drums-release-<commit>.tar.gz` from the [releases page](https://github.com/Drums-Labs/drumsd/releases),
then on the host:

```bash
tar xzf drums-release-*.tar.gz
cd drums-release-*/
sudo ./install.sh
```

It takes 7 to 15 minutes and is safe to run again. Every input is pinned and checked, and the first mismatch stops
the install. When it finishes, the API listens on `http://127.0.0.1:7070` and the token is in `/etc/drums/token`
(root only). Options such as `--remote` and `--port` are in [docs/install.md](docs/install.md).

## First episode

From your laptop, open a tunnel (`ssh -L 7070:127.0.0.1:7070 your-host`) and install the SDK:

```bash
pip install drums-sdk
export DRUMS_URL=http://127.0.0.1:7070
export DRUMS_TOKEN=$(ssh your-host sudo cat /etc/drums/token)
```

Then create a desktop on an OSWorld task, act, fork the state into four copies and score each one:

```python
import drums

with drums.connect() as client:
    with client.create(task="e0df059f") as env:          # an OSWorld task id
        env.wait_valid()                                 # every gate of this episode passed
        env.step("pyautogui.hotkey('ctrl', 'alt', 't')")  # pyautogui code, or an action dict
        with env.fork(4, keep_state=False) as kids:      # 4 independent copies of this state
            for k in kids:
                r = k.verify(strict=False)               # the task's checker plus the validity verdict
                print(k.id, r.score, r.valid)
```

Only train on rewards where `valid` is `True`. A longer loop that can't leak environments is
[examples/rl_loop.py](examples/rl_loop.py).

## Docs

- [How it works](docs/architecture.md): checkpoints, template servers, slots, what a reset does, crash recovery
- [Validity](docs/validity.md) and [reward audit](docs/reward-audit.md): the gates on every episode and the checks on every reward
- [Custom tasks](docs/custom-tasks.md): your own setup steps, apps, data and Python checkers
- [Configuration](docs/configuration.md): every field of `/etc/drums/drumsd.json`
- [HTTP API](docs/api.md): routes and limits; the schema is [api/openapi.json](api/openapi.json)
- [Lifecycle](docs/lifecycle.md): leases, cleanup and records
- SDK and hosted docs: [console.drums.run/docs](https://console.drums.run/docs)

## Security

Desktops run in a hardened profile by default: their own user namespace and unprivileged uid range, seccomp, no
network, and the agent never gets root. The API binds to loopback and always needs the token. Isolation between
environments on a host is namespaces and cgroups, not a VM, so **one host should serve one tenant**. Details:
[docs/security.md](docs/security.md). To report a vulnerability, see [SECURITY.md](SECURITY.md).

## Status

Beta. Create, reset, step, screenshot, save, fork, verify, the gates, leases and crash recovery are covered by host
tests on every release. Only the pinned OSWorld Ubuntu image is supported, with no GPUs and no network inside the
desktop. Measured numbers, with their conditions, are on [bench.drums.run](https://bench.drums.run).

## Development

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Building on Linux runs everything; macOS can build and test `drumsd-core`, `drumsd-os` and `drums-pool` only. Which
tests gate which change, and how releases are cut: [CONTRIBUTING.md](CONTRIBUTING.md).

## License

Apache-2.0. Two dependencies are licensed differently and run as separate programs:
[drums-criu](https://github.com/Drums-Labs/drums-criu) is GPL-2.0 (the release ships its source next to the binary),
and the eBPF program of the opt-in procview (`crates/drumsd-linux/bpf/sysinfo.bpf.c`) is GPL-2.0-only OR MIT,
because the kernel requires a GPL-compatible license for the helpers it uses. The installer downloads OSWorld, its
Python dependencies and the desktop image under their own licenses; they aren't redistributed here.
