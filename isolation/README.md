# Isolation tests within one tenant

Two harnesses that run against one drumsd host. Run them as root on the host, because they also read cgroup files and
`/proc` as the operator.

- `run_two_agent.py URL TOKEN OUT.json` runs the two-agent leak suite. Two envs of one tenant (A probes, B is the peer)
  act only through the SDK's execute action, the same way an agent would. There is one probe per channel:
  - filesystem: home, /tmp, /var/tmp
  - POSIX shared memory and SysV IPC
  - path and abstract unix sockets
  - TCP and UDP on loopback
  - network interfaces and instance metadata
  - process environment and command line, and signals
  - mount table and cgroup tree
  - inotify, fanotify and the kernel keyring
  - X11 windows and clipboard
  - CPU timing

  There are three fork probes, and a host-side check that every env runs in its own host uid range. A probe that
  needs B to set something up first checks that B can see it (the positive control). If that check fails, the result
  is INCONCLUSIVE, never PASS.
- `noisy_neighbor.py URL TOKEN ARM OUT.json [BACKGROUND_ENVS] [WINDOW_S]` runs the noisy-neighbor test. A measured env
  repeats a fixed workload (steps with screenshots, resets, forks). It runs first alone, then next to a hostile env
  that tries each of these in turn:
  - fork bomb
  - disk fill
  - memory hog
  - CPU hog
  - inode flood
  - thread flood

  The harness records the measured env's latencies, drumsd's health, host samples, and the hostile env's cgroup
  counters.

The tenant boundary between customers (one VM per tenant) is tested by `tenantvm/suite`.
