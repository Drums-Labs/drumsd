//! drumsd configuration (one JSON file).

use serde::{Deserialize, Serialize};
use std::path::PathBuf;

fn d_true() -> bool {
    true
}
fn d_listen() -> String {
    "127.0.0.1:7070".into()
}
fn d_guest_port() -> u16 {
    5000
}
fn d_alive() -> f64 {
    5.0
}
fn d_incr_depth() -> u32 {
    8
}
fn d_daemon_weight() -> u32 {
    1000
}
fn d_prefork_window() -> f64 {
    0.1
}
fn d_prefork_age() -> f64 {
    120.0
}
fn d_restore_weight() -> u32 {
    10000
}
fn d_conc() -> usize {
    4
}
fn d_attempts() -> u32 {
    3
}
fn d_range() -> (u32, u32) {
    (100, 2000)
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Config {
    #[serde(default = "d_listen")]
    pub listen: String,
    /// The Python runtime's state dir (slot<N>/ directories live here; shared with the Python verbs).
    pub state_dir: PathBuf,
    /// drumsd's own journal (slot and checkpoint records, events.jsonl).
    pub journal_dir: PathBuf,
    /// Read-only lower layer (the attached OSWorld image).
    pub lower: PathBuf,
    pub image_sha256: String,
    /// Checkout whose `sharedos_rootfs/` the slots were made by (source hash, and the reused `capture` verb).
    pub py_src: PathBuf,
    /// SHAREDOS_ROOTFS_CONFIG for the reused Python verbs.
    pub py_config: PathBuf,
    pub python: Option<PathBuf>,
    /// Our CRIU fork binary (template servers, private restores, the capture verb's dump).
    pub criu: PathBuf,
    pub vcpus: u32,
    pub memory_mib: u64,
    /// Swap per env (memory.swap.max), MiB. 0 (default) = none. Needs host swap to have any effect.
    #[serde(default)]
    pub swap_mib: u64,
    /// The per-env memory/CPU view mount (`drumsd procview`). Checkpoints whose mount table binds its files are
    /// restored with those binds re-made from here; health warns when it is not live.
    #[serde(default = "d_procview")]
    pub procview_dir: PathBuf,
    /// Guest-server port of slot N = port_base + N (as the Python runtime and the final-comparison harness).
    pub port_base: u16,
    #[serde(default = "d_guest_port")]
    pub guest_port: u16,
    /// Extra forwarders: (host base, guest port); slot N listens on base + N.
    #[serde(default)]
    pub extra_ports: Vec<(u16, u16)>,
    /// Slot numbers drumsd allocates from (inclusive start, exclusive end).
    #[serde(default = "d_range")]
    pub slot_range: (u32, u32),
    #[serde(default = "d_conc")]
    pub max_concurrent_restores: usize,
    /// comms that exit by themselves with no restore (measured by a no-restore control on this recipe).
    #[serde(default)]
    pub natural_exits: Vec<String>,
    #[serde(default = "d_alive")]
    pub alive_after_s: f64,
    #[serde(default = "d_attempts")]
    pub max_attempts: u32,
    /// Warm spare upper/work dirs (false = copy upper.snap on the critical path, for A/B measurement).
    #[serde(default = "yes")]
    pub warm_upper: bool,
    /// Two leaf cgroups per slot: a reset kills the old tree without waiting and restores into the other leaf.
    #[serde(default = "yes")]
    pub async_kill: bool,
    /// `--empty-ns net` + lo brought up by the hook instead of CRIU's ip/iptables restore (which execs ip and
    /// iptables-restore for every network namespace of the tree, ~70 ms of a Chrome desktop restore). The netns gate
    /// still compares links, addresses and routes with the dump. Default on since sota/t2; false = CRIU's restore.
    #[serde(default = "yes")]
    pub netns_fast: bool,
    /// Lift cpu.max while CRIU restores (every restored task is stopped) and put it back in the pre-resume action,
    /// before any restored task runs; the cgroup gate proves the limits afterwards. Default on since sota/t2: the
    /// restore is no longer throttled to the env's own 4 vCPU.
    #[serde(default = "yes")]
    pub restore_cpu_boost: bool,
    /// cpu.weight of the slot cgroup from the start of a restore (reset, create, fork child) to the end of its task
    /// setup, and of the parent's slot cgroup during a capture's dump; put back to the default (100) after. Every slot
    /// has weight 100, so on a CPU-saturated host a restore got about 1/N of the CPU the N busy envs share (CRIU
    /// restore 1.5 s at 128 desktops vs 0.3 s idle, sota/t2 W2). 0 = off (no cpu.weight write). Default 10000.
    #[serde(default = "d_restore_weight")]
    pub restore_cpu_weight: u32,
    /// A prefork (POST /v1/slots/:id/prefork) nobody claimed with a fork within this many seconds is discarded.
    #[serde(default = "d_prefork_age")]
    pub prefork_max_age_s: f64,
    /// Quiet window of a prefork's capture (a fork's is quiesce.window_s); see Manager::prefork.
    #[serde(default = "d_prefork_window")]
    pub prefork_quiesce_window_s: f64,
    /// cpu.weight drumsd writes on its own cgroup at start (its gates, capture verbs and dumps run there); 0 = leave it.
    #[serde(default = "d_daemon_weight")]
    pub daemon_cpu_weight: u32,
    /// Captures run through resident `sharedos_rootfs.capture serve` workers instead of one Python process each; a
    /// worker that fails falls back to the process run. false = a process per capture (sota/t2).
    #[serde(default = "yes")]
    pub resident_capture_verb: bool,
    /// Incremental capture: every restore clears its tree's soft-dirty bits before any task runs (pre-resume), every
    /// dump keeps tracking (`--track-mem`), and a capture is dumped on top of the env's last base (the images it was
    /// restored from or last captured into, `--prev-images-dir`), writing only the pages written since. The parent
    /// chain is pinned into the new checkpoint as hard links. A failed incremental dump is retried in full. false =
    /// every capture is a full dump (sota/t2).
    #[serde(default = "yes")]
    pub incremental_capture: bool,
    /// Longest parent chain an incremental capture may make; at this depth the next capture is a full dump.
    #[serde(default = "d_incr_depth")]
    pub incremental_max_depth: u32,
    /// drums-criu app-compat build: name `--nested-pidns` on restore (dump side is the capture verb's), so sandboxed
    /// apps (Chrome, Electron) that nest pid/user/net namespaces restore.
    #[serde(default)]
    pub nested_pidns: bool,
    /// CRIU log level for dumps (the capture verb's --dump-log-level), restores and template servers. 3 (default)
    /// keeps every pr_info line, which is all the gates read; 4 adds the debug lines (~250k per desktop dump, about
    /// 0.1 s of each dump and each restore). The verb refuses below 3.
    #[serde(default = "d_criu_log")]
    pub criu_log_level: u8,
    /// The `no_app_crash` gate: watch the kernel's process events for exits by crash signal (SIGSEGV, SIGILL, ...) in
    /// env trees. On by default; drumsd refuses to start when it cannot open the watch. Turn it off only on a host
    /// whose rewards nobody trains on: without it, an env whose app crashed can return a valid reward.
    #[serde(default = "d_true")]
    pub crash_watch: bool,
    /// Known defects of the env image: an app that crashes on its own whatever the agent does. A crash of one of these
    /// processes is the host's (`invalid_by: "host"`, labelled `env_defect:<process>`), never the agent's. The episode
    /// stays invalid. Each entry names the exact process (its kernel comm, at most 15 bytes, no globs), why, and the
    /// issue or change that tracks the fix. Default: the defects of the installed image (see `default_env_defects`).
    #[serde(default = "default_env_defects")]
    pub crash_env_defects: Vec<EnvDefect>,
    /// File holding the API bearer token (generated at install, mode 0600). Every route except `GET /healthz` needs
    /// `Authorization: Bearer <token>`. drumsd refuses to start without one.
    pub token_file: Option<PathBuf>,
    /// Allow a non-loopback `listen` address. Off by default: the API is bound to localhost unless this is set.
    #[serde(default)]
    pub allow_remote: bool,
    /// OSWorld task setup and checkers (the pinned OSWorld checkout run by an unprivileged helper).
    pub osw: Option<OswConfig>,
    /// Uploaded lab verifiers: the store and the sandbox they run in (docs/design/verifier-sandbox.md).
    #[serde(default)]
    pub verifiers: VerifiersConfig,
    /// Refuse (400 `step_arg_too_long`) an action, or a task whose setup or postconfig steps, carry a command string
    /// longer than the step-argument limit (drumsd_core::limits: 8192 characters per string, 256 argv items, 16384
    /// characters of pyautogui code; the gateway's numbers). Off (default): today's behaviour, and an over-limit task
    /// is only recorded (event `step_arg_over_limit`), so an operator sees which clients would be refused.
    #[serde(default)]
    pub enforce_step_arg_limit: bool,
    /// Host price in USD per hour (on-demand or what the operator pays), for the cost metrics. 0 = cost not reported.
    #[serde(default)]
    pub host_usd_per_hour: f64,
    /// Capture readiness: before every capture (save, fork) the tree must be quiescent, and the dump must match it.
    #[serde(default)]
    pub quiesce: QuiesceConfig,
    /// Admission control (memory, memory pressure, state tmpfs space) for create, capture and fork.
    #[serde(default)]
    pub admission: drumsd_core::admission::AdmissionConfig,
    /// Where records of destroyed envs, deleted states and rejected dumps go (one .tar.zst each). Must be on disk,
    /// not the state tmpfs. Default: `<parent of journal_dir>/forgotten`.
    #[serde(default)]
    pub forgotten_dir: Option<PathBuf>,
    /// Cap over every kept record of both classes: None (default) sets no such cap; a number deletes the oldest
    /// records (summaries and full) beyond it. Setting it is an explicit cap, so it may delete failure records.
    #[serde(default)]
    pub forgotten_max_gib: Option<f64>,
    /// What is kept of a destroyed env, and the per-class caps (see docs/architecture.md, "Retention of destroyed-env records").
    #[serde(default)]
    pub retention: RetentionConfig,
    /// Health warns when `forgotten_dir` holds more than this (default 50 GiB).
    #[serde(default = "d_forgotten_warn")]
    pub forgotten_warn_gib: f64,
    /// Restores and captures are refused (a clear `state_dir_full` error, never a half-written upper layer) when
    /// the state dir has less free space than this (default 1024 MiB).
    #[serde(default = "d_state_min_free")]
    pub state_min_free_mib: u64,
    /// Health warns when the state dir's free space falls below this percentage (default 15).
    #[serde(default = "d_state_warn_pct")]
    pub state_warn_free_pct: f64,
    /// Leases: envs and saved states nobody uses are reaped (see `drumsd_core::lease`).
    #[serde(default)]
    pub lease: LeaseConfig,
}

/// `lease` in the config file: the defaults for envs and saved states (create, fork and save can override them).
/// `null` or 0 turns a limit off.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct LeaseConfig {
    /// An env nobody used (no API request naming it) for this long is destroyed. Default 1800 s.
    #[serde(default = "d_env_idle")]
    pub env_idle_timeout_s: Option<f64>,
    /// An env is destroyed this long after it was created. Default none.
    #[serde(default)]
    pub env_ttl_s: Option<f64>,
    /// A saved state with no env made from it for this long is deleted. Default 1800 s.
    #[serde(default = "d_state_idle")]
    pub state_idle_timeout_s: Option<f64>,
    /// A saved state is deleted this long after it was made (once no env made from it exists). Default none.
    #[serde(default)]
    pub state_ttl_s: Option<f64>,
    /// How often the reaper looks (default 15 s).
    #[serde(default = "d_reap")]
    pub reap_interval_s: f64,
}

impl Default for LeaseConfig {
    fn default() -> Self {
        LeaseConfig { env_idle_timeout_s: d_env_idle(), env_ttl_s: None, state_idle_timeout_s: d_state_idle(), state_ttl_s: None, reap_interval_s: d_reap() }
    }
}

impl LeaseConfig {
    pub fn env(&self) -> drumsd_core::lease::Lease {
        drumsd_core::lease::Lease::resolve(None, None, drumsd_core::lease::Lease { idle_timeout_s: self.env_idle_timeout_s, ttl_s: self.env_ttl_s })
    }
    pub fn state(&self) -> drumsd_core::lease::Lease {
        drumsd_core::lease::Lease::resolve(None, None, drumsd_core::lease::Lease { idle_timeout_s: self.state_idle_timeout_s, ttl_s: self.state_ttl_s })
    }
}

fn d_env_idle() -> Option<f64> {
    Some(1800.0)
}
fn d_state_idle() -> Option<f64> {
    Some(1800.0)
}
fn d_reap() -> f64 {
    15.0
}

/// `retention` in the config file.
#[derive(Debug, Clone, PartialEq, serde::Deserialize, serde::Serialize)]
#[serde(deny_unknown_fields)]
pub struct RetentionConfig {
    /// `failures_full` (default): failed, invalid, quarantined and rejected envs keep a full archive, valid envs a
    /// small summary. `keep_all`: every env keeps a full archive.
    #[serde(default)]
    pub mode: drumsd_linux::forget::Mode,
    /// Summaries beyond this many GiB are deleted, oldest first (default 2).
    #[serde(default = "d_summary_max")]
    pub summary_max_gib: Option<f64>,
    /// Full records beyond this many GiB are deleted, oldest first. Default None: failure records are never pruned.
    #[serde(default)]
    pub full_max_gib: Option<f64>,
}

impl Default for RetentionConfig {
    fn default() -> Self {
        RetentionConfig { mode: Default::default(), summary_max_gib: d_summary_max(), full_max_gib: None }
    }
}

fn d_summary_max() -> Option<f64> {
    Some(2.0)
}
fn gib(g: f64) -> u64 {
    (g.max(0.0) * (1u64 << 30) as f64) as u64
}

impl Config {
    /// The caps the retention policy sets, in bytes.
    pub fn forget_caps(&self) -> drumsd_linux::forget::Caps {
        drumsd_linux::forget::Caps {
            summary: self.retention.summary_max_gib.map(gib),
            full: self.retention.full_max_gib.map(gib),
            total: self.forgotten_max_gib.map(gib),
        }
    }
}

fn d_procview() -> PathBuf {
    drumsd_linux::procview::MOUNTPOINT.into()
}
fn d_forgotten_warn() -> f64 {
    50.0
}
fn d_state_min_free() -> u64 {
    1024
}
fn d_state_warn_pct() -> f64 {
    15.0
}

impl Config {
    pub fn forgotten_dir(&self) -> PathBuf {
        self.forgotten_dir
            .clone()
            .unwrap_or_else(|| self.journal_dir.parent().map(|p| p.join("forgotten")).unwrap_or_else(|| self.journal_dir.join("forgotten")))
    }
}

/// Capture readiness (see `drumsd_core::quiesce`). A capture waits until the slot's tree shows no task leaving and
/// no process or thread starting or exiting for `window_s`, dumps it, and rejects the dump if CRIU's seized tree
/// differs from the quiescent sample or a dumped process exits in the source right after; it then waits and dumps
/// again, at most `max_attempts` dumps within `timeout_s`. Otherwise the capture fails with `not_quiescent`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct QuiesceConfig {
    #[serde(default = "d_q_window")]
    pub window_s: f64,
    #[serde(default = "d_q_timeout")]
    pub timeout_s: f64,
    #[serde(default = "d_q_poll")]
    pub poll_ms: u64,
    #[serde(default = "d_q_attempts")]
    pub max_attempts: u32,
    /// Optional: hold the new checkpoint until this many seconds after the dump started before the source check
    /// (catches a process that sits idle and then exits within that time; costs up to that much per capture). 0 = the
    /// check runs as soon as the checkpoint is adopted.
    #[serde(default)]
    pub confirm_s: f64,
    /// Prove the window from the kernel's process events (drumsd_linux::activity) when they cover it, so a tree that
    /// has been quiet for the window already is captured at once; false = always sample the full window.
    #[serde(default = "yes_q")]
    pub events: bool,
}

fn yes_q() -> bool {
    true
}

impl Default for QuiesceConfig {
    fn default() -> Self {
        QuiesceConfig { window_s: d_q_window(), timeout_s: d_q_timeout(), poll_ms: d_q_poll(), max_attempts: d_q_attempts(), confirm_s: 0.0, events: true }
    }
}

fn d_criu_log() -> u8 {
    3
}

fn d_q_window() -> f64 {
    1.0
}
fn d_q_timeout() -> f64 {
    30.0
}
fn d_q_poll() -> u64 {
    50
}
fn d_q_attempts() -> u32 {
    3
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct OswConfig {
    /// Python of the OSWorld venv.
    pub python: PathBuf,
    /// drums_osw.py (setup / evaluate / stage).
    pub helper: PathBuf,
    /// OSWorld checkout at the pinned commit.
    pub osworld_dir: PathBuf,
    /// Shared download cache (OSWorld layout: <cache>/<task id>/...).
    pub cache_dir: PathBuf,
    /// The helper runs as this uid/gid (never root).
    pub uid: u32,
    pub gid: u32,
    #[serde(default = "d_setup_t")]
    pub setup_timeout_s: u64,
    #[serde(default = "d_eval_t")]
    pub eval_timeout_s: u64,
    /// sudo password of the image's user (OSWorld's `client_password`).
    #[serde(default = "d_pw")]
    pub client_password: String,
    /// Lab verifiers (`"func": "drums_verifier"` evaluators): NAME.py files owned by root (docs/custom-tasks.md).
    /// None = the helper's default, /etc/drums/verifiers.
    #[serde(default)]
    pub verifiers_dir: Option<PathBuf>,
    /// The only host directory a task's `upload_file` setup step may read (a file under it, symlinks resolved).
    /// None = /var/lib/drums/assets.
    #[serde(default)]
    pub assets_dir: Option<PathBuf>,
    /// Read the end state out of band (docs/design/out-of-band-reads.md): lab verifiers' file reads come from the env's
    /// own root, read by drumsd while the episode is frozen. Off until the adversarial host suite passes.
    #[serde(default)]
    pub out_of_band_reads: bool,
    /// The most bytes one out-of-band read may return; a bigger file is the agent's failure.
    #[serde(default = "d_oob_bytes")]
    pub oob_max_bytes: u64,
    /// The most files one out-of-band tree may list; more is the agent's failure.
    #[serde(default = "d_oob_files")]
    pub oob_max_files: usize,
    /// How long a freeze may take before the read fails (the agent's if a task of its episode is stuck in D state).
    #[serde(default = "d_oob_freeze")]
    pub oob_freeze_s: f64,
}

fn d_oob_bytes() -> u64 {
    64 << 20
}
fn d_oob_files() -> usize {
    20_000
}
fn d_oob_freeze() -> f64 {
    10.0
}

pub const DEFAULT_ASSETS_DIR: &str = "/var/lib/drums/assets";

/// A known defect of the env image (`crash_env_defects`).
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EnvDefect {
    /// The exact kernel comm of the process that crashes (truncated by the kernel to 15 bytes).
    pub process: String,
    pub reason: String,
    pub link: String,
}

/// The installed image's known defects. Remove an entry in the change that fixes it.
pub fn default_env_defects() -> Vec<EnvDefect> {
    vec![EnvDefect {
        process: "gnome-control-c".into(),
        reason: "Settings dies of SIGSEGV at launch: no UPower daemon on the env's system bus".into(),
        link: "https://github.com/Drums-Labs/drumsd/issues/62".into(),
    }]
}

/// The verifier store and sandbox (docs/design/verifier-sandbox.md). Every field has a default.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(default)]
pub struct VerifiersConfig {
    /// Uploaded verifiers, by sha256 (root-owned).
    pub store_dir: PathBuf,
    /// Largest upload, in bytes.
    pub max_bytes: usize,
    /// The unprivileged identity a checker runs as (never 0; the installer creates `drums-verify`). Default nobody.
    pub uid: u32,
    pub gid: u32,
    /// The checker's Python. None = `osw.python` (the checker venv).
    pub python: Option<PathBuf>,
    /// What a checker sees, read-only. None = /usr, /lib*, /bin, /sbin, /etc/ld.so.cache, /etc/localtime and the venv.
    pub ro_paths: Option<Vec<PathBuf>>,
    /// The cgroup that holds one cgroup per checker call. None = `<slot pool scope>/drums-verify`.
    pub cgroup_parent: Option<PathBuf>,
    /// Where each call's (empty, host-side) root directory is made.
    pub run_dir: PathBuf,
    /// Also run verifiers named by file (`/etc/drums/verifiers`) in the sandbox. Off = today's host-side path for them.
    pub sandbox_named: bool,
    pub budget: drumsd_linux::vsandbox::Budget,
}

impl Default for VerifiersConfig {
    fn default() -> Self {
        VerifiersConfig {
            store_dir: PathBuf::from(drumsd_core::verifiers::DEFAULT_STORE_DIR),
            max_bytes: drumsd_core::verifiers::DEFAULT_MAX_BYTES,
            uid: 65534,
            gid: 65534,
            python: None,
            ro_paths: None,
            cgroup_parent: None,
            run_dir: PathBuf::from("/run/drums/verifiers"),
            sandbox_named: false,
            budget: Default::default(),
        }
    }
}

impl VerifiersConfig {
    /// The checker's python and what it sees (the venv directory of `python` is added to the allow list).
    pub fn python_and_paths(&self, osw: Option<&OswConfig>) -> Option<(PathBuf, Vec<PathBuf>)> {
        let py = self.python.clone().or_else(|| osw.map(|o| o.python.clone()))?;
        let mut ro = self.ro_paths.clone().unwrap_or_else(|| drumsd_linux::vsandbox::DEFAULT_RO_PATHS.iter().map(PathBuf::from).collect());
        // <venv>/bin/python -> <venv>; a system python is already under /usr
        if let Some(venv) = py.parent().and_then(|b| b.parent()).filter(|v| v.join("pyvenv.cfg").exists()) {
            ro.push(venv.to_path_buf());
        } else {
            ro.push(py.clone());
        }
        Some((py, ro))
    }
}

impl OswConfig {
    pub fn assets_dir(&self) -> PathBuf {
        self.assets_dir.clone().unwrap_or_else(|| PathBuf::from(DEFAULT_ASSETS_DIR))
    }
}

fn d_setup_t() -> u64 {
    600
}
fn d_eval_t() -> u64 {
    600
}
fn d_pw() -> String {
    "password".into()
}

fn yes() -> bool {
    true
}

impl Config {
    pub fn load(p: &str) -> Result<Config, String> {
        let b = std::fs::read(p).map_err(|e| format!("{p}: {e}"))?;
        serde_json::from_slice(&b).map_err(|e| format!("{p}: {e}"))
    }

    /// Refuse an env defect that is not an exact process name with a reason and a link.
    pub fn check_env_defects(&self) -> Result<(), String> {
        for d in &self.crash_env_defects {
            let p = &d.process;
            if p.is_empty() || p.len() > 15 || p.chars().any(|c| matches!(c, '*' | '?' | '[' | ']' | '/') || c.is_whitespace()) {
                return Err(format!("crash_env_defects: process {p:?} must be an exact kernel comm (1 to 15 bytes, no globs or spaces)"));
            }
            if d.reason.trim().is_empty() {
                return Err(format!("crash_env_defects: {p}: a reason is required"));
            }
            if !d.link.starts_with("https://") {
                return Err(format!("crash_env_defects: {p}: link must be the https URL of the issue or change that tracks the fix"));
            }
        }
        Ok(())
    }

    /// Refuse unsafe exposure: a non-loopback address needs `allow_remote`, and a token is always required.
    pub fn check_listen(&self) -> Result<(), String> {
        let addr: std::net::SocketAddr = self.listen.parse().map_err(|e| format!("listen {:?}: {e}", self.listen))?;
        if !addr.ip().is_loopback() && !self.allow_remote {
            return Err(format!("listen {} is not a loopback address; set \"allow_remote\": true to expose the API (it is token-protected, not encrypted: use a tunnel or a private network)", self.listen));
        }
        Ok(())
    }

    /// The API token, read from `token_file` (whitespace trimmed). At least 32 characters.
    pub fn load_token(&self) -> Result<String, String> {
        let p = self.token_file.as_ref().ok_or("token_file is required (the API is never served without auth)")?;
        let t = std::fs::read_to_string(p).map_err(|e| format!("token_file {}: {e}", p.display()))?.trim().to_string();
        if t.len() < 32 {
            return Err(format!("token in {} is shorter than 32 characters", p.display()));
        }
        Ok(t)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cfg(listen: &str, remote: bool, token: Option<PathBuf>) -> Config {
        let mut v = serde_json::json!({"state_dir": "/s", "journal_dir": "/j", "lower": "/l", "image_sha256": "x", "py_src": "/p",
            "py_config": "/c", "criu": "/criu", "vcpus": 4, "memory_mib": 4096, "port_base": 25000, "listen": listen, "allow_remote": remote});
        if let Some(t) = token {
            v["token_file"] = serde_json::json!(t);
        }
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn remote_listen_needs_the_flag() {
        assert!(cfg("127.0.0.1:7070", false, None).check_listen().is_ok());
        assert!(cfg("[::1]:7070", false, None).check_listen().is_ok());
        assert!(cfg("0.0.0.0:7070", false, None).check_listen().is_err());
        assert!(cfg("10.0.0.5:7070", false, None).check_listen().is_err());
        assert!(cfg("0.0.0.0:7070", true, None).check_listen().is_ok());
    }

    #[test]
    fn token_is_required_and_long() {
        assert!(cfg("127.0.0.1:1", false, None).load_token().is_err());
        let d = tempfile::tempdir().unwrap();
        let p = d.path().join("t");
        std::fs::write(&p, "short\n").unwrap();
        assert!(cfg("127.0.0.1:1", false, Some(p.clone())).load_token().is_err());
        std::fs::write(&p, "abcdefghijklmnopqrstuvwxyz0123456789\n").unwrap();
        assert_eq!(cfg("127.0.0.1:1", false, Some(p)).load_token().unwrap(), "abcdefghijklmnopqrstuvwxyz0123456789");
    }

    #[test]
    fn env_defects_are_exact_names_with_a_reason_and_a_link() {
        let mut c = cfg("127.0.0.1:7070", false, None);
        assert_eq!(c.crash_env_defects, default_env_defects(), "an old config gets the image's known defects");
        assert!(c.check_env_defects().is_ok());
        let d = |p: &str, r: &str, l: &str| EnvDefect { process: p.into(), reason: r.into(), link: l.into() };
        for bad in [
            d("gnome-*", "r", "https://x"),
            d("", "r", "https://x"),
            d("a-name-longer-than-15", "r", "https://x"),
            d("nautilus", " ", "https://x"),
            d("nautilus", "r", "http://x"),
            d("nautilus", "r", ""),
        ] {
            c.crash_env_defects = vec![bad.clone()];
            assert!(c.check_env_defects().is_err(), "{bad:?}");
        }
        c.crash_env_defects = vec![];
        assert!(c.check_env_defects().is_ok(), "an empty list turns the mapping off");
    }

    #[test]
    fn old_configs_still_load() {
        let c = cfg("127.0.0.1:7070", false, None);
        assert!(c.crash_watch, "the crash watch is on unless a config turns it off");
        assert!(!c.nested_pidns && c.osw.is_none() && c.host_usd_per_hour == 0.0);
        assert_eq!(c.quiesce, QuiesceConfig::default(), "an old config gets the readiness check with its defaults");
        assert_eq!(c.forgotten_dir(), PathBuf::from("/forgotten"), "records go next to the journal, not to the state dir");
        assert!(c.forgotten_max_gib.is_none(), "no cap over everything by default");
        assert_eq!(c.retention, RetentionConfig::default(), "an old config gets the default retention");
        assert_eq!(c.retention.mode, drumsd_linux::forget::Mode::FailuresFull);
        assert_eq!((c.retention.summary_max_gib, c.retention.full_max_gib), (Some(2.0), None));
        let caps = c.forget_caps();
        assert_eq!((caps.summary, caps.full, caps.total), (Some(2 << 30), None, None), "failure records are never pruned by default");
        assert_eq!(c.state_min_free_mib, 1024);
        assert_eq!(c.lease, LeaseConfig::default(), "an old config gets the default leases");
        assert_eq!(c.lease.env().idle_timeout_s, Some(1800.0));
        assert_eq!(c.lease.state().idle_timeout_s, Some(1800.0));
        assert_eq!((c.lease.env().ttl_s, c.lease.state().ttl_s), (None, None));
    }

    #[test]
    fn lease_config_parses_and_null_or_zero_is_off() {
        let mut v = serde_json::json!({"state_dir": "/s", "journal_dir": "/j", "lower": "/l", "image_sha256": "x", "py_src": "/p",
            "py_config": "/c", "criu": "/criu", "vcpus": 4, "memory_mib": 4096, "port_base": 25000, "listen": "127.0.0.1:1"});
        v["lease"] = serde_json::json!({"env_idle_timeout_s": null, "env_ttl_s": 7200, "state_idle_timeout_s": 0, "reap_interval_s": 5});
        let c: Config = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(c.lease.env().idle_timeout_s, None);
        assert_eq!(c.lease.env().ttl_s, Some(7200.0));
        assert_eq!(c.lease.state().idle_timeout_s, None);
        assert_eq!(c.lease.reap_interval_s, 5.0);
        v["lease"] = serde_json::json!({"env_idle_timeout": 5});
        assert!(serde_json::from_value::<Config>(v).is_err(), "a misspelt lease field is refused");
    }

    #[test]
    fn retention_and_the_old_cap_parse() {
        let mut v = serde_json::json!({"state_dir": "/s", "journal_dir": "/j", "lower": "/l", "image_sha256": "x", "py_src": "/p",
            "py_config": "/c", "criu": "/criu", "vcpus": 4, "memory_mib": 4096, "port_base": 25000, "listen": "127.0.0.1:1"});
        v["forgotten_max_gib"] = serde_json::json!(100.0);
        let c: Config = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(c.forget_caps().total, Some(100 << 30));
        v["retention"] = serde_json::json!({"mode": "keep_all", "summary_max_gib": null, "full_max_gib": 10});
        let c: Config = serde_json::from_value(v.clone()).unwrap();
        assert_eq!(c.retention.mode, drumsd_linux::forget::Mode::KeepAll);
        let caps = c.forget_caps();
        assert_eq!((caps.summary, caps.full), (None, Some(10 << 30)));
        v["retention"] = serde_json::json!({"mode": "everything"});
        assert!(serde_json::from_value::<Config>(v.clone()).is_err(), "a misspelt mode is refused");
        v["retention"] = serde_json::json!({"mode": "keep_all"});
        let c: Config = serde_json::from_value(v).unwrap();
        assert_eq!(c.retention.summary_max_gib, Some(2.0), "unset fields keep their defaults");
    }
}
