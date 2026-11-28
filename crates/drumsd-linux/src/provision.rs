//! Trusted provisioning: a task's setup step that needs root runs here, started by drumsd, never by the agent.
//!
//! The desktop user (the agent) has no privilege escalation in a slot: it is in no administrator group and every
//! process it can drive has `no_new_privs`, so `sudo` refuses. OSWorld tasks still write setup steps as
//! `echo {CLIENT_PASSWORD} | sudo -S <cmd>` (e0df059f creates its folder that way). drumsd runs such a step itself:
//! one short-lived process that joins the slot's cgroup, enters the slot's mount, uts, ipc, net and pid namespaces
//! and its root (`nsenter`), and runs the step's command there as the desktop user, as the guest server would, with
//! two differences: no `no_new_privs`, and a sudoers rule `USER ALL=(ALL:ALL) NOPASSWD: ALL` that exists only for the
//! length of the step (a file in the slot's /etc/sudoers.d, removed when the step ends, and again by a second pass in
//! case the first was killed). The parts of the command under `sudo` run as root, the rest as the user, exactly as on
//! the VM. While the rule exists, every process the agent can drive still has `no_new_privs`, so it cannot use it.
//!
//! A step runs only while drumsd is setting up an env (before the env is handed out, or in a checker's postconfig),
//! through a one-time capability URL handed to the OSWorld helper for that call (see the manager's `osw`).
//!
//! Agent processes may still be alive while a step runs (a task loaded onto a running env, a reset to a mid-episode
//! state, a postconfig), so the step is held to the env's own limits wherever no_new_privs is not needed:
//! - the env's seccomp blocklist ([`BLOCKED_SYSCALLS`]) is loaded before nsenter, so it covers the sudo parts too;
//! - the step's bounding set is cut to the env's allowlist (`setpriv --bounding-set`, [`BOUNDING_SET`]) after it has
//!   entered the env's user namespace (entering one resets the bounding set), so root under sudo cannot take
//!   CAP_NET_ADMIN over the env's netns (its metadata firewall), CAP_SETFCAP, CAP_SYS_MODULE and the rest;
//! - a step is refused when `kernel.yama.ptrace_scope` is 0: the step's processes run as the agent's uid without
//!   no_new_privs, and with scope 0 an agent process could ptrace one and drive its sudo. With scope >= 1 a process
//!   can only trace its own descendants, and the step is never one of the agent's.

use std::io::{self, Read};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// The env's capability bounding set (python/sharedos_rootfs/harden.py CAP_ALLOWLIST, CapBnd 0x28ac65ff), in setpriv's
/// form.
pub const BOUNDING_SET: &str = "-all,+chown,+dac_override,+dac_read_search,+fowner,+fsetid,+kill,+setgid,+setuid,+setpcap,\
+net_bind_service,+net_raw,+sys_admin,+sys_chroot,+sys_ptrace,+sys_nice,+mknod,+audit_write,+ipc_lock";

/// The env's seccomp blocklist (harden.py SECCOMP_BLOCKED_SYSCALLS plus io_uring and userfaultfd): EPERM, default allow.
pub fn blocked_syscalls() -> Vec<libc::c_long> {
    #[allow(unused_mut)] // extended on x86_64 only
    let mut v = vec![
        libc::SYS_init_module,
        libc::SYS_finit_module,
        libc::SYS_delete_module,
        libc::SYS_kexec_load,
        libc::SYS_kexec_file_load,
        libc::SYS_bpf,
        libc::SYS_perf_event_open,
        libc::SYS_keyctl,
        libc::SYS_add_key,
        libc::SYS_request_key,
        libc::SYS_open_by_handle_at,
        libc::SYS_name_to_handle_at,
        libc::SYS_acct,
        libc::SYS_quotactl,
        libc::SYS_swapon,
        libc::SYS_swapoff,
        libc::SYS_io_uring_setup,
        libc::SYS_io_uring_enter,
        libc::SYS_io_uring_register,
        libc::SYS_userfaultfd,
    ];
    #[cfg(target_arch = "x86_64")]
    v.extend([libc::SYS__sysctl, libc::SYS_nfsservctl]);
    v
}

/// Load a default-allow seccomp filter returning EPERM for [`blocked_syscalls`], refusing any other architecture's
/// syscalls (so a 32-bit or x32 entry cannot reach them under another number). Called in the child before exec; drumsd
/// is host root, so no no_new_privs is needed (sudo must keep working inside the step).
pub fn load_seccomp() -> io::Result<()> {
    #[cfg(target_arch = "x86_64")]
    const ARCH: u32 = 0xC000_003E; // AUDIT_ARCH_X86_64
    #[cfg(target_arch = "aarch64")]
    const ARCH: u32 = 0xC000_00B7; // AUDIT_ARCH_AARCH64
    const LD_W_ABS: u16 = 0x20;
    const JEQ_K: u16 = 0x15;
    const JGE_K: u16 = 0x35;
    const RET_K: u16 = 0x06;
    const ALLOW: u32 = 0x7fff_0000;
    const KILL: u32 = 0x8000_0000; // SECCOMP_RET_KILL_PROCESS
    let errno = 0x0005_0000 | libc::EPERM as u32;
    let ins = |code: u16, jt: u8, jf: u8, k: u32| libc::sock_filter { code, jt, jf, k };
    let blocked = blocked_syscalls();
    let mut f = vec![
        ins(LD_W_ABS, 0, 0, 4), // seccomp_data.arch
        ins(JEQ_K, 1, 0, ARCH),
        ins(RET_K, 0, 0, KILL),
        ins(LD_W_ABS, 0, 0, 0), // seccomp_data.nr
    ];
    #[cfg(target_arch = "x86_64")]
    {
        // x32 syscalls share the arch value with the bit 0x40000000 set
        f.push(ins(JGE_K, 0, 1, 0x4000_0000));
        f.push(ins(RET_K, 0, 0, errno));
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = JGE_K;
    for nr in &blocked {
        f.push(ins(JEQ_K, 0, 1, *nr as u32));
        f.push(ins(RET_K, 0, 0, errno));
    }
    f.push(ins(RET_K, 0, 0, ALLOW));
    let prog = libc::sock_fprog { len: f.len() as u16, filter: f.as_mut_ptr() };
    let r = unsafe {
        libc::syscall(libc::SYS_seccomp, 1 /* SECCOMP_SET_MODE_FILTER */, 0, &prog as *const libc::sock_fprog)
    };
    if r != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// `kernel.yama.ptrace_scope`, or None when Yama is not built in (then nothing limits same-uid ptrace beyond
/// dumpability, which is treated as scope 0).
pub fn ptrace_scope() -> Option<u32> {
    std::fs::read_to_string("/proc/sys/kernel/yama/ptrace_scope").ok().and_then(|s| s.trim().parse().ok())
}

pub const SECURE_PATH: &str = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin";
pub const SUDOERS_PREFIX: &str = "/etc/sudoers.d/zz-drums-provision-";

/// Inside the slot, as root: the sudoers rule for the step, then the command as the user, then the rule's removal.
/// $1.. is the command (argv); DRUMS_* come from the environment drumsd sets.
pub const SCRIPT: &str = r#"set -u
f=/etc/sudoers.d/zz-drums-provision-$$
( umask 0337 && printf '%s ALL=(ALL:ALL) NOPASSWD: ALL\n' "$DRUMS_USER" > "$f" ) || exit 125
cd "$DRUMS_HOME" 2>/dev/null || cd /
setpriv --bounding-set="$DRUMS_BSET" --reuid="$DRUMS_UID" --regid="$DRUMS_GID" --init-groups -- env -i HOME="$DRUMS_HOME" USER="$DRUMS_USER" LOGNAME="$DRUMS_USER" \
  SHELL=/bin/bash PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin DISPLAY=:0 LANG=C.UTF-8 \
  XDG_RUNTIME_DIR="/run/user/$DRUMS_UID" DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/$DRUMS_UID/bus" "$@" < /dev/null
rc=$?
rm -f "$f"
exit $rc
"#;

#[derive(Clone, Debug)]
pub struct ProvisionSpec {
    /// The slot's init (host pid): its namespaces and root are entered.
    pub init_pid: i32,
    /// The cgroup the step runs in (the episode's leaf): it is killed with the tree and counted in its limits.
    pub cgroup: PathBuf,
    pub user: String,
    pub uid: u32,
    pub gid: u32,
    pub home: String,
    /// argv run as the user (a shell command is `["/bin/sh", "-c", CMD]`).
    pub argv: Vec<String>,
    pub timeout: Duration,
    /// The slot has its own user namespace (the hardened slot profile): the step enters it too, so it runs as the
    /// slot's mapped root/user (unprivileged on the host) and the sudoers rule it writes is owned by the slot's root.
    pub userns: bool,
}

/// Is `pid` in a user namespace other than drumsd's own?
pub fn own_userns(pid: i32) -> bool {
    match (std::fs::read_link(format!("/proc/{pid}/ns/user")), std::fs::read_link("/proc/self/ns/user")) {
        (Ok(a), Ok(b)) => a != b,
        _ => false,
    }
}

fn ns_flags(spec: &ProvisionSpec, all: bool) -> Vec<String> {
    let mut v = vec!["-t".to_string(), spec.init_pid.to_string()];
    if spec.userns {
        v.push("-U".into());
    }
    let f: &[&str] = if all { &["-m", "-u", "-i", "-n", "-p", "-r", "-w"] } else { &["-m", "-r"] };
    v.extend(f.iter().map(|s| s.to_string()));
    v
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct ProvisionOut {
    pub returncode: Option<i32>,
    pub output: String,
    pub error: String,
    pub timed_out: bool,
    pub seconds: f64,
}

/// The argv for a step's command: OSWorld's `{"command": ..., "shell": ...}` (a string with shell, or a list).
pub fn step_argv(command: &serde_json::Value, shell: bool) -> Result<Vec<String>, String> {
    match command {
        serde_json::Value::String(s) if shell => Ok(vec!["/bin/sh".into(), "-c".into(), s.clone()]),
        serde_json::Value::String(s) => Ok(vec!["/bin/sh".into(), "-c".into(), s.clone()]),
        serde_json::Value::Array(a) => {
            let v: Option<Vec<String>> = a.iter().map(|x| x.as_str().map(|s| s.to_string())).collect();
            let v = v.ok_or("command list items must be strings")?;
            if v.is_empty() {
                return Err("empty command".into());
            }
            if shell {
                // OSWorld's server joins a list with spaces for a shell (subprocess with shell=True takes argv[0] as the script)
                Ok(vec!["/bin/sh".into(), "-c".into(), v.join(" ")])
            } else {
                Ok(v)
            }
        }
        _ => Err("command must be a string or a list of strings".into()),
    }
}

/// The nsenter command line (host side) for a step.
pub fn command(spec: &ProvisionSpec) -> Command {
    let mut c = Command::new("nsenter");
    c.args(ns_flags(spec, true));
    c.args(["--", "/bin/sh", "-c", SCRIPT, "drums-provision"]);
    c.args(&spec.argv);
    c.env_clear()
        .env("PATH", SECURE_PATH)
        .env("DRUMS_USER", &spec.user)
        .env("DRUMS_UID", spec.uid.to_string())
        .env("DRUMS_GID", spec.gid.to_string())
        .env("DRUMS_HOME", &spec.home)
        .env("DRUMS_BSET", BOUNDING_SET)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    c
}

fn join_cgroup_and_group(cg: &Path) -> io::Result<()> {
    // in the child, before exec: its own process group (a timeout kills nsenter and everything below it) and the
    // slot's cgroup (a reset or destroy kills what the step left running, and the slot's limits apply)
    unsafe {
        libc::setpgid(0, 0);
    }
    std::fs::write(cg.join("cgroup.procs"), b"0")
}

fn drain(mut r: impl Read + Send + 'static) -> std::thread::JoinHandle<String> {
    std::thread::spawn(move || {
        let mut b = vec![];
        let _ = r.read_to_end(&mut b);
        String::from_utf8_lossy(&b).into_owned()
    })
}

/// Run one step. The slot's init must be alive. Blocking.
pub fn run(spec: &ProvisionSpec) -> io::Result<ProvisionOut> {
    if ptrace_scope().unwrap_or(0) < 1 {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "refusing a privileged setup step: kernel.yama.ptrace_scope is 0, so the env's agent could ptrace the step (set it to 1; install.sh does)",
        ));
    }
    let t0 = Instant::now();
    let mut c = command(spec);
    let cg = spec.cgroup.clone();
    unsafe {
        c.pre_exec(move || {
            join_cgroup_and_group(&cg)?;
            load_seccomp()
        });
    }
    let mut child = c.spawn()?;
    let pid = child.id() as i32;
    let out_h = drain(child.stdout.take().unwrap());
    let err_h = drain(child.stderr.take().unwrap());
    let mut timed_out = false;
    let status = loop {
        if let Some(s) = child.try_wait()? {
            break Some(s);
        }
        if t0.elapsed() > spec.timeout {
            unsafe { libc::kill(-pid, libc::SIGKILL) };
            timed_out = true;
            let _ = child.wait();
            break None;
        }
        std::thread::sleep(Duration::from_millis(20));
    };
    let output = out_h.join().unwrap_or_default();
    let error = err_h.join().unwrap_or_default();
    // the rule must not outlive the step, even when the step was killed before its own `rm`
    let _ = cleanup(spec);
    Ok(ProvisionOut { returncode: status.and_then(|s| s.code()), output, error, timed_out, seconds: t0.elapsed().as_secs_f64() })
}

/// Remove every provisioning sudoers rule in the slot (they are named zz-drums-provision-<pid>).
pub fn cleanup(spec: &ProvisionSpec) -> io::Result<bool> {
    let st = Command::new("nsenter")
        .args(ns_flags(spec, false))
        .args(["--", "/bin/sh", "-c", "rm -f /etc/sudoers.d/zz-drums-provision-*"])
        .env_clear()
        .env("PATH", SECURE_PATH)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(st.success())
}

/// Does a setup step need root (provisioning) rather than the desktop user? A step whose command runs `sudo`.
pub fn needs_root(command: &serde_json::Value) -> bool {
    let text = match command {
        serde_json::Value::String(s) => s.clone(),
        serde_json::Value::Array(a) => a.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(" "),
        _ => return false,
    };
    text.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '/' || c == '.')).any(|w| w == "sudo" || w.ends_with("/sudo"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn the_bounding_set_is_the_envs_allowlist() {
        // CapBnd 0x28ac65ff: bits 0-8, 10, 13, 14, 18, 19, 21, 23, 27, 29
        let names = [
            "chown",
            "dac_override",
            "dac_read_search",
            "fowner",
            "fsetid",
            "kill",
            "setgid",
            "setuid",
            "setpcap",
            "net_bind_service",
            "net_raw",
            "ipc_lock",
            "sys_chroot",
            "sys_ptrace",
            "sys_admin",
            "sys_nice",
            "mknod",
            "audit_write",
        ];
        let got: Vec<&str> = BOUNDING_SET.strip_prefix("-all,").unwrap().split(',').map(|x| x.strip_prefix('+').unwrap()).collect();
        assert_eq!(got.len(), names.len());
        assert!(names.iter().all(|n| got.contains(n)));
        assert!(!BOUNDING_SET.contains("net_admin") && !BOUNDING_SET.contains("setfcap"));
    }

    #[test]
    fn the_step_seccomp_filter_blocks_the_listed_calls_and_keeps_the_rest() {
        // in a forked child, so the filter does not stay on the test process
        let pid = unsafe { libc::fork() };
        if pid == 0 {
            let ok = load_seccomp().is_ok()
                && unsafe { libc::syscall(libc::SYS_keyctl, 0, 0, 0, 0, 0) } == -1
                && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
                && unsafe { libc::syscall(libc::SYS_io_uring_setup, 1, std::ptr::null_mut::<u8>()) } == -1
                && io::Error::last_os_error().raw_os_error() == Some(libc::EPERM)
                && unsafe { libc::getpid() } > 0;
            unsafe { libc::_exit(if ok { 0 } else { 1 }) };
        }
        let mut st = 0;
        unsafe { libc::waitpid(pid, &mut st, 0) };
        assert!(libc::WIFEXITED(st) && libc::WEXITSTATUS(st) == 0, "child status {st}");
    }

    #[test]
    fn steps_that_run_sudo_need_root() {
        assert!(needs_root(&json!("echo {CLIENT_PASSWORD} | sudo -S mkdir ~/Desktop/todo_list_Jan_1")));
        assert!(needs_root(&json!(["bash", "-c", "echo '{CLIENT_PASSWORD}' | sudo -S timedatectl set-timezone Asia/Tokyo"])));
        assert!(needs_root(&json!(["/usr/bin/sudo", "true"])));
        assert!(needs_root(&json!("sudo chown -R user:user /home/user/.config/google-chrome/Default/History")));
        assert!(!needs_root(&json!(["python3", "/home/user/acme/acme_app.py"])));
        assert!(!needs_root(&json!("echo pseudo-sudoku > x")));
        assert!(!needs_root(&json!(42)));
    }

    #[test]
    fn step_argv_matches_the_guest_servers_forms() {
        assert_eq!(step_argv(&json!("a && b"), true).unwrap(), vec!["/bin/sh", "-c", "a && b"]);
        assert_eq!(step_argv(&json!(["bash", "-c", "x"]), false).unwrap(), vec!["bash", "-c", "x"]);
        assert_eq!(step_argv(&json!(["ls", "-la"]), true).unwrap(), vec!["/bin/sh", "-c", "ls -la"]);
        assert!(step_argv(&json!([]), false).is_err());
        assert!(step_argv(&json!([1]), false).is_err());
    }

    #[test]
    fn the_command_enters_the_slot_and_the_script_scopes_the_rule_to_the_step() {
        let s = ProvisionSpec {
            init_pid: 42,
            cgroup: "/sys/fs/cgroup/x".into(),
            user: "user".into(),
            uid: 1000,
            gid: 1000,
            home: "/home/user".into(),
            argv: vec!["/bin/sh".into(), "-c".into(), "mkdir /x".into()],
            timeout: Duration::from_secs(1),
            userns: false,
        };
        let c = command(&s);
        let a: Vec<String> = c.get_args().map(|x| x.to_string_lossy().to_string()).collect();
        assert_eq!(&a[..12], &["-t", "42", "-m", "-u", "-i", "-n", "-p", "-r", "-w", "--", "/bin/sh", "-c"]);
        assert_eq!(&a[13..], &["drums-provision", "/bin/sh", "-c", "mkdir /x"]);
        // the rule is written before the command and removed after it; the command runs as the user, never as root
        let w = SCRIPT.find("NOPASSWD").unwrap();
        let r = SCRIPT.find("setpriv --bounding-set=\"$DRUMS_BSET\" --reuid=\"$DRUMS_UID\"").unwrap();
        let rm = SCRIPT.find("rm -f \"$f\"").unwrap();
        assert!(w < r && r < rm);
        assert!(!SCRIPT.contains("--no-new-privs"));
        assert!(SCRIPT.contains(SUDOERS_PREFIX));
        assert!(c.get_envs().any(|(k, v)| k == "DRUMS_BSET" && v.map(|v| v == BOUNDING_SET).unwrap_or(false)));
        // a hardened slot (own user namespace): the step enters it first, so it is never host root inside the slot
        let h = ProvisionSpec { userns: true, ..s };
        let a: Vec<String> = command(&h).get_args().map(|x| x.to_string_lossy().to_string()).collect();
        assert_eq!(&a[..4], &["-t", "42", "-U", "-m"]);
        assert!(!own_userns(std::process::id() as i32), "drumsd's own process is in its own user namespace");
    }
}
