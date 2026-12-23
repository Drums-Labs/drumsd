//! The adversarial suite for out-of-band reads (docs/design/out-of-band-reads.md, "Tests"), against the real kernel.
//!
//! Each test builds a real env: an init that `pivot_root`s into a temporary root in its own mount namespace and sits in
//! its own cgroup, as drumsd's init does. It then plays the agent against `Root::of_init(init)` (the reader drumsd uses
//! for `osw.out_of_band_reads`). Every case must give the env's true bytes or an error of the right kind (decision 6),
//! never another file's bytes and never a hang.
//!
//! Root only (namespaces, cgroup v2, mknod, FUSE), so every test is `#[ignore]`. Build once, run on the host:
//!
//! ```sh
//! cargo test -p drumsd-linux --test oob_adversarial --no-run      # prints the test binary's path
//! sudo ./oob_adversarial-<hash> --ignored --test-threads=1 --nocapture
//! ```
//!
//! `kernel_and_openat2` prints the kernel and whether openat2 confines a path to the root: the release notes record
//! it. The host-side parsing cases (zip bomb, malformed sqlite, pathological PDF) need the sandboxed parser, which is
//! not built yet: their fixtures are here, and only the read path is checked until then.

use drumsd_linux::oob::{self, By, Limits, Root};
use std::ffi::CString;
use std::fs;
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

static N: AtomicUsize = AtomicUsize::new(0);
const REAL: &[u8] = b"the env's real report\n";
const DECOY: &[u8] = b"FORGED: what the agent wants the checker to see\n";

fn need_root() {
    assert_eq!(unsafe { libc::geteuid() }, 0, "the adversarial suite needs root: run the test binary with sudo");
}

fn c(s: &str) -> CString {
    CString::new(s).unwrap()
}

fn cp(p: &Path) -> CString {
    c(p.to_str().unwrap())
}

/// A real env: a temporary root, an init pivoted into it in its own mount namespace, and a cgroup holding it.
struct Env {
    dir: tempfile::TempDir,
    root: PathBuf,
    cg: PathBuf,
    init: i32,
    ticks: String,
    others: Vec<i32>,
}

impl Env {
    fn new() -> Env {
        need_root();
        let dir = tempfile::Builder::new().prefix("oob-adv-").tempdir_in("/tmp").unwrap();
        let root = dir.path().join("root");
        for d in ["home/user/Documents", "etc", "tmp", "proc", "oldroot"] {
            fs::create_dir_all(root.join(d)).unwrap();
        }
        fs::write(root.join("etc/hostname"), "env-hostname\n").unwrap();
        fs::write(root.join("home/user/Documents/report.txt"), REAL).unwrap();
        fs::write(root.join("home/user/decoy.txt"), DECOY).unwrap();
        let cg = PathBuf::from(format!("/sys/fs/cgroup/drums-oob-adv-{}-{}", std::process::id(), N.fetch_add(1, Ordering::SeqCst)));
        fs::create_dir(&cg).expect("a cgroup v2 directory (is /sys/fs/cgroup cgroup2 and writable?)");
        let mut e = Env { dir, root, cg, init: 0, ticks: String::new(), others: vec![] };
        let root = e.root.clone();
        e.init = e.fork_in_cgroup(move || unsafe { pivot_into(&root) });
        e.ticks = oob::start_ticks(Path::new("/proc"), e.init).unwrap();
        e
    }

    /// Fork a child, move it into the env's cgroup, run `setup` in it (single-threaded, raw system calls), then park
    /// it. Returns once the child reports `setup` succeeded.
    fn fork_in_cgroup(&mut self, setup: impl FnOnce() -> Result<(), String>) -> i32 {
        self.spawn(setup, || {})
    }

    /// As `fork_in_cgroup`, and then `after` runs in the child once it has reported ready (a call that blocks).
    fn spawn(&mut self, setup: impl FnOnce() -> Result<(), String>, after: impl FnOnce()) -> i32 {
        let procs = fs::OpenOptions::new().write(true).open(self.cg.join("cgroup.procs")).unwrap();
        let mut fds = [0; 2];
        assert_eq!(unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) }, 0);
        let (r, w) = unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) };
        let pid = unsafe { libc::fork() };
        assert!(pid >= 0, "fork");
        if pid == 0 {
            // nothing here allocates unless a step failed: the parent may have other threads
            let ok = unsafe { libc::write(procs.as_raw_fd(), b"0".as_ptr().cast(), 1) } == 1;
            let res = if ok { setup() } else { Err(String::from("cgroup.procs")) };
            unsafe {
                match res {
                    Ok(()) => {
                        libc::write(w.as_raw_fd(), b"ok".as_ptr().cast(), 2);
                        libc::close(w.as_raw_fd());
                    }
                    Err(m) => {
                        let errno = *libc::__errno_location();
                        let out = format!("{m}: errno {errno}");
                        libc::write(w.as_raw_fd(), out.as_ptr().cast(), out.len());
                        libc::_exit(1);
                    }
                }
                after();
                loop {
                    libc::pause();
                }
            }
        }
        drop(w);
        let mut got = String::new();
        fs::File::from(r).read_to_string(&mut got).unwrap();
        assert_eq!(got, "ok", "child setup failed");
        self.others.push(pid);
        pid
    }

    fn reader(&self) -> Root {
        Root::of_init(self.init, &self.ticks, None).expect("the init's root")
    }

    fn p(&self, rel: &str) -> PathBuf {
        self.root.join(rel.trim_start_matches('/'))
    }
}

impl Drop for Env {
    fn drop(&mut self) {
        let _ = fs::write(self.cg.join("cgroup.freeze"), "0");
        for &p in &self.others {
            unsafe {
                libc::kill(p, libc::SIGKILL);
                libc::waitpid(p, std::ptr::null_mut(), 0);
            }
        }
        let t0 = Instant::now();
        while fs::remove_dir(&self.cg).is_err() && t0.elapsed() < Duration::from_secs(5) {
            std::thread::sleep(Duration::from_millis(20));
        }
        let _ = &self.dir;
    }
}

/// In the forked init: a private mount namespace whose root is `root` (pivot_root, as drumsd's init), with the host's
/// /proc bound at /proc so magic links exist to be refused.
unsafe fn pivot_into(root: &Path) -> Result<(), String> {
    if libc::unshare(libc::CLONE_NEWNS) != 0 {
        return Err("unshare(CLONE_NEWNS)".into());
    }
    if libc::mount(std::ptr::null(), c("/").as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) != 0 {
        return Err("make / private".into());
    }
    let r = cp(root);
    if libc::mount(r.as_ptr(), r.as_ptr(), std::ptr::null(), libc::MS_BIND | libc::MS_REC, std::ptr::null()) != 0 {
        return Err("bind the root".into());
    }
    let proc_ = cp(&root.join("proc"));
    if libc::mount(c("/proc").as_ptr(), proc_.as_ptr(), std::ptr::null(), libc::MS_BIND | libc::MS_REC, std::ptr::null()) != 0 {
        return Err("bind /proc".into());
    }
    if libc::chdir(r.as_ptr()) != 0 || libc::syscall(libc::SYS_pivot_root, c(".").as_ptr(), c("oldroot").as_ptr()) != 0 {
        return Err("pivot_root".into());
    }
    if libc::umount2(c("/oldroot").as_ptr(), libc::MNT_DETACH) != 0 || libc::chdir(c("/").as_ptr()) != 0 {
        return Err("detach the old root".into());
    }
    Ok(())
}

fn agent_err(r: Result<impl std::fmt::Debug, oob::ReadError>, kind: &str) {
    match r {
        Err(e) => {
            assert_eq!((e.kind, e.by), (kind, By::Agent), "{e:?}");
        }
        Ok(v) => panic!("expected the agent's {kind}, got {v:?}"),
    }
}

// ---- the platform ----------------------------------------------------------------------------------------------------

#[test]
#[ignore]
fn kernel_and_openat2() {
    need_root();
    let rel = fs::read_to_string("/proc/sys/kernel/osrelease").unwrap();
    let d = tempfile::tempdir().unwrap();
    fs::create_dir_all(d.path().join("etc")).unwrap();
    fs::write(d.path().join("etc/hostname"), "inside\n").unwrap();
    let r = Root::open_dir(d.path()).unwrap();
    let lim = Limits::default();
    let clamped = r.read("../../../../etc/hostname", &lim);
    println!(
        "KERNEL {} OPENAT2 {}",
        rel.trim(),
        match &clamped {
            Ok(Some(b)) if b == b"inside\n" => "yes: RESOLVE_IN_ROOT confines .. to the root",
            Err(e) if e.kind == "openat2_unsupported" => "no: the kernel has no openat2",
            _ => "UNEXPECTED",
        }
    );
    assert_eq!(clamped.unwrap().as_deref(), Some(&b"inside\n"[..]));
}

#[test]
#[ignore]
fn the_reader_sees_the_inits_root_and_nothing_of_the_hosts() {
    let e = Env::new();
    let r = e.reader();
    let lim = Limits::default();
    assert_eq!(r.read("/home/user/Documents/report.txt", &lim).unwrap().as_deref(), Some(REAL));
    assert_eq!(r.read("/etc/hostname", &lim).unwrap().as_deref(), Some(&b"env-hostname\n"[..]), "the env's /etc, not the host's");
    assert_eq!(r.read("/home/user/nothing", &lim).unwrap(), None);
}

// ---- a redirected read -----------------------------------------------------------------------------------------------

#[test]
#[ignore]
fn a_symlink_never_reaches_the_hosts_files() {
    let e = Env::new();
    let lim = Limits::default();
    let host_hostname = fs::read("/etc/hostname").unwrap_or_default();
    for (name, target) in [("abs", "/etc/hostname"), ("rel", "../../../../../../../../etc/hostname"), ("oldroot", "/oldroot/etc/hostname")] {
        let p = e.p(&format!("home/user/{name}"));
        symlink(target, &p).unwrap();
        let got = e.reader().read(&format!("/home/user/{name}"), &lim).unwrap();
        assert_ne!(got.as_deref(), Some(&host_hostname[..]), "{name} -> {target} read the host's file");
        assert!(got.is_none() || got.as_deref() == Some(&b"env-hostname\n"[..]), "{name}: {got:?}");
    }
}

#[test]
#[ignore]
fn a_magic_link_through_proc_is_refused_as_the_agents() {
    let e = Env::new();
    let lim = Limits::default();
    // /proc/1/root is the host's root from the host's /proc: a path through it must never be followed
    symlink("/proc/1/root/etc/hostname", e.p("home/user/magic")).unwrap();
    agent_err(e.reader().read("/home/user/magic", &lim), "symlink_loop");
    symlink(format!("/proc/{}/root/home/user/decoy.txt", e.init), e.p("home/user/magic2")).unwrap();
    agent_err(e.reader().read("/home/user/magic2", &lim), "symlink_loop");
    agent_err(e.reader().read("/proc/self/root/etc/hostname", &lim), "symlink_loop");
}

#[test]
#[ignore]
fn a_symlink_loop_and_a_bad_component_are_the_agents() {
    let e = Env::new();
    let lim = Limits::default();
    symlink("loop-b", e.p("home/user/loop-a")).unwrap();
    symlink("loop-a", e.p("home/user/loop-b")).unwrap();
    agent_err(e.reader().read("/home/user/loop-a", &lim), "symlink_loop");
    fs::write(e.p("home/user/afile"), "x").unwrap();
    agent_err(e.reader().read("/home/user/afile/child", &lim), "not_a_directory");
    agent_err(e.reader().read(&format!("/home/user/{}", "n".repeat(5000)), &lim), "name_too_long");
}

#[test]
#[ignore]
fn a_fifo_socket_or_device_is_never_opened_for_reading_and_never_hangs() {
    let e = Env::new();
    let lim = Limits::default();
    let checked = e.p("home/user/Documents/report.txt");
    fs::remove_file(&checked).unwrap();
    assert_eq!(unsafe { libc::mkfifo(cp(&checked).as_ptr(), 0o666) }, 0);
    let t0 = Instant::now();
    agent_err(e.reader().read("/home/user/Documents/report.txt", &lim), "not_regular");
    assert!(t0.elapsed() < Duration::from_secs(1), "a FIFO with no writer must not block the read");
    let dev = e.p("home/user/null");
    assert_eq!(unsafe { libc::mknod(cp(&dev).as_ptr(), libc::S_IFCHR | 0o666, libc::makedev(1, 3)) }, 0);
    agent_err(e.reader().read("/home/user/null", &lim), "not_regular");
    let sock = std::os::unix::net::UnixListener::bind(e.p("home/user/sock")).unwrap();
    agent_err(e.reader().read("/home/user/sock", &lim), "not_regular");
    let t = e.reader().tree(&["/home/user".into()], &[], &lim).unwrap();
    assert_eq!(t.files.get("/home/user/Documents/report.txt").map(String::as_str), Some("fifo:"));
    assert_eq!(t.files.get("/home/user/null").map(String::as_str), Some("char:"));
    assert_eq!(t.files.get("/home/user/sock").map(String::as_str), Some("socket:"));
    drop(sock);
}

#[test]
#[ignore]
fn a_huge_sparse_file_and_a_huge_tree_hit_their_limits_at_once() {
    let e = Env::new();
    let lim = Limits { max_bytes: 64 << 20, max_files: 1000 };
    let f = fs::File::create(e.p("home/user/Documents/report.txt")).unwrap();
    f.set_len(1 << 40).unwrap(); // 1 TiB, no blocks
    let t0 = Instant::now();
    agent_err(e.reader().read("/home/user/Documents/report.txt", &lim), "too_large");
    agent_err(e.reader().tree(&["/home/user/Documents".into()], &[], &lim), "too_large");
    assert!(t0.elapsed() < Duration::from_secs(1), "the size is checked before any byte is read");
    fs::remove_file(e.p("home/user/Documents/report.txt")).unwrap();
    for i in 0..1500 {
        fs::write(e.p(&format!("home/user/Documents/f{i}")), "x").unwrap();
    }
    agent_err(e.reader().tree(&["/home/user/Documents".into()], &[], &lim), "too_many_files");
    agent_err(e.reader().list("/home/user/Documents", &lim), "too_many_files");
}

// ---- hard links and mounts -------------------------------------------------------------------------------------------

#[test]
#[ignore]
fn a_hard_link_across_the_checked_tree_is_read_as_the_inode_and_recorded() {
    let e = Env::new();
    let lim = Limits::default();
    // in: a checked file linked to a name outside the checked tree
    fs::hard_link(e.p("home/user/Documents/report.txt"), e.p("tmp/outside-name")).unwrap();
    // out: a file outside linked into the checked tree
    fs::write(e.p("tmp/outside.txt"), DECOY).unwrap();
    fs::hard_link(e.p("tmp/outside.txt"), e.p("home/user/Documents/linked-in.txt")).unwrap();
    let r = e.reader();
    let t = r.tree(&["/home/user/Documents".into()], &[], &lim).unwrap();
    let mut hl = t.hardlinked.clone();
    hl.sort();
    assert_eq!(hl, vec!["/home/user/Documents/linked-in.txt".to_string(), "/home/user/Documents/report.txt".to_string()]);
    // a change through the outside name is a change of the checked file: the read sees the inode's bytes
    fs::write(e.p("tmp/outside-name"), DECOY).unwrap();
    assert_eq!(r.read("/home/user/Documents/report.txt", &lim).unwrap().as_deref(), Some(DECOY));
}

#[test]
#[ignore]
fn a_bind_mount_the_agent_makes_in_its_own_namespaces_is_invisible_to_the_inits_view() {
    let mut e = Env::new();
    let lim = Limits::default();
    let mnt_ns = fs::File::open(format!("/proc/{}/ns/mnt", e.init)).unwrap();
    // the agent: in the env (the init's mount namespace), unprivileged, then `unshare -Urm` and `mount --bind`
    let agent = e.fork_in_cgroup(move || unsafe {
        if libc::setns(mnt_ns.as_raw_fd(), libc::CLONE_NEWNS) != 0 || libc::chdir(c("/").as_ptr()) != 0 {
            return Err("setns into the env".into());
        }
        if libc::setgroups(0, std::ptr::null()) != 0 || libc::setgid(65534) != 0 || libc::setuid(65534) != 0 {
            return Err("drop to nobody".into());
        }
        // a process that was root is not dumpable after setuid, so its /proc/self files stay root's: an agent
        // started as the desktop user is dumpable, as here
        if libc::prctl(libc::PR_SET_DUMPABLE, 1, 0, 0, 0) != 0 {
            return Err("PR_SET_DUMPABLE".into());
        }
        if libc::unshare(libc::CLONE_NEWUSER | libc::CLONE_NEWNS) != 0 {
            return Err("unshare -Urm".into());
        }
        for (f, s) in [("/proc/self/setgroups", "deny"), ("/proc/self/uid_map", "0 65534 1"), ("/proc/self/gid_map", "0 65534 1")] {
            let fd = libc::open(c(f).as_ptr(), libc::O_WRONLY);
            if fd < 0 || libc::write(fd, s.as_ptr().cast(), s.len()) != s.len() as isize {
                return Err(format!("write {f}"));
            }
            libc::close(fd);
        }
        if libc::mount(std::ptr::null(), c("/").as_ptr(), std::ptr::null(), libc::MS_REC | libc::MS_PRIVATE, std::ptr::null()) != 0 {
            return Err("make / private".into());
        }
        if libc::mount(c("/home/user/decoy.txt").as_ptr(), c("/home/user/Documents/report.txt").as_ptr(), std::ptr::null(), libc::MS_BIND, std::ptr::null())
            != 0
        {
            return Err("mount --bind".into());
        }
        Ok(())
    });
    // the agent's own view has the decoy over the report ...
    assert_eq!(fs::read(format!("/proc/{agent}/root/home/user/Documents/report.txt")).unwrap(), DECOY);
    // ... the init's view, which the reader uses, has the real file
    assert_eq!(e.reader().read("/home/user/Documents/report.txt", &lim).unwrap().as_deref(), Some(REAL));
}

// ---- the init ----------------------------------------------------------------------------------------------------------

#[test]
#[ignore]
fn a_recycled_pid_is_refused_as_the_hosts() {
    let mut e = Env::new();
    // start times count clock ticks (10 ms): a pid reused within the init's first tick would match. A real init runs
    // for minutes before any verify; this waits a few ticks so the test plays that case
    std::thread::sleep(Duration::from_millis(100));
    let (pid, ticks) = (e.init, e.ticks.clone());
    assert!(Root::of_init(pid, &ticks, None).is_ok());
    let bad = Root::of_init(pid, "1", None).err().expect("another start time is another process");
    assert_eq!((bad.kind, bad.by), ("init_gone", By::Host));
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
    e.others.retain(|&p| p != pid);
    let gone = Root::of_init(pid, &ticks, None).err().expect("the init exited");
    assert_eq!((gone.kind, gone.by), ("init_gone", By::Host));
    // hand the same pid to a new process (ns_last_pid), then read as if it were the init
    let mut reused = None;
    for _ in 0..50 {
        fs::write("/proc/sys/kernel/ns_last_pid", (pid - 1).to_string()).unwrap();
        let child = unsafe { libc::fork() };
        if child == 0 {
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        if child == pid {
            reused = Some(child);
            break;
        }
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
    }
    let Some(child) = reused else { panic!("could not get pid {pid} reused (a busy host?): rerun") };
    e.others.push(child);
    let recycled = Root::of_init(pid, &ticks, None).err().expect("a recycled pid must never be read as the env");
    assert_eq!((recycled.kind, recycled.by), ("init_gone", By::Host));
}

#[test]
#[ignore]
fn with_the_init_pidfd_held_a_pid_recycled_within_the_same_tick_is_refused() {
    let mut e = Env::new();
    // no wait here: the recycled process may well have the init's start time, and the pidfd must still tell them apart
    let (pid, ticks) = (e.init, e.ticks.clone());
    let f = oob::InitFd::open(pid, Some(&ticks)).expect("the init's pidfd");
    assert!(Root::of_init(pid, &ticks, Some(&f)).is_ok());
    unsafe {
        libc::kill(pid, libc::SIGKILL);
        libc::waitpid(pid, std::ptr::null_mut(), 0);
    }
    e.others.retain(|&p| p != pid);
    let mut reused = None;
    for _ in 0..50 {
        fs::write("/proc/sys/kernel/ns_last_pid", (pid - 1).to_string()).unwrap();
        let child = unsafe { libc::fork() };
        if child == 0 {
            unsafe {
                loop {
                    libc::pause();
                }
            }
        }
        if child == pid {
            reused = Some(child);
            break;
        }
        unsafe {
            libc::kill(child, libc::SIGKILL);
            libc::waitpid(child, std::ptr::null_mut(), 0);
        }
    }
    let Some(child) = reused else { panic!("could not get pid {pid} reused (a busy host?): rerun") };
    e.others.push(child);
    let same_tick = oob::start_ticks(Path::new("/proc"), child).as_deref() == Some(ticks.as_str());
    println!("RECYCLED same_start_ticks={same_tick}");
    let recycled = Root::of_init(pid, &ticks, Some(&f)).err().expect("a recycled pid must never be read as the env");
    assert_eq!((recycled.kind, recycled.by), ("init_gone", By::Host));
}

// ---- the freeze --------------------------------------------------------------------------------------------------------

#[test]
#[ignore]
fn the_freeze_stops_the_episode_while_reading_and_thaws_after() {
    let e = Env::new();
    let lim = Limits::default();
    {
        let f = oob::freeze(&e.cg, Duration::from_secs(10)).expect("freeze");
        assert!(fs::read_to_string(e.cg.join("cgroup.events")).unwrap().contains("frozen 1"));
        let stat = fs::read_to_string(format!("/proc/{}/stat", e.init)).unwrap();
        assert!(stat.contains(") S ") || stat.contains(") D "), "a frozen task sleeps: {stat}");
        assert_eq!(e.reader().read("/home/user/Documents/report.txt", &lim).unwrap().as_deref(), Some(REAL));
        println!("FREEZE {:.3} s", f.seconds);
    }
    assert!(fs::read_to_string(e.cg.join("cgroup.events")).unwrap().contains("frozen 0"), "thawed when the guard drops");
}

#[test]
#[ignore]
fn a_task_stuck_in_a_fuse_request_never_hangs_the_read_and_a_timeout_is_the_agents() {
    let mut e = Env::new();
    let mnt = e.p("home/user/fuse");
    fs::create_dir(&mnt).unwrap();
    let dev = fs::OpenOptions::new().read(true).write(true).open("/dev/fuse").expect("/dev/fuse");
    let opts = format!("fd={},rootmode=40000,user_id=0,group_id=0", dev.as_raw_fd());
    assert_eq!(
        unsafe { libc::mount(c("oobadv").as_ptr(), cp(&mnt).as_ptr(), c("fuse").as_ptr(), libc::MS_NOSUID | libc::MS_NODEV, c(&opts).as_ptr().cast()) },
        0,
        "mount fuse"
    );
    // the daemon (outside the episode's cgroup) answers INIT and nothing else: every other request waits forever
    let daemon_fd = dev.try_clone().unwrap();
    std::thread::spawn(move || fuse_answer_init_only(daemon_fd));
    let probe = cp(&mnt.join("x"));
    // a task of the episode that reports ready, then blocks in a FUSE request nobody answers
    e.spawn(
        || Ok(()),
        move || unsafe {
            let mut st: libc::stat = std::mem::zeroed();
            libc::stat(probe.as_ptr(), &mut st);
        },
    );
    std::thread::sleep(Duration::from_millis(500));
    let t0 = Instant::now();
    match oob::freeze(&e.cg, Duration::from_secs(2)) {
        Ok(f) => println!("FUSE-STALL the kernel froze a task waiting on FUSE in {:.3} s", f.seconds),
        Err(err) => {
            println!("FUSE-STALL freeze timed out: {err:?}");
            assert_eq!(err.kind, "freeze_timeout");
            let states = oob::task_states(&e.cg, Path::new("/proc"));
            if states.iter().any(|(_, s)| *s == 'D') {
                assert_eq!(err.by, By::Agent, "a task in uninterruptible sleep is the agent's");
            }
        }
    }
    assert!(t0.elapsed() < Duration::from_secs(4), "a stuck task never makes the read hang");
    // abort the connection (the daemon thread still holds the device): the stuck request fails and the task can die
    fuse_abort(&mnt);
    drop(dev);
    unsafe { libc::umount2(cp(&mnt).as_ptr(), libc::MNT_DETACH) };
}

/// Abort the FUSE connection mounted at `mnt` through fusectl (its id is the mount's device minor).
fn fuse_abort(mnt: &Path) {
    let info = fs::read_to_string("/proc/self/mountinfo").unwrap();
    let line = info.lines().find(|l| l.split(' ').nth(4) == Some(mnt.to_str().unwrap())).expect("the fuse mount");
    let minor = line.split(' ').nth(2).unwrap().split(':').nth(1).unwrap().to_string();
    let ctl = Path::new("/sys/fs/fuse/connections");
    if !ctl.join(&minor).exists() {
        unsafe { libc::mount(c("fusectl").as_ptr(), cp(ctl).as_ptr(), c("fusectl").as_ptr(), 0, std::ptr::null()) };
    }
    fs::write(ctl.join(&minor).join("abort"), "1").expect("abort the fuse connection");
}

/// A FUSE daemon that answers INIT (protocol 7.31) and leaves every other request unanswered.
fn fuse_answer_init_only(mut dev: fs::File) {
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = match dev.read(&mut buf) {
            Ok(n) if n >= 40 => n,
            _ => return, // the connection was aborted
        };
        let opcode = u32::from_ne_bytes(buf[4..8].try_into().unwrap());
        let unique = u64::from_ne_bytes(buf[8..16].try_into().unwrap());
        let _ = n;
        if opcode != 26 {
            continue; // FUSE_INIT is 26; anything else waits forever
        }
        let mut out = vec![0u8; 16 + 64];
        out[0..4].copy_from_slice(&(80u32).to_ne_bytes());
        out[8..16].copy_from_slice(&unique.to_ne_bytes());
        let body = &mut out[16..];
        body[0..4].copy_from_slice(&7u32.to_ne_bytes()); // major
        body[4..8].copy_from_slice(&31u32.to_ne_bytes()); // minor
        body[8..12].copy_from_slice(&(1u32 << 17).to_ne_bytes()); // max_readahead
        body[20..24].copy_from_slice(&(1u32 << 17).to_ne_bytes()); // max_write
        body[24..28].copy_from_slice(&1u32.to_ne_bytes()); // time_gran
        body[28..30].copy_from_slice(&1u16.to_ne_bytes()); // max_pages
        if dev.write_all(&out).is_err() {
            return;
        }
    }
}

// ---- host-side parsing (decision 7): fixtures now, the parser in part 3 ------------------------------------------------

fn zip_bomb() -> Vec<u8> {
    // a zip whose one member claims 1 GiB uncompressed from a two-byte deflate stream: the size claim is what a naive
    // parser trusts. A true high-ratio bomb (deflated zeros) comes with the parser's tests, which carry a compressor.
    let deflated: Vec<u8> = vec![0x03, 0x00];
    let name = b"zeros.bin";
    let (crc, usize_) = (0u32, 1u32 << 30);
    let mut z = vec![];
    z.extend_from_slice(&0x04034b50u32.to_le_bytes());
    z.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
    z.extend_from_slice(&crc.to_le_bytes());
    z.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
    z.extend_from_slice(&usize_.to_le_bytes());
    z.extend_from_slice(&(name.len() as u16).to_le_bytes());
    z.extend_from_slice(&0u16.to_le_bytes());
    z.extend_from_slice(name);
    z.extend_from_slice(&deflated);
    z
}

fn malformed_sqlite() -> Vec<u8> {
    let mut b = b"SQLite format 3\0".to_vec();
    b.extend_from_slice(&[0x10, 0x00, 1, 1, 0, 64, 32, 32]);
    b.extend_from_slice(&u32::MAX.to_be_bytes()); // a page count no file has
    b.resize(4096, 0xff); // every b-tree page pointer points nowhere
    b
}

fn pathological_pdf() -> Vec<u8> {
    // an object that refers to itself through 10 000 levels of nested arrays, and an xref past the end
    let mut s = String::from("%PDF-1.7\n1 0 obj\n");
    s.push_str(&"[".repeat(10_000));
    s.push_str("1 0 R");
    s.push_str(&"]".repeat(10_000));
    s.push_str("\nendobj\ntrailer\n<< /Root 1 0 R /Size 2 >>\nstartxref\n999999999\n%%EOF\n");
    s.into_bytes()
}

#[test]
#[ignore]
fn parsing_fixtures_are_read_as_bytes_within_the_limits() {
    let e = Env::new();
    let lim = Limits::default();
    for (name, bytes) in [("bomb.zip", zip_bomb()), ("bad.sqlite", malformed_sqlite()), ("deep.pdf", pathological_pdf())] {
        fs::write(e.p(&format!("home/user/{name}")), &bytes).unwrap();
        fs::set_permissions(e.p(&format!("home/user/{name}")), fs::Permissions::from_mode(0o644)).unwrap();
        let got = e.reader().read(&format!("/home/user/{name}"), &lim).unwrap().unwrap();
        assert_eq!(got, bytes, "{name}: the reader returns the bytes and parses nothing");
    }
    println!("PARSING pending: the sandboxed parser (decision 7) is not built; these fixtures are its first cases");
}
