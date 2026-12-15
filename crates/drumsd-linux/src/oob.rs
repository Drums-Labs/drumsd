//! Out-of-band reads of an env's end state (docs/design/out-of-band-reads.md).
//!
//! drumsd reads the env's files itself, as root on the host, through the env init's root (`/proc/<init>/root`), while
//! the episode's cgroup is frozen. No process of the episode runs during the read, so none can answer in the reader's
//! place, swap a file back or hide a change. Every path is resolved with `openat2(RESOLVE_IN_ROOT |
//! RESOLVE_NO_MAGICLINKS)`: a symlink is followed the way an app in the desktop would follow it, never out of the root.
//!
//! Every error says whose it is ([`By`]). An input the agent controls (a FIFO at a checked path, a file past the size
//! limit, a symlink loop, a freeze that a task of the episode stuck in uninterruptible sleep holds up) is the agent's:
//! the attempt is a valid failure. Anything else is the host's: an infrastructure error, never a score.

use std::collections::BTreeMap;
use std::ffi::CString;
use std::fs;
use std::io::{self, Read};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::path::Path;
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

/// Whose an error is.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum By {
    /// An input the episode controls made the read fail: the attempt is a valid failure.
    Agent,
    /// The host could not do the read: an infrastructure error, never a score.
    Host,
}

#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct ReadError {
    pub kind: &'static str,
    pub by: By,
    pub detail: String,
}

impl ReadError {
    fn agent(kind: &'static str, detail: impl Into<String>) -> Self {
        ReadError { kind, by: By::Agent, detail: detail.into() }
    }
    fn host(kind: &'static str, detail: impl Into<String>) -> Self {
        ReadError { kind, by: By::Host, detail: detail.into() }
    }
}

impl std::fmt::Display for ReadError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} ({:?}): {}", self.kind, self.by, self.detail)
    }
}

impl std::error::Error for ReadError {}

pub type R<T> = Result<T, ReadError>;

#[derive(Clone, Copy, Debug)]
pub struct Limits {
    /// The most bytes one file may have (`osw.oob_max_bytes`).
    pub max_bytes: u64,
    /// The most regular files one `tree` may list (`osw.oob_max_files`).
    pub max_files: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Limits { max_bytes: 64 << 20, max_files: 20_000 }
    }
}

const RESOLVE_NO_MAGICLINKS: u64 = 0x02;
const RESOLVE_IN_ROOT: u64 = 0x10;

#[repr(C)]
struct OpenHow {
    flags: u64,
    mode: u64,
    resolve: u64,
}

/// What an error from resolving a path the episode controls means.
fn resolve_error(e: io::Error, path: &str) -> ReadError {
    match e.raw_os_error() {
        Some(libc::ELOOP) => ReadError::agent("symlink_loop", format!("{path}: too many levels of symbolic links")),
        Some(libc::EXDEV) => ReadError::agent("escape", format!("{path}: resolves out of the env's root")),
        Some(libc::ENAMETOOLONG) => ReadError::agent("name_too_long", path.to_string()),
        Some(libc::ENOTDIR) => ReadError::agent("not_a_directory", format!("{path}: a component is not a directory")),
        Some(libc::ENOSYS) => ReadError::host("openat2_unsupported", "the kernel has no openat2 (Linux 5.6 or later)"),
        _ => ReadError::host("io", format!("{path}: {e}")),
    }
}

/// The env's root, opened once, that every read resolves against.
pub struct Root {
    fd: OwnedFd,
}

/// A file's type and metadata, as `stat` gives it.
#[derive(Clone, Debug, PartialEq, serde::Serialize)]
pub struct Stat {
    /// "file", "dir", "symlink", "fifo", "socket", "char", "block"
    pub kind: &'static str,
    pub size: u64,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub mtime: i64,
    pub nlink: u64,
}

fn kind_of(ft: fs::FileType) -> &'static str {
    if ft.is_file() {
        "file"
    } else if ft.is_dir() {
        "dir"
    } else if ft.is_symlink() {
        "symlink"
    } else if ft.is_fifo() {
        "fifo"
    } else if ft.is_socket() {
        "socket"
    } else if ft.is_char_device() {
        "char"
    } else {
        "block"
    }
}

fn stat_of(m: &fs::Metadata) -> Stat {
    Stat { kind: kind_of(m.file_type()), size: m.len(), mode: m.mode() & 0o7777, uid: m.uid(), gid: m.gid(), mtime: m.mtime(), nlink: m.nlink() }
}

fn fd_file(fd: OwnedFd) -> fs::File {
    fs::File::from(fd)
}

/// The start time (field 22 of /proc/PID/stat) of a process, in clock ticks since boot.
pub fn start_ticks(proc_root: &Path, pid: i32) -> Option<String> {
    let s = fs::read_to_string(proc_root.join(pid.to_string()).join("stat")).ok()?;
    // the comm (field 2) is in parentheses and may hold spaces or ')': fields count from the last ')'
    let rest = &s[s.rfind(')')? + 2..];
    rest.split_whitespace().nth(19).map(|x| x.to_string())
}

/// A pidfd for an env's init, opened when drumsd first learns the pid. The kernel never gives the pid to another
/// process while the init lives, and the pidfd reports the init's exit, so "the init is still alive" is exact: no
/// start-time check, which only has clock-tick (10 ms) resolution, can match a recycled pid while it is held.
#[derive(Debug)]
pub struct InitFd {
    pid: i32,
    start_ticks: String,
    fd: OwnedFd,
}

impl InitFd {
    /// A pidfd for `pid`, with the process's start time read after the pidfd was opened and checked alive after
    /// that: the start time is the pidfd's process's. With `expected_ticks`, any other start time is an error.
    pub fn open(pid: i32, expected_ticks: Option<&str>) -> io::Result<InitFd> {
        let fd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd as i32) };
        let gone = || io::Error::new(io::ErrorKind::NotFound, format!("pid {pid} exited"));
        let ticks = start_ticks(Path::new("/proc"), pid).ok_or_else(gone)?;
        let me = InitFd { pid, start_ticks: ticks, fd };
        if me.exited() {
            return Err(gone());
        }
        if let Some(t) = expected_ticks.filter(|t| *t != me.start_ticks) {
            return Err(io::Error::new(io::ErrorKind::NotFound, format!("pid {pid} started at {} and not at {t}", me.start_ticks)));
        }
        Ok(me)
    }

    pub fn pid(&self) -> i32 {
        self.pid
    }

    pub fn start_ticks(&self) -> &str {
        &self.start_ticks
    }

    /// Whether the init has exited (a zombie counts as exited). A pidfd polls readable once its process exits.
    pub fn exited(&self) -> bool {
        let mut p = libc::pollfd { fd: self.fd.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        let n = unsafe { libc::poll(&mut p, 1, 0) };
        n != 0 // 1: exited; -1: the pidfd is unusable, so the init cannot be vouched for
    }
}

impl Root {
    /// The root of the env whose init is `pid`, if that process still has the start time recorded for it: a pid the
    /// kernel handed to another process is refused (a host error: the env's init is gone). With the init's pidfd,
    /// the init must also be alive before and after the open: it held its pid the whole time, so the root opened is
    /// the init's and no other process's.
    pub fn of_init(pid: i32, recorded_start_ticks: &str, init: Option<&InitFd>) -> R<Root> {
        let proc_root = Path::new("/proc");
        if let Some(f) = init {
            if f.pid != pid || f.start_ticks != recorded_start_ticks {
                return Err(ReadError::host("init_gone", format!("the pidfd held is for pid {} and not for the env's init {pid}", f.pid)));
            }
        }
        let alive = || init.map_or(true, |f| !f.exited());
        let same = || alive() && start_ticks(proc_root, pid).as_deref() == Some(recorded_start_ticks);
        if !same() {
            return Err(ReadError::host("init_gone", format!("pid {pid} is not the env's init any more")));
        }
        let root = Self::open_dir(&proc_root.join(pid.to_string()).join("root")).map_err(|e| ReadError::host("init_gone", format!("/proc/{pid}/root: {e}")))?;
        // checked again: the init could have exited (and its pid been reused) between the first check and the open
        if !same() {
            return Err(ReadError::host("init_gone", format!("pid {pid} exited while its root was opened")));
        }
        Ok(root)
    }

    /// A directory as the root (tests, and a root drumsd holds open itself).
    pub fn open_dir(path: &Path) -> io::Result<Root> {
        let c = CString::new(path.as_os_str().as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
        let fd = unsafe { libc::open(c.as_ptr(), libc::O_PATH | libc::O_DIRECTORY | libc::O_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Root { fd: unsafe { OwnedFd::from_raw_fd(fd) } })
    }

    /// `path` (absolute or relative, always inside the root) opened with `flags`, or None if it does not exist.
    fn open(&self, path: &str, flags: i32) -> R<Option<OwnedFd>> {
        let c = CString::new(path.as_bytes()).map_err(|_| ReadError::agent("bad_path", "a path with a NUL byte"))?;
        let how = OpenHow { flags: (flags | libc::O_CLOEXEC) as u64, mode: 0, resolve: RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS };
        let fd = unsafe { libc::syscall(libc::SYS_openat2, self.fd.as_raw_fd(), c.as_ptr(), &how as *const OpenHow, std::mem::size_of::<OpenHow>()) };
        if fd < 0 {
            let e = io::Error::last_os_error();
            if e.raw_os_error() == Some(libc::ENOENT) {
                return Ok(None);
            }
            return Err(resolve_error(e, path));
        }
        Ok(Some(unsafe { OwnedFd::from_raw_fd(fd as i32) }))
    }

    /// The type and metadata of `path` (a final symlink is followed, inside the root), or None if it does not exist.
    pub fn stat(&self, path: &str) -> R<Option<Stat>> {
        let Some(fd) = self.open(path, libc::O_PATH)? else { return Ok(None) };
        let m = fd_file(fd).metadata().map_err(|e| ReadError::host("io", format!("{path}: {e}")))?;
        Ok(Some(stat_of(&m)))
    }

    /// The bytes of the regular file at `path`, or None if it does not exist. A FIFO, socket or device, or a file past
    /// `max_bytes`, is the agent's error.
    pub fn read(&self, path: &str, lim: &Limits) -> R<Option<Vec<u8>>> {
        // resolved with O_PATH, which opens nothing: a FIFO, socket or device the agent left is refused before any
        // open could block, fail as the host's (a socket gives ENXIO) or have a device's side effects
        let Some(at) = self.open(path, libc::O_PATH)? else { return Ok(None) };
        let m = fd_file(at.try_clone().map_err(|e| ReadError::host("io", format!("{path}: {e}")))?)
            .metadata()
            .map_err(|e| ReadError::host("io", format!("{path}: {e}")))?;
        if m.is_dir() {
            return Err(ReadError::agent("is_a_directory", path.to_string()));
        }
        if !m.is_file() {
            return Err(ReadError::agent("not_regular", format!("{path} is a {}", kind_of(m.file_type()))));
        }
        let mut f = reopen(&at, path)?;
        if m.len() > lim.max_bytes {
            return Err(ReadError::agent("too_large", format!("{path}: {} bytes, the limit is {}", m.len(), lim.max_bytes)));
        }
        let mut out = Vec::with_capacity(m.len() as usize);
        // bounded even if the size changed after fstat (nothing runs while frozen, but the limit never depends on it)
        f.by_ref().take(lim.max_bytes + 1).read_to_end(&mut out).map_err(|e| ReadError::host("io", format!("{path}: {e}")))?;
        if out.len() as u64 > lim.max_bytes {
            return Err(ReadError::agent("too_large", format!("{path}: more than {} bytes", lim.max_bytes)));
        }
        Ok(Some(out))
    }

    /// A directory's entries (name, type; a symlink is not followed), sorted, or None if it does not exist.
    pub fn list(&self, path: &str, lim: &Limits) -> R<Option<Vec<(String, &'static str)>>> {
        let Some(fd) = self.open(path, libc::O_RDONLY | libc::O_DIRECTORY)? else { return Ok(None) };
        let mut out = entries(&fd, path)?;
        if out.len() > lim.max_files {
            return Err(ReadError::agent("too_many_files", format!("{path}: more than {} entries", lim.max_files)));
        }
        out.sort();
        Ok(Some(out.into_iter().map(|(n, k, _)| (n, k)).collect()))
    }

    /// Every regular file under `roots` (absolute paths inside the env), with its sha256, minus the paths an `ignore`
    /// glob matches (fnmatch: `*` also matches `/`; a glob may match the full path or the file name). Directory
    /// symlinks are not followed; a symlink is listed by its target (`symlink:<target>`). Files with more than one
    /// link are listed in `hardlinked`: the same inode can be changed through a name the scan ignores.
    pub fn tree(&self, roots: &[String], ignore: &[String], lim: &Limits) -> R<Tree> {
        let mut t = Tree::default();
        for r in roots {
            let Some(fd) = self.open(r, libc::O_RDONLY | libc::O_DIRECTORY)? else { continue };
            self.walk(fd, r.trim_end_matches('/'), ignore, lim, &mut t)?;
        }
        Ok(t)
    }

    fn walk(&self, dir: OwnedFd, path: &str, ignore: &[String], lim: &Limits, t: &mut Tree) -> R<()> {
        let mut es = entries(&dir, path)?;
        es.sort();
        for (name, kind, _) in es {
            let p = format!("{path}/{name}");
            if ignore.iter().any(|g| fnmatch(g, &p) || fnmatch(g, &name)) {
                continue;
            }
            match kind {
                "dir" => {
                    // relative to the directory just listed, still never out of the root
                    if let Some(fd) = self.open(&p, libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW)? {
                        self.walk(fd, &p, ignore, lim, t)?;
                    }
                }
                "symlink" => {
                    let target = readlinkat(&dir, &name).unwrap_or_default();
                    t.push(p, format!("symlink:{target}"), lim)?;
                }
                "file" => {
                    let Some(at) = self.open(&p, libc::O_PATH | libc::O_NOFOLLOW)? else { continue };
                    let mut f = reopen(&at, &p)?;
                    let m = f.metadata().map_err(|e| ReadError::host("io", format!("{p}: {e}")))?;
                    if m.len() > lim.max_bytes {
                        return Err(ReadError::agent("too_large", format!("{p}: {} bytes, the limit is {}", m.len(), lim.max_bytes)));
                    }
                    let mut h = Sha256::new();
                    io::copy(&mut f.by_ref().take(lim.max_bytes + 1), &mut h).map_err(|e| ReadError::host("io", format!("{p}: {e}")))?;
                    if m.nlink() > 1 {
                        t.hardlinked.push(p.clone());
                    }
                    t.push(p, hex::encode(h.finalize()), lim)?;
                }
                // a FIFO, socket or device in a scanned tree is recorded, never opened
                other => t.push(p, format!("{other}:"), lim)?,
            }
        }
        Ok(())
    }
}

/// The regular file `at` (an O_PATH fd) opened for reading: the same inode, re-opened through /proc/self/fd, never a
/// path the agent could change in between. The caller has checked it is a regular file.
fn reopen(at: &OwnedFd, path: &str) -> R<fs::File> {
    let fdpath = CString::new(format!("/proc/self/fd/{}", at.as_raw_fd())).unwrap();
    let fd = unsafe { libc::open(fdpath.as_ptr(), libc::O_RDONLY | libc::O_NONBLOCK | libc::O_NOCTTY | libc::O_CLOEXEC) };
    if fd < 0 {
        return Err(ReadError::host("io", format!("{path}: {}", io::Error::last_os_error())));
    }
    let f = fd_file(unsafe { OwnedFd::from_raw_fd(fd) });
    let m = f.metadata().map_err(|e| ReadError::host("io", format!("{path}: {e}")))?;
    if !m.is_file() {
        return Err(ReadError::agent("not_regular", format!("{path} is a {}", kind_of(m.file_type()))));
    }
    Ok(f)
}

/// What `tree` found.
#[derive(Clone, Debug, Default, PartialEq, serde::Serialize)]
pub struct Tree {
    pub files: BTreeMap<String, String>,
    pub hardlinked: Vec<String>,
}

impl Tree {
    fn push(&mut self, p: String, v: String, lim: &Limits) -> R<()> {
        if self.files.len() >= lim.max_files {
            return Err(ReadError::agent("too_many_files", format!("more than {} files under the scanned roots", lim.max_files)));
        }
        self.files.insert(p, v);
        Ok(())
    }
}

/// A directory's entries by name, with their type (not following symlinks) and inode.
fn entries(dir: &OwnedFd, path: &str) -> R<Vec<(String, &'static str, u64)>> {
    let dup = unsafe { libc::fcntl(dir.as_raw_fd(), libc::F_DUPFD_CLOEXEC, 0) };
    if dup < 0 {
        return Err(ReadError::host("io", format!("{path}: {}", io::Error::last_os_error())));
    }
    let d = unsafe { libc::fdopendir(dup) };
    if d.is_null() {
        unsafe { libc::close(dup) };
        return Err(ReadError::host("io", format!("{path}: {}", io::Error::last_os_error())));
    }
    let mut out = vec![];
    loop {
        let e = unsafe { libc::readdir(d) };
        if e.is_null() {
            break;
        }
        let name = unsafe { std::ffi::CStr::from_ptr((*e).d_name.as_ptr()) }.to_string_lossy().to_string();
        if name == "." || name == ".." {
            continue;
        }
        let mut st: libc::stat = unsafe { std::mem::zeroed() };
        let c = CString::new(name.as_bytes()).unwrap();
        let rc = unsafe { libc::fstatat(libc::dirfd(d), c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW) };
        if rc != 0 {
            continue; // gone since readdir
        }
        let kind = match st.st_mode & libc::S_IFMT {
            libc::S_IFREG => "file",
            libc::S_IFDIR => "dir",
            libc::S_IFLNK => "symlink",
            libc::S_IFIFO => "fifo",
            libc::S_IFSOCK => "socket",
            libc::S_IFCHR => "char",
            _ => "block",
        };
        out.push((name, kind, st.st_ino));
    }
    unsafe { libc::closedir(d) };
    Ok(out)
}

fn readlinkat(dir: &OwnedFd, name: &str) -> Option<String> {
    let c = CString::new(name.as_bytes()).ok()?;
    let mut buf = vec![0u8; 4096];
    let n = unsafe { libc::readlinkat(dir.as_raw_fd(), c.as_ptr(), buf.as_mut_ptr() as *mut libc::c_char, buf.len()) };
    if n < 0 {
        return None;
    }
    buf.truncate(n as usize);
    Some(String::from_utf8_lossy(&buf).to_string())
}

/// Python's fnmatch: `*` matches anything (`/` included), `?` one character, `[...]` a set (`[!...]` its complement).
pub fn fnmatch(pat: &str, s: &str) -> bool {
    let (p, s): (Vec<char>, Vec<char>) = (pat.chars().collect(), s.chars().collect());
    fn m(p: &[char], s: &[char]) -> bool {
        match p.first() {
            None => s.is_empty(),
            Some('*') => (0..=s.len()).any(|i| m(&p[1..], &s[i..])),
            Some('?') => !s.is_empty() && m(&p[1..], &s[1..]),
            Some('[') => {
                let Some(end) = p.iter().skip(2).position(|c| *c == ']').map(|i| i + 2) else {
                    return !s.is_empty() && s[0] == '[' && m(&p[1..], &s[1..]);
                };
                let Some(&c) = s.first() else { return false };
                let (neg, set) = if p[1] == '!' { (true, &p[2..end]) } else { (false, &p[1..end]) };
                let mut hit = false;
                let mut i = 0;
                while i < set.len() {
                    if i + 2 < set.len() && set[i + 1] == '-' {
                        hit |= set[i] <= c && c <= set[i + 2];
                        i += 3;
                    } else {
                        hit |= set[i] == c;
                        i += 1;
                    }
                }
                hit != neg && m(&p[end + 1..], &s[1..])
            }
            Some(c) => !s.is_empty() && s[0] == *c && m(&p[1..], &s[1..]),
        }
    }
    m(&p, &s)
}

/// The episode's cgroup, frozen while this lives; thawed when it is dropped.
pub struct Frozen {
    cg: std::path::PathBuf,
    pub seconds: f64,
}

impl Drop for Frozen {
    fn drop(&mut self) {
        let _ = fs::write(self.cg.join("cgroup.freeze"), "0");
    }
}

/// Freeze the cgroup `cg` (a directory under /sys/fs/cgroup) and wait until the kernel reports it frozen. Past
/// `deadline` the cgroup is thawed and the freeze fails: the agent's if a task of the episode is in uninterruptible
/// sleep (state D: it left something the freeze cannot stop), the host's otherwise.
pub fn freeze(cg: &Path, deadline: Duration) -> R<Frozen> {
    let t0 = Instant::now();
    fs::write(cg.join("cgroup.freeze"), "1").map_err(|e| ReadError::host("freeze", format!("{}: {e}", cg.display())))?;
    let mut guard = Frozen { cg: cg.to_path_buf(), seconds: 0.0 };
    loop {
        let ev = fs::read_to_string(cg.join("cgroup.events")).map_err(|e| ReadError::host("freeze", format!("{}: {e}", cg.display())))?;
        if ev.lines().any(|l| l.trim() == "frozen 1") {
            guard.seconds = t0.elapsed().as_secs_f64();
            return Ok(guard);
        }
        if t0.elapsed() > deadline {
            let states = task_states(cg, Path::new("/proc"));
            drop(guard);
            return Err(freeze_timeout(&states, deadline));
        }
        std::thread::sleep(Duration::from_millis(5));
    }
}

/// Why a freeze missed its deadline, and whose that is, from the states of the cgroup's tasks.
pub fn freeze_timeout(states: &[(i32, char)], deadline: Duration) -> ReadError {
    let stuck: Vec<String> = states.iter().filter(|(_, s)| *s == 'D').map(|(t, _)| t.to_string()).collect();
    if stuck.is_empty() {
        ReadError::host("freeze_timeout", format!("not frozen after {:.1} s, and no task of the episode was in uninterruptible sleep", deadline.as_secs_f64()))
    } else {
        ReadError::agent(
            "freeze_timeout",
            format!("not frozen after {:.1} s: task(s) {} of the episode in uninterruptible sleep", deadline.as_secs_f64(), stuck.join(", ")),
        )
    }
}

/// (tid, state) of every thread in `cg` and the cgroups below it.
pub fn task_states(cg: &Path, proc_root: &Path) -> Vec<(i32, char)> {
    let mut out = vec![];
    let mut dirs = vec![cg.to_path_buf()];
    while let Some(d) = dirs.pop() {
        for tid in fs::read_to_string(d.join("cgroup.threads")).unwrap_or_default().lines().filter_map(|l| l.trim().parse::<i32>().ok()) {
            let s = fs::read_to_string(proc_root.join(tid.to_string()).join("stat")).unwrap_or_default();
            if let Some(st) = s.rfind(')').and_then(|i| s[i + 1..].trim_start().chars().next()) {
                out.push((tid, st));
            }
        }
        if let Ok(rd) = fs::read_dir(&d) {
            dirs.extend(rd.flatten().filter(|e| e.file_type().map(|t| t.is_dir()).unwrap_or(false)).map(|e| e.path()));
        }
    }
    out
}

/// One env as the target of out-of-band reads: its init (pid and recorded start time) and the cgroup that holds its
/// running tree. Every op freezes the tree, reads, and thaws it.
#[derive(Clone, Debug)]
pub struct Env {
    pub init_pid: i32,
    pub init_start_ticks: String,
    /// The init's pidfd, held since drumsd learned the pid. None reads with the start-time check alone.
    pub init_pidfd: Option<std::sync::Arc<InitFd>>,
    pub cgroup: std::path::PathBuf,
    pub limits: Limits,
    pub freeze_deadline: Duration,
}

impl Env {
    fn frozen<T>(&self, f: impl FnOnce(&Root) -> R<T>) -> R<(T, f64)> {
        let guard = freeze(&self.cgroup, self.freeze_deadline)?;
        let root = Root::of_init(self.init_pid, &self.init_start_ticks, self.init_pidfd.as_deref())?;
        let out = f(&root)?;
        let secs = guard.seconds;
        drop(guard);
        Ok((out, secs))
    }

    /// One request of the helper's state capability: {"op": "stat"|"read"|"list"|"tree", "path", "roots", "ignore"}.
    /// The reply is {"ok": true, ...} or {"ok": false, "read_error": {kind, by, detail}}.
    pub fn request(&self, body: &serde_json::Value) -> serde_json::Value {
        use serde_json::json;
        let path = body["path"].as_str().unwrap_or("").to_string();
        let strs = |v: &serde_json::Value| v.as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect::<Vec<_>>()).unwrap_or_default();
        let lim = self.limits;
        let r: R<(serde_json::Value, f64)> = match body["op"].as_str().unwrap_or("") {
            "stat" => self.frozen(|r| Ok(json!({"stat": r.stat(&path)?}))),
            "read" => self.frozen(|r| {
                Ok(match r.read(&path, &lim)? {
                    Some(b) => json!({"b64": b64(&b)}),
                    None => json!({"missing": true}),
                })
            }),
            "list" => self.frozen(|r| {
                Ok(match r.list(&path, &lim)? {
                    Some(es) => json!({"entries": es.into_iter().map(|(n, k)| json!({"name": n, "kind": k})).collect::<Vec<_>>()}),
                    None => json!({"missing": true}),
                })
            }),
            "tree" => {
                let (roots, ignore) = (strs(&body["roots"]), strs(&body["ignore"]));
                self.frozen(|r| Ok(json!(r.tree(&roots, &ignore, &lim)?)))
            }
            other => return json!({"ok": false, "error": format!("unknown op {other:?}")}),
        };
        match r {
            Ok((mut v, secs)) => {
                v["ok"] = json!(true);
                v["freeze_s"] = json!((secs * 1000.0).round() / 1000.0);
                v
            }
            Err(e) => json!({"ok": false, "error": e.to_string(), "read_error": e}),
        }
    }
}

fn b64(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for c in data.chunks(3) {
        let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32;
        for i in 0..4 {
            out.push(if i <= c.len() { T[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' });
        }
    }
    out
}

/// A sandboxed checker's desktop when reads are out of band: files from the host under a freeze, commands (in-band,
/// counted by the broker) through the guest server.
pub struct OobDesktop {
    pub env: Env,
    pub guest: crate::vsandbox::GuestDesktop,
}

impl crate::vsandbox::Desktop for OobDesktop {
    fn read_file(&self, path: &str, max_bytes: u64) -> io::Result<Option<Vec<u8>>> {
        let lim = self.env.limits;
        let (data, _) = self.env.frozen(|r| r.read(path, &lim)).map_err(io::Error::other)?;
        // past the env's per-file limit is the agent's (above); past what is left of the checker's own read budget is not
        if let Some(d) = &data {
            if d.len() as u64 > max_bytes {
                return Err(io::Error::other(format!("{path}: larger than the {max_bytes} bytes left of the read budget")));
            }
        }
        Ok(data)
    }
    fn run(&self, command: &serde_json::Value, shell: bool, timeout: Duration) -> io::Result<serde_json::Value> {
        self.guest.run(command, shell, timeout)
    }
    fn out_of_band(&self) -> bool {
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    fn root() -> (tempfile::TempDir, Root) {
        let d = tempfile::tempdir().unwrap();
        fs::create_dir_all(d.path().join("home/user/Documents")).unwrap();
        fs::create_dir_all(d.path().join("etc")).unwrap();
        fs::write(d.path().join("etc/hostname"), "env\n").unwrap();
        fs::write(d.path().join("home/user/Documents/a.txt"), "a").unwrap();
        let r = Root::open_dir(d.path()).unwrap();
        (d, r)
    }

    fn mkfifo(p: &Path) {
        let c = CString::new(p.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o644) }, 0);
    }

    #[test]
    fn reads_a_file_and_says_none_for_a_missing_one() {
        let (_d, r) = root();
        let l = Limits::default();
        assert_eq!(r.read("/home/user/Documents/a.txt", &l).unwrap().unwrap(), b"a");
        assert_eq!(r.read("home/user/Documents/a.txt", &l).unwrap().unwrap(), b"a");
        assert_eq!(r.read("/home/user/Documents/nope", &l).unwrap(), None);
        assert_eq!(r.stat("/home/user/Documents/a.txt").unwrap().unwrap().kind, "file");
    }

    #[test]
    fn a_symlink_never_leaves_the_root() {
        let (d, r) = root();
        let l = Limits::default();
        let doc = d.path().join("home/user/Documents");
        // absolute: resolved against the env's root, so the env's own /etc/hostname, never the host's
        symlink("/etc/hostname", doc.join("abs")).unwrap();
        assert_eq!(r.read("/home/user/Documents/abs", &l).unwrap().unwrap(), b"env\n");
        // climbing out: clamped at the root
        symlink("../../../../../../../../etc/hostname", doc.join("up")).unwrap();
        assert_eq!(r.read("/home/user/Documents/up", &l).unwrap().unwrap(), b"env\n");
        // to a host path the env does not have: absent, never the host's file
        symlink("/etc/passwd", doc.join("host")).unwrap();
        assert_eq!(r.read("/home/user/Documents/host", &l).unwrap(), None);
        // a path that climbs from the root itself: clamped too
        assert_eq!(r.read("/../../../../etc/hostname", &l).unwrap().unwrap(), b"env\n");
    }

    #[test]
    fn what_the_agent_controls_is_the_agents_error() {
        let (d, r) = root();
        let doc = d.path().join("home/user/Documents");
        mkfifo(&doc.join("pipe"));
        let e = r.read("/home/user/Documents/pipe", &Limits::default()).unwrap_err();
        assert_eq!((e.kind, e.by), ("not_regular", By::Agent));
        fs::write(doc.join("big"), vec![0u8; 1024]).unwrap();
        let small = Limits { max_bytes: 1000, max_files: 10 };
        let e = r.read("/home/user/Documents/big", &small).unwrap_err();
        assert_eq!((e.kind, e.by), ("too_large", By::Agent));
        symlink("loop2", doc.join("loop1")).unwrap();
        symlink("loop1", doc.join("loop2")).unwrap();
        let e = r.read("/home/user/Documents/loop1", &Limits::default()).unwrap_err();
        assert_eq!((e.kind, e.by), ("symlink_loop", By::Agent));
        let e = r.read("/home/user/Documents", &Limits::default()).unwrap_err();
        assert_eq!((e.kind, e.by), ("is_a_directory", By::Agent));
        fs::remove_file(doc.join("big")).unwrap();
        for i in 0..12 {
            fs::write(doc.join(format!("f{i}")), "x").unwrap();
        }
        let e = r.tree(&["/home/user".into()], &[], &small).unwrap_err();
        assert_eq!((e.kind, e.by), ("too_many_files", By::Agent));
        fs::write(doc.join("big"), vec![0u8; 1024]).unwrap();
        let e = r.tree(&["/home/user".into()], &[], &Limits { max_bytes: 1000, max_files: 100 }).unwrap_err();
        assert_eq!((e.kind, e.by), ("too_large", By::Agent));
    }

    #[test]
    fn tree_hashes_files_records_links_and_never_opens_a_fifo_or_follows_a_directory_link() {
        let (d, r) = root();
        let home = d.path().join("home/user");
        fs::create_dir_all(home.join(".cache/x")).unwrap();
        fs::write(home.join(".cache/x/c"), "c").unwrap();
        mkfifo(&home.join("Documents/pipe"));
        symlink("/etc", home.join("etc-link")).unwrap();
        fs::hard_link(home.join("Documents/a.txt"), d.path().join("etc/a-hardlink")).unwrap();
        let t = r.tree(&["/home/user".into()], &["/home/user/.cache".into(), "*.lock".into()], &Limits::default()).unwrap();
        let sha_a = hex::encode(Sha256::digest(b"a"));
        assert_eq!(t.files.get("/home/user/Documents/a.txt"), Some(&sha_a));
        assert_eq!(t.files.get("/home/user/Documents/pipe").map(|s| s.as_str()), Some("fifo:"));
        assert_eq!(t.files.get("/home/user/etc-link").map(|s| s.as_str()), Some("symlink:/etc"));
        assert!(!t.files.keys().any(|k| k.contains(".cache") || k.contains("hostname")), "{:?}", t.files);
        assert_eq!(t.hardlinked, vec!["/home/user/Documents/a.txt".to_string()]);
        assert_eq!(r.stat("/home/user/Documents/a.txt").unwrap().unwrap().nlink, 2);
        let l = r.list("/home/user", &Limits::default()).unwrap().unwrap();
        assert_eq!(l, vec![(".cache".to_string(), "dir"), ("Documents".to_string(), "dir"), ("etc-link".to_string(), "symlink")]);
    }

    #[test]
    fn a_freeze_timeout_is_the_agents_only_with_a_task_in_uninterruptible_sleep() {
        let d = Duration::from_secs(10);
        let e = freeze_timeout(&[(10, 'S'), (11, 'D'), (12, 'R')], d);
        assert_eq!((e.kind, e.by), ("freeze_timeout", By::Agent));
        assert!(e.detail.contains("11"));
        let e = freeze_timeout(&[(10, 'S'), (12, 'R')], d);
        assert_eq!((e.kind, e.by), ("freeze_timeout", By::Host));
        assert_eq!(freeze_timeout(&[], d).by, By::Host);
    }

    #[test]
    fn task_states_reads_every_thread_of_the_cgroup_tree() {
        let cg = tempfile::tempdir().unwrap();
        let pr = tempfile::tempdir().unwrap();
        fs::create_dir_all(cg.path().join("leaf")).unwrap();
        fs::write(cg.path().join("cgroup.threads"), "5\n").unwrap();
        fs::write(cg.path().join("leaf/cgroup.threads"), "6\n7\n").unwrap();
        for (t, s) in [(5, "S"), (6, "D"), (7, "R")] {
            fs::create_dir_all(pr.path().join(t.to_string())).unwrap();
            fs::write(pr.path().join(t.to_string()).join("stat"), format!("{t} (a b) c) {s} 1 2 3")).unwrap();
        }
        let mut st = task_states(cg.path(), pr.path());
        st.sort();
        assert_eq!(st, vec![(5, 'S'), (6, 'D'), (7, 'R')]);
    }

    #[test]
    fn start_ticks_counts_fields_after_the_comm() {
        let pr = tempfile::tempdir().unwrap();
        fs::create_dir_all(pr.path().join("9")).unwrap();
        let mut f: Vec<String> = (3..=30).map(|i| i.to_string()).collect();
        f[19] = "777".into(); // field 22
        fs::write(pr.path().join("9/stat"), format!("9 (we) ird) {}", f.join(" "))).unwrap();
        assert_eq!(start_ticks(pr.path(), 9).as_deref(), Some("777"));
        assert_eq!(start_ticks(pr.path(), 10), None);
    }

    #[test]
    fn a_held_pidfd_refuses_an_init_that_exited_even_with_its_start_time() {
        let mut child = std::process::Command::new("sleep").arg("60").spawn().unwrap();
        let pid = child.id() as i32;
        let f = InitFd::open(pid, None).expect("pidfd_open");
        let ticks = f.start_ticks().to_string();
        assert!(!f.exited());
        assert!(InitFd::open(pid, Some("1")).is_err(), "another start time is another process");
        assert!(Root::of_init(pid, &ticks, Some(&f)).is_ok());
        let wrong = Root::of_init(pid + 1, &ticks, Some(&f)).err().expect("a pidfd for another pid");
        assert_eq!((wrong.kind, wrong.by), ("init_gone", By::Host));
        child.kill().unwrap();
        // a zombie keeps its pid and its start time, but the pidfd already says it exited
        for _ in 0..100 {
            if f.exited() {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(f.exited());
        let gone = Root::of_init(pid, &ticks, Some(&f)).err().expect("an exited init");
        assert_eq!((gone.kind, gone.by), ("init_gone", By::Host));
        child.wait().unwrap();
    }

    #[test]
    fn b64_is_standard() {
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg==");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(b64(b"foo"), "Zm9v");
        assert_eq!(b64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn a_read_error_survives_an_io_error() {
        let e = io::Error::other(ReadError::agent("not_regular", "x"));
        assert_eq!(crate::vsandbox::read_error(&e).map(|r| (r.kind, r.by)), Some(("not_regular", By::Agent)));
        assert!(crate::vsandbox::read_error(&io::Error::other("plain")).is_none());
    }

    #[test]
    fn a_socket_or_fifo_at_the_path_is_the_agents_never_the_hosts() {
        // opening a socket fails with ENXIO: before the O_PATH check that was a host "io" error, which let an agent
        // turn a failing attempt into an infrastructure error (found by tests/oob_adversarial.rs)
        let (d, r) = root();
        let _l = std::os::unix::net::UnixListener::bind(d.path().join("sock")).unwrap();
        mkfifo(&d.path().join("fifo"));
        let lim = Limits::default();
        for p in ["/sock", "/fifo"] {
            let e = r.read(p, &lim).unwrap_err();
            assert_eq!((e.kind, e.by), ("not_regular", By::Agent), "{p}: {e:?}");
        }
        let t = r.tree(&["/".into()], &[], &lim).unwrap();
        assert_eq!(t.files.get("/sock").map(String::as_str), Some("socket:"));
    }

    #[test]
    fn fnmatch_is_pythons() {
        assert!(fnmatch("*/.~lock.*#", "/home/user/Documents/.~lock.a.xlsx#"));
        assert!(fnmatch("~/.cache", "~/.cache"));
        assert!(fnmatch("/home/user/.config/x/*", "/home/user/.config/x/a/b"));
        assert!(fnmatch("root-*.log", "root-04d7.log"));
        assert!(fnmatch("f[0-9]", "f7") && !fnmatch("f[!0-9]", "f7") && fnmatch("a?c", "abc"));
        assert!(!fnmatch("*.lock", "a.locks"));
    }
}
