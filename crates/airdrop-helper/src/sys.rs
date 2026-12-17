//! Small kernel-facing helpers: sysfs, link ioctls, mounts, processes.

use crate::out::log;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::process::CommandExt;
use std::process::{Command, Stdio};

pub const DEBUGFS: &str = "/sys/kernel/debug";
pub use airdrop_link::OWL_PATHS;

pub fn iface_exists(name: &str) -> bool {
    fs::metadata(format!("/sys/class/net/{name}")).is_ok()
}

/// `phy1` for `wlan0`, from sysfs (the index changes between boots).
pub fn phy_of(iface: &str) -> Option<String> {
    let link = fs::read_link(format!("/sys/class/net/{iface}/phy80211")).ok()?;
    Some(link.file_name()?.to_string_lossy().into_owned())
}

pub fn phy_index(phy: &str) -> Option<u32> {
    phy.strip_prefix("phy")?.parse().ok()
}

pub fn mac_of(iface: &str) -> Option<String> {
    Some(fs::read_to_string(format!("/sys/class/net/{iface}/address")).ok()?.trim().to_string())
}

pub fn parse_mac(mac: &str) -> Option<[u8; 6]> {
    let mut out = [0u8; 6];
    let mut parts = mac.split(':');
    for b in &mut out {
        *b = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(out)
}

pub fn read_int(path: &str) -> Option<i64> {
    fs::read_to_string(path).ok()?.split_whitespace().next()?.parse().ok()
}

pub fn write_str(path: &str, value: &str) -> io::Result<()> {
    log(&format!("write {path} = {value}"));
    fs::write(path, value)
}

pub fn kernel_release() -> String {
    fs::read_to_string("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string()).unwrap_or_default()
}

pub use airdrop_link::channel::{freq as freq_of_channel, of_freq as channel_of_freq};

// ---- link ioctls (replace `ip link set`) ----

#[repr(C)]
struct IfReq {
    name: [u8; libc::IFNAMSIZ],
    data: IfReqData,
}

#[repr(C)]
union IfReqData {
    flags: libc::c_short,
    mtu: libc::c_int,
    hwaddr: libc::sockaddr,
    pad: [u8; 24],
}

fn ctl_socket() -> io::Result<OwnedFd> {
    // SAFETY: plain socket(2); the fd is owned right away.
    let fd = unsafe { libc::socket(libc::AF_INET, libc::SOCK_DGRAM | libc::SOCK_CLOEXEC, 0) };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: fd is a fresh, valid descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}

fn ifreq(name: &str) -> io::Result<IfReq> {
    if name.len() >= libc::IFNAMSIZ {
        return Err(io::Error::new(io::ErrorKind::InvalidInput, "interface name too long"));
    }
    // SAFETY: IfReq is plain old data; all-zero is valid.
    let mut req: IfReq = unsafe { std::mem::zeroed() };
    req.name[..name.len()].copy_from_slice(name.as_bytes());
    Ok(req)
}

fn ioctl(fd: &OwnedFd, request: libc::c_ulong, req: &mut IfReq) -> io::Result<()> {
    // SAFETY: req is a valid, initialised ifreq for the duration of the call.
    if unsafe { libc::ioctl(fd.as_raw_fd(), request as _, std::ptr::from_mut(req)) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

pub fn set_link_up(name: &str) -> io::Result<()> {
    let fd = ctl_socket()?;
    let mut req = ifreq(name)?;
    ioctl(&fd, libc::SIOCGIFFLAGS, &mut req)?;
    // SAFETY: SIOCGIFFLAGS filled the `flags` member.
    unsafe { req.data.flags |= libc::IFF_UP as libc::c_short };
    ioctl(&fd, libc::SIOCSIFFLAGS, &mut req)
}

pub fn set_mtu(name: &str, mtu: i32) -> io::Result<()> {
    let fd = ctl_socket()?;
    let mut req = ifreq(name)?;
    req.data.mtu = mtu;
    ioctl(&fd, libc::SIOCSIFMTU, &mut req)
}

pub fn set_mac(name: &str, mac: &[u8; 6]) -> io::Result<()> {
    let fd = ctl_socket()?;
    let mut req = ifreq(name)?;
    // The kernel wants the device's own hardware type back as the address family
    // (a monitor vif is ARPHRD_IEEE80211_RADIOTAP, not ARPHRD_ETHER): read it first.
    ioctl(&fd, libc::SIOCGIFHWADDR, &mut req)?;
    // SAFETY: SIOCGIFHWADDR filled the `hwaddr` member; we only replace the address bytes.
    unsafe {
        for (dst, src) in req.data.hwaddr.sa_data.iter_mut().zip(mac) {
            *dst = *src as libc::c_char;
        }
    }
    ioctl(&fd, libc::SIOCSIFHWADDR, &mut req)
}

// ---- mounts ----

pub fn is_mount(path: &str) -> bool {
    use std::os::unix::fs::MetadataExt;
    let parent = std::path::Path::new(path).parent().map_or("/".into(), |p| p.to_path_buf());
    match (fs::metadata(path), fs::metadata(parent)) {
        (Ok(a), Ok(b)) => a.dev() != b.dev(),
        _ => false,
    }
}

pub fn mount_debugfs() -> io::Result<()> {
    let src = c"none";
    let target = std::ffi::CString::new(DEBUGFS).expect("no NUL");
    // SAFETY: all pointers are valid NUL-terminated strings; data is null.
    let rc = unsafe { libc::mount(src.as_ptr(), target.as_ptr(), c"debugfs".as_ptr(), 0, std::ptr::null()) };
    if rc < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

pub fn umount(path: &str) -> io::Result<()> {
    let target = std::ffi::CString::new(path).expect("no NUL");
    // SAFETY: valid NUL-terminated string.
    if unsafe { libc::umount(target.as_ptr()) } < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(())
    }
}

// ---- processes ----

pub const ENV_PATH: &str = "/usr/sbin:/usr/bin:/sbin:/bin";

pub fn tool(name: &str) -> Option<String> {
    ["/usr/bin", "/usr/sbin", "/bin", "/sbin"]
        .iter()
        .map(|d| format!("{d}/{name}"))
        .find(|p| fs::metadata(p).map(|m| std::os::unix::fs::PermissionsExt::mode(&m.permissions()) & 0o111 != 0).unwrap_or(false))
}

/// A command with our fixed environment, no stdin and its own session: the terminal's
/// Ctrl-C goes to the foreground process group, and a child that handles it itself
/// dies of it (seen 2026-11-11: a reconnect "terminated by signal Interrupt").
pub fn command(program: &str) -> Command {
    let mut cmd = Command::new(program);
    cmd.env_clear().env("PATH", ENV_PATH).env("LANG", "C").stdin(Stdio::null());
    // SAFETY: setsid is async-signal-safe and touches no shared state.
    unsafe {
        cmd.pre_exec(|| {
            libc::setsid();
            Ok(())
        });
    }
    cmd
}

/// The uid and gid of `name` from the user database; `None` if it has none or it is root.
pub fn user_ids(name: &str) -> Option<(u32, u32)> {
    let cname = std::ffi::CString::new(name).ok()?;
    // SAFETY: passwd is plain old data; all-zero is valid before getpwnam_r fills it.
    let mut pw: libc::passwd = unsafe { std::mem::zeroed() };
    let mut buf = vec![0 as libc::c_char; 4096];
    let mut found: *mut libc::passwd = std::ptr::null_mut();
    // SAFETY: every pointer is valid for the call; buf outlives the strings pw points into.
    let rc = unsafe { libc::getpwnam_r(cname.as_ptr(), &raw mut pw, buf.as_mut_ptr(), buf.len(), &raw mut found) };
    (rc == 0 && !found.is_null() && pw.pw_uid != 0 && pw.pw_gid != 0).then_some((pw.pw_uid, pw.pw_gid))
}

/// Who a child runs as and what it may do, set between fork and exec (`confine`).
#[derive(Clone, Copy, Debug)]
pub struct Confinement {
    pub uid: u32,
    pub gid: u32,
    /// Capabilities kept (bit = capability number), as permitted, effective, inheritable and
    /// ambient: a non-root program without file capabilities keeps exactly its ambient set
    /// across exec. Everything else leaves the bounding set.
    pub caps: u64,
    /// RLIMIT_NOFILE.
    pub max_files: u64,
    /// RLIMIT_FSIZE: the most it may write to a file (its log); SIGXFSZ is ignored, so a write
    /// past it fails instead of killing it.
    pub max_file_size: u64,
}

#[repr(C)]
struct CapHeader {
    version: u32,
    pid: libc::c_int,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct CapData {
    effective: u32,
    permitted: u32,
    inheritable: u32,
}

const CAP_VERSION_3: u32 = 0x2008_0522;

/// Start `cmd` as `c.uid`/`c.gid` with no supplementary groups, only `c.caps`, no new
/// privileges, no core dumps, no descriptors besides stdin/stdout/stderr, and its own System V
/// IPC namespace. Root (the helper) does it in the child before exec; a step that fails makes
/// the spawn fail, so the program never runs with more than this.
pub fn confine(cmd: &mut Command, c: Confinement) {
    // SAFETY: the closure runs in the forked child before exec and only makes system calls
    // (async-signal-safe); it touches no memory shared with the parent's other threads.
    unsafe {
        cmd.pre_exec(move || {
            let check = |rc: libc::c_long| if rc < 0 { Err(io::Error::last_os_error()) } else { Ok(()) };
            // Descriptors the helper inherited or opened without close-on-exec stay behind.
            // (Pre-5.11 kernels lack close_range: everything the helper opens is close-on-exec.)
            libc::syscall(libc::SYS_close_range, 3u32, u32::MAX, libc::CLOSE_RANGE_CLOEXEC);
            let limit = |res, n: u64| {
                let l = libc::rlimit { rlim_cur: n, rlim_max: n };
                check(libc::setrlimit(res, &raw const l).into())
            };
            limit(libc::RLIMIT_CORE, 0)?;
            limit(libc::RLIMIT_NOFILE, c.max_files)?;
            limit(libc::RLIMIT_FSIZE, c.max_file_size)?;
            libc::signal(libc::SIGXFSZ, libc::SIG_IGN);
            // Nothing to share through System V IPC with other processes of the same user (best
            // effort: a kernel without IPC namespaces refuses, and OWL uses no IPC anyway).
            libc::unshare(libc::CLONE_NEWIPC);
            check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0).into())?;
            for cap in 0..64u32 {
                if c.caps & (1 << cap) == 0
                    && libc::prctl(libc::PR_CAPBSET_DROP, libc::c_ulong::from(cap), 0, 0, 0) < 0
                    && io::Error::last_os_error().raw_os_error() != Some(libc::EINVAL)
                {
                    return Err(io::Error::last_os_error()); // EINVAL: past the kernel's last capability
                }
            }
            // Raw system calls: in the child of a threaded process glibc's wrappers would try
            // to change the credentials of threads that only exist in the parent.
            check(libc::syscall(libc::SYS_setgroups, 0, std::ptr::null::<libc::gid_t>()))?;
            check(libc::syscall(libc::SYS_setresgid, c.gid, c.gid, c.gid))?;
            check(libc::prctl(libc::PR_SET_KEEPCAPS, 1, 0, 0, 0).into())?;
            check(libc::syscall(libc::SYS_setresuid, c.uid, c.uid, c.uid))?;
            let mut header = CapHeader { version: CAP_VERSION_3, pid: 0 };
            let word = |w: u64| CapData { effective: w as u32, permitted: w as u32, inheritable: w as u32 };
            let data = [word(c.caps), word(c.caps >> 32)];
            check(libc::syscall(libc::SYS_capset, &raw mut header, data.as_ptr()))?;
            for cap in (0..64u32).filter(|cap| c.caps & (1 << cap) != 0) {
                check(libc::prctl(libc::PR_CAP_AMBIENT, libc::PR_CAP_AMBIENT_RAISE, libc::c_ulong::from(cap), 0, 0).into())?;
            }
            Ok(())
        });
    }
}

/// Run a short tool to completion (10 s at most, then it is killed); returns
/// (success, stdout) and logs failures.
pub fn run(program: Option<String>, args: &[&str]) -> Option<(bool, String)> {
    use std::io::Read;
    let program = program?;
    log(&format!("run: {program} {}", args.join(" ")));
    let mut child = command(&program).args(args).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().ok()?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if std::time::Instant::now() < deadline => std::thread::sleep(std::time::Duration::from_millis(20)),
            _ => {
                log("  -> timed out, killed");
                let _ = child.kill();
                let _ = child.wait();
                return Some((false, String::new()));
            }
        }
    };
    // Our tools print a few lines at most, far below the pipe buffer.
    let mut out = String::new();
    let _ = child.stdout.take()?.read_to_string(&mut out);
    if !status.success() {
        log(&format!("  -> {status}"));
    }
    Some((status.success(), out))
}

pub fn pid_alive(pid: u32) -> bool {
    match fs::read_to_string(format!("/proc/{pid}/stat")) {
        // field 3 is the state; a zombie is as good as dead
        Ok(stat) => stat.rsplit(')').next().and_then(|r| r.split_whitespace().next()) != Some("Z"),
        Err(_) => false,
    }
}

pub fn signal(pid: u32, sig: libc::c_int) {
    // 0 and -1 would signal a process group or everything; 1 is init. A recorded pid that
    // does not fit a pid_t is garbage.
    let Ok(pid) = libc::pid_t::try_from(pid) else { return };
    if pid <= 1 {
        return;
    }
    // SAFETY: kill(2) with a positive pid we recorded; at worst the process is already gone.
    unsafe { libc::kill(pid, sig) };
}

/// The short name of `pid` (`/proc/<pid>/comm`), to check what a recorded pid runs now.
pub fn comm_of(pid: u32) -> Option<String> {
    fs::read_to_string(format!("/proc/{pid}/comm")).ok().map(|s| s.trim_end().to_string())
}

/// Fill `buf` from the kernel's random source.
pub fn random_bytes(buf: &mut [u8]) -> io::Result<()> {
    let mut filled = 0;
    while filled < buf.len() {
        let rest = &mut buf[filled..];
        // SAFETY: getrandom writes at most rest.len() bytes into rest.
        let n = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        if n < 0 {
            let e = io::Error::last_os_error();
            if e.kind() != io::ErrorKind::Interrupted {
                return Err(e);
            }
        } else {
            filled += n as usize;
        }
    }
    Ok(())
}

pub const LOCK_FILE: &str = "/run/airdrop-helper.lock";

/// One session at a time: an exclusive `flock` held for the life of the returned file
/// (the kernel drops it when this process dies, however it dies). `Ok(None)` means
/// another helper holds it. The fd is close-on-exec, so OWL cannot keep it alive.
/// Root-only (0600): flock needs only a readable fd, so a world-readable lock file would
/// let any user hold it and block every session.
pub fn lock_session() -> io::Result<Option<fs::File>> {
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
    let file = fs::OpenOptions::new().create(true).truncate(false).write(true).mode(0o600).custom_flags(libc::O_NOFOLLOW).open(LOCK_FILE)?;
    // A file left by someone else, or with other modes, is taken back.
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    // SAFETY: fchown on an fd we own; root:root.
    if unsafe { libc::fchown(file.as_raw_fd(), 0, 0) } != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: flock on an fd we own.
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
        return Ok(Some(file));
    }
    let e = io::Error::last_os_error();
    if e.raw_os_error() == Some(libc::EWOULDBLOCK) {
        Ok(None)
    } else {
        Err(e)
    }
}

/// SIGTERM, wait up to `grace`, then SIGKILL.
pub fn terminate(pid: u32, grace: std::time::Duration) {
    signal(pid, libc::SIGTERM);
    let deadline = std::time::Instant::now() + grace;
    while pid_alive(pid) && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    if pid_alive(pid) {
        signal(pid, libc::SIGKILL);
    }
}

/// Is `pid` running one of the OWL install paths? (Pids get reused: never signal on the number alone.)
pub fn is_owl(pid: u32) -> bool {
    fs::read_link(format!("/proc/{pid}/exe")).is_ok_and(|p| OWL_PATHS.iter().any(|o| p.to_string_lossy().trim_end_matches(" (deleted)") == *o))
}

/// Every running OWL, whether or not we still have it on record.
pub fn find_owl_pids() -> Vec<u32> {
    let Ok(dir) = fs::read_dir("/proc") else { return vec![] };
    dir.flatten().filter_map(|e| e.file_name().to_str()?.parse::<u32>().ok()).filter(|&pid| is_owl(pid)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `confine` as the helper applies it to OWL, without root: the test reruns itself in a user
    /// namespace where it is root with uids 1-65536 mapped (`unshare --map-auto`, from
    /// /etc/subuid), confines a shell to 65534 with CAP_NET_ADMIN and CAP_NET_RAW, and reads
    /// what the shell got. Skipped where unprivileged user namespaces or subordinate ids are missing.
    #[test]
    fn confine_runs_a_child_as_nobody_with_two_capabilities() {
        const INNER: &str = "AIRDROP_CONFINE_TEST";
        if std::env::var_os(INNER).is_none() {
            let exe = std::env::current_exe().expect("test binary");
            let out = Command::new("unshare")
                .args(["--user", "--map-root-user", "--map-auto"])
                .arg(exe)
                .args(["--exact", "sys::tests::confine_runs_a_child_as_nobody_with_two_capabilities", "--nocapture"])
                .env(INNER, "1")
                .output();
            let Ok(out) = out else { return eprintln!("skipped: no unshare") };
            let text = String::from_utf8_lossy(&out.stdout).into_owned() + &String::from_utf8_lossy(&out.stderr);
            if text.contains("skipped:") || (!out.status.success() && !text.contains("test sys::tests")) {
                return eprintln!("skipped: {}", text.lines().next().unwrap_or("no user namespace"));
            }
            assert!(out.status.success(), "{text}");
            return;
        }
        // SAFETY: getuid has no preconditions.
        if unsafe { libc::getuid() } != 0 {
            return println!("skipped: not root in the namespace");
        }
        // A descriptor without close-on-exec, as one inherited from pkexec's caller would be.
        // (Number 50: ls's own directory descriptor takes the lowest free one.)
        // SAFETY: plain open(2) and dup2(2); the descriptors are left to the process.
        let stray = unsafe { libc::dup2(libc::open(c"/dev/null".as_ptr(), libc::O_RDONLY), 50) };
        assert_eq!(stray, 50);
        let mut cmd = command("/bin/sh");
        cmd.args([
            "-c",
            "grep -E '^(Uid|Gid|Groups|CapInh|CapPrm|CapEff|CapBnd|CapAmb|NoNewPrivs):' /proc/self/status; \
                         grep -E '^Max (open files|file size|core file size) ' /proc/self/limits; ls /proc/self/fd",
        ]);
        cmd.stdout(Stdio::piped()).stderr(Stdio::piped());
        confine(&mut cmd, Confinement { uid: 65534, gid: 65534, caps: (1 << 12) | (1 << 13), max_files: 64, max_file_size: 1 << 20 });
        let out = cmd.output().expect("spawn the confined shell");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        assert!(out.status.success(), "{text}{}", String::from_utf8_lossy(&out.stderr));
        let field = |name: &str| text.lines().find_map(|l| l.strip_prefix(&format!("{name}:"))).map(|v| v.split_whitespace().collect::<Vec<_>>().join(" "));
        assert_eq!(field("Uid").as_deref(), Some("65534 65534 65534 65534"), "{text}");
        assert_eq!(field("Gid").as_deref(), Some("65534 65534 65534 65534"), "{text}");
        assert_eq!(field("Groups").as_deref(), Some(""), "{text}");
        for set in ["CapPrm", "CapEff", "CapAmb", "CapBnd"] {
            assert_eq!(field(set).as_deref(), Some("0000000000003000"), "{set}: {text}");
        }
        assert_eq!(field("NoNewPrivs").as_deref(), Some("1"), "{text}");
        let limit = |name: &str| text.lines().find_map(|l| l.strip_prefix(name)).and_then(|v| v.split_whitespace().next()).map(str::to_string);
        assert_eq!(limit("Max open files").as_deref(), Some("64"), "{text}");
        assert_eq!(limit("Max file size").as_deref(), Some("1048576"), "{text}");
        assert_eq!(limit("Max core file size").as_deref(), Some("0"), "{text}");
        let fds: Vec<&str> = text.lines().filter(|l| l.chars().all(|c| c.is_ascii_digit())).collect();
        assert!(!fds.contains(&stray.to_string().as_str()), "fd {stray} reached the child: {text}");
    }
}
