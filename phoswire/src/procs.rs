//! Files and processes: the identity the kernel side sees for a program,
//! and which programs are running.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

use phoswire_common::{ExeKey, GEN_ANY};

/// Mount ID to kernel device number, per mount namespace.
///
/// The kernel side names a file system by its superblock's device. `stat`
/// does not always report that (btrfs subvolumes report a device of their
/// own), but `/proc/PID/mountinfo` does, and `statx` says which mount a
/// file is on. Mount IDs only mean something within one mount namespace,
/// so a program running in a container or a Flatpak sandbox is looked up in
/// its own process's table.
#[derive(Default)]
pub struct Mounts {
    by_ns: HashMap<u64, HashMap<u64, u64>>,
}

impl Mounts {
    pub fn new() -> Mounts {
        Mounts::default()
    }

    /// The table for the mount namespace of `proc` ("self" or a PID).
    ///
    /// A process's `mountinfo` lists only the mounts it can reach from its
    /// root, so a chrooted one (avahi-daemon lives in `/etc/avahi`) leaves
    /// out the mount its own program is on. Where the namespace is PID 1's,
    /// whose root is the real one, its table is read from PID 1 instead.
    fn table(&mut self, proc: &str) -> Result<&HashMap<u64, u64>, String> {
        let ns = fs::metadata(format!("/proc/{proc}/ns/mnt"))
            .map_err(|e| format!("mount namespace of {proc}: {e}"))?
            .ino();
        if let std::collections::hash_map::Entry::Vacant(e) = self.by_ns.entry(ns) {
            let source = match fs::metadata("/proc/1/ns/mnt") {
                Ok(init) if init.ino() == ns => "1",
                _ => proc,
            };
            let text = fs::read_to_string(format!("/proc/{source}/mountinfo"))
                .map_err(|e| format!("mountinfo of {source}: {e}"))?;
            e.insert(parse_mountinfo(&text));
        }
        Ok(&self.by_ns[&ns])
    }
}

fn parse_mountinfo(text: &str) -> HashMap<u64, u64> {
    let mut out = HashMap::new();
    for line in text.lines() {
        let mut f = line.split(' ');
        let (Some(id), _, Some(dev)) = (f.next(), f.next(), f.next()) else { continue };
        let (Ok(id), Some((major, minor))) = (id.parse::<u64>(), dev.split_once(':')) else { continue };
        if let (Ok(major), Ok(minor)) = (major.parse::<u64>(), minor.parse::<u64>()) {
            out.insert(id, (major << 20) | minor);
        }
    }
    out
}

/// Whether two identities are the same file. A generation of `GEN_ANY`
/// (from a file system that does not report generations to userspace, such
/// as tmpfs, while the kernel side reads the real one) matches any, as it
/// does in the kernel's whitelist lookups.
pub fn same_file(a: &ExeKey, b: &ExeKey) -> bool {
    a.dev == b.dev
        && a.ino == b.ino
        && (a.generation == b.generation || a.generation == GEN_ANY || b.generation == GEN_ANY)
}

/// The identity the kernel side will compute for the program at `path`
/// (symlinks followed, as exec does), in this process's mount namespace.
pub fn exe_key(path: &Path, mounts: &mut Mounts) -> Result<ExeKey, String> {
    key_at(path, "self", mounts)
}

/// The identity of the program process `pid` is running, even if its file
/// has since been deleted or replaced. `None` for kernel threads and
/// processes that have exited.
pub fn pid_exe_key(pid: u32, mounts: &mut Mounts) -> Option<ExeKey> {
    key_at(Path::new(&format!("/proc/{pid}/exe")), &pid.to_string(), mounts).ok()
}

fn key_at(path: &Path, ns_of: &str, mounts: &mut Mounts) -> Result<ExeKey, String> {
    // Pin the file with an O_PATH handle (which opens nothing) and ask
    // everything of it, so that the inode and the generation are sure to
    // come from the same file. Only once it is known to be a regular file
    // is it opened for real: the path may be one someone else chose, and
    // opening a FIFO or a device as root can block or have side effects.
    let pinned: Option<OwnedFd> =
        fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH).open(path).ok().map(OwnedFd::from);
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    let mask = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_MNT_ID;
    let rc = match &pinned {
        Some(fd) => unsafe { libc::statx(fd.as_raw_fd(), c"".as_ptr(), libc::AT_EMPTY_PATH, mask, &mut stx) },
        None => {
            let c = CString::new(path.as_os_str().as_bytes()).map_err(|e| e.to_string())?;
            unsafe { libc::statx(libc::AT_FDCWD, c.as_ptr(), 0, mask, &mut stx) }
        }
    };
    if rc != 0 {
        return Err(format!("{}: {}", path.display(), io::Error::last_os_error()));
    }
    if u32::from(stx.stx_mode) & libc::S_IFMT != libc::S_IFREG {
        return Err(format!("{}: not a regular file", path.display()));
    }
    // The same file, now opened for reading (the generation needs an ioctl,
    // which an O_PATH handle does not take).
    let file: Option<OwnedFd> = pinned.as_ref().and_then(|fd| {
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
            .open(format!("/proc/self/fd/{}", fd.as_raw_fd()))
            .ok()
            .map(OwnedFd::from)
    });
    if stx.stx_mask & libc::STATX_MNT_ID == 0 {
        return Err(format!("{}: the kernel did not report its mount", path.display()));
    }
    let dev = *mounts
        .table(ns_of)?
        .get(&stx.stx_mnt_id)
        .ok_or_else(|| format!("{}: mount {} not found", path.display(), stx.stx_mnt_id))?;
    Ok(ExeKey { dev, ino: stx.stx_ino, generation: file.as_ref().map_or(GEN_ANY, generation), _pad: 0 })
}

/// The inode generation, or `GEN_ANY` where the file system does not say.
fn generation(fd: &OwnedFd) -> u32 {
    let mut v: libc::c_long = 0;
    match unsafe { libc::ioctl(fd.as_raw_fd(), libc::FS_IOC_GETVERSION, &mut v) } {
        // The kernel writes an int (ext4, xfs) or a long (btrfs); the low
        // 32 bits hold it either way on little-endian machines.
        0 => v as u32,
        _ => GEN_ANY,
    }
}

/// The path of the program a process is running, and whether that file has
/// since been deleted (or replaced by an update).
///
/// A deleted file's path is only the name it last had, which says nothing
/// about who put it there: callers must not trust it on its own.
pub fn process_exe(pid: u32) -> Option<(String, bool)> {
    let link = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let s = link.to_string_lossy().into_owned();
    match s.strip_suffix(" (deleted)") {
        // A file can really be named that way; then it is still there.
        Some(p) if !same_inode(Path::new(&s), Path::new(&format!("/proc/{pid}/exe"))) => {
            Some((p.to_string(), true))
        }
        _ => Some((s, false)),
    }
}

fn same_inode(a: &Path, b: &Path) -> bool {
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(a), Ok(b)) => a.dev() == b.dev() && a.ino() == b.ino(),
        _ => false,
    }
}

/// True if process `pid` sees the same mount table as PID 1, so that the
/// paths of its files are paths on this machine that nobody unprivileged
/// could have arranged. A process in a mount namespace of its own (which
/// any user can make) can put any file at any path there.
pub fn in_init_mount_ns(pid: u32) -> bool {
    same_inode(Path::new(&format!("/proc/{pid}/ns/mnt")), Path::new("/proc/1/ns/mnt"))
}

/// Most of a small text file another process controls that is read:
/// anything bigger is refused rather than read without end.
const MAX_SMALL_FILE: u64 = 64 * 1024;

/// Reads `path` if it is a regular file of at most `MAX_SMALL_FILE` bytes.
/// Never blocks on a FIFO and never opens a device, whatever the path
/// leads to.
fn read_small_file(path: &str) -> Option<String> {
    use std::io::Read;
    // Look before opening: an O_PATH handle opens nothing, so a device's
    // open routine never runs and a FIFO cannot block.
    let pinned = fs::OpenOptions::new().read(true).custom_flags(libc::O_PATH | libc::O_NOFOLLOW).open(path).ok()?;
    let meta = pinned.metadata().ok()?;
    if !meta.is_file() || meta.len() > MAX_SMALL_FILE {
        return None;
    }
    let file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(format!("/proc/self/fd/{}", pinned.as_raw_fd()))
        .ok()?;
    let mut text = String::new();
    file.take(MAX_SMALL_FILE + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= MAX_SMALL_FILE).then_some(text)
}

/// For a process in a Flatpak sandbox, the host path of the file it sees
/// at `path`. Inside the sandbox `/app` is the app's files and `/usr` its
/// runtime's; `.flatpak-info` (which Flatpak places at the sandbox's root)
/// says where both are on the host. Their folders are named after the
/// installed version (an OSTree commit), which is swapped for the `active`
/// link Flatpak keeps pointing at the current one, so that a rule follows
/// the app across updates.
///
/// Anything can claim to be a Flatpak in a namespace of its own, so callers
/// must check that the file at the result is the one actually running.
pub fn host_path(pid: u32, path: &str) -> Option<String> {
    let (base_key, commit_key, rest) = match (path.strip_prefix("/app/"), path.strip_prefix("/usr/")) {
        (Some(rest), _) => ("app-path=", "app-commit=", rest),
        (_, Some(rest)) => ("runtime-path=", "runtime-commit=", rest),
        _ => return None,
    };
    // Whoever made the sandbox chose this file: it may be a FIFO, a device
    // or endless, so it is read only if it is a small regular file.
    let info = read_small_file(&format!("/proc/{pid}/root/.flatpak-info"))?;
    let get = |key: &str| info.lines().find_map(|l| l.strip_prefix(key)).map(str::trim);
    let base = get(base_key)?;
    let base = match get(commit_key) {
        Some(commit) if !commit.is_empty() => follow_active(base, commit),
        _ => base.to_string(),
    };
    Some(format!("{base}/{rest}"))
}

/// `.../stable/<commit>/files` as `.../stable/active/files` when the
/// `active` link is there.
fn follow_active(base: &str, commit: &str) -> String {
    let needle = format!("/{commit}/");
    let Some(at) = base.find(&needle) else { return base.to_string() };
    let active = format!("{}/active", &base[..at]);
    match fs::symlink_metadata(&active) {
        Ok(m) if m.file_type().is_symlink() => format!("{active}/{}", &base[at + needle.len()..]),
        _ => base.to_string(),
    }
}

/// Where snapd mounts snaps: `/snap`, or `/var/lib/snapd/snap` on
/// distributions that keep `/` clear of it (Fedora, Arch).
const SNAP_ROOTS: [&str; 2] = ["/snap", "/var/lib/snapd/snap"];

/// For a file in a snap, `/snap/<name>/<revision>/...`, the same file
/// through the `current` link snapd keeps pointing at the installed
/// revision, so that a rule follows the snap across refreshes (which mount
/// each revision under a number of its own). `None` for other paths, and
/// where there is no `current` link.
///
/// Only root can mount snaps, so a file found at such a path on this
/// machine really is part of that snap.
pub fn snap_current(path: &str) -> Option<String> {
    SNAP_ROOTS.iter().find_map(|root| snap_current_in(root, path))
}

fn snap_current_in(root: &str, path: &str) -> Option<String> {
    let rest = path.strip_prefix(root)?.strip_prefix('/')?;
    let mut parts = rest.splitn(3, '/');
    let (name, revision, file) = (parts.next()?, parts.next()?, parts.next()?);
    // Store revisions are numbers; local installs (`snap try`, `--dangerous`) are x1, x2...
    let digits = revision.strip_prefix('x').unwrap_or(revision);
    if name.is_empty() || file.is_empty() || digits.is_empty() || !digits.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let current = format!("{root}/{name}/current");
    match fs::symlink_metadata(&current) {
        Ok(m) if m.file_type().is_symlink() => Some(format!("{current}/{file}")),
        _ => None,
    }
}

/// True if process `pid` is in cgroup `scope` (a path below the cgroup
/// root, such as `/user.slice/...`) or one below it.
pub fn in_cgroup(pid: u32, scope: &str) -> bool {
    let Ok(text) = fs::read_to_string(format!("/proc/{pid}/cgroup")) else { return false };
    text.lines().filter_map(|l| l.strip_prefix("0::")).any(|cg| {
        cg == scope || (cg.starts_with(scope) && cg.as_bytes().get(scope.len()) == Some(&b'/'))
    })
}

/// A copy, in this process, of file descriptor `fd` of process `pid`
/// (`pidfd_getfd`; needs root). The original is untouched.
pub fn borrow_fd(pid: u32, fd: i32) -> Option<OwnedFd> {
    use std::os::fd::FromRawFd;
    let pidfd = unsafe { libc::syscall(libc::SYS_pidfd_open, pid as libc::c_long, 0 as libc::c_long) };
    if pidfd < 0 {
        return None;
    }
    let pidfd = unsafe { OwnedFd::from_raw_fd(pidfd as i32) };
    let copy = unsafe { libc::syscall(libc::SYS_pidfd_getfd, pidfd.as_raw_fd() as libc::c_long, fd as libc::c_long, 0 as libc::c_long) };
    (copy >= 0).then(|| unsafe { OwnedFd::from_raw_fd(copy as i32) })
}

pub fn pids() -> Vec<u32> {
    let Ok(dir) = fs::read_dir("/proc") else { return Vec::new() };
    dir.flatten().filter_map(|e| e.file_name().to_str()?.parse().ok()).collect()
}

/// The identities of every program running right now.
pub fn running_keys(mounts: &mut Mounts) -> HashSet<ExeKey> {
    pids().into_iter().filter_map(|pid| pid_exe_key(pid, mounts)).collect()
}

/// An absolute, symlink-free path for a program named on the command line.
pub fn resolve_path(path: &str) -> Result<String, String> {
    let p = fs::canonicalize(path).map_err(|e| format!("{path}: {e}"))?;
    let meta = fs::metadata(&p).map_err(|e| format!("{path}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{path}: not a file"));
    }
    Ok(p.to_string_lossy().into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn unknown_generations_match_any() {
        let k = |generation| ExeKey { dev: 1, ino: 2, generation, _pad: 0 };
        assert!(same_file(&k(7), &k(7)));
        assert!(same_file(&k(7), &k(GEN_ANY)));
        assert!(same_file(&k(GEN_ANY), &k(7)));
        assert!(!same_file(&k(7), &k(8)), "a reused inode number is another file");
        assert!(!same_file(&k(7), &ExeKey { ino: 3, ..k(7) }));
    }

    #[test]
    fn mountinfo_gives_kernel_device_numbers() {
        let text = "29 1 254:1 / / rw,relatime shared:1 - ext4 /dev/mapper/root rw\n\
                    30 29 0:26 / /sys rw - sysfs sysfs rw\n";
        let t = parse_mountinfo(text);
        assert_eq!(t[&29], (254 << 20) | 1);
        assert_eq!(t[&30], 26);
    }

    #[test]
    fn a_running_program_has_the_identity_of_its_file() {
        let mut mounts = Mounts::new();
        let me = std::env::current_exe().unwrap();
        let from_path = exe_key(&me, &mut mounts).unwrap();
        let from_pid = pid_exe_key(std::process::id(), &mut mounts).unwrap();
        assert_eq!(from_path, from_pid);
        assert!(running_keys(&mut mounts).contains(&from_path));
    }

    #[test]
    fn flatpak_versions_become_the_active_link() {
        let root = std::env::temp_dir().join(format!("phoswire-flatpak-{}", std::process::id()));
        let commit = "fb5b53c756006d991e343322553e9f58b8bc1dbdd2cd67ff69acef4aa4e7d651";
        let stable = root.join("app/org.example.App/x86_64/stable");
        fs::create_dir_all(stable.join(commit).join("files")).unwrap();
        let base = format!("{}/{commit}/files", stable.display());
        assert_eq!(follow_active(&base, commit), base, "no link yet: left alone");
        std::os::unix::fs::symlink(commit, stable.join("active")).unwrap();
        assert_eq!(follow_active(&base, commit), format!("{}/active/files", stable.display()));
        assert_eq!(follow_active(&base, "0000"), base);
        fs::remove_dir_all(&root).unwrap();
        // Not in a sandbox, or not a sandboxed path: no translation.
        assert_eq!(host_path(std::process::id(), "/app/bin/x"), None);
        assert_eq!(host_path(std::process::id(), "/home/a/x"), None);
    }

    #[test]
    fn snap_revisions_become_the_current_link() {
        let root = std::env::temp_dir().join(format!("phoswire-snap-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let snap = root.join("firefox");
        fs::create_dir_all(snap.join("5432/usr/lib/firefox")).unwrap();
        let root_s = root.to_str().unwrap();
        let file = format!("{root_s}/firefox/5432/usr/lib/firefox/firefox");
        assert_eq!(snap_current_in(root_s, &file), None, "no link yet: left alone");
        std::os::unix::fs::symlink("5432", snap.join("current")).unwrap();
        let current = format!("{root_s}/firefox/current/usr/lib/firefox/firefox");
        assert_eq!(snap_current_in(root_s, &file).as_deref(), Some(current.as_str()));
        let local = format!("{root_s}/firefox/x2/usr/lib/firefox/firefox");
        assert_eq!(snap_current_in(root_s, &local).as_deref(), Some(current.as_str()));
        for other in [
            current.clone(),
            format!("{root_s}/firefox/5432"),
            format!("{root_s}/firefox/54a2/usr/bin/x"),
            format!("{root_s}/firefox/x/usr/bin/x"),
            format!("{root_s}x/firefox/5432/usr/bin/x"),
            "/usr/bin/firefox".to_string(),
        ] {
            assert_eq!(snap_current_in(root_s, &other), None, "{other}");
        }
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn processes_are_found_in_their_cgroup() {
        let mine = fs::read_to_string("/proc/self/cgroup").unwrap();
        let cg = mine.lines().find_map(|l| l.strip_prefix("0::")).unwrap().to_string();
        let me = std::process::id();
        assert!(in_cgroup(me, &cg));
        let parent = &cg[..cg.rfind('/').unwrap()];
        if !parent.is_empty() {
            assert!(in_cgroup(me, parent));
        }
        assert!(!in_cgroup(me, &format!("{cg}-other")));
        assert!(!in_cgroup(me, &format!("{cg}/child")));
    }

    #[test]
    fn folders_and_missing_files_have_no_identity() {
        let mut mounts = Mounts::new();
        assert!(exe_key(Path::new("/usr"), &mut mounts).is_err());
        assert!(exe_key(Path::new("/nonexistent/file"), &mut mounts).is_err());
    }

    fn scratch(name: &str) -> std::path::PathBuf {
        let dir = std::env::temp_dir().join(format!("phoswire-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn small_files_are_read_and_fifos_and_big_files_are_not() {
        let dir = scratch("small");
        let ok = dir.join("ok");
        fs::write(&ok, "app-path=/x\n").unwrap();
        assert_eq!(read_small_file(ok.to_str().unwrap()).as_deref(), Some("app-path=/x\n"));

        let big = dir.join("big");
        fs::write(&big, vec![b'a'; MAX_SMALL_FILE as usize + 1]).unwrap();
        assert_eq!(read_small_file(big.to_str().unwrap()), None);

        // Nobody ever writes to it: opening it for reading the usual way
        // would block for good.
        let fifo = dir.join("fifo");
        let c = CString::new(fifo.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c.as_ptr(), 0o600) }, 0);
        assert_eq!(read_small_file(fifo.to_str().unwrap()), None);
        assert!(exe_key(&fifo, &mut Mounts::new()).is_err());

        let link = dir.join("link");
        std::os::unix::fs::symlink(&ok, &link).unwrap();
        assert_eq!(read_small_file(link.to_str().unwrap()), None, "links are not followed");
        assert_eq!(read_small_file("/dev/zero"), None);
        fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn a_file_named_deleted_is_not_taken_for_a_deleted_one() {
        let dir = scratch("named");
        // Any program will do, as long as it does not mind its name.
        let prog = dir.join("python3 (deleted)");
        fs::copy("/usr/bin/python3", &prog).unwrap();
        let mut child = std::process::Command::new("/usr/bin/sleep").arg("5").spawn().unwrap();
        let mut named = std::process::Command::new(&prog).args(["-c", "import time; time.sleep(5)"]).spawn().unwrap();
        std::thread::sleep(std::time::Duration::from_millis(200));
        assert_eq!(process_exe(named.id()), Some((prog.to_string_lossy().into_owned(), false)));
        assert_eq!(process_exe(child.id()).map(|(_, deleted)| deleted), Some(false));
        fs::remove_file(&prog).unwrap();
        let (path, deleted) = process_exe(named.id()).unwrap();
        assert!(deleted && path == prog.to_string_lossy(), "{path}");
        for c in [&mut child, &mut named] {
            let _ = c.kill();
            let _ = c.wait();
        }
        fs::remove_dir_all(&dir).unwrap();
    }
}
