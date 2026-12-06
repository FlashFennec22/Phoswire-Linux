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
    fn table(&mut self, proc: &str) -> Result<&HashMap<u64, u64>, String> {
        let ns = fs::metadata(format!("/proc/{proc}/ns/mnt"))
            .map_err(|e| format!("mount namespace of {proc}: {e}"))?
            .ino();
        if let std::collections::hash_map::Entry::Vacant(e) = self.by_ns.entry(ns) {
            let text = fs::read_to_string(format!("/proc/{proc}/mountinfo"))
                .map_err(|e| format!("mountinfo of {proc}: {e}"))?;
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
    // Open first and ask everything of the open file, so that the inode and
    // the generation are sure to come from the same file.
    let file: Option<OwnedFd> = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY)
        .open(path)
        .ok()
        .map(OwnedFd::from);
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    let mask = libc::STATX_TYPE | libc::STATX_INO | libc::STATX_MNT_ID;
    let rc = match &file {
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
pub fn process_exe(pid: u32) -> Option<(String, bool)> {
    let link = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    let s = link.to_string_lossy();
    Some(match s.strip_suffix(" (deleted)") {
        Some(p) => (p.to_string(), true),
        None => (s.into_owned(), false),
    })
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
    fn folders_and_missing_files_have_no_identity() {
        let mut mounts = Mounts::new();
        assert!(exe_key(Path::new("/usr"), &mut mounts).is_err());
        assert!(exe_key(Path::new("/nonexistent/file"), &mut mounts).is_err());
    }
}
