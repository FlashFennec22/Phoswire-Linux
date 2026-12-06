//! The kernel side: loading the eBPF programs, attaching them to a cgroup,
//! and the maps they read the mode and the whitelist from.
//!
//! Nothing is pinned. The programs stay attached only as long as the `Ebpf`
//! object (held by the main thread of the service) is alive, so a service
//! that stops or crashes never leaves the machine locked out: the same
//! promise the Windows version makes with its dynamic WFP session.

use std::collections::HashMap as StdHashMap;
use std::fs::File;
use std::os::fd::AsRawFd;
use std::path::Path;
use std::time::Duration;

use aya::Ebpf;
use aya::maps::{Array, HashMap, MapData, RingBuf};
use aya::programs::{CgroupSockAddr, links::CgroupAttachMode};
use phoswire_common::{Event, ExeKey, MODE_DISABLED, MODE_ENFORCE, MODE_LEARN, cfg};

use crate::btf::Btf;
use crate::config::Mode;

const PROGRAMS: [&str; 4] = ["phoswire_connect4", "phoswire_connect6", "phoswire_sendmsg4", "phoswire_sendmsg6"];

/// The maps the service changes while running.
pub struct Maps {
    config: Array<MapData, u64>,
    allowed: HashMap<MapData, ExeKey, u8>,
    /// What is in `allowed` right now.
    installed: StdHashMap<ExeKey, u8>,
}

/// Where blocked and learned connections arrive.
pub struct Events(RingBuf<MapData>);

/// The kernel struct field offsets the programs need, by config slot.
pub fn offsets() -> Result<Vec<(u32, String, u64)>, String> {
    let btf = Btf::load_kernel().map_err(|e| format!("{e:#}"))?;
    let fields = [
        (cfg::OFF_TASK_MM, "task_struct", "mm"),
        (cfg::OFF_MM_EXE_FILE, "mm_struct", "exe_file"),
        (cfg::OFF_FILE_INODE, "file", "f_inode"),
        (cfg::OFF_INODE_INO, "inode", "i_ino"),
        (cfg::OFF_INODE_GENERATION, "inode", "i_generation"),
        (cfg::OFF_INODE_SB, "inode", "i_sb"),
        (cfg::OFF_SB_DEV, "super_block", "s_dev"),
    ];
    let mut out = Vec::new();
    for (slot, s, f) in fields {
        out.push((slot, format!("{s}.{f}"), btf.field_offset(s, f).map_err(|e| format!("{e:#}"))?));
    }
    Ok(out)
}

/// Loads the programs into the kernel without attaching them.
pub fn load() -> Result<(Ebpf, Maps, Events), String> {
    let object = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/phoswire-ebpf"));
    if object.is_empty() {
        return Err("this binary was built with AYA_BUILD_SKIP and has no eBPF programs".into());
    }
    let offsets = offsets().map_err(|e| format!("finding kernel struct offsets: {e}"))?;
    let mut ebpf = Ebpf::load(object).map_err(|e| format!("loading the eBPF object (are you root?): {e}"))?;

    let mut config: Array<MapData, u64> = Array::try_from(take(&mut ebpf, "CONFIG")?).map_err(|e| e.to_string())?;
    for (slot, _, off) in &offsets {
        config.set(*slot, off, 0).map_err(|e| e.to_string())?;
    }
    let allowed = HashMap::try_from(take(&mut ebpf, "ALLOWED")?).map_err(|e| e.to_string())?;
    let events = RingBuf::try_from(take(&mut ebpf, "EVENTS")?).map_err(|e| e.to_string())?;

    for name in PROGRAMS {
        let prog: &mut CgroupSockAddr = ebpf
            .program_mut(name)
            .ok_or_else(|| format!("program {name} missing from the object"))?
            .try_into()
            .map_err(|e| format!("{name}: {e}"))?;
        prog.load().map_err(|e| format!("the kernel refused {name}: {e}"))?;
    }
    Ok((ebpf, Maps { config, allowed, installed: StdHashMap::new() }, Events(events)))
}

fn take(ebpf: &mut Ebpf, name: &str) -> Result<aya::maps::Map, String> {
    ebpf.take_map(name).ok_or_else(|| format!("map {name} missing from the object"))
}

/// Attaches the loaded programs to `cgroup` and every cgroup below it
/// (`/sys/fs/cgroup` for the whole machine). Returns how many were attached.
pub fn attach(ebpf: &mut Ebpf, cgroup: &Path) -> Result<usize, String> {
    let dir = File::open(cgroup).map_err(|e| format!("opening cgroup {}: {e}", cgroup.display()))?;
    for name in PROGRAMS {
        let prog: &mut CgroupSockAddr = ebpf
            .program_mut(name)
            .ok_or_else(|| format!("program {name} missing"))?
            .try_into()
            .map_err(|e| format!("{name}: {e}"))?;
        // aya attaches through a BPF link here and passes the mode on as
        // link flags, which the kernel refuses for cgroups unless they are
        // zero ("Single"). Cgroup links always coexist with other programs
        // on the same cgroup (systemd's, for one) regardless.
        prog.attach(&dir, CgroupAttachMode::Single).map_err(|e| format!("attaching {name}: {e}"))?;
    }
    Ok(PROGRAMS.len())
}

impl Maps {
    pub fn set_mode(&mut self, mode: Mode) -> Result<(), String> {
        let v = match mode {
            Mode::Normal => MODE_ENFORCE,
            Mode::Learning => MODE_LEARN,
            Mode::Disabled => MODE_DISABLED,
        };
        self.config.set(cfg::MODE, &v, 0).map_err(|e| format!("setting the mode in the kernel: {e}"))
    }

    /// Makes the kernel whitelist exactly `want`.
    ///
    /// Additions go in before removals, so a program moving from one
    /// identity to another (an update) is never briefly unlisted.
    pub fn apply(&mut self, want: &StdHashMap<ExeKey, u8>) -> Result<(), String> {
        let mut first_error = None;
        for (k, v) in want {
            if self.installed.get(k) != Some(v) {
                match self.allowed.insert(k, v, 0) {
                    Ok(()) => {
                        self.installed.insert(*k, *v);
                    }
                    Err(e) => {
                        first_error.get_or_insert(format!("adding to the kernel whitelist: {e}"));
                    }
                }
            }
        }
        let stale: Vec<ExeKey> = self.installed.keys().filter(|k| !want.contains_key(k)).copied().collect();
        for k in stale {
            match self.allowed.remove(&k) {
                Ok(()) => {
                    self.installed.remove(&k);
                }
                Err(e) => {
                    first_error.get_or_insert(format!("removing from the kernel whitelist: {e}"));
                }
            }
        }
        first_error.map_or(Ok(()), Err)
    }

    /// Allows one more file at once, without waiting for the next `apply`.
    pub fn add(&mut self, key: ExeKey, rights: u8) -> Result<(), String> {
        let v = self.installed.get(&key).copied().unwrap_or(0) | rights;
        self.allowed.insert(&key, &v, 0).map_err(|e| format!("adding to the kernel whitelist: {e}"))?;
        self.installed.insert(key, v);
        Ok(())
    }

    pub fn installed(&self) -> &StdHashMap<ExeKey, u8> {
        &self.installed
    }
}

impl Events {
    /// Waits up to `timeout` for events, then hands over all that arrived.
    pub fn wait(&mut self, timeout: Duration, mut f: impl FnMut(Event)) {
        let mut pfd = libc::pollfd { fd: self.0.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        unsafe { libc::poll(&mut pfd, 1, timeout.as_millis().min(i32::MAX as u128) as i32) };
        while let Some(item) = self.0.next() {
            if item.len() >= size_of::<Event>() {
                f(unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) });
            }
        }
    }
}
