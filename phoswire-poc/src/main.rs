//! Phoswire for Linux, proof of concept.
//!
//! Loads the eBPF programs, fills the whitelist, attaches to one cgroup and
//! prints every connection the programs block (or, in learning mode, every
//! program they learn). The programs are not pinned: they are detached the
//! moment this process exits, however it exits, so it can never leave the
//! machine locked out. That is the same promise the Windows version makes
//! with its dynamic WFP session.

mod btf;

use std::{
    collections::{HashMap as StdHashMap, HashSet},
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{self, Write as _},
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    os::{fd::AsRawFd, unix::ffi::OsStrExt},
    path::{Path, PathBuf},
    sync::atomic::{AtomicBool, Ordering},
    time::{Duration, Instant},
};

use anyhow::{Context as _, Result, anyhow, bail};
use aya::{
    Ebpf,
    maps::{Array, HashMap, MapData, RingBuf},
    programs::{CgroupSockAddr, links::CgroupAttachMode},
};
use phoswire_common::{AF_INET, AF_INET6, Event, ExeKey, MODE_ENFORCE, MODE_LEARN, cfg, hook, verdict};

const USAGE: &str = "\
Phoswire for Linux (proof of concept)

USAGE:
  phoswire-poc run --cgroup DIR [--learn] [--rules FILE] [--allow PROGRAM]...
      Filter outbound connections of every process in cgroup DIR (and the
      cgroups below it) until stopped with Ctrl-C. Needs root.

      --cgroup DIR     e.g. /sys/fs/cgroup for the whole machine, or the
                       directory of a single systemd scope for testing
      --learn          allow and whitelist every program that connects
      --rules FILE     whitelist, one program path per line; programs
                       learned are appended to it
      --allow PROGRAM  whitelist one more program for this run

  phoswire-poc offsets
      Print the kernel struct offsets the eBPF programs will use.

  phoswire-poc key PROGRAM...
      Print the (device, inode) identity the kernel will see for programs.

Connections to 127.0.0.0/8 and ::1 are always allowed.
";

static STOP: AtomicBool = AtomicBool::new(false);

extern "C" fn on_signal(_: libc::c_int) {
    STOP.store(true, Ordering::SeqCst);
}

fn main() {
    if let Err(e) = real_main() {
        eprintln!("phoswire-poc: {e:#}");
        std::process::exit(1);
    }
}

fn real_main() -> Result<()> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match args.first().map(String::as_str) {
        Some("run") => run(parse_run(&args[1..])?),
        Some("offsets") => {
            for (slot, what, off) in offsets()? {
                println!("{what:<22} {off:>5}   (config slot {slot})");
            }
            Ok(())
        }
        Some("key") if args.len() > 1 => {
            for p in &args[1..] {
                match exe_key(Path::new(p)) {
                    Ok(k) => println!("{p}: dev {}:{} ino {}", k.dev >> 20, k.dev & 0xfffff, k.ino),
                    Err(e) => println!("{p}: {e:#}"),
                }
            }
            Ok(())
        }
        _ => {
            print!("{USAGE}");
            Ok(())
        }
    }
}

struct RunOpts {
    cgroup: PathBuf,
    learn: bool,
    rules: Option<PathBuf>,
    allow: Vec<PathBuf>,
}

fn parse_run(args: &[String]) -> Result<RunOpts> {
    let mut cgroup = None;
    let mut learn = false;
    let mut rules = None;
    let mut allow = Vec::new();
    let mut it = args.iter();
    while let Some(a) = it.next() {
        let mut value = || it.next().cloned().ok_or_else(|| anyhow!("{a} needs a value"));
        match a.as_str() {
            "--cgroup" => cgroup = Some(PathBuf::from(value()?)),
            "--learn" => learn = true,
            "--rules" => rules = Some(PathBuf::from(value()?)),
            "--allow" => allow.push(PathBuf::from(value()?)),
            other => bail!("unknown option {other}\n\n{USAGE}"),
        }
    }
    let cgroup = cgroup.ok_or_else(|| anyhow!("--cgroup is required\n\n{USAGE}"))?;
    Ok(RunOpts { cgroup, learn, rules, allow })
}

/// The kernel struct field offsets the eBPF side needs, by config slot.
fn offsets() -> Result<Vec<(u32, &'static str, u64)>> {
    let btf = btf::Btf::load_kernel()?;
    let fields = [
        (cfg::OFF_TASK_MM, "task_struct", "mm"),
        (cfg::OFF_MM_EXE_FILE, "mm_struct", "exe_file"),
        (cfg::OFF_FILE_INODE, "file", "f_inode"),
        (cfg::OFF_INODE_INO, "inode", "i_ino"),
        (cfg::OFF_INODE_SB, "inode", "i_sb"),
        (cfg::OFF_SB_DEV, "super_block", "s_dev"),
    ];
    let mut out = Vec::new();
    for (slot, s, f) in fields {
        let what: &'static str = Box::leak(format!("{s}.{f}").into_boxed_str());
        out.push((slot, what, btf.field_offset(s, f)?));
    }
    Ok(out)
}

/// The identity the kernel side will compute for a program: the device of
/// its file system as the kernel numbers it (taken from mountinfo, which
/// shows the superblock's own device rather than what stat reports) and
/// its inode. Symlinks are followed, as exec does.
fn exe_key(path: &Path) -> Result<ExeKey> {
    let c = CString::new(path.as_os_str().as_bytes())?;
    let mut stx: libc::statx = unsafe { std::mem::zeroed() };
    let mask = libc::STATX_INO | libc::STATX_MNT_ID;
    if unsafe { libc::statx(libc::AT_FDCWD, c.as_ptr(), 0, mask, &mut stx) } != 0 {
        return Err(io::Error::last_os_error()).with_context(|| format!("cannot stat {}", path.display()));
    }
    if stx.stx_mask & libc::STATX_MNT_ID == 0 {
        bail!("kernel did not report a mount id for {}", path.display());
    }
    let mountinfo = fs::read_to_string("/proc/self/mountinfo")?;
    for line in mountinfo.lines() {
        let mut f = line.split(' ');
        let (Some(id), _, Some(dev)) = (f.next(), f.next(), f.next()) else { continue };
        if id.parse::<u64>().ok() != Some(stx.stx_mnt_id) {
            continue;
        }
        let (major, minor) = dev.split_once(':').context("bad mountinfo")?;
        let dev = (major.parse::<u64>()? << 20) | minor.parse::<u64>()?;
        return Ok(ExeKey { dev, ino: stx.stx_ino });
    }
    bail!("mount {} of {} not in mountinfo", stx.stx_mnt_id, path.display())
}

fn read_rules(path: &Path) -> Result<Vec<PathBuf>> {
    let text = match fs::read_to_string(path) {
        Ok(t) => t,
        Err(e) if e.kind() == io::ErrorKind::NotFound => String::new(),
        Err(e) => return Err(e).with_context(|| format!("reading {}", path.display())),
    };
    Ok(text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(PathBuf::from)
        .collect())
}

/// The whitelist: program paths, and the file each one currently is.
struct Whitelist {
    map: HashMap<MapData, ExeKey, u8>,
    paths: Vec<PathBuf>,
    /// What is in the kernel map right now, and which path put it there.
    installed: StdHashMap<ExeKey, PathBuf>,
}

impl Whitelist {
    /// Looks every path up again and brings the kernel map in line. Run at
    /// start and then regularly, because updating a program replaces its
    /// file and the old identity no longer matches.
    fn sync(&mut self) {
        let mut want: StdHashMap<ExeKey, PathBuf> = StdHashMap::new();
        for p in &self.paths {
            match exe_key(p) {
                Ok(k) => {
                    want.insert(k, p.clone());
                }
                Err(e) => {
                    // Keep the old entry while the file is briefly missing
                    // (mid-update), as the Windows version does.
                    if let Some((k, _)) = self.installed.iter().find(|(_, q)| *q == p) {
                        want.insert(*k, p.clone());
                    } else {
                        eprintln!("  skipping {}: {e:#}", p.display());
                    }
                }
            }
        }
        for k in self.installed.keys().filter(|k| !want.contains_key(k)).copied().collect::<Vec<_>>() {
            let _ = self.map.remove(&k);
            self.installed.remove(&k);
        }
        for (k, p) in want {
            if !self.installed.contains_key(&k) {
                match self.map.insert(&k, &0, 0) {
                    Ok(()) => {
                        self.installed.insert(k, p);
                    }
                    Err(e) => eprintln!("  cannot whitelist {}: {e}", p.display()),
                }
            }
        }
    }

    fn add(&mut self, key: ExeKey, path: Option<PathBuf>) {
        let _ = self.map.insert(&key, &0, 0);
        if let Some(p) = path {
            if !self.paths.contains(&p) {
                self.paths.push(p.clone());
            }
            self.installed.insert(key, p);
        }
    }
}

fn run(opts: RunOpts) -> Result<()> {
    let object = aya::include_bytes_aligned!(concat!(env!("OUT_DIR"), "/phoswire-ebpf"));
    if object.is_empty() {
        bail!("built with AYA_BUILD_SKIP: this binary has no eBPF programs");
    }
    let cgroup = File::open(&opts.cgroup).with_context(|| format!("opening cgroup {}", opts.cgroup.display()))?;

    let offsets = offsets().context("finding kernel struct offsets")?;
    let mut ebpf = Ebpf::load(object).context("loading eBPF object (are you root?)")?;

    {
        let mut config: Array<_, u64> = Array::try_from(ebpf.map_mut("CONFIG").context("CONFIG map")?)?;
        for (slot, _, off) in &offsets {
            config.set(*slot, off, 0)?;
        }
        config.set(cfg::MODE, &if opts.learn { MODE_LEARN } else { MODE_ENFORCE }, 0)?;
    }

    let mut paths = opts.allow.clone();
    if let Some(r) = &opts.rules {
        paths.extend(read_rules(r)?);
    }
    let mut whitelist = Whitelist {
        map: HashMap::try_from(ebpf.take_map("ALLOWED").context("ALLOWED map")?)?,
        paths,
        installed: StdHashMap::new(),
    };
    whitelist.sync();
    let mut events = RingBuf::try_from(ebpf.take_map("EVENTS").context("EVENTS map")?)?;

    for name in ["phoswire_connect4", "phoswire_connect6", "phoswire_sendmsg4", "phoswire_sendmsg6"] {
        let prog: &mut CgroupSockAddr =
            ebpf.program_mut(name).with_context(|| format!("program {name}"))?.try_into()?;
        prog.load().with_context(|| format!("loading {name} (the verifier log above says why)"))?;
        // aya attaches through a BPF link here, and passes the mode on as
        // link flags, which the kernel refuses for cgroups unless they are
        // zero ("Single"). Cgroup links always coexist with other programs
        // on the same cgroup (systemd's, for one) regardless.
        prog.attach(&cgroup, CgroupAttachMode::Single).with_context(|| format!("attaching {name}"))?;
    }

    unsafe {
        libc::signal(libc::SIGINT, on_signal as *const () as libc::sighandler_t);
        libc::signal(libc::SIGTERM, on_signal as *const () as libc::sighandler_t);
    }

    println!(
        "Phoswire attached to {} in {} mode with {} whitelisted program(s). Ctrl-C to stop.",
        opts.cgroup.display(),
        if opts.learn { "LEARNING" } else { "enforcing" },
        whitelist.installed.len()
    );
    for p in whitelist.installed.values() {
        println!("  allow {}", p.display());
    }

    let mut last_shown: StdHashMap<(ExeKey, [u8; 16], u16), Instant> = StdHashMap::new();
    let mut unresolved: HashSet<ExeKey> = HashSet::new();
    let mut last_sync = Instant::now();
    let mut blocked = 0u64;

    while !STOP.load(Ordering::SeqCst) {
        let mut pfd = libc::pollfd { fd: events.as_raw_fd(), events: libc::POLLIN, revents: 0 };
        unsafe { libc::poll(&mut pfd, 1, 1000) };

        while let Some(item) = events.next() {
            if item.len() < size_of::<Event>() {
                continue;
            }
            let ev: Event = unsafe { std::ptr::read_unaligned(item.as_ptr().cast()) };
            drop(item);
            let path = exe_path(ev.pid, ev.key);

            if ev.verdict == verdict::LEARNED {
                if whitelist.installed.contains_key(&ev.key) || !unresolved.insert(ev.key) {
                    continue;
                }
                whitelist.add(ev.key, path.clone());
                match &path {
                    Some(p) => {
                        unresolved.remove(&ev.key);
                        println!("LEARN  {}", describe(&ev, Some(p)));
                        if let Some(r) = &opts.rules {
                            if let Err(e) = append_rule(r, p) {
                                eprintln!("  cannot save rule: {e:#}");
                            }
                        }
                    }
                    None => println!("LEARN  {} (path unknown, allowed for this run only)", describe(&ev, None)),
                }
                continue;
            }

            blocked += 1;
            let now = Instant::now();
            let id = (ev.key, ev.addr, ev.port);
            if last_shown.get(&id).is_some_and(|t| now.duration_since(*t) < Duration::from_secs(10)) {
                continue;
            }
            last_shown.insert(id, now);
            println!("BLOCK  {}", describe(&ev, path.as_deref()));
        }

        if last_sync.elapsed() > Duration::from_secs(30) {
            whitelist.sync();
            last_shown.retain(|_, t| t.elapsed() < Duration::from_secs(60));
            last_sync = Instant::now();
        }
    }

    println!("\nStopping: {blocked} connection(s) blocked. Programs detached; filtering is off.");
    Ok(())
}

/// The program a process is running, if it is still the file the kernel
/// reported (the process may have exited or exec'd since).
fn exe_path(pid: u32, key: ExeKey) -> Option<PathBuf> {
    let p = fs::read_link(format!("/proc/{pid}/exe")).ok()?;
    (exe_key(&p).ok()? == key).then_some(p)
}

fn append_rule(rules: &Path, program: &Path) -> Result<()> {
    // Open an existing file without O_CREAT: with fs.protected_regular (on
    // by default), even root may not O_CREAT-open a file another user owns
    // in a sticky directory such as /tmp.
    let mut f = match OpenOptions::new().append(true).open(rules) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => {
            OpenOptions::new().create_new(true).append(true).open(rules)?
        }
        other => other?,
    };
    writeln!(f, "{}", program.display())?;
    Ok(())
}

fn describe(ev: &Event, path: Option<&Path>) -> String {
    let comm = String::from_utf8_lossy(ev.comm.split(|&b| b == 0).next().unwrap_or_default()).into_owned();
    let ip: IpAddr = match ev.family {
        AF_INET => Ipv4Addr::from(<[u8; 4]>::try_from(&ev.addr[..4]).unwrap()).into(),
        AF_INET6 => Ipv6Addr::from(ev.addr).into(),
        _ => Ipv4Addr::UNSPECIFIED.into(),
    };
    let dest = match ip {
        IpAddr::V4(_) => format!("{ip}:{}", ev.port),
        IpAddr::V6(_) => format!("[{ip}]:{}", ev.port),
    };
    let proto = match ev.protocol {
        6 => "tcp".to_string(),
        17 => "udp".to_string(),
        n => format!("proto {n}"),
    };
    let how = if ev.hook == hook::SENDMSG { "send" } else { "connect" };
    let who = match path {
        Some(p) => p.display().to_string(),
        None if ev.key == ExeKey::default() => "<unidentified>".to_string(),
        None => format!("<dev {}:{} ino {}>", ev.key.dev >> 20, ev.key.dev & 0xfffff, ev.key.ino),
    };
    format!("{who} ({comm}, pid {}, uid {}) {how} {dest} {proto}", ev.pid, ev.uid)
}
