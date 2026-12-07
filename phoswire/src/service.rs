//! The firewall core, and the service loop that hosts it.
//!
//! Structured like the Windows version's `service.rs`: a `Core` holding the
//! configuration and the kernel side behind one mutex, fed by a thread
//! reading kernel events, two socket threads answering requests, and a
//! housekeeping tick.

use std::collections::{HashMap, HashSet};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

use phoswire_common::{AF_INET6, Event, ExeKey, SockOwner, allow, hook, verdict};

use crate::config::{self, Config, Mode, Source};
use crate::conns;
use crate::engine::{self, Maps};
use crate::ipc::{self, Blocked, Counters, Reply, Request, Status};
use crate::patterns::{self, is_pattern, path_matches};
use crate::procs::{self, Mounts};

const MAX_BLOCKED: usize = 500;
const MAX_UNRESOLVED: usize = 50;
/// Learning left on this long without an end time earns a warning in `status`.
const LEARNING_NAG_SECS: u64 = 24 * 3600;
/// How often a failed attempt to end the learning period is repeated.
const EXPIRE_RETRY: Duration = Duration::from_secs(30);
/// How often the whitelist is resolved against the disk again, so that
/// updated programs and rules whose file did not exist yet get through.
const RULE_REFRESH: Duration = Duration::from_secs(60);
/// The soonest the whitelist is resolved again after a whitelisted program
/// was blocked anyway.
const REFRESH_MIN: Duration = Duration::from_secs(10);
const TICK: Duration = Duration::from_secs(1);
const CGROUP_ROOT: &str = "/sys/fs/cgroup";
/// How often learning looks for processes with connections already open.
const SOCKET_POLL: Duration = Duration::from_secs(5);
/// Identities remembered in `Core::history` before the ones no longer in
/// use are forgotten.
const MAX_HISTORY: usize = 4096;

/// Advanced whenever the service gets something done (a tick, a batch of
/// events). The watchdog thread tells systemd the service is alive only
/// while it moves, so a service stuck on its lock is restarted.
static PROGRESS: AtomicU64 = AtomicU64::new(0);

/// Programs always allowed a narrow kind of traffic, as Windows' DNS Client
/// and DHCP Client services are in the Windows version. Without them,
/// normal mode with a fresh whitelist would leave the machine without name
/// lookups or an address. Only those that exist are used.
///
/// NetworkManager also checks whether the network reaches the Internet by
/// fetching a web page (`[connectivity]` in its configuration), looking the
/// host up itself where systemd-resolved is not in use. Blocked, that makes
/// the desktop report limited connectivity and apps that ask it act
/// offline, whitelisted or not.
///
/// avahi-daemon answers for `.local` names and finds printers and other
/// devices on the network with mDNS, where systemd-resolved does not.
pub const ESSENTIALS: &[(&str, u8, &str)] = &[
    ("/usr/lib/systemd/systemd-resolved", allow::DNS, "name lookups"),
    ("/usr/sbin/dnsmasq", allow::DNS, "name lookups"),
    ("/usr/sbin/avahi-daemon", allow::DNS, "name lookups"),
    (
        "/usr/sbin/NetworkManager",
        allow::DHCP | allow::DNS | allow::CONNCHECK,
        "DHCP, name lookups and connectivity checks",
    ),
    ("/usr/lib/systemd/systemd-networkd", allow::DHCP, "DHCP"),
    ("/usr/sbin/dhclient", allow::DHCP, "DHCP"),
    ("/usr/sbin/dhcpcd", allow::DHCP, "DHCP"),
];

/// The rule path to trust in place of `path` so that the rule follows the
/// program across updates: the same file through a snap's `current` link
/// (see `procs::snap_current`), or else a version pattern if `path` has a
/// version in its name (see `patterns::version_pattern`).
fn versioned(path: &str) -> Option<String> {
    procs::snap_current(path).or_else(|| patterns::version_pattern(path))
}

pub fn log(msg: &str) {
    // systemd puts stderr in the journal: `journalctl -u phoswire`.
    eprintln!("{msg}");
}

/// What a kernel whitelist entry is there for.
#[derive(Clone)]
struct Origin {
    path: String,
    rights: u8,
}

pub struct Core {
    cfg: Config,
    maps: Maps,
    /// Every entry in the kernel whitelist and where it came from.
    keys: HashMap<ExeKey, Origin>,
    /// Every identity a rule's file has been found to have on disk, and
    /// the path it was found at. A program replaced while it runs is
    /// recognised by this: its deleted file's old name alone proves
    /// nothing, since anyone can make a file of any name in a mount
    /// namespace of their own and delete it. Saved in the data directory,
    /// so that a restarted service still knows such a program.
    history: HashMap<ExeKey, String>,
    /// `history` has changed since it was last saved.
    history_dirty: bool,
    hooks: usize,
    cgroup: String,
    warnings: Vec<String>,
    /// Programs seen while learning that could not be tied to a path,
    /// one note per file, dropped once the file is learned after all.
    unresolved: Vec<(ExeKey, String)>,
    blocked: HashMap<String, Blocked>,
    /// The path each identity was last seen running from. A process that
    /// is blocked often gives up and exits before its later events are
    /// handled; this still names its program then.
    seen: HashMap<ExeKey, (String, bool)>,
    counters: Counters,
    /// Why the data directory cannot be trusted. While set, nothing is read
    /// from or written to it and the configuration lives in memory only.
    storage_problem: Option<String>,
    /// A change was applied but deliberately not saved (see `storage_problem`).
    unsaved: bool,
    expire_error: Option<String>,
    expire_retry: Option<Instant>,
    refreshed: Instant,
    /// When each folder holding a whitelisted program was last changed, as
    /// of the last resolve. A change (an update adding or replacing a file)
    /// makes the next tick resolve again.
    watched: HashMap<PathBuf, Option<SystemTime>>,
    /// Processes the socket poller has already dealt with.
    polled: HashSet<u32>,
    polled_reset: Instant,
    polled_at: Instant,
    refresh_due: bool,
    refresh_failed: bool,
}

impl Core {
    pub fn start(maps: Maps, cgroup: &Path) -> Result<Core, String> {
        let mut storage_problem = None;
        let mut cfg = match Config::secure_dir() {
            Ok(notes) => {
                notes.iter().for_each(|n| log(n));
                match Config::load() {
                    Ok(cfg) => cfg,
                    Err(e) => {
                        // Fail closed: an unreadable whitelist means nothing is trusted.
                        log(&format!("config unreadable ({e}); starting with an empty whitelist"));
                        let _ = std::fs::rename(Config::file(), Config::dir().join("config.json.bad"));
                        Config::default()
                    }
                }
            }
            Err(e) => {
                log(&format!("{e}; starting with an empty whitelist that will not be saved"));
                storage_problem = Some(e);
                Config::default()
            }
        };
        if cfg.mode == Mode::Learning && cfg.learning_until.is_some_and(|t| config::now() >= t) {
            // The period ran out while the service was down. Switch before
            // anything is attached, so outbound is not reopened even briefly.
            cfg.mode = Mode::Normal;
            cfg.learning_since = None;
            cfg.learning_until = None;
            log("the learning period ended while the service was not running; mode set to normal");
            if storage_problem.is_none()
                && let Err(e) = cfg.save() {
                    log(&format!("saving the config failed: {e}"));
                }
        }
        if cfg.mode == Mode::Learning && cfg.learning_since.is_none() {
            cfg.learning_since = Some(config::now());
        }
        // Rules from before version patterns existed follow the program
        // from now on.
        let generalized = cfg.generalize(versioned);
        for (old, new) in &generalized {
            log(&format!("{old} now covers every version: {new}"));
        }
        if !generalized.is_empty() && storage_problem.is_none()
            && let Err(e) = cfg.save() {
                log(&format!("saving the config failed: {e}"));
            }
        let history = match storage_problem {
            Some(_) => HashMap::new(),
            None => config::history::load().unwrap_or_else(|e| {
                log(&format!("history of whitelisted files unreadable ({e}); starting without it"));
                HashMap::new()
            }),
        };
        let mut core = Core {
            cfg,
            maps,
            keys: HashMap::new(),
            history,
            history_dirty: false,
            hooks: 0,
            cgroup: cgroup.display().to_string(),
            warnings: Vec::new(),
            unresolved: Vec::new(),
            blocked: HashMap::new(),
            seen: HashMap::new(),
            counters: Counters::default(),
            storage_problem,
            unsaved: false,
            expire_error: None,
            expire_retry: None,
            refreshed: Instant::now(),
            watched: HashMap::new(),
            polled: HashSet::new(),
            polled_reset: Instant::now(),
            polled_at: Instant::now() - SOCKET_POLL,
            refresh_due: false,
            refresh_failed: false,
        };
        core.reapply()?;
        Ok(core)
    }

    pub fn attached(&mut self, hooks: usize) {
        self.hooks = hooks;
        log(&format!(
            "started: mode {}, {} rules, {} kernel entries, attached to {}",
            self.cfg.mode,
            self.cfg.rules.len(),
            self.keys.len(),
            self.cgroup
        ));
    }

    /// Pushes the mode and the whitelist into the kernel.
    fn reapply(&mut self) -> Result<(), String> {
        self.maps.set_mode(self.cfg.mode)?;
        self.resolve()
    }

    /// Looks every whitelisted path up on disk and makes the kernel
    /// whitelist match.
    ///
    /// A rule whose file is briefly missing (mid-update) keeps the identity
    /// it had, as on Windows. And because an update replaces the file, a
    /// program that was running before it is still running the old one:
    /// identities a rule had before are kept for as long as some process
    /// still runs them, so updating a program does not cut off the copy
    /// that is open.
    fn resolve(&mut self) -> Result<(), String> {
        let mut mounts = Mounts::new();
        let mut want: HashMap<ExeKey, Origin> = HashMap::new();
        let mut warnings = Vec::new();
        let grant = |want: &mut HashMap<ExeKey, Origin>, key: ExeKey, path: &str, rights: u8| {
            want.entry(key).or_insert_with(|| Origin { path: path.to_string(), rights: 0 }).rights |= rights;
        };

        for (path, rights, _) in ESSENTIALS {
            if let Ok(key) = procs::exe_key(Path::new(path), &mut mounts) {
                grant(&mut want, key, path, *rights);
            }
        }
        let mut watched = HashMap::new();
        for rule in &self.cfg.rules {
            let files = match is_pattern(&rule.path) {
                false => Ok(vec![rule.path.clone()]),
                true => match patterns::expand_pattern(&rule.path) {
                    Ok((found, more)) => {
                        if more {
                            warnings.push(format!(
                                "{} matches more than {} versions; only the {} highest are allowed",
                                rule.path,
                                patterns::MAX_VERSIONS,
                                patterns::MAX_VERSIONS
                            ));
                        }
                        Ok(found)
                    }
                    Err(e) => Err(format!("{}: {e}", rule.path)),
                },
            };
            let keys: Result<Vec<(ExeKey, String)>, String> = files.and_then(|f| {
                f.into_iter().map(|p| procs::exe_key(Path::new(&p), &mut mounts).map(|k| (k, p))).collect()
            });
            match keys {
                Ok(keys) if !keys.is_empty() => {
                    for (key, file) in keys {
                        grant(&mut want, key, &rule.path, rule_rights(rule));
                        if self.history.get(&key) != Some(&file) {
                            self.history.insert(key, file);
                            self.history_dirty = true;
                        }
                    }
                }
                result => {
                    // Missing (perhaps mid-update): keep what the rule had.
                    let before: Vec<ExeKey> =
                        self.keys.iter().filter(|(_, o)| o.path == rule.path).map(|(k, _)| *k).collect();
                    if before.is_empty() {
                        let why = result.err().unwrap_or_else(|| format!("{}: no version found", rule.path));
                        warnings.push(format!("{why}; the rule does nothing until the file exists"));
                    }
                    for key in before {
                        grant(&mut want, key, &rule.path, rule_rights(rule));
                    }
                }
            }
            if let Some(dir) = watched_dir(&rule.path) {
                let mtime = std::fs::metadata(&dir).and_then(|m| m.modified()).ok();
                watched.insert(dir, mtime);
            }
        }
        self.watched = watched;

        let still_ruled = |path: &str| {
            self.cfg.find(path).is_some() || self.cfg.covers(path) || ESSENTIALS.iter().any(|(p, _, _)| *p == path)
        };
        let mut stale: Vec<(ExeKey, Origin)> = self
            .keys
            .iter()
            .filter(|(k, o)| !want.contains_key(k) && still_ruled(&o.path))
            .map(|(k, o)| (*k, o.clone()))
            .collect();
        // Files rules had before the service (re)started: old copies still
        // running after an update, which nothing else here knows about.
        for (key, file) in &self.history {
            if want.contains_key(key) || self.keys.contains_key(key) {
                continue;
            }
            if let Some(i) = self.cfg.find_matching(file) {
                let rule = &self.cfg.rules[i];
                stale.push((*key, Origin { path: rule.path.clone(), rights: rule_rights(rule) }));
            }
        }
        let mut running: Option<HashSet<ExeKey>> = None;
        if !stale.is_empty() {
            let running = running.get_or_insert_with(|| procs::running_keys(&mut mounts));
            for (key, origin) in stale {
                if running.contains(&key) {
                    grant(&mut want, key, &origin.path, origin.rights);
                }
            }
        }
        if self.history.len() > MAX_HISTORY {
            // Only identities still in use can turn up again.
            let running = running.get_or_insert_with(|| procs::running_keys(&mut mounts));
            self.history.retain(|k, _| want.contains_key(k) || running.contains(k));
            self.history_dirty = true;
        }
        if self.history_dirty && self.storage_problem.is_none() {
            match config::history::save(&self.history) {
                Ok(()) => self.history_dirty = false,
                Err(e) => log(&format!("saving the history of whitelisted files failed: {e}")),
            }
        }

        let kernel: HashMap<ExeKey, u8> = want.iter().map(|(k, o)| (*k, o.rights)).collect();
        let result = self.maps.apply(&kernel);
        self.keys = want;
        self.warnings = warnings;
        self.refreshed = Instant::now();
        result
    }

    /// Switches to `new`, rolling back if the kernel refuses it.
    fn commit(&mut self, new: Config) -> Result<(), String> {
        let old = std::mem::replace(&mut self.cfg, new);
        if let Err(e) = self.reapply() {
            self.cfg = old;
            let _ = self.reapply();
            return Err(e);
        }
        if self.storage_problem.is_some() {
            self.unsaved = true;
            return Ok(());
        }
        self.cfg.save().map_err(|e| format!("applied, but saving the config failed: {e}"))
    }

    pub fn handle(&mut self, req: Request) -> Reply {
        self.unsaved = false;
        match (self.handle_inner(req), &self.storage_problem) {
            (Ok(Reply::Done { message }), Some(why)) if self.unsaved => Reply::Done {
                message: format!("{message}\nnot saved, and lost when the service stops: {why}"),
            },
            (Ok(reply), _) => reply,
            (Err(message), _) => Reply::Error { message },
        }
    }

    fn learning_overdue(&self) -> bool {
        self.cfg.mode == Mode::Learning && self.cfg.learning_until.is_some_and(|t| config::now() >= t)
    }

    fn handle_inner(&mut self, req: Request) -> Result<Reply, String> {
        let done = |message: String| Ok(Reply::Done { message });
        match req {
            Request::Status => Ok(Reply::Status(self.status())),
            Request::SetMode { mode, hours } => {
                if hours.is_some() && mode != Mode::Learning {
                    return Err("--hours only applies to learning mode".into());
                }
                if hours == Some(0) {
                    return Err("--hours must be at least 1".into());
                }
                let mut new = self.cfg.clone();
                new.mode = mode;
                let now = config::now();
                new.learning_since = (mode == Mode::Learning).then_some(now);
                new.learning_until = hours.map(|h| now + u64::from(h) * 3600);
                self.commit(new)?;
                self.expire_error = None;
                self.expire_retry = None;
                if mode == Mode::Learning {
                    self.unresolved.clear();
                    self.polled.clear();
                }
                log(&format!("mode set to {mode}"));
                done(match hours {
                    Some(h) => format!("mode: {mode} (reverts to normal in {h}h)"),
                    None => format!("mode: {mode}"),
                })
            }
            Request::Allow { path, exact, inbound, outbound_only } => {
                if !path.starts_with('/') {
                    return Err(format!("{path}: give the full path"));
                }
                // A version pattern can only be named to change a rule it
                // already is (inbound on or off); patterns are made by
                // allowing one version of the program.
                let pattern = is_pattern(&path);
                if pattern && self.cfg.find(&path).is_none() {
                    return Err(format!("{path} is not a rule; allow one version of the program to make a pattern"));
                }
                // Validate up front so a typo is an error, not a silent no-op.
                if !pattern {
                    procs::exe_key(Path::new(&path), &mut Mounts::new())?;
                }
                let names = std::fs::metadata(&path).map(|m| m.nlink()).unwrap_or(1);
                let target = match exact || pattern {
                    true => path.clone(),
                    false => versioned(&path).unwrap_or_else(|| path.clone()),
                };
                let mut new = self.cfg.clone();
                let added = new.add(target.clone(), inbound, Source::Manual);
                if outbound_only
                    && let Some(i) = new.find(&target) {
                        new.rules[i].inbound = false;
                    }
                if exact {
                    if let Some(i) = new.find(&target) {
                        new.rules[i].exact = true;
                    }
                } else {
                    // Fold rules for other single versions into the pattern.
                    new.generalize(versioned);
                }
                let before = self.cfg.find(&target).map(|i| self.cfg.rules[i].inbound);
                let after = new.find(&target).map(|i| new.rules[i].inbound);
                if !added && !exact && before == after {
                    return done(format!("already allowed: {target}"));
                }
                self.commit(new)?;
                let inbound_now = after == Some(true);
                self.blocked.retain(|_, b| !path_matches(&target, &b.path) || (b.inbound && !inbound_now));
                log(&format!("allowed {target} (inbound {inbound_now})"));
                let what = if inbound_now { "allowed, inbound connections too" } else { "allowed" };
                let mut msg = match is_pattern(&target) {
                    true => format!("{what}: {target}\n(any version of it; `allow --exact` allows only the one given)"),
                    false => format!("{what}: {target}"),
                };
                if !config::rule_protected(&target) {
                    msg.push_str(
                        "\nnote: users other than root can replace this file, and whatever they put there \
                         would be allowed too",
                    );
                }
                if names > 1 {
                    // Rules end up naming files, not paths, so every hard
                    // link to the file is the same program to the kernel.
                    msg.push_str(&format!(
                        "\nnote: this file has {} other name(s) (hard links), and the rule allows the program \
                         under any of them",
                        names - 1
                    ));
                }
                done(msg)
            }
            Request::Remove { path } => {
                let resolved = std::fs::canonicalize(&path).ok().map(|p| p.to_string_lossy().into_owned());
                let index = self
                    .cfg
                    .find_matching(&path)
                    .or_else(|| resolved.and_then(|r| self.cfg.find_matching(&r)))
                    .ok_or_else(|| format!("no rule for {path}"))?;
                self.remove_at(index)
            }
            Request::RemoveIndex { index } => {
                if index == 0 || index > self.cfg.rules.len() {
                    return Err(format!("no rule #{index}"));
                }
                self.remove_at(index - 1)
            }
            Request::List => Ok(Reply::Rules { rules: self.cfg.rules.clone(), builtin: builtin() }),
            Request::Blocked => {
                let mut entries: Vec<Blocked> = self.blocked.values().cloned().collect();
                entries.sort_by_key(|b| std::cmp::Reverse(b.last));
                Ok(Reply::Blocked { entries })
            }
            Request::ClearBlocked => {
                self.blocked.clear();
                done("blocked list cleared".into())
            }
            // Normally answered by `answer` without the lock; kept for completeness.
            Request::Connections => {
                Ok(Reply::Connections { mode: self.cfg.mode, apps: conns::collect(&self.cfg.rules) })
            }
        }
    }

    fn status(&self) -> Status {
        let mut warnings = self.warnings.clone();
        if let Some(why) = &self.storage_problem {
            warnings.push(format!("changes are not saved and will be lost when the service stops: {why}"));
        }
        if self.hooks == 0 {
            warnings.push("the kernel hooks are not attached, so nothing is filtered".into());
        }
        if let (true, Some(e)) = (self.learning_overdue(), &self.expire_error) {
            warnings.push(format!(
                "the learning period is over but switching to normal failed, so outbound traffic is still open: {e}"
            ));
        }
        let learning = self.cfg.mode == Mode::Learning;
        if learning && self.cfg.learning_until.is_none() {
            let on_for = config::now().saturating_sub(self.cfg.learning_since.unwrap_or(u64::MAX));
            if on_for >= LEARNING_NAG_SECS {
                warnings.push(format!(
                    "learning mode has been on for {} day(s); outbound traffic is unfiltered until you run \
                     `phoswire mode normal`",
                    on_for / 86_400
                ));
            }
        }
        Status {
            version: env!("CARGO_PKG_VERSION").into(),
            mode: self.cfg.mode,
            learning_since: self.cfg.learning_since.filter(|_| learning),
            learning_until: self.cfg.learning_until.filter(|_| learning),
            rules: self.cfg.rules.len(),
            kernel_entries: self.maps.installed().len(),
            hooks: self.hooks,
            cgroup: self.cgroup.clone(),
            warnings,
            unresolved: self.unresolved.iter().map(|(_, note)| note.clone()).collect(),
            counters: self.counters.clone(),
        }
    }

    fn remove_at(&mut self, index: usize) -> Result<Reply, String> {
        let mut new = self.cfg.clone();
        let rule = new.rules.remove(index);
        self.commit(new)?;
        log(&format!("removed {}", rule.path));
        Ok(Reply::Done { message: format!("removed: {}", rule.path) })
    }

    pub fn on_event(&mut self, ev: Event) {
        if ev.hook == hook::INBOUND {
            return self.on_inbound(ev);
        }
        let identified = ev.key != ExeKey::default();
        if !identified {
            self.counters.unidentified += 1;
        }
        let named = if identified { self.program_of(ev.pid, ev.key) } else { Err(Unnamed::Gone) };
        let unnamed = named.as_ref().err().copied();
        let path = named.ok();

        if ev.verdict == verdict::LEARNED {
            self.counters.learning_allowed += 1;
            if self.learning_overdue() {
                return;
            }
            match path {
                Some((path, _)) if self.cfg.covers(&path) => {
                    // An old copy of a whitelisted program, still running
                    // after an update: allow it as the rule's.
                    self.allow_key(ev.key, &path, "a replaced copy that is still running");
                }
                Some((path, _)) => {
                    if self.learn(path, ev.key) {
                        self.counters.learned += 1;
                    }
                }
                // Tried again on the file's next connection, which may come
                // from a process that lives long enough to be looked at.
                None => {
                    let why = match (identified, unnamed) {
                        (false, _) => "could not be identified",
                        (true, Some(Unnamed::Foreign)) => "runs from a file Phoswire cannot see (in a container?)",
                        (true, Some(Unnamed::Unverified)) => {
                            "runs from a deleted file that cannot be traced to where it was installed"
                        }
                        (true, _) => "exited before it could be identified",
                    };
                    let note = format!("{} (pid {}) -> {}: {why}", comm(&ev), ev.pid, destination(&ev));
                    self.note_unresolved(ev.key, note);
                }
            }
            return;
        }

        self.counters.blocked += 1;
        let subject = match &path {
            Some((p, deleted)) if self.cfg.covers(p) => {
                self.recover(ev.key, p, *deleted);
                p.clone()
            }
            Some((p, _)) => p.clone(),
            None => format!("{} (pid {}, program not identified)", comm(&ev), ev.pid),

        };
        self.record_block(subject, &ev);
    }

    /// A whitelisted program at `path` was blocked anyway: lets the file
    /// `key` through as the rule's if it is the program's, and otherwise
    /// has the disk looked at again soon.
    fn recover(&mut self, key: ExeKey, path: &str, replaced: bool) {
        if replaced {
            // The old version of a whitelisted program, replaced while it
            // ran (possibly before Phoswire started).
            self.allow_key(key, path, "a replaced copy that is still running");
        } else if procs::exe_key(Path::new(path), &mut Mounts::new()).is_ok_and(|k| procs::same_file(&k, &key)) {
            // The program was updated since the whitelist was last
            // resolved, and this is the new version: let it through from
            // now on rather than at the next refresh.
            self.allow_key(key, path, "its new version");
        } else {
            // Something at a whitelisted path we cannot account for.
            self.refresh_due = true;
        }
    }

    /// The path of the program behind an event: from the process if it is
    /// still running, else from where the same file was last seen running.
    fn program_of(&mut self, pid: u32, key: ExeKey) -> Result<(String, bool), Unnamed> {
        match running_program(pid, key, &self.history) {
            Ok(found) => {
                if self.seen.len() >= 4096 {
                    self.seen.clear();
                }
                self.seen.insert(key, found.clone());
                Ok(found)
            }
            Err(why) => self.seen.get(&key).cloned().ok_or(why),
        }
    }

    /// A connection or datagram from another machine that was dropped. As on
    /// Windows, inbound is never learned: it only goes in the blocked list,
    /// from where `allow --inbound` lets it in.
    fn on_inbound(&mut self, ev: Event) {
        self.counters.blocked += 1;
        // `pid` opened the socket, and may be long gone.
        let subject = match self.program_of(ev.pid, ev.key) {
            Ok((path, replaced)) => {
                // A server whose rule lets it in, running a file the kernel
                // does not know as the rule's yet (updated, or replaced
                // while it ran).
                if self.cfg.find_matching(&path).is_some_and(|i| self.cfg.rules[i].inbound) {
                    self.recover(ev.key, &path, replaced);
                }
                path
            }
            Err(_) => match self.keys.get(&ev.key) {
                Some(origin) => origin.path.clone(),
                None => format!("program of pid {} (exited)", ev.pid),
            },
        };
        self.record_block(subject, &ev);
    }

    /// Records the owners of sockets that were open before the service
    /// started, so that inbound filtering covers them too. Called once the
    /// creation hook is attached (which covers every socket opened from
    /// then on) and before the filters are.
    pub fn record_existing_sockets(&mut self) {
        let scope = self.scope();
        let capable = conns::inbound_capable_inodes();
        let mut mounts = Mounts::new();
        let (mut recorded, mut failed) = (0, 0);
        for pid in procs::pids() {
            if !scope.is_empty() && !procs::in_cgroup(pid, &scope) {
                continue;
            }
            let fds: Vec<i32> =
                conns::socket_fds(pid).into_iter().filter(|(_, inode)| capable.contains(inode)).map(|(fd, _)| fd).collect();
            if fds.is_empty() {
                continue;
            }
            let Some(key) = procs::pid_exe_key(pid, &mut mounts) else { continue };
            for fd in fds {
                let owner = SockOwner { key, pid, _pad: 0 };
                match procs::borrow_fd(pid, fd).map(|copy| self.maps.record_owner(&copy, owner)) {
                    Some(Ok(())) => recorded += 1,
                    _ => failed += 1,
                }
            }
        }
        let mut msg = format!("inbound filtering covers {recorded} socket(s) that were already open");
        if failed > 0 {
            msg.push_str(&format!("; {failed} could not be looked at and are not filtered until reopened"));
        }
        log(&msg);
    }

    /// The cgroup the hooks are on, relative to the cgroup root; empty for
    /// the whole machine.
    fn scope(&self) -> String {
        self.cgroup.strip_prefix(CGROUP_ROOT).unwrap_or(&self.cgroup).trim_end_matches('/').to_string()
    }

    /// Lets file `key` do what the rule covering `path` allows (inbound
    /// connections too if it says so), without waiting for the next
    /// resolve.
    fn allow_key(&mut self, key: ExeKey, path: &str, what: &str) {
        let rights = self.cfg.find_matching(path).map_or(allow::ALL, |i| rule_rights(&self.cfg.rules[i]));
        if self.keys.get(&key).is_some_and(|o| o.rights & rights == rights) {
            return;
        }
        match self.maps.add(key, rights) {
            Ok(()) => {
                let origin = self.keys.entry(key).or_insert_with(|| Origin { path: path.to_string(), rights: 0 });
                origin.rights |= rights;
                log(&format!("{path}: allowing {what}"));
            }
            Err(e) => log(&format!("{path}: allowing {what} failed: {e}")),
        }
    }

    /// Whitelists `path` (as a version pattern where it has a version) and
    /// the running file `key`; true if a rule was added.
    fn learn(&mut self, path: String, key: ExeKey) -> bool {
        let mut new = self.cfg.clone();
        let target = versioned(&path).unwrap_or_else(|| path.clone());
        if !new.add(target.clone(), false, Source::Learned) {
            return false;
        }
        match self.commit(new) {
            Ok(()) => {
                // The running process may be an old copy the path no longer holds.
                self.allow_key(key, &path, "the running copy");
                self.unresolved.retain(|(k, _)| *k != key);
                log(&format!("learned {target}"));
                true
            }
            Err(e) => {
                log(&format!("learning {target} failed: {e}"));
                false
            }
        }
    }

    fn note_unresolved(&mut self, key: ExeKey, note: String) {
        // Unidentified processes (an all-zero key) are each worth a note.
        let known = key != ExeKey::default() && self.unresolved.iter().any(|(k, _)| *k == key);
        if self.unresolved.len() < MAX_UNRESOLVED && !known && !self.unresolved.iter().any(|(_, n)| *n == note) {
            self.unresolved.push((key, note));
        }
    }

    fn record_block(&mut self, subject: String, ev: &Event) {
        let now = config::now();
        let inbound = ev.hook == hook::INBOUND;
        let remote = match inbound {
            true => format!("{} to port {}", destination(ev), ev.local_port),
            false => destination(ev),
        };
        let id = format!("{subject}|{inbound}");
        if let Some(entry) = self.blocked.get_mut(&id) {
            entry.count += 1;
            entry.last = now;
            entry.remote = remote;
            entry.protocol = ev.protocol;
            return;
        }
        if self.blocked.len() >= MAX_BLOCKED
            && let Some(oldest) = self.blocked.iter().min_by_key(|(_, b)| b.last).map(|(k, _)| k.clone()) {
                self.blocked.remove(&oldest);
            }
        self.blocked.insert(id, Blocked { path: subject, inbound, protocol: ev.protocol, remote, count: 1, last: now });
    }

    /// Ends a learning period whose time is up, retrying if that fails.
    fn expire_learning(&mut self) {
        let now = Instant::now();
        if self.expire_retry.is_some_and(|at| now < at) {
            return;
        }
        let mut new = self.cfg.clone();
        new.mode = Mode::Normal;
        new.learning_since = None;
        new.learning_until = None;
        let result = self.commit(new);
        let still_learning = self.cfg.mode == Mode::Learning;
        match result {
            Ok(()) => log("learning period over; mode set to normal"),
            Err(e) => {
                if self.expire_error.as_deref() != Some(e.as_str()) {
                    log(&format!("ending the learning period: {e}"));
                }
                self.expire_error = Some(e);
            }
        }
        if !still_learning {
            self.expire_error = None;
        }
        self.expire_retry = still_learning.then(|| now + EXPIRE_RETRY);
    }

    /// Learning's second source, as on Windows: whitelists every process
    /// that holds a connection to another machine. Connections opened
    /// before learning started (or before the service did) are never seen
    /// by the kernel hooks, which only see new ones.
    fn poll_sockets(&mut self) {
        if self.cfg.mode != Mode::Learning || self.learning_overdue() {
            return;
        }
        if self.polled_at.elapsed() < SOCKET_POLL {
            return;
        }
        self.polled_at = Instant::now();
        // Forget handled processes now and then so a reused pid is not skipped forever.
        if self.polled_reset.elapsed() > Duration::from_secs(60) {
            self.polled.clear();
            self.polled_reset = Instant::now();
        }
        let internet = conns::internet_socket_inodes();
        let mut mounts = Mounts::new();
        let scope = self.scope();
        for pid in procs::pids() {
            if !self.polled.insert(pid) {
                continue;
            }
            // Only processes the hooks apply to: those in the cgroup the
            // service is attached to, or below it.
            if !scope.is_empty() && !procs::in_cgroup(pid, &scope) {
                continue;
            }
            if !conns::socket_inodes(pid).iter().any(|i| internet.contains(i)) {
                continue;
            }
            let Some(key) = procs::pid_exe_key(pid, &mut mounts) else { continue };
            if self.keys.contains_key(&key) {
                continue;
            }
            match self.program_of(pid, key) {
                Ok((path, _)) if self.cfg.covers(&path) => {
                    self.allow_key(key, &path, "a copy that was already connected");
                }
                Ok((path, _)) => {
                    if self.learn(path, key) {
                        self.counters.learned_from_sockets += 1;
                    }
                }
                Err(_) => {}
            }
        }
    }

    /// Housekeeping, called every second.
    pub fn tick(&mut self) {
        if self.learning_overdue() {
            self.expire_learning();
        }
        self.poll_sockets();
        let since = self.refreshed.elapsed();
        let changed_on_disk = self
            .watched
            .iter()
            .any(|(dir, then)| std::fs::metadata(dir).and_then(|m| m.modified()).ok() != *then);
        if since < RULE_REFRESH && !(self.refresh_due && since >= REFRESH_MIN) && !changed_on_disk {
            return;
        }
        self.refresh_due = false;
        let before: HashSet<ExeKey> = self.keys.keys().copied().collect();
        match self.resolve() {
            Ok(()) => {
                if self.keys.keys().copied().collect::<HashSet<_>>() != before {
                    log("whitelisted programs changed on disk; kernel whitelist updated");
                }
                self.refresh_failed = false;
            }
            Err(e) => {
                if !self.refresh_failed {
                    log(&format!("updating the kernel whitelist failed: {e}"));
                }
                self.refresh_failed = true;
            }
        }
    }
}

/// What a rule lets its program do, as the kernel side reads it.
fn rule_rights(rule: &config::Rule) -> u8 {
    allow::ALL | if rule.inbound { allow::INBOUND } else { 0 }
}

/// The folder whose changes may mean a rule's file was added or replaced:
/// where the versions of a pattern are, or the folder holding a file.
fn watched_dir(rule_path: &str) -> Option<PathBuf> {
    match patterns::split_pattern(rule_path) {
        Some((dir, _, _)) => Some(PathBuf::from(dir)),
        None => Path::new(rule_path).parent().map(Path::to_path_buf),
    }
}

/// The built-in rules that apply on this machine, for `list`.
fn builtin() -> Vec<String> {
    ESSENTIALS
        .iter()
        .filter(|(p, _, _)| Path::new(p).exists())
        .map(|(p, _, what)| format!("{p} ({what} only)"))
        .collect()
}

/// The path of the program that made a connection if the process is still
/// running it, and whether that file has since been replaced.
///
/// The path is the one on this machine, so that a rule made from it can be
/// resolved: a Flatpak app's `/app/bin/x` becomes the app's folder on the
/// host, and a snap's revision folder becomes its `current` link (with the
/// file counted as replaced if the snap has been refreshed since). A
/// process whose file is nowhere to be seen from here (in a container,
/// say) is `Foreign`.
///
/// Every path returned is one the file is known to have had on this
/// machine. A file still in place is looked up at its path. A deleted one
/// (an old copy, replaced by an update while it runs) can no longer be:
/// it is believed only if `history` saw that very file at a rule's path,
/// or if the process shares PID 1's mount table, where nobody
/// unprivileged can put a file at a path they could not write anyway.
/// Otherwise it is `Unverified`: in a mount namespace of their own, anyone
/// can run a file from `/usr/bin/curl` and delete it.
fn running_program(pid: u32, key: ExeKey, history: &HashMap<ExeKey, String>) -> Result<(String, bool), Unnamed> {
    let (path, deleted) = procs::process_exe(pid).ok_or(Unnamed::Gone)?;
    let mut mounts = Mounts::new();
    // The pid may have exec'd something else, or been reused, since.
    if !procs::same_file(&procs::pid_exe_key(pid, &mut mounts).ok_or(Unnamed::Gone)?, &key) {
        return Err(Unnamed::Gone);
    }
    if deleted {
        // As in the kernel's lookups, an unknown generation matches any.
        if let Some((_, found)) = history.iter().find(|(k, _)| procs::same_file(k, &key)) {
            return Ok((found.clone(), true));
        }
        if procs::in_init_mount_ns(pid) {
            return Ok((path, true));
        }
        return Err(Unnamed::Unverified);
    }
    let path = procs::host_path(pid, &path).unwrap_or(path);
    if !procs::exe_key(Path::new(&path), &mut mounts).is_ok_and(|k| procs::same_file(&k, &key)) {
        return Err(Unnamed::Foreign);
    }
    // Found at the revision's own path on this machine, where only root
    // can mount a snap: it is that snap, refreshed since or not.
    if let Some(current) = procs::snap_current(&path) {
        let refreshed = !procs::exe_key(Path::new(&current), &mut mounts).is_ok_and(|k| procs::same_file(&k, &key));
        return Ok((current, refreshed));
    }
    Ok((path, false))
}

/// What the service would record for process `pid`, for `phoswire whois`.
pub fn whois(pid: u32) -> Result<String, String> {
    let key = procs::pid_exe_key(pid, &mut Mounts::new()).ok_or_else(|| format!("no process {pid} (or no access)"))?;
    // Without the service's memory of what rules resolved to: a deleted
    // file outside PID 1's mount table shows as unverified here even where
    // the service would recognise it.
    match running_program(pid, key, &HashMap::new()) {
        Ok((path, deleted)) => Ok(format!(
            "{path}{}\nrule: {}",
            if deleted { " (replaced since it started)" } else { "" },
            versioned(&path).unwrap_or(path.clone())
        )),
        Err(Unnamed::Gone) => Err("the process exited".into()),
        Err(Unnamed::Foreign) => Err("its file cannot be found from here (in a container?)".into()),
        Err(Unnamed::Unverified) => {
            Err("it runs from a deleted file in a mount namespace of its own, so its path cannot be trusted".into())
        }
    }
}

/// Why the program behind a connection has no path.
#[derive(Clone, Copy)]
enum Unnamed {
    /// The process exited (or exec'd something else) first.
    Gone,
    /// Its file cannot be found from here.
    Foreign,
    /// Its file was deleted, and nothing shows where it really came from.
    Unverified,
}

fn comm(ev: &Event) -> String {
    String::from_utf8_lossy(ev.comm.split(|&b| b == 0).next().unwrap_or_default()).into_owned()
}

fn destination(ev: &Event) -> String {
    let ip: std::net::IpAddr = if ev.family == AF_INET6 {
        Ipv6Addr::from(ev.addr).into()
    } else {
        Ipv4Addr::new(ev.addr[0], ev.addr[1], ev.addr[2], ev.addr[3]).into()
    };
    SocketAddr::new(ip, ev.port).to_string()
}

/// Answers a request from either socket. Listing connections reads every
/// process's open files, which is slow next to everything else, so it is
/// done on a copy of the rules rather than while holding up events.
fn answer(core: &Mutex<Core>, req: Request) -> Reply {
    match req {
        Request::Connections => {
            let (mode, rules) = {
                let core = core.lock().unwrap();
                (core.cfg.mode, core.cfg.rules.clone())
            };
            Reply::Connections { mode, apps: conns::collect(&rules) }
        }
        req => core.lock().unwrap().handle(req),
    }
}

/// Runs the firewall on `cgroup` until SIGTERM or SIGINT. `ready` is called
/// once the hooks are attached and requests are being answered.
pub fn run(cgroup: &Path, ready: impl FnOnce()) -> Result<(), String> {
    if unsafe { libc::geteuid() } != 0 {
        return Err("the firewall needs root".into());
    }
    if ipc::request(&Request::Status).is_ok() {
        return Err("Phoswire is already running".into());
    }
    // Handle the stop signals on this thread alone: block them here before
    // any other thread exists (threads inherit the mask), then wait below.
    let signals = unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGTERM);
        libc::sigaddset(&mut set, libc::SIGINT);
        libc::pthread_sigmask(libc::SIG_BLOCK, &set, std::ptr::null_mut());
        set
    };

    ipc::prepare_runtime_dir()?;
    let control = ipc::bind(&ipc::control_path(), 0o600)?;
    let view = ipc::bind(&ipc::view_path(), 0o666)?;

    let (mut ebpf, maps, mut events) = engine::load()?;
    // The whitelist goes into the kernel before the hooks are attached, so
    // nothing allowed is blocked in between.
    let core = Arc::new(Mutex::new(Core::start(maps, cgroup)?));
    let mut hooks = engine::attach_owners(&mut ebpf, cgroup)?;
    core.lock().unwrap().record_existing_sockets();
    hooks += engine::attach_filters(&mut ebpf, cgroup)?;
    core.lock().unwrap().attached(hooks);

    let c = core.clone();
    std::thread::spawn(move || {
        loop {
            let mut batch = Vec::new();
            events.wait(Duration::from_secs(1), |ev| batch.push(ev));
            if !batch.is_empty() {
                let mut core = c.lock().unwrap();
                batch.into_iter().for_each(|ev| core.on_event(ev));
                PROGRESS.fetch_add(1, Ordering::Relaxed);
            }
        }
    });
    let c = core.clone();
    std::thread::spawn(move || ipc::serve(control, false, |req| answer(&c, req)));
    let c = core.clone();
    // On a thread of its own, so that a viewer can never hold up the control socket.
    std::thread::spawn(move || ipc::serve(view, true, |req| answer(&c, req)));
    let c = core.clone();
    std::thread::spawn(move || {
        loop {
            std::thread::sleep(TICK);
            c.lock().unwrap().tick();
            PROGRESS.fetch_add(1, Ordering::Relaxed);
        }
    });
    // Under systemd's watchdog (`WatchdogSec=`), tell it the service is
    // alive only while it gets work done. Progress, not the tick alone,
    // because a flood of events may keep the tick waiting for the lock
    // while the service is perfectly busy; a service stuck (or a thread
    // panicked with the lock held) makes none, and is restarted.
    if let Some(interval) = crate::systemd::watchdog_interval() {
        std::thread::spawn(move || {
            let mut last = None;
            loop {
                let now = PROGRESS.load(Ordering::Relaxed);
                if last != Some(now) {
                    crate::systemd::notify("WATCHDOG=1");
                    last = Some(now);
                }
                std::thread::sleep(interval / 4);
            }
        });
    }

    ready();
    let mut sig = 0;
    unsafe { libc::sigwait(&signals, &mut sig) };

    // Detach before anything else, so that nothing is filtered by a half-
    // stopped service.
    drop(ebpf);
    let _ = std::fs::remove_file(ipc::control_path());
    let _ = std::fs::remove_file(ipc::view_path());
    log("stopped; nothing is filtered by Phoswire now");
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::os::unix::process::CommandExt;

    use super::*;

    #[test]
    fn a_deleted_program_is_believed_only_where_it_was_seen() {
        let dir = std::env::temp_dir().join(format!("phoswire-replaced-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let prog = dir.join("sleep");
        std::fs::copy("/usr/bin/sleep", &prog).unwrap();
        let mut child = std::process::Command::new(&prog).arg0("sleep").arg("5").spawn().unwrap();
        std::thread::sleep(Duration::from_millis(200));
        let pid = child.id();
        let key = procs::pid_exe_key(pid, &mut Mounts::new()).unwrap();
        let path = prog.to_string_lossy().into_owned();

        assert!(matches!(running_program(pid, key, &HashMap::new()), Ok((ref p, false)) if *p == path));
        std::fs::remove_file(&prog).unwrap();
        // Its old name alone proves nothing (outside PID 1's mount table,
        // which only root can see from here)...
        if !procs::in_init_mount_ns(pid) {
            assert!(matches!(running_program(pid, key, &HashMap::new()), Err(Unnamed::Unverified)));
        }
        // ...but a file a rule was resolved to is known wherever it runs.
        let history = HashMap::from([(key, "/where/the/rule/found/it".to_string())]);
        assert!(matches!(
            running_program(pid, key, &history),
            Ok((ref p, true)) if p == "/where/the/rule/found/it"
        ));
        let _ = child.kill();
        let _ = child.wait();
        let _ = std::fs::remove_dir_all(&dir);
    }
}
