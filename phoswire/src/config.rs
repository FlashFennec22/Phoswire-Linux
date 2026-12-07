//! Persistent configuration: the operating mode and the whitelist.
//!
//! The format follows the Windows version's `config.json`, minus the parts
//! that only mean something on Windows (service-scoped rules and version
//! patterns).

use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};
use std::{fs, io};

use serde::{Deserialize, Serialize};

use crate::patterns::{self, is_pattern, path_matches};

pub const DEFAULT_STATE_DIR: &str = "/var/lib/phoswire";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, clap::ValueEnum)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    /// Zero trust: only whitelisted programs may connect.
    Normal,
    /// Outbound traffic is allowed and every program that connects is whitelisted.
    Learning,
    /// Phoswire does not filter; only the system firewall applies.
    Disabled,
}

impl std::fmt::Display for Mode {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Mode::Normal => "normal",
            Mode::Learning => "learning",
            Mode::Disabled => "disabled",
        })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Source {
    Manual,
    Learned,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rule {
    /// Full path of the executable, or a version pattern (`.../versions/*`).
    pub path: String,
    /// Also accept unsolicited inbound connections (servers).
    #[serde(default)]
    pub inbound: bool,
    pub source: Source,
    /// Unix seconds.
    pub added: u64,
    /// Never turn this rule into a version pattern (`allow --exact`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub exact: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub mode: Mode,
    /// Unix seconds at which learning mode was switched on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_since: Option<u64>,
    /// Unix seconds at which learning mode reverts to normal by itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub learning_until: Option<u64>,
    #[serde(default)]
    pub rules: Vec<Rule>,
}

impl Default for Config {
    fn default() -> Self {
        Config { mode: Mode::Normal, learning_since: None, learning_until: None, rules: Vec::new() }
    }
}

/// True for a file or folder only root can change: owned by root and not
/// writable by group or others.
fn root_only(meta: &fs::Metadata) -> bool {
    meta.uid() == 0 && meta.mode() & 0o022 == 0
}

impl Config {
    /// `PHOSWIRE_STATE_DIR` overrides the location, for testing.
    pub fn dir() -> PathBuf {
        std::env::var_os("PHOSWIRE_STATE_DIR").map(PathBuf::from).unwrap_or_else(|| DEFAULT_STATE_DIR.into())
    }

    pub fn file() -> PathBuf {
        Self::dir().join("config.json")
    }

    /// Makes the data directory safe to trust and returns notes worth logging.
    ///
    /// Anything in it (or the directory itself) that is not root's alone is
    /// moved out of the way instead of being read, so that no unprivileged
    /// program can plant or take over the whitelist.
    pub fn secure_dir() -> Result<Vec<String>, String> {
        let dir = Self::dir();
        let mut notes = Vec::new();
        if let Ok(meta) = fs::symlink_metadata(&dir)
            && (meta.file_type().is_symlink() || !meta.is_dir() || meta.uid() != 0) {
                let mut aside = dir.clone().into_os_string();
                aside.push(format!(".untrusted-{}", now()));
                fs::rename(&dir, &aside).map_err(|e| {
                    format!("{} is not owned by root and cannot be moved aside: {e}", dir.display())
                })?;
                notes.push(format!(
                    "{} was not created by root; moved it to {} and started fresh",
                    dir.display(),
                    Path::new(&aside).display()
                ));
            }
        match fs::DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => {}
            Err(e) => return Err(format!("creating {}: {e}", dir.display())),
        }
        fs::set_permissions(&dir, fs::Permissions::from_mode(0o700))
            .map_err(|e| format!("restricting {}: {e}", dir.display()))?;
        for entry in fs::read_dir(&dir).map_err(|e| format!("reading {}: {e}", dir.display()))?.flatten() {
            let path = entry.path();
            if path.extension().is_some_and(|e| e == "untrusted") {
                continue;
            }
            let trusted = fs::symlink_metadata(&path).is_ok_and(|m| !m.file_type().is_symlink() && root_only(&m));
            if !trusted {
                let mut aside = path.clone().into_os_string();
                aside.push(".untrusted");
                match fs::rename(&path, &aside) {
                    Ok(()) => notes.push(format!(
                        "{} could be changed by someone other than root; ignored and renamed to *.untrusted",
                        path.display()
                    )),
                    Err(e) => return Err(format!("{} is untrusted and cannot be moved aside: {e}", path.display())),
                }
            }
        }
        Ok(notes)
    }

    pub fn load() -> io::Result<Config> {
        match fs::read(Self::file()) {
            Ok(bytes) => serde_json::from_slice(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(Config::default()),
            Err(e) => Err(e),
        }
    }

    /// Writes atomically so a crash never leaves a truncated whitelist behind.
    pub fn save(&self) -> io::Result<()> {
        write_atomic(&Self::file(), &serde_json::to_vec_pretty(self).map_err(io::Error::other)?)
    }

    pub fn find(&self, path: &str) -> Option<usize> {
        self.rules.iter().position(|r| r.path == path)
    }

    /// Like `find`, but a concrete path also finds the version pattern that
    /// covers it.
    pub fn find_matching(&self, path: &str) -> Option<usize> {
        self.find(path).or_else(|| self.rules.iter().position(|r| path_matches(&r.path, path)))
    }

    /// True when `path` is allowed by a rule: exactly, or as a version of a
    /// pattern.
    pub fn covers(&self, path: &str) -> bool {
        self.rules.iter().any(|r| path_matches(&r.path, path))
    }

    /// Adds a rule; returns false if there already was one for `path` (in
    /// which case `inbound` is only ever widened).
    pub fn add(&mut self, path: String, inbound: bool, source: Source) -> bool {
        if let Some(i) = self.find(&path) {
            self.rules[i].inbound |= inbound;
            return false;
        }
        self.rules.push(Rule { path, inbound, source, added: now(), exact: false });
        true
    }

    /// Turns every rule `versioned` has a pattern for into that pattern, and
    /// merges rules that end up the same. Returns `(old, new)` for each rule
    /// changed.
    pub fn generalize(&mut self, versioned: impl Fn(&str) -> Option<String>) -> Vec<(String, String)> {
        let mut changed = Vec::new();
        for rule in self.rules.iter_mut().filter(|r| !r.exact && !is_pattern(&r.path)) {
            if let Some(pattern) = versioned(&rule.path) {
                changed.push((std::mem::replace(&mut rule.path, pattern), rule.path.clone()));
            }
        }
        if !changed.is_empty() {
            self.merge_duplicates();
        }
        changed
    }

    /// Folds rules for the same path into the first of them: inbound access
    /// is kept if either had it, a rule added by hand stays one, and the
    /// earliest date is kept.
    fn merge_duplicates(&mut self) {
        let mut merged: Vec<Rule> = Vec::with_capacity(self.rules.len());
        for rule in std::mem::take(&mut self.rules) {
            match merged.iter_mut().find(|m| m.exact == rule.exact && m.path == rule.path) {
                Some(m) => {
                    m.inbound |= rule.inbound;
                    if rule.source == Source::Manual {
                        m.source = Source::Manual;
                    }
                    m.added = m.added.min(rule.added);
                }
                None => merged.push(rule),
            }
        }
        self.rules = merged;
    }
}

/// Replaces `path` with `bytes` in one step, through a brand-new file of
/// our own next to it (never writing through a leftover).
fn write_atomic(path: &Path, bytes: &[u8]) -> io::Result<()> {
    use io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    let _ = fs::remove_file(&tmp);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    drop(file);
    fs::rename(&tmp, path)
}

/// Every identity a rule's file has been found to have, and the path it
/// was found at (`Core::history` in the service), kept across restarts.
/// Without it, a program updated while it runs is a stranger to a service
/// that restarts before the program does: its file is gone from the rule's
/// path, and a deleted file's old name proves nothing by itself.
///
/// Lives in the data directory, which only root can change, so an entry is
/// as trustworthy as the resolve that made it.
pub mod history {
    use std::collections::HashMap;
    use std::{fs, io};

    use phoswire_common::ExeKey;
    use serde::{Deserialize, Serialize};

    use super::Config;

    #[derive(Serialize, Deserialize)]
    struct Entry {
        dev: u64,
        ino: u64,
        generation: u32,
        path: String,
    }

    fn file() -> std::path::PathBuf {
        Config::dir().join("history.json")
    }

    pub fn to_json(history: &HashMap<ExeKey, String>) -> Vec<u8> {
        let mut entries: Vec<Entry> = history
            .iter()
            .map(|(k, p)| Entry { dev: k.dev, ino: k.ino, generation: k.generation, path: p.clone() })
            .collect();
        entries.sort_by(|a, b| (&a.path, a.dev, a.ino).cmp(&(&b.path, b.dev, b.ino)));
        serde_json::to_vec_pretty(&entries).unwrap_or_default()
    }

    pub fn from_json(bytes: &[u8]) -> serde_json::Result<HashMap<ExeKey, String>> {
        let entries: Vec<Entry> = serde_json::from_slice(bytes)?;
        Ok(entries
            .into_iter()
            .map(|e| (ExeKey { dev: e.dev, ino: e.ino, generation: e.generation, _pad: 0 }, e.path))
            .collect())
    }

    /// Empty if there is none yet.
    pub fn load() -> io::Result<HashMap<ExeKey, String>> {
        match fs::read(file()) {
            Ok(bytes) => from_json(&bytes).map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(HashMap::new()),
            Err(e) => Err(e),
        }
    }

    pub fn save(history: &HashMap<ExeKey, String>) -> io::Result<()> {
        super::write_atomic(&file(), &to_json(history))
    }
}

/// True if only root can change what runs at `path`: the file and every
/// folder above it belong to root and nobody else may write to them.
/// Otherwise an unprivileged program could put something else there, and
/// the next time the whitelist is resolved it would be trusted.
pub fn path_protected(path: &str) -> bool {
    let path = Path::new(path);
    if !path.is_absolute() {
        return false;
    }
    let mut current = Some(path);
    while let Some(p) = current {
        match fs::metadata(p) {
            Ok(m) if root_only(&m) => {}
            // A missing file is judged by the folder it would be in.
            Err(e) if e.kind() == io::ErrorKind::NotFound && p == path => {}
            _ => return false,
        }
        current = p.parent();
    }
    true
}

/// `path_protected` for a rule. A version pattern is protected when only
/// root can add versions where the wildcard is, and every version found
/// now is protected itself.
pub fn rule_protected(path: &str) -> bool {
    if !is_pattern(path) {
        return path_protected(path);
    }
    let Some((dir, _, _)) = patterns::split_pattern(path) else { return false };
    path_protected(dir)
        && patterns::expand_pattern(path).is_ok_and(|(found, _)| found.iter().all(|p| path_protected(p)))
}

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_unique_per_path() {
        let mut cfg = Config::default();
        assert!(cfg.add("/usr/bin/curl".into(), false, Source::Manual));
        assert!(!cfg.add("/usr/bin/curl".into(), true, Source::Learned));
        assert!(cfg.rules[0].inbound, "adding again widens inbound access");
        assert!(!cfg.add("/usr/bin/curl".into(), false, Source::Learned));
        assert!(cfg.rules[0].inbound, "but never narrows it");
        assert!(cfg.add("/usr/bin/wget".into(), false, Source::Learned));
        assert_eq!(cfg.find("/usr/bin/wget"), Some(1));
        // Linux paths are case-sensitive, unlike Windows ones.
        assert!(!cfg.covers("/usr/bin/CURL"));
    }

    fn rule(path: &str, source: Source, added: u64) -> Rule {
        Rule { path: path.into(), inbound: false, source, added, exact: false }
    }

    #[test]
    fn generalizing_merges_versions_and_respects_exact_rules() {
        let claude = "/home/a/.local/share/claude/versions";
        let mut pinned = rule("/opt/pinned/1.0.0/pin", Source::Manual, 1);
        pinned.exact = true;
        let mut cfg = Config {
            rules: vec![
                rule(&format!("{claude}/2.1.336"), Source::Learned, 20),
                rule("/usr/bin/curl", Source::Learned, 5),
                Rule { inbound: true, ..rule(&format!("{claude}/2.1.337"), Source::Manual, 30) },
                pinned,
            ],
            ..Config::default()
        };
        let changed = cfg.generalize(patterns::version_pattern);
        assert_eq!(changed.len(), 2);
        assert_eq!(cfg.rules.len(), 3);
        let r = &cfg.rules[0];
        assert_eq!(r.path, format!("{claude}/*"));
        assert!(r.inbound && r.source == Source::Manual && r.added == 20);
        assert!(cfg.rules[2].exact && !is_pattern(&cfg.rules[2].path));
        // Later versions are covered and found through the pattern.
        assert!(cfg.covers(&format!("{claude}/2.1.338")));
        assert_eq!(cfg.find_matching(&format!("{claude}/2.1.338")), Some(0));
        assert!(!cfg.covers("/opt/pinned/1.0.1/pin"));
        // Patterns and exact rules are left alone the second time round.
        assert!(cfg.generalize(patterns::version_pattern).is_empty());
    }

    #[test]
    fn system_programs_are_protected_and_tmp_is_not() {
        assert!(path_protected("/usr/bin/env"));
        assert!(!path_protected("/tmp/anything"));
        assert!(!path_protected("relative/path"));
    }

    #[test]
    fn history_round_trips() {
        use phoswire_common::{ExeKey, GEN_ANY};
        let key = |ino, generation| ExeKey { dev: (254 << 20) | 1, ino, generation, _pad: 0 };
        let before = std::collections::HashMap::from([
            (key(12, 7), "/usr/bin/curl".to_string()),
            (key(13, GEN_ANY), "/snap/firefox/current/usr/lib/firefox/firefox".to_string()),
        ]);
        let after = history::from_json(&history::to_json(&before)).unwrap();
        assert_eq!(after, before);
        assert!(history::from_json(b"{not json").is_err());
    }

    #[test]
    fn configs_round_trip() {
        let mut cfg = Config { mode: Mode::Learning, learning_since: Some(5), ..Config::default() };
        cfg.add("/usr/bin/curl".into(), false, Source::Manual);
        let json = serde_json::to_string(&cfg).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(back.mode, Mode::Learning);
        assert_eq!(back.rules[0].path, "/usr/bin/curl");
        // A rule as the Windows version writes it: `inbound` is understood,
        // and fields only Windows knows (`service`) are ignored.
        let win = r#"{"mode":"normal","rules":[{"path":"/x","service":"Dnscache","source":"learned","added":1,"inbound":true}]}"#;
        let cfg = serde_json::from_str::<Config>(win).unwrap();
        assert!(cfg.rules[0].inbound);
        // Rules saved before inbound filtering existed are outbound only.
        let old = r#"{"mode":"normal","rules":[{"path":"/x","source":"learned","added":1}]}"#;
        assert!(!serde_json::from_str::<Config>(old).unwrap().rules[0].inbound);
    }
}
