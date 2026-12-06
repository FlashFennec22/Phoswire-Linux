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
    /// Full path of the executable.
    pub path: String,
    pub source: Source,
    /// Unix seconds.
    pub added: u64,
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
        use io::Write;
        let tmp = Self::dir().join("config.json.tmp");
        // Never write through a leftover: always a brand-new file of our own.
        let _ = fs::remove_file(&tmp);
        let mut file = fs::OpenOptions::new().write(true).create_new(true).mode(0o600).open(&tmp)?;
        file.write_all(&serde_json::to_vec_pretty(self).map_err(io::Error::other)?)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, Self::file())
    }

    pub fn find(&self, path: &str) -> Option<usize> {
        self.rules.iter().position(|r| r.path == path)
    }

    pub fn covers(&self, path: &str) -> bool {
        self.find(path).is_some()
    }

    /// Adds a rule; returns false if there already was one for `path`.
    pub fn add(&mut self, path: String, source: Source) -> bool {
        if self.covers(&path) {
            return false;
        }
        self.rules.push(Rule { path, source, added: now() });
        true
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

pub fn now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rules_are_unique_per_path() {
        let mut cfg = Config::default();
        assert!(cfg.add("/usr/bin/curl".into(), Source::Manual));
        assert!(!cfg.add("/usr/bin/curl".into(), Source::Learned));
        assert!(cfg.add("/usr/bin/wget".into(), Source::Learned));
        assert_eq!(cfg.find("/usr/bin/wget"), Some(1));
        // Linux paths are case-sensitive, unlike Windows ones.
        assert!(!cfg.covers("/usr/bin/CURL"));
    }

    #[test]
    fn system_programs_are_protected_and_tmp_is_not() {
        assert!(path_protected("/usr/bin/env"));
        assert!(!path_protected("/tmp/anything"));
        assert!(!path_protected("relative/path"));
    }

    #[test]
    fn configs_round_trip() {
        let mut cfg = Config { mode: Mode::Learning, learning_since: Some(5), ..Config::default() };
        cfg.add("/usr/bin/curl".into(), Source::Manual);
        let json = serde_json::to_string(&cfg).unwrap();
        let back: Config = serde_json::from_str(&json).unwrap();
        assert_eq!(back.mode, Mode::Learning);
        assert_eq!(back.rules[0].path, "/usr/bin/curl");
        // Fields only the Windows version knows are ignored.
        let win = r#"{"mode":"normal","rules":[{"path":"/x","source":"learned","added":1,"inbound":true}]}"#;
        assert_eq!(serde_json::from_str::<Config>(win).unwrap().rules.len(), 1);
    }
}
