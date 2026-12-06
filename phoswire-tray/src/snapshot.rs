//! What the service says, asked over the read-only viewer socket (no root
//! needed), plus whether systemd has it running.

use std::process::Command;

use phoswire::config::{Mode, Rule};
use phoswire::conns::AppConnections;
use phoswire::ipc::{self, Reply, Request, Status};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Service {
    /// Answering requests.
    Running,
    /// Installed, but not running: nothing is filtered.
    Stopped,
    NotInstalled,
    /// Running (or so systemd says) but not answering.
    Unreachable,
}

#[derive(Clone, Debug)]
pub struct Snapshot {
    pub service: Service,
    pub status: Option<Status>,
    pub apps: Vec<AppConnections>,
    /// Why the service could not be asked, if it could not.
    pub error: Option<String>,
}

impl Snapshot {
    pub fn mode(&self) -> Option<Mode> {
        self.status.as_ref().map(|s| s.mode)
    }

    pub fn learning(&self) -> bool {
        self.mode() == Some(Mode::Learning)
    }

    /// One line for the tray tooltip.
    pub fn tooltip(&self) -> String {
        match (self.service, self.mode()) {
            (Service::Running, Some(mode)) => {
                let total: usize = self.apps.iter().map(|a| a.connections.len()).sum();
                format!("{mode} mode, {total} connection{}", plural(total))
            }
            (Service::Stopped, _) => "stopped: only the system firewall applies".into(),
            (Service::NotInstalled, _) => "not installed".into(),
            _ => "the service is not answering".into(),
        }
    }
}

pub fn plural(n: usize) -> &'static str {
    if n == 1 { "" } else { "s" }
}

/// Asks the service how it is and what is connected. Blocking: call it
/// off the main thread.
pub fn fetch(with_connections: bool) -> Snapshot {
    let status = match ipc::view_request(&Request::Status) {
        Ok(Reply::Status(s)) => s,
        Ok(other) => return failed(Service::Unreachable, format!("unexpected reply: {other:?}")),
        Err(e) => {
            let service = match systemd_state() {
                Some(s) if s == "active" || s == "activating" || s == "reloading" => Service::Unreachable,
                Some(s) if s == "not-found" => Service::NotInstalled,
                _ => Service::Stopped,
            };
            return failed(service, e);
        }
    };
    let apps = if with_connections {
        match ipc::view_request(&Request::Connections) {
            Ok(Reply::Connections { apps, .. }) => apps,
            _ => Vec::new(),
        }
    } else {
        Vec::new()
    };
    Snapshot { service: Service::Running, status: Some(status), apps, error: None }
}

fn failed(service: Service, error: String) -> Snapshot {
    Snapshot { service, status: None, apps: Vec::new(), error: Some(error) }
}

/// systemd's `ActiveState` of the service, or `not-found` if it has no unit.
fn systemd_state() -> Option<String> {
    let out = Command::new("systemctl")
        .args(["show", "phoswire.service", "--property=LoadState,ActiveState"])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let get = |key: &str| text.lines().find_map(|l| l.strip_prefix(key)).map(str::to_string);
    match get("LoadState=").as_deref() {
        Some("not-found") => Some("not-found".into()),
        _ => get("ActiveState="),
    }
}

/// The whitelist and the built-in rules, for the whitelist window.
pub fn rules() -> Result<(Vec<Rule>, Vec<String>), String> {
    match ipc::view_request(&Request::List)? {
        Reply::Rules { rules, builtin } => Ok((rules, builtin)),
        Reply::Error { message } => Err(message),
        other => Err(format!("unexpected reply: {other:?}")),
    }
}

/// `firefox-bin`, or `claude (any version)` for a version pattern.
pub fn display_name(path: &str) -> String {
    let file = path.rsplit('/').next().unwrap_or(path);
    if file == "*" {
        // The versions are the files themselves: name the folder they are in.
        let folder = path.rsplit('/').nth(2).unwrap_or(path);
        return format!("{folder} (any version)");
    }
    file.to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn programs_are_named_after_their_file() {
        assert_eq!(display_name("/usr/lib/firefox/firefox-bin"), "firefox-bin");
        assert_eq!(display_name("/home/a/.local/share/claude/versions/*"), "claude (any version)");
        assert_eq!(display_name("/opt/app/app-*/bin/app"), "app");
    }
}
