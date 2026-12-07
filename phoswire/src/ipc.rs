//! Control channel between the command line and the service: one JSON line
//! each way over a Unix socket.
//!
//! As on Windows there are two. `control.sock` accepts only root and
//! answers everything. `view.sock` accepts anyone but answers only requests
//! that change nothing (`Request::read_only`), for the tray and for
//! `phoswire status` without sudo. Both ends check who is on the other side
//! through the kernel (`SO_PEERCRED`), not through anything the peer says:
//! the service checks the caller, and the caller checks that the service is
//! root's and not an impostor's.

use std::io::{BufRead, BufReader, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::time::Duration;
use std::{fs, io};

use serde::{Deserialize, Serialize};

use crate::config::{Mode, Rule};
use crate::conns::AppConnections;

pub const DEFAULT_RUNTIME_DIR: &str = "/run/phoswire";
const MAX_MESSAGE: u64 = 4 * 1024 * 1024;
const CLIENT_TIMEOUT: Duration = Duration::from_secs(5);

/// `PHOSWIRE_RUNTIME_DIR` overrides the location, for testing.
pub fn runtime_dir() -> PathBuf {
    std::env::var_os("PHOSWIRE_RUNTIME_DIR").map(PathBuf::from).unwrap_or_else(|| DEFAULT_RUNTIME_DIR.into())
}

pub fn control_path() -> PathBuf {
    runtime_dir().join("control.sock")
}

pub fn view_path() -> PathBuf {
    runtime_dir().join("view.sock")
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "cmd", rename_all = "snake_case")]
pub enum Request {
    Status,
    SetMode {
        mode: Mode,
        /// Learning only: revert to normal after this many hours.
        #[serde(default)]
        hours: Option<u32>,
    },
    Allow {
        path: String,
        /// Trust only this version of a program with a version in its path.
        #[serde(default)]
        exact: bool,
        /// Also accept unsolicited inbound connections.
        #[serde(default)]
        inbound: bool,
        /// Withdraw inbound access from a rule that has it.
        #[serde(default)]
        outbound_only: bool,
    },
    Remove { path: String },
    RemoveIndex { index: usize },
    List,
    Blocked,
    ClearBlocked,
    /// The open connections of every whitelisted program.
    Connections,
}

impl Request {
    /// Requests the viewer socket may answer: they report and change nothing.
    pub fn read_only(&self) -> bool {
        matches!(self, Request::Status | Request::List | Request::Blocked | Request::Connections)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Status {
    pub version: String,
    pub mode: Mode,
    /// Unix seconds; set while learning.
    #[serde(default)]
    pub learning_since: Option<u64>,
    #[serde(default)]
    pub learning_until: Option<u64>,
    pub rules: usize,
    /// Files the kernel side currently lets through (several per rule while
    /// an old version of a program is still running after an update).
    pub kernel_entries: usize,
    /// Hooks attached (7 when filtering works: 4 outbound, 1 inbound, and 2
    /// recording who opens each socket).
    pub hooks: usize,
    pub cgroup: String,
    pub warnings: Vec<String>,
    /// Programs seen while learning that could not be identified and
    /// therefore were not whitelisted.
    pub unresolved: Vec<String>,
    #[serde(default)]
    pub counters: Counters,
}

/// Diagnostics since the service started.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Counters {
    /// Connections blocked.
    pub blocked: u64,
    /// Connections let through only because learning mode is on.
    pub learning_allowed: u64,
    /// Rules added by learning from connections as they were made.
    pub learned: u64,
    /// Rules added by learning from connections already open (made before
    /// learning started).
    #[serde(default)]
    pub learned_from_sockets: u64,
    /// Events from processes whose program could not be identified.
    pub unidentified: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Blocked {
    pub path: String,
    /// From another machine, rather than to one.
    #[serde(default)]
    pub inbound: bool,
    pub protocol: u8,
    pub remote: String,
    pub count: u64,
    /// Unix seconds.
    pub last: u64,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(tag = "reply", rename_all = "snake_case")]
pub enum Reply {
    Done { message: String },
    Status(Status),
    /// `builtin` lists the programs always allowed for name lookups, DHCP
    /// or connectivity checks.
    Rules { rules: Vec<Rule>, builtin: Vec<String> },
    Blocked { entries: Vec<Blocked> },
    Connections { mode: Mode, apps: Vec<AppConnections> },
    Error { message: String },
}

/// Sends one request to the running service over the root-only socket.
pub fn request(req: &Request) -> Result<Reply, String> {
    request_on(&control_path(), req)
}

/// Sends a read-only request over the viewer socket, which needs no root.
pub fn view_request(req: &Request) -> Result<Reply, String> {
    request_on(&view_path(), req)
}

fn request_on(path: &Path, req: &Request) -> Result<Reply, String> {
    let mut stream = UnixStream::connect(path).map_err(|e| match e.kind() {
        io::ErrorKind::NotFound | io::ErrorKind::ConnectionRefused => {
            format!("the Phoswire service is not running ({}: {e})", path.display())
        }
        io::ErrorKind::PermissionDenied => format!("{}: permission denied (this needs root)", path.display()),
        _ => format!("{}: {e}", path.display()),
    })?;
    match peer_uid(&stream) {
        Some(0) => {}
        _ => return Err(format!("{} is not served by root; refusing to talk to it", path.display())),
    }
    stream.set_read_timeout(Some(Duration::from_secs(60))).map_err(|e| e.to_string())?;
    let mut line = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    line.push(b'\n');
    stream.write_all(&line).map_err(|e| format!("sending the request: {e}"))?;
    let mut reply = Vec::new();
    BufReader::new(&stream)
        .take(MAX_MESSAGE)
        .read_until(b'\n', &mut reply)
        .map_err(|e| format!("reading the reply: {e}"))?;
    serde_json::from_slice(&reply).map_err(|e| format!("bad reply from the service: {e}"))
}

/// The user on the other end of a Unix socket, as the kernel knows it.
fn peer_uid(stream: &UnixStream) -> Option<u32> {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = size_of::<libc::ucred>() as libc::socklen_t;
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut len,
        )
    };
    (rc == 0).then_some(cred.uid)
}

/// Creates the runtime directory (root's, readable by all so the viewer
/// socket can be reached) unless systemd already did.
pub fn prepare_runtime_dir() -> Result<(), String> {
    let dir = runtime_dir();
    match fs::symlink_metadata(&dir) {
        Ok(m) if m.is_dir() && !m.file_type().is_symlink() && m.uid() == 0 && m.mode() & 0o022 == 0 => Ok(()),
        Ok(_) => Err(format!("{} exists but is not root's alone; remove it and try again", dir.display())),
        Err(_) => {
            fs::DirBuilder::new().mode(0o755).create(&dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
            // Explicitly: the service's umask (0077) would make it root's alone,
            // and the viewer socket in it unreachable.
            fs::set_permissions(&dir, fs::Permissions::from_mode(0o755)).map_err(|e| format!("{}: {e}", dir.display()))
        }
    }
}

/// Binds a socket at `path` with permissions `mode`, replacing a stale one.
pub fn bind(path: &Path, mode: u32) -> Result<UnixListener, String> {
    if let Ok(m) = fs::symlink_metadata(path) {
        if !m.file_type().is_socket() {
            return Err(format!("{} exists and is not a socket", path.display()));
        }
        fs::remove_file(path).map_err(|e| format!("removing stale {}: {e}", path.display()))?;
    }
    let listener = UnixListener::bind(path).map_err(|e| format!("binding {}: {e}", path.display()))?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).map_err(|e| format!("{}: {e}", path.display()))?;
    Ok(listener)
}

/// Answers requests on `listener` one connection at a time, forever. On the
/// viewer socket (`viewer`) anyone may connect but only read-only requests
/// are answered; otherwise only root may connect at all.
pub fn serve(listener: UnixListener, viewer: bool, mut handler: impl FnMut(Request) -> Reply) {
    for stream in listener.incoming() {
        let Ok(stream) = stream else { continue };
        let _ = stream.set_read_timeout(Some(CLIENT_TIMEOUT));
        let _ = stream.set_write_timeout(Some(CLIENT_TIMEOUT));
        let reply = match (peer_uid(&stream), read_request(&stream)) {
            (Some(uid), _) if uid != 0 && !viewer => Reply::Error { message: "only root may change Phoswire".into() },
            (None, _) => Reply::Error { message: "cannot tell who is asking".into() },
            (_, Err(message)) => Reply::Error { message },
            (_, Ok(req)) if viewer && !req.read_only() => {
                Reply::Error { message: "this socket only answers requests that change nothing".into() }
            }
            (_, Ok(req)) => handler(req),
        };
        if let Ok(mut out) = serde_json::to_vec(&reply) {
            out.push(b'\n');
            let _ = (&stream).write_all(&out);
        }
    }
}

fn read_request(stream: &UnixStream) -> Result<Request, String> {
    let mut line = Vec::new();
    BufReader::new(stream).take(MAX_MESSAGE).read_until(b'\n', &mut line).map_err(|e| e.to_string())?;
    serde_json::from_slice(&line).map_err(|e| format!("bad request: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_requests_that_change_nothing_are_read_only() {
        assert!(Request::Status.read_only());
        assert!(Request::Connections.read_only());
        assert!(!Request::Allow { path: "/x".into(), exact: false, inbound: true, outbound_only: false }.read_only());
        assert!(!Request::SetMode { mode: Mode::Learning, hours: None }.read_only());
        assert!(!Request::ClearBlocked.read_only());
    }

    #[test]
    fn requests_use_the_windows_wire_format() {
        let json = serde_json::to_string(&Request::SetMode { mode: Mode::Learning, hours: Some(8) }).unwrap();
        assert_eq!(json, r#"{"cmd":"set_mode","mode":"learning","hours":8}"#);
    }

    #[test]
    fn peer_credentials_name_the_other_process() {
        let (a, _b) = UnixStream::pair().unwrap();
        assert_eq!(peer_uid(&a), Some(unsafe { libc::geteuid() }));
    }
}
