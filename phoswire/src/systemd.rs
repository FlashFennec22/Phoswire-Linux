//! Installing and controlling the systemd service, the Linux counterpart of
//! the Windows service plumbing.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{fs, io};

use crate::config::{self, Config, Mode};

pub const UNIT_NAME: &str = "phoswire.service";
pub const UNIT_PATH: &str = "/etc/systemd/system/phoswire.service";
pub const INSTALLED_EXE: &str = "/usr/local/sbin/phoswire";

/// Starts before the network is configured (`network-pre.target`), so that
/// nothing gets out unfiltered while the machine boots, and comes straight
/// back if it dies: the hooks are only attached while it runs.
const UNIT: &str = "\
[Unit]
Description=Phoswire application firewall
Documentation=https://github.com/FlashFennec22/Phoswire
DefaultDependencies=no
After=local-fs.target
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target

[Service]
Type=notify
NotifyAccess=main
ExecStart=/usr/local/sbin/phoswire daemon
Restart=always
RestartSec=1
StateDirectory=phoswire
StateDirectoryMode=0700
RuntimeDirectory=phoswire
RuntimeDirectoryMode=0755
# No PrivateTmp or ProtectHome: the service must see every program where
# it really is, /tmp and home folders included, to identify it.
NoNewPrivileges=yes
ProtectSystem=full

[Install]
WantedBy=multi-user.target
";

fn systemctl(args: &[&str]) -> Result<(), String> {
    let out = Command::new("systemctl").args(args).output().map_err(|e| format!("running systemctl: {e}"))?;
    if out.status.success() {
        return Ok(());
    }
    let err = String::from_utf8_lossy(&out.stderr).trim().to_string();
    Err(format!("systemctl {} failed: {err}", args.join(" ")))
}

fn need_root() -> Result<(), String> {
    match unsafe { libc::geteuid() } {
        0 => Ok(()),
        _ => Err("this needs root (try sudo)".into()),
    }
}

fn same_file(a: &Path, b: &Path) -> bool {
    match (fs::canonicalize(a), fs::canonicalize(b)) {
        (Ok(a), Ok(b)) => a == b,
        _ => false,
    }
}

/// Copies the binary to `/usr/local/sbin` (so the service never runs from a
/// folder an ordinary user can write to), writes the unit and starts it.
///
/// With `learning`, a machine that has no configuration yet starts out in
/// learning mode, reverting to normal after `hours` if given; an existing
/// configuration is never touched.
pub fn install(learning: bool, hours: Option<u32>) -> Result<String, String> {
    need_root()?;
    let _ = systemctl(&["stop", UNIT_NAME]);

    // Lock the data directory down before anything is written to it.
    Config::secure_dir()?.iter().for_each(|note| eprintln!("warning: {note}"));
    let fresh = !Config::file().exists();
    if learning && fresh {
        let now = config::now();
        let cfg = Config {
            mode: Mode::Learning,
            learning_since: Some(now),
            learning_until: hours.map(|h| now + u64::from(h) * 3600),
            ..Config::default()
        };
        cfg.save().map_err(|e| format!("writing the initial configuration: {e}"))?;
    }

    let target = PathBuf::from(INSTALLED_EXE);
    let current = std::env::current_exe().map_err(|e| e.to_string())?;
    if !same_file(&current, &target) {
        // Copy beside it and rename over, so a running copy is never torn.
        let tmp = target.with_extension("new");
        fs::copy(&current, &tmp).map_err(|e| format!("copying to {}: {e}", tmp.display()))?;
        fs::set_permissions(&tmp, fs::Permissions::from_mode(0o755)).map_err(|e| e.to_string())?;
        fs::rename(&tmp, &target).map_err(|e| format!("installing {}: {e}", target.display()))?;
    }
    fs::write(UNIT_PATH, UNIT).map_err(|e| format!("writing {UNIT_PATH}: {e}"))?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", UNIT_NAME]).map_err(|e| format!("installed, but {e}"))?;

    let mut msg = format!("installed and started ({})", target.display());
    if fresh && !learning {
        msg.push_str(
            "\nThe whitelist is empty, so no program can connect outside this machine (name lookups and DHCP \
             still work). `phoswire mode learning --hours 8` learns what is in use; `phoswire allow PATH` adds \
             programs one at a time.",
        );
    }
    Ok(msg)
}

pub fn uninstall() -> Result<String, String> {
    need_root()?;
    let _ = systemctl(&["disable", "--now", UNIT_NAME]);
    match fs::remove_file(UNIT_PATH) {
        Ok(()) => {}
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Err("Phoswire is not installed".into()),
        Err(e) => return Err(format!("removing {UNIT_PATH}: {e}")),
    }
    systemctl(&["daemon-reload"])?;
    let current = std::env::current_exe().unwrap_or_default();
    if !same_file(&current, Path::new(INSTALLED_EXE)) {
        let _ = fs::remove_file(INSTALLED_EXE);
    }
    Ok(format!("uninstalled; the whitelist is kept in {}", Config::dir().display()))
}

pub fn start() -> Result<String, String> {
    need_root()?;
    systemctl(&["start", UNIT_NAME])?;
    Ok("started".into())
}

pub fn stop() -> Result<String, String> {
    need_root()?;
    systemctl(&["stop", UNIT_NAME])?;
    Ok("stopped; Phoswire no longer filters and only the system firewall applies \
        (it starts again at boot; `systemctl disable phoswire` prevents that)"
        .into())
}

/// Tells systemd the service is ready (`Type=notify`), if it is watching.
pub fn notify_ready() {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let bytes = path.as_encoded_bytes();
    let addr = match bytes.strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(&path),
    };
    if let (Ok(sock), Ok(addr)) = (UnixDatagram::unbound(), addr) {
        let _ = sock.send_to_addr(b"READY=1", &addr);
    }
}
