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
pub const APP_ID: &str = "io.github.flashfennec22.Phoswire";
pub const INSTALLED_TRAY: &str = "/usr/local/bin/phoswire-tray";

/// The tray and windows: where `install` puts each file, and what goes in it.
/// The tray binary is copied from beside this one, if it was built.
const DESKTOP_FILES: &[(&str, &str)] = &[
    (
        "/usr/local/share/applications/io.github.flashfennec22.Phoswire.desktop",
        include_str!("../../assets/io.github.flashfennec22.Phoswire.desktop"),
    ),
    // Starts the tray icon at sign-in, for every user.
    (
        "/etc/xdg/autostart/io.github.flashfennec22.Phoswire.desktop",
        include_str!("../../assets/io.github.flashfennec22.Phoswire-autostart.desktop"),
    ),
    (
        "/usr/local/share/icons/hicolor/scalable/apps/io.github.flashfennec22.Phoswire.svg",
        include_str!("../../assets/io.github.flashfennec22.Phoswire.svg"),
    ),
    // polkit reads actions only from here, not from /usr/local.
    (
        "/usr/share/polkit-1/actions/io.github.flashfennec22.Phoswire.policy",
        include_str!("../../assets/io.github.flashfennec22.Phoswire.policy"),
    ),
];

/// What the service may do, beyond running as root. Kept apart from the
/// rest of the unit so that `phoswire hardening` can print it and the demo
/// can run the service under exactly these settings (`systemd-run -p`).
///
/// Capabilities, and why each is needed:
/// - `CAP_BPF`: loading the programs and creating their maps;
/// - `CAP_PERFMON`: reading kernel memory to identify programs
///   (`bpf_probe_read_kernel`, `bpf_get_current_task`);
/// - `CAP_NET_ADMIN`: loading networking programs and attaching them to cgroups;
/// - `CAP_SYS_PTRACE`: reading other users' `/proc/PID/{exe,fd,root,ns}`,
///   and `pidfd_getfd` to look at sockets open before the service started;
/// - `CAP_DAC_READ_SEARCH`: finding and opening whitelisted programs in
///   folders only their owners can read.
///
/// Not here, on purpose: `PrivateTmp`, `ProtectHome=yes`, `ProtectProc`,
/// `ProcSubset`, `PrivateNetwork`. The service must see every program where
/// it really is, every process, `/proc/net`, and the host's network.
pub const HARDENING: &[&str] = &[
    "CapabilityBoundingSet=CAP_BPF CAP_PERFMON CAP_NET_ADMIN CAP_SYS_PTRACE CAP_DAC_READ_SEARCH",
    "NoNewPrivileges=yes",
    "ProtectSystem=strict",
    "ProtectHome=read-only",
    "ProtectKernelTunables=yes",
    "ProtectKernelModules=yes",
    "ProtectKernelLogs=yes",
    "ProtectControlGroups=yes",
    "ProtectClock=yes",
    "ProtectHostname=yes",
    "PrivateDevices=yes",
    "RestrictNamespaces=yes",
    "RestrictRealtime=yes",
    "RestrictSUIDSGID=yes",
    "LockPersonality=yes",
    "MemoryDenyWriteExecute=yes",
    // The service never talks to the network itself: Unix sockets only (the
    // sockets of other programs it borrows to look at are not created here).
    "RestrictAddressFamilies=AF_UNIX",
    "IPAddressDeny=any",
    "SystemCallArchitectures=native",
    "SystemCallFilter=@system-service bpf pidfd_getfd",
    "UMask=0077",
];

/// Starts before the network is configured (`network-pre.target`), so that
/// nothing gets out unfiltered while the machine boots, and comes straight
/// back if it dies: the hooks are only attached while it runs.
pub fn unit() -> String {
    format!(
        "\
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
ExecStart={INSTALLED_EXE} daemon
Restart=always
RestartSec=1
# The service tells systemd it is alive only while it gets work done, so
# one stuck (on a file that never finishes reading, say) is restarted
# rather than left frozen with learning mode never ending.
WatchdogSec=30
StateDirectory=phoswire
StateDirectoryMode=0700
RuntimeDirectory=phoswire
RuntimeDirectoryMode=0755
{}

[Install]
WantedBy=multi-user.target
",
        HARDENING.join("\n")
    )
}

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
        put(&current, &target, 0o755)?;
    }
    fs::write(UNIT_PATH, unit()).map_err(|e| format!("writing {UNIT_PATH}: {e}"))?;
    systemctl(&["daemon-reload"])?;
    systemctl(&["enable", "--now", UNIT_NAME]).map_err(|e| format!("installed, but {e}"))?;

    let mut msg = format!("installed and started ({})", target.display());
    match install_tray(&current) {
        Ok(Some(tray)) => msg.push_str(&format!(
            "\ntray icon installed ({tray}); it starts at the next sign-in, or now with `phoswire-tray &`"
        )),
        Ok(None) => msg.push_str("\nno tray icon: build it with `cargo build --release -p phoswire-tray` and install again"),
        Err(e) => msg.push_str(&format!("\nwarning: the tray icon could not be installed: {e}")),
    }
    if fresh && !learning {
        msg.push_str(
            "\nThe whitelist is empty, so no program can connect outside this machine (name lookups, DHCP \
             and NetworkManager's connectivity check still work). `phoswire mode learning --hours 8` learns what is in use; `phoswire allow PATH` adds \
             programs one at a time.",
        );
    }
    Ok(msg)
}

/// Copies `path` to `target` through a temporary file beside it, so that a
/// running copy is never torn.
fn put(path: &Path, target: &Path, mode: u32) -> Result<(), String> {
    if let Some(dir) = target.parent() {
        fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
    }
    let tmp = target.with_extension("new");
    fs::copy(path, &tmp).map_err(|e| format!("copying to {}: {e}", tmp.display()))?;
    fs::set_permissions(&tmp, fs::Permissions::from_mode(mode)).map_err(|e| e.to_string())?;
    fs::rename(&tmp, target).map_err(|e| format!("installing {}: {e}", target.display()))
}

/// Installs the tray binary from beside `current` with its launcher,
/// autostart entry, icon and polkit policy. `None` if it was not built.
fn install_tray(current: &Path) -> Result<Option<&'static str>, String> {
    let built = current.with_file_name("phoswire-tray");
    if !built.is_file() {
        return Ok(None);
    }
    if !same_file(&built, Path::new(INSTALLED_TRAY)) {
        put(&built, Path::new(INSTALLED_TRAY), 0o755)?;
    }
    for (path, contents) in DESKTOP_FILES {
        let path = Path::new(path);
        if let Some(dir) = path.parent() {
            fs::create_dir_all(dir).map_err(|e| format!("creating {}: {e}", dir.display()))?;
        }
        fs::write(path, contents).map_err(|e| format!("writing {}: {e}", path.display()))?;
        fs::set_permissions(path, fs::Permissions::from_mode(0o644)).map_err(|e| e.to_string())?;
    }
    // Menus and docks pick up the new launcher and icon.
    let _ = Command::new("gtk-update-icon-cache").args(["-q", "-t", "/usr/local/share/icons/hicolor"]).status();
    let _ = Command::new("update-desktop-database").arg("-q").arg("/usr/local/share/applications").status();
    Ok(Some(INSTALLED_TRAY))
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
    let _ = fs::remove_file(INSTALLED_TRAY);
    for (path, _) in DESKTOP_FILES {
        let _ = fs::remove_file(path);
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
    notify("READY=1");
}

/// How often systemd wants to hear that the service is alive, if it runs
/// under its watchdog (`WatchdogSec=`).
pub fn watchdog_interval() -> Option<std::time::Duration> {
    // Meant for this process only, not one it started.
    if let Some(pid) = std::env::var_os("WATCHDOG_PID")
        && pid.to_str().and_then(|p| p.parse::<u32>().ok()) != Some(std::process::id())
    {
        return None;
    }
    let usec: u64 = std::env::var("WATCHDOG_USEC").ok()?.parse().ok()?;
    (usec > 0).then(|| std::time::Duration::from_micros(usec))
}

/// Sends `message` (`READY=1`, `WATCHDOG=1`) to systemd, if it is watching.
pub fn notify(message: &str) {
    use std::os::linux::net::SocketAddrExt;
    use std::os::unix::net::{SocketAddr, UnixDatagram};
    let Some(path) = std::env::var_os("NOTIFY_SOCKET") else { return };
    let bytes = path.as_encoded_bytes();
    let addr = match bytes.strip_prefix(b"@") {
        Some(name) => SocketAddr::from_abstract_name(name),
        None => SocketAddr::from_pathname(&path),
    };
    if let (Ok(sock), Ok(addr)) = (UnixDatagram::unbound(), addr) {
        let _ = sock.send_to_addr(message.as_bytes(), &addr);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_unit_carries_the_hardening() {
        let unit = unit();
        for line in HARDENING {
            assert!(unit.lines().any(|l| l == *line), "{line}");
        }
        assert!(unit.contains("ExecStart=/usr/local/sbin/phoswire daemon"));
        assert!(unit.lines().any(|l| l == "WatchdogSec=30"));
        // Settings that would hide programs from the service must stay out.
        for banned in ["PrivateTmp", "ProtectHome=yes", "ProtectProc", "ProcSubset", "PrivateNetwork"] {
            assert!(!unit.contains(banned), "{banned}");
        }
    }
}
