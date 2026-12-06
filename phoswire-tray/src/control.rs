//! Changing the firewall from the tray and its windows.
//!
//! The Windows version starts an elevated copy of the tray through UAC for
//! this. Here nothing graphical ever runs as root: each change runs the
//! installed `phoswire` command through `pkexec`, which asks for an
//! administrator's password (once per few minutes, per the polkit policy
//! `install` puts in place). The tray can therefore do no more than the
//! command line can.

use std::path::Path;
use std::process::Command;

use gtk::gio;

/// The command line the service was installed with (see `phoswire install`).
const PHOSWIRE: &str = phoswire::systemd::INSTALLED_EXE;

pub enum Outcome {
    Done,
    /// The password prompt was dismissed: say nothing.
    Cancelled,
    Failed(String),
}

/// Runs `phoswire ARGS` as root, off the main thread.
pub async fn run(args: Vec<String>) -> Outcome {
    gio::spawn_blocking(move || run_blocking(&args)).await.unwrap_or_else(|_| Outcome::Failed("crashed".into()))
}

fn run_blocking(args: &[String]) -> Outcome {
    if !Path::new(PHOSWIRE).exists() {
        return Outcome::Failed(format!("Phoswire is not installed ({PHOSWIRE} is missing)."));
    }
    let out = match Command::new("pkexec").arg(PHOSWIRE).args(args).output() {
        Ok(out) => out,
        Err(e) => return Outcome::Failed(format!("Could not run pkexec: {e}")),
    };
    match out.status.code() {
        Some(0) => Outcome::Done,
        // pkexec: 126, the prompt was dismissed; 127, not authorised.
        Some(126) | Some(127) => Outcome::Cancelled,
        _ => {
            let err = String::from_utf8_lossy(&out.stderr);
            let err = err.trim().strip_prefix("error: ").unwrap_or(err.trim());
            Outcome::Failed(if err.is_empty() { "The change failed.".into() } else { err.to_string() })
        }
    }
}
