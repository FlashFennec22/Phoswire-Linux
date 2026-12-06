//! Phoswire for Linux: a light zero-trust application firewall.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

use phoswire::config::{self, Mode, Source};
use phoswire::ipc::{self, Reply, Request};
use phoswire::{engine, patterns, procs, service, systemd};

#[derive(Parser)]
#[command(name = "phoswire", version, about = "Zero-trust application firewall that works alongside the system firewall")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Install and start the Phoswire service (root)
    Install {
        /// On a machine with no configuration yet, start in learning mode
        #[arg(long)]
        learning: bool,
        /// With --learning: switch to normal by itself after this many hours
        #[arg(long, requires = "learning", value_parser = clap::value_parser!(u32).range(1..))]
        hours: Option<u32>,
    },
    /// Stop and remove the service; the whitelist is kept (root)
    Uninstall,
    /// Start the installed service (root)
    Start,
    /// Stop the service; nothing is filtered until it starts again (root)
    Stop,
    /// Show mode, rule count and any problems
    Status,
    /// Switch mode: normal (block unless whitelisted), learning, or disabled (root)
    Mode {
        mode: Mode,
        /// Learning only: switch back to normal by itself after this many hours
        #[arg(long)]
        hours: Option<u32>,
    },
    /// Whitelist a program (root)
    Allow {
        path: String,
        /// For a program with a version in its path (`.../versions/2.1.337`,
        /// `/opt/app-1.2.3/bin/app`), allow only this version instead of every version
        #[arg(long)]
        exact: bool,
        /// Also accept unsolicited inbound connections (for servers)
        #[arg(long)]
        inbound: bool,
        /// Withdraw inbound access from a rule that has it
        #[arg(long, conflicts_with = "inbound")]
        outbound_only: bool,
    },
    /// Remove a rule by path or by its number from `list` (root)
    Remove { target: String },
    /// List the whitelist
    List,
    /// Show programs Phoswire has blocked since the service started
    Blocked {
        /// Forget the recorded entries (root)
        #[arg(long)]
        clear: bool,
    },
    /// Show the open TCP connections of whitelisted programs
    Connections,
    /// Run the firewall in this terminal instead of as a service (root; for testing)
    Run {
        /// Filter only this cgroup and those below it, e.g. one systemd scope
        #[arg(long, default_value = "/sys/fs/cgroup")]
        cgroup: PathBuf,
    },
    /// Print the kernel struct offsets the eBPF programs will use
    #[command(hide = true)]
    Offsets,
    /// Show the program path the service would record for a process
    #[command(hide = true)]
    Whois { pid: u32 },
    /// Print the systemd hardening settings the service runs under
    #[command(hide = true)]
    Hardening,
    /// Print the systemd unit `install` writes
    #[command(hide = true)]
    Unit,
    /// Service entry point, used by systemd
    #[command(hide = true)]
    Daemon,
}

fn main() -> ExitCode {
    match run(Cli::parse().command) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run(command: Command) -> Result<(), String> {
    let request = match command {
        Command::Install { learning, hours } => return systemd::install(learning, hours).map(|m| println!("{m}")),
        Command::Uninstall => return systemd::uninstall().map(|m| println!("{m}")),
        Command::Start => return systemd::start().map(|m| println!("{m}")),
        Command::Stop => return systemd::stop().map(|m| println!("{m}")),
        Command::Daemon => return service::run(std::path::Path::new("/sys/fs/cgroup"), systemd::notify_ready),
        Command::Run { cgroup } => {
            println!("Phoswire running in the foreground on {}; Ctrl+C stops it.", cgroup.display());
            return service::run(&cgroup, || println!("Hooks attached; filtering."));
        }
        Command::Offsets => {
            for (slot, what, off) in engine::offsets()? {
                println!("{what:<22} {off:>5}   (config slot {slot})");
            }
            return Ok(());
        }
        Command::Unit => {
            print!("{}", systemd::unit());
            return Ok(());
        }
        Command::Hardening => {
            systemd::HARDENING.iter().for_each(|l| println!("{l}"));
            return Ok(());
        }
        Command::Whois { pid } => return service::whois(pid).map(|m| println!("{m}")),
        Command::Status => Request::Status,
        Command::Mode { mode, hours } => Request::SetMode { mode, hours },
        Command::Allow { path, exact, inbound, outbound_only } => {
            // A version pattern names an existing rule (to change inbound).
            if path.contains('*') {
                print_reply(ipc::request(&Request::Allow { path, exact, inbound, outbound_only })?)?;
                return Ok(());
            }
            let resolved = procs::resolve_path(&path)?;
            let given = std::path::absolute(&path).map_err(|e| format!("{path}: {e}"))?;
            if given != std::path::Path::new(&resolved) {
                println!("note: {path} is a link to {resolved}; the rule is for that file");
            }
            Request::Allow { path: resolved, exact, inbound, outbound_only }
        }
        Command::Remove { target } => match target.parse::<usize>() {
            Ok(index) => Request::RemoveIndex { index },
            // As written (made absolute, links kept): rules can name a path
            // through a link, as Flatpak ones do through `active`. The
            // service also tries the path with links resolved.
            Err(_) => Request::Remove {
                path: std::path::absolute(&target).map(|p| p.to_string_lossy().into_owned()).unwrap_or(target),
            },
        },
        Command::List => Request::List,
        Command::Blocked { clear: true } => Request::ClearBlocked,
        Command::Blocked { clear: false } => Request::Blocked,
        Command::Connections => Request::Connections,
    };
    // Looking needs no root: use the viewer socket unless we are root.
    let reply = if request.read_only() && unsafe { libc::geteuid() } != 0 {
        ipc::view_request(&request)?
    } else {
        ipc::request(&request)?
    };
    print_reply(reply)
}

fn age(then: u64) -> String {
    let secs = config::now().saturating_sub(then);
    match secs {
        0..=59 => format!("{secs}s ago"),
        60..=3599 => format!("{}m ago", secs / 60),
        3600..=86_399 => format!("{}h ago", secs / 3600),
        _ => format!("{}d ago", secs / 86_400),
    }
}

fn protocol_name(p: u8) -> String {
    match p {
        6 => "TCP".into(),
        17 => "UDP".into(),
        other => format!("proto {other}"),
    }
}

fn print_reply(reply: Reply) -> Result<(), String> {
    match reply {
        Reply::Error { message } => return Err(message),
        Reply::Done { message } => println!("{message}"),
        Reply::Status(s) => {
            println!("Phoswire {}", s.version);
            println!("  mode:    {}", s.mode);
            println!("  rules:   {} ({} file(s) allowed in the kernel)", s.rules, s.kernel_entries);
            println!("  hooks:   {} attached to {}", s.hooks, s.cgroup);
            match s.mode {
                Mode::Learning => {
                    println!("  Outbound traffic is open and being learned; switch back with `phoswire mode normal`.");
                    if let Some(since) = s.learning_since {
                        println!("  Learning since {}.", age(since));
                    }
                    match s.learning_until {
                        Some(until) => {
                            let mins = until.saturating_sub(config::now()) / 60;
                            println!("  Reverts to normal in {}h {}m.", mins / 60, mins % 60);
                        }
                        None => println!("  No end time set; `phoswire mode learning --hours N` sets one."),
                    }
                }
                Mode::Disabled => println!("  Phoswire is not filtering; only the system firewall applies."),
                Mode::Normal => {}
            }
            let c = &s.counters;
            println!(
                "  since start: {} blocked, {} let through by learning, {} learned ({} from connections already \
                 open), {} unidentified",
                c.blocked,
                c.learning_allowed,
                c.learned + c.learned_from_sockets,
                c.learned_from_sockets,
                c.unidentified
            );
            for w in &s.warnings {
                println!("  warning: {w}");
            }
            if !s.unresolved.is_empty() {
                println!("  seen while learning but not whitelisted:");
                for u in &s.unresolved {
                    println!("    {u}");
                }
            }
        }
        Reply::Rules { rules, builtin } => {
            if rules.is_empty() {
                println!("The whitelist is empty.");
            }
            let mut unprotected = false;
            for (i, r) in rules.iter().enumerate() {
                let mut tags = vec![match r.source {
                    Source::Manual => "manual",
                    Source::Learned => "learned",
                }];
                if r.inbound {
                    tags.push("inbound");
                }
                if patterns::is_pattern(&r.path) {
                    tags.push("any version");
                } else if r.exact {
                    tags.push("this version only");
                }
                if !config::rule_protected(&r.path) {
                    tags.push("unprotected path");
                    unprotected = true;
                }
                println!("{:>3}  {}  ({}, {})", i + 1, r.path, tags.join(", "), age(r.added));
            }
            if !builtin.is_empty() {
                println!();
                println!("Always allowed:");
                for b in &builtin {
                    println!("     {b}");
                }
            }
            if unprotected {
                println!();
                println!("Rules trust what is at a path. \"unprotected path\" marks a rule whose file, or a folder above");
                println!("it, users other than root may change: whatever they put there would be allowed as well.");
            }
            if rules.iter().any(|r| patterns::is_pattern(&r.path)) {
                println!();
                println!("A `*` in a rule stands for a version number: the rule follows a program that installs each");
                println!("update under a new name.");
            }
        }
        Reply::Blocked { entries } => {
            if entries.is_empty() {
                println!("Nothing has been blocked.");
            }
            for b in &entries {
                println!(
                    "{}  {} {} {}  x{}  {}",
                    b.path,
                    if b.inbound { "<-" } else { "->" },
                    protocol_name(b.protocol),
                    b.remote,
                    b.count,
                    age(b.last)
                );
            }
        }
        Reply::Connections { apps, .. } => {
            let (active, idle): (Vec<_>, Vec<_>) = apps.iter().partition(|a| !a.connections.is_empty());
            if active.is_empty() {
                println!("No whitelisted program has an open connection.");
            }
            for app in &active {
                let n = app.connections.len();
                println!("{}  ({n} connection{})", app.rule.path, if n == 1 { "" } else { "s" });
                for c in &app.connections {
                    println!(
                        "    {} {:<46} {:<12} pid {}",
                        if c.inbound { "<-" } else { "->" },
                        SocketAddr::new(c.remote, c.remote_port),
                        c.state,
                        c.pid
                    );
                }
            }
            if !idle.is_empty() {
                println!("{} other whitelisted program(s) have no open connections.", idle.len());
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn install_hours_needs_learning_and_a_real_duration() {
        let parse = |args: &[&str]| Cli::try_parse_from([&["phoswire", "install"], args].concat());
        assert!(matches!(
            parse(&["--learning", "--hours", "24"]).map(|c| c.command),
            Ok(Command::Install { learning: true, hours: Some(24) })
        ));
        assert!(matches!(parse(&[]).map(|c| c.command), Ok(Command::Install { learning: false, hours: None })));
        assert!(parse(&["--hours", "24"]).is_err());
        assert!(parse(&["--learning", "--hours", "0"]).is_err());
    }
}
