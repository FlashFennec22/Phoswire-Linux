//! The open connections of each whitelisted program, for `phoswire
//! connections` and (later) the tray window.
//!
//! Only TCP is reported: a UDP socket has no remote end to show.
//! Connections to this machine itself are left out, since Phoswire always
//! allows them.

use std::collections::{HashMap, HashSet};
use std::fs;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

use crate::config::Rule;
use crate::procs;

const STATE_ESTABLISHED: u8 = 0x01;
const STATE_LISTEN: u8 = 0x0a;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Connection {
    pub pid: u32,
    pub local_port: u16,
    pub remote: IpAddr,
    pub remote_port: u16,
    /// `established`, `syn-sent`, `close-wait`, ...
    pub state: String,
    /// Accepted from the other machine rather than opened by the program.
    pub inbound: bool,
}

/// A whitelist rule and the connections it currently covers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AppConnections {
    pub rule: Rule,
    pub connections: Vec<Connection>,
}

/// One line of `/proc/net/tcp` or `/proc/net/tcp6`.
#[derive(Debug, Clone, PartialEq)]
struct Socket {
    local_port: u16,
    remote: IpAddr,
    remote_port: u16,
    state: u8,
}

/// Every rule, in whitelist order, with the connections it covers now.
pub fn collect(rules: &[Rule]) -> Vec<AppConnections> {
    let mut sockets = HashMap::new();
    for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true)] {
        if let Ok(text) = fs::read_to_string(file) {
            sockets.extend(parse_table(&text, v6));
        }
    }
    let by_path: HashMap<&str, usize> = rules.iter().enumerate().map(|(i, r)| (r.path.as_str(), i)).collect();
    let mut out: Vec<AppConnections> =
        rules.iter().map(|r| AppConnections { rule: r.clone(), connections: Vec::new() }).collect();

    for pid in procs::pids() {
        let Some((path, _)) = procs::process_exe(pid) else { continue };
        // Snap rules name the `current` link, as the service makes them.
        let path = procs::snap_current(&path).unwrap_or(path);
        let Some(&i) = by_path.get(path.as_str()) else { continue };
        let owned: Vec<&Socket> = socket_inodes(pid).iter().filter_map(|ino| sockets.get(ino)).collect();
        let listening: HashSet<u16> = owned.iter().filter(|s| s.state == STATE_LISTEN).map(|s| s.local_port).collect();
        for s in owned {
            if s.state == STATE_LISTEN || is_local(s.remote) {
                continue;
            }
            out[i].connections.push(Connection {
                pid,
                local_port: s.local_port,
                remote: s.remote,
                remote_port: s.remote_port,
                state: state_name(s.state).into(),
                inbound: listening.contains(&s.local_port),
            });
        }
    }
    for app in &mut out {
        app.connections.sort_by_key(|c| (c.pid, c.remote, c.remote_port));
    }
    out
}

/// Sockets (by inode) talking to another machine: TCP connections other
/// than listening ones, and UDP sockets connected to a peer.
pub fn internet_socket_inodes() -> HashSet<u64> {
    let mut out = HashSet::new();
    for (file, v6) in [("/proc/net/tcp", false), ("/proc/net/tcp6", true), ("/proc/net/udp", false), ("/proc/net/udp6", true)] {
        let Ok(text) = fs::read_to_string(file) else { continue };
        out.extend(
            parse_table(&text, v6)
                .into_iter()
                .filter(|(_, s)| s.state != STATE_LISTEN && !is_local(s.remote))
                .map(|(inode, _)| inode),
        );
    }
    out
}

/// Sockets (by inode) that can receive something unsolicited, and so are
/// subject to inbound filtering: listening TCP sockets, and UDP sockets not
/// connected to a peer.
pub fn inbound_capable_inodes() -> HashSet<u64> {
    let mut out = HashSet::new();
    for (file, v6, udp) in
        [("/proc/net/tcp", false, false), ("/proc/net/tcp6", true, false), ("/proc/net/udp", false, true), ("/proc/net/udp6", true, true)]
    {
        let Ok(text) = fs::read_to_string(file) else { continue };
        out.extend(
            parse_table(&text, v6)
                .into_iter()
                .filter(|(_, s)| if udp { s.state != STATE_ESTABLISHED } else { s.state == STATE_LISTEN })
                .map(|(inode, _)| inode),
        );
    }
    out
}

/// A process's open sockets: (file descriptor number, socket inode).
pub fn socket_fds(pid: u32) -> Vec<(i32, u64)> {
    let Ok(dir) = fs::read_dir(format!("/proc/{pid}/fd")) else { return Vec::new() };
    dir.flatten()
        .filter_map(|e| {
            let fd = e.file_name().to_str()?.parse().ok()?;
            let link = fs::read_link(e.path()).ok()?;
            let inode = link.to_str()?.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()?;
            Some((fd, inode))
        })
        .collect()
}

/// Socket inode numbers held open by a process.
pub fn socket_inodes(pid: u32) -> Vec<u64> {
    let Ok(dir) = fs::read_dir(format!("/proc/{pid}/fd")) else { return Vec::new() };
    dir.flatten()
        .filter_map(|e| {
            let link = fs::read_link(e.path()).ok()?;
            let s = link.to_str()?;
            s.strip_prefix("socket:[")?.strip_suffix(']')?.parse().ok()
        })
        .collect()
}

/// Parses a `/proc/net/tcp{,6}` table into socket inode -> socket.
fn parse_table(text: &str, v6: bool) -> HashMap<u64, Socket> {
    let mut out = HashMap::new();
    for line in text.lines().skip(1) {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() < 10 {
            continue;
        }
        let (Some((_, lport)), Some((raddr, rport))) = (f[1].split_once(':'), f[2].split_once(':')) else {
            continue;
        };
        let (Ok(local_port), Ok(remote_port), Ok(state), Ok(inode)) = (
            u16::from_str_radix(lport, 16),
            u16::from_str_radix(rport, 16),
            u8::from_str_radix(f[3], 16),
            f[9].parse::<u64>(),
        ) else {
            continue;
        };
        let Some(remote) = parse_addr(raddr, v6) else { continue };
        if inode != 0 {
            out.insert(inode, Socket { local_port, remote, remote_port, state });
        }
    }
    out
}

/// The kernel prints each 32-bit word of the address as a number in the
/// machine's own byte order.
fn parse_addr(hex: &str, v6: bool) -> Option<IpAddr> {
    let words: Option<Vec<u32>> =
        (0..hex.len() / 8).map(|i| u32::from_str_radix(hex.get(i * 8..i * 8 + 8)?, 16).ok()).collect();
    let words = words?;
    let bytes: Vec<u8> = words.iter().flat_map(|w| w.to_ne_bytes()).collect();
    match (v6, bytes.len()) {
        (false, 4) => Some(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?).into()),
        (true, 16) => {
            let a = Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?);
            Some(a.to_ipv4_mapped().map_or(IpAddr::V6(a), IpAddr::V4))
        }
        _ => None,
    }
}

fn is_local(ip: IpAddr) -> bool {
    ip.is_loopback() || ip.is_unspecified()
}

fn state_name(state: u8) -> &'static str {
    match state {
        0x01 => "established",
        0x02 => "syn-sent",
        0x03 => "syn-received",
        0x04 => "fin-wait-1",
        0x05 => "fin-wait-2",
        0x06 => "time-wait",
        0x07 => "closed",
        0x08 => "close-wait",
        0x09 => "last-ack",
        0x0a => "listen",
        0x0b => "closing",
        _ => "unknown",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn proc_net_tables_parse() {
        // 192.168.1.10:52344 -> 93.184.215.14:443, established, inode 12345
        let v4 = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                  0: 0A01A8C0:CC78 0ED7B85D:01BB 01 00000000:00000000 00:00000000 00000000  1000        0 12345 1\n";
        let t = parse_table(v4, false);
        assert_eq!(
            t[&12345],
            Socket { local_port: 52344, remote: "93.184.215.14".parse().unwrap(), remote_port: 443, state: 1 }
        );
        // [::1]:53 listening; and a v4-mapped remote shown as IPv4
        let v6 = "  sl  local_address                         remote_address                        st\n\
                  0: 00000000000000000000000001000000:0035 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000 0 0 777 1\n\
                  1: 00000000000000000000000001000000:9C40 0000000000000000FFFF00000ED7B85D:01BB 01 00000000:00000000 00:00000000 00000000 0 0 778 1\n";
        let t = parse_table(v6, true);
        assert_eq!(t[&777].remote, IpAddr::V6(Ipv6Addr::UNSPECIFIED));
        assert_eq!(t[&777].state, STATE_LISTEN);
        assert_eq!(t[&778].remote, "93.184.215.14".parse::<IpAddr>().unwrap());
    }

    #[test]
    fn own_sockets_are_found() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let text = fs::read_to_string("/proc/net/tcp").unwrap();
        let table = parse_table(&text, false);
        let mine = socket_inodes(std::process::id());
        assert!(mine.iter().any(|i| table.get(i).is_some_and(|s| s.local_port == port && s.state == STATE_LISTEN)));
    }
}
