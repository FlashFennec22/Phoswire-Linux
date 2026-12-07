//! Types shared between the eBPF programs and the userspace service.
//!
//! Everything here is `#[repr(C)]` with no implicit padding, because the
//! same bytes are read on both sides of the kernel boundary.

#![no_std]

/// Identity of an executable file as the kernel sees it.
///
/// Phoswire on Windows trusts a path. Here the kernel side has no cheap way
/// to get a path while a socket is connecting, so it trusts a file instead,
/// and userspace maps whitelisted paths to their current file. Replacing the
/// file (which is how package managers update programs) gives it a new
/// identity, so userspace looks the paths up again after updates.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct ExeKey {
    /// Device of the file system (kernel `dev_t` encoding: `MAJOR << 20 | MINOR`).
    pub dev: u64,
    pub ino: u64,
    /// The inode's generation number. File systems change it when an inode
    /// number is reused, so a file that happens to get the number of a
    /// deleted whitelisted program does not inherit its rule. `GEN_ANY`
    /// where userspace cannot read it.
    pub generation: u32,
    pub _pad: u32,
}

/// Matches any generation; used for files on file systems that do not
/// report one to userspace.
pub const GEN_ANY: u32 = u32::MAX;

/// Values of the `ALLOWED` map: what a whitelisted file may do.
pub mod allow {
    /// Everything (an ordinary whitelist rule).
    pub const ALL: u8 = 1;
    /// Name lookups only: TCP/UDP to port 53 (DNS), 853 (DNS over TLS),
    /// 5353 (mDNS) or 5355 (LLMNR).
    pub const DNS: u8 = 2;
    /// DHCP only: UDP to port 67 (DHCPv4 server) or 547 (DHCPv6 server),
    /// and the servers' replies from those ports.
    pub const DHCP: u8 = 4;
    /// Unsolicited inbound connections too (servers), with `ALL`.
    pub const INBOUND: u8 = 8;
    /// Connectivity checks only: TCP to port 80 or 443. NetworkManager
    /// fetches a known web page to tell whether the network reaches the
    /// Internet; when it cannot, desktops report limited connectivity and
    /// apps that ask it whether they are online act offline.
    pub const CONNCHECK: u8 = 16;
}

/// Slots of the `CONFIG` array map.
pub mod cfg {
    /// One of the `MODE_*` values.
    pub const MODE: u32 = 0;
    /// Byte offsets of kernel struct fields, found by userspace in the
    /// running kernel's BTF so the same object works on any kernel.
    pub const OFF_TASK_MM: u32 = 1;
    pub const OFF_MM_EXE_FILE: u32 = 2;
    pub const OFF_FILE_INODE: u32 = 3;
    pub const OFF_INODE_INO: u32 = 4;
    pub const OFF_INODE_SB: u32 = 5;
    pub const OFF_SB_DEV: u32 = 6;
    pub const OFF_INODE_GENERATION: u32 = 7;
    /// Cookie of the network namespace the service runs in (the host's).
    /// Sockets in other namespaces (containers) are not filtered.
    pub const NETNS_COOKIE: u32 = 8;
    pub const LEN: u32 = 9;
}

/// Unknown programs are blocked and reported.
pub const MODE_ENFORCE: u64 = 0;
/// Unknown programs are allowed and reported, so userspace can whitelist them.
pub const MODE_LEARN: u64 = 1;
/// Everything is allowed and nothing is reported.
pub const MODE_DISABLED: u64 = 2;

/// Which hook saw the connection.
pub mod hook {
    pub const CONNECT: u8 = 0;
    pub const SENDMSG: u8 = 1;
    /// A connection or datagram arriving from another machine.
    pub const INBOUND: u8 = 2;
}

/// What the kernel did with it.
pub mod verdict {
    pub const BLOCKED: u8 = 0;
    /// Allowed only because learning mode is on.
    pub const LEARNED: u8 = 1;
}

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;
pub const IPPROTO_TCP: u8 = 6;
pub const IPPROTO_UDP: u8 = 17;

/// Sent to userspace for every connection by a program that is not on the
/// whitelist.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub pid: u32,
    pub uid: u32,
    /// All zero if the executable could not be identified.
    pub key: ExeKey,
    /// The other machine. IPv4 addresses use the first four bytes. Network
    /// byte order.
    pub addr: [u8; 16],
    /// Empty for inbound events, which do not happen in the receiving
    /// process (`pid` is then the process that opened the socket).
    pub comm: [u8; 16],
    /// The other machine's port. Host byte order.
    pub port: u16,
    pub family: u16,
    pub protocol: u8,
    pub hook: u8,
    pub verdict: u8,
    pub _pad: u8,
    /// This machine's port (inbound events only). Host byte order.
    pub local_port: u16,
    pub _pad2: [u8; 6],
}

/// Who opened a socket: recorded when it is created, since incoming
/// packets are handled outside the receiving process's context.
#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
pub struct SockOwner {
    pub key: ExeKey,
    pub pid: u32,
    pub _pad: u32,
}

/// A destination an unconnected UDP socket sent to, so that the replies
/// it gets from there are not taken for unsolicited traffic. An all-zero
/// `addr` stands for any address (after sending to multicast or broadcast).
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct FlowKey {
    pub cookie: u64,
    pub addr: [u8; 16],
    pub port: u16,
    pub _pad: [u8; 6],
}

#[cfg(feature = "user")]
mod user {
    unsafe impl aya::Pod for super::ExeKey {}
    unsafe impl aya::Pod for super::Event {}
    unsafe impl aya::Pod for super::SockOwner {}
    unsafe impl aya::Pod for super::FlowKey {}
}
