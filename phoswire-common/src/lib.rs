//! Types shared between the eBPF programs and the userspace daemon.
//!
//! Everything here is `#[repr(C)]` with no implicit padding, because the
//! same bytes are read on both sides of the kernel boundary.

#![no_std]

/// Identity of an executable file as the kernel sees it: the device of the
/// file system it lives on (kernel `dev_t` encoding, `MAJOR << 20 | MINOR`)
/// and its inode number.
///
/// Phoswire on Windows trusts a path. Here the kernel side has no cheap way
/// to get a path while a socket is connecting, so it trusts a file instead,
/// and userspace maps whitelisted paths to their current file. Replacing the
/// file (which is how package managers update programs) gives it a new
/// inode, so userspace has to look the paths up again after updates.
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug, Default)]
pub struct ExeKey {
    pub dev: u64,
    pub ino: u64,
}

/// Slots of the `CONFIG` array map.
pub mod cfg {
    /// 0 = enforce (unknown programs are blocked), 1 = learning (unknown
    /// programs are allowed and reported so userspace can whitelist them).
    pub const MODE: u32 = 0;
    /// Byte offsets of kernel struct fields, found by userspace in the
    /// running kernel's BTF so the same object works on any kernel.
    pub const OFF_TASK_MM: u32 = 1;
    pub const OFF_MM_EXE_FILE: u32 = 2;
    pub const OFF_FILE_INODE: u32 = 3;
    pub const OFF_INODE_INO: u32 = 4;
    pub const OFF_INODE_SB: u32 = 5;
    pub const OFF_SB_DEV: u32 = 6;
    pub const LEN: u32 = 7;
}

pub const MODE_ENFORCE: u64 = 0;
pub const MODE_LEARN: u64 = 1;

/// Which hook saw the connection.
pub mod hook {
    pub const CONNECT: u8 = 0;
    pub const SENDMSG: u8 = 1;
}

/// What the kernel did with it.
pub mod verdict {
    pub const BLOCKED: u8 = 0;
    /// Allowed only because learning mode is on.
    pub const LEARNED: u8 = 1;
}

pub const AF_INET: u16 = 2;
pub const AF_INET6: u16 = 10;

/// Sent to userspace for every connection by a program that is not on the
/// whitelist.
#[repr(C)]
#[derive(Clone, Copy, Debug)]
pub struct Event {
    pub pid: u32,
    pub uid: u32,
    /// All zero if the executable could not be identified.
    pub key: ExeKey,
    /// IPv4 addresses use the first four bytes. Network byte order.
    pub addr: [u8; 16],
    pub comm: [u8; 16],
    /// Host byte order.
    pub port: u16,
    pub family: u16,
    pub protocol: u8,
    pub hook: u8,
    pub verdict: u8,
    pub _pad: u8,
}

#[cfg(feature = "user")]
mod user {
    unsafe impl aya::Pod for super::ExeKey {}
    unsafe impl aya::Pod for super::Event {}
}
