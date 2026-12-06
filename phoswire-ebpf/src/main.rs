//! Kernel side of Phoswire for Linux.
//!
//! Four `cgroup/sock_addr` programs run whenever a process in the cgroup
//! they are attached to calls `connect()` (TCP, or UDP choosing a peer) or
//! `sendmsg()` with a destination (unconnected UDP). They play the part of
//! the WFP `ALE_AUTH_CONNECT` filters in the Windows version: returning 0
//! makes the call fail with EPERM, returning 1 lets it go on to whatever
//! firewall (nftables, ufw...) the system has, so traffic must be accepted
//! by both.
//!
//! These hooks are not part of netfilter. Nothing here touches nftables.

#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task,
        bpf_get_current_uid_gid, bpf_probe_read_kernel,
    },
    macros::{cgroup_sock_addr, map},
    maps::{Array, HashMap, RingBuf},
    programs::SockAddrContext,
};
use phoswire_common::{cfg, hook, verdict, Event, ExeKey, AF_INET, AF_INET6, MODE_LEARN};

const ALLOW: i32 = 1;
const DENY: i32 = 0;

/// Whitelisted executables. The value is unused.
#[map]
static ALLOWED: HashMap<ExeKey, u8> = HashMap::with_max_entries(8192, 0);

#[map]
static CONFIG: Array<u64> = Array::with_max_entries(cfg::LEN, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

#[cgroup_sock_addr(connect4)]
pub fn phoswire_connect4(ctx: SockAddrContext) -> i32 {
    decide::<false>(&ctx, hook::CONNECT)
}

#[cgroup_sock_addr(connect6)]
pub fn phoswire_connect6(ctx: SockAddrContext) -> i32 {
    decide::<true>(&ctx, hook::CONNECT)
}

#[cgroup_sock_addr(sendmsg4)]
pub fn phoswire_sendmsg4(ctx: SockAddrContext) -> i32 {
    decide::<false>(&ctx, hook::SENDMSG)
}

#[cgroup_sock_addr(sendmsg6)]
pub fn phoswire_sendmsg6(ctx: SockAddrContext) -> i32 {
    decide::<true>(&ctx, hook::SENDMSG)
}

#[inline(always)]
fn config(slot: u32) -> u64 {
    CONFIG.get(slot).copied().unwrap_or(0)
}

/// `V6` is fixed per program rather than read from the context: the
/// verifier rejects any code path in an IPv4 hook that so much as touches
/// the IPv6 address field, even one that can never run, and vice versa.
#[inline(always)]
fn decide<const V6: bool>(ctx: &SockAddrContext, hook: u8) -> i32 {
    let sa = ctx.sock_addr;
    // Context fields must be read with plain loads of their own width; the
    // verifier rewrites them into reads of the real kernel structure.
    let (port, protocol) = unsafe {
        (core::ptr::read_volatile(&(*sa).user_port), core::ptr::read_volatile(&(*sa).protocol))
    };

    let mut addr = [0u8; 16];
    let family;
    if V6 {
        family = AF_INET6;
        for i in 0..4 {
            let w = unsafe { core::ptr::read_volatile(&(*sa).user_ip6[i]) };
            addr[i * 4..i * 4 + 4].copy_from_slice(&w.to_ne_bytes());
        }
        if is_loopback6(&addr) {
            return ALLOW;
        }
    } else {
        family = AF_INET;
        let b = unsafe { core::ptr::read_volatile(&(*sa).user_ip4) }.to_ne_bytes(); // network order
        // Local connections are always allowed, as on Windows.
        if b[0] == 127 {
            return ALLOW;
        }
        addr[..4].copy_from_slice(&b);
    }

    let key = match current_exe() {
        Ok(Some(key)) => key,
        // No address space: a kernel thread, not a program.
        Ok(None) => return ALLOW,
        // Could not tell which program this is: treat it as unknown.
        Err(()) => ExeKey::default(),
    };

    if key.ino != 0 && unsafe { ALLOWED.get(&key) }.is_some() {
        return ALLOW;
    }

    let learning = config(cfg::MODE) == MODE_LEARN && key.ino != 0;
    report(Event {
        pid: (bpf_get_current_pid_tgid() >> 32) as u32,
        uid: bpf_get_current_uid_gid() as u32,
        key,
        addr,
        comm: bpf_get_current_comm().unwrap_or([0; 16]),
        port: u16::from_be(port as u16),
        family,
        protocol: protocol as u8,
        hook,
        verdict: if learning { verdict::LEARNED } else { verdict::BLOCKED },
        _pad: 0,
    });
    if learning { ALLOW } else { DENY }
}

#[inline(always)]
fn is_loopback6(a: &[u8; 16]) -> bool {
    let zero10 = a[..10].iter().all(|&b| b == 0);
    // ::1
    let lo = zero10 && a[10..15].iter().all(|&b| b == 0) && a[15] == 1;
    // ::ffff:127.x.x.x
    let mapped = zero10 && a[10] == 0xff && a[11] == 0xff && a[12] == 127;
    lo || mapped
}

/// Follows `current->mm->exe_file->f_inode` to the identity of the running
/// executable. The field offsets come from userspace, which reads them from
/// the kernel's own type information (BTF).
#[inline(always)]
fn current_exe() -> Result<Option<ExeKey>, ()> {
    let off_mm = config(cfg::OFF_TASK_MM);
    let off_exe = config(cfg::OFF_MM_EXE_FILE);
    let off_inode = config(cfg::OFF_FILE_INODE);
    let off_ino = config(cfg::OFF_INODE_INO);
    let off_sb = config(cfg::OFF_INODE_SB);
    let off_dev = config(cfg::OFF_SB_DEV);
    if off_mm == 0 || off_exe == 0 || off_inode == 0 || off_ino == 0 || off_sb == 0 {
        return Err(());
    }
    unsafe {
        let task = bpf_get_current_task();
        let mm: u64 = read(task + off_mm)?;
        if mm == 0 {
            return Ok(None);
        }
        let file: u64 = read(mm + off_exe)?;
        if file == 0 {
            return Err(());
        }
        let inode: u64 = read(file + off_inode)?;
        let ino: u64 = read(inode + off_ino)?;
        let sb: u64 = read(inode + off_sb)?;
        let dev: u32 = read(sb + off_dev)?;
        Ok(Some(ExeKey { dev: dev as u64, ino }))
    }
}

#[inline(always)]
unsafe fn read<T>(addr: u64) -> Result<T, ()> {
    unsafe { bpf_probe_read_kernel(addr as *const T) }.map_err(|_| ())
}

#[inline(always)]
fn report(ev: Event) {
    if let Some(mut entry) = EVENTS.reserve::<Event>(0) {
        entry.write(ev);
        entry.submit(0);
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}

#[unsafe(link_section = "license")]
#[unsafe(no_mangle)]
static LICENSE: [u8; 13] = *b"Dual MIT/GPL\0";
