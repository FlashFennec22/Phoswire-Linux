//! Kernel side of Phoswire for Linux.
//!
//! Outbound: four `cgroup/sock_addr` programs run whenever a process in the
//! cgroup they are attached to calls `connect()` (TCP, or UDP choosing a
//! peer) or `sendmsg()` with a destination (unconnected UDP). They play the
//! part of the WFP `ALE_AUTH_CONNECT` filters in the Windows version:
//! returning 0 makes the call fail with EPERM.
//!
//! Inbound: a `cgroup_skb/ingress` program sees every packet arriving at a
//! socket, and drops new connections to listening TCP sockets and
//! unsolicited datagrams to unconnected UDP sockets unless the socket's
//! program may accept them: the WFP `ALE_AUTH_RECV_ACCEPT` filters. Since
//! packets arrive outside the receiving process, two `cgroup/sock_*`
//! programs record which program opened each socket, in storage that
//! belongs to the socket itself.
//!
//! Whatever passes still goes to whatever firewall (nftables, ufw...) the
//! system has, so traffic must be accepted by both. These hooks are not part
//! of netfilter; nothing here touches nftables.

#![no_std]
#![no_main]

use aya_ebpf::{
    EbpfContext,
    bindings::{BPF_SK_STORAGE_GET_F_CREATE, __sk_buff, bpf_sock},
    btf_maps::SkStorage,
    helpers::{
        bpf_get_current_comm, bpf_get_current_pid_tgid, bpf_get_current_task, bpf_get_current_uid_gid,
        bpf_get_netns_cookie, bpf_get_socket_cookie, bpf_ktime_get_ns, bpf_probe_read_kernel, bpf_sk_fullsock,
        generated::bpf_sk_storage_get,
    },
    macros::{btf_map, cgroup_skb, cgroup_sock, cgroup_sock_addr, map},
    maps::{Array, HashMap, LruHashMap, RingBuf},
    programs::{SkBuffContext, SockAddrContext, SockContext},
};
use phoswire_common::{
    AF_INET, AF_INET6, Event, ExeKey, FlowKey, GEN_ANY, IPPROTO_TCP, IPPROTO_UDP, MODE_DISABLED, MODE_LEARN,
    SockOwner, allow, cfg, hook, verdict,
};

const ALLOW: i32 = 1;
const DENY: i32 = 0;

/// `struct bpf_sock` states (the kernel's TCP states, shared by UDP).
const STATE_ESTABLISHED: u32 = 1;
const STATE_LISTEN: u32 = 10;
const LOOPBACK_IFINDEX: u32 = 1;
const ETH_P_IP: u16 = 0x0800;
const ETH_P_IPV6: u16 = 0x86dd;
/// How long replies to a datagram an unconnected socket sent are expected.
const REPLY_WINDOW_NS: u64 = 300 * 1_000_000_000;
/// At most one inbound report per socket this often.
const REPORT_INTERVAL_NS: u64 = 1_000_000_000;

/// Whitelisted executables, and what each may do (`allow::*` bits).
#[map]
static ALLOWED: HashMap<ExeKey, u8> = HashMap::with_max_entries(16384, 0);

#[map]
static CONFIG: Array<u64> = Array::with_max_entries(cfg::LEN, 0);

#[map]
static EVENTS: RingBuf = RingBuf::with_byte_size(256 * 1024, 0);

/// The program that opened each socket, kept with the socket itself: it
/// goes when the socket does, and no number of other sockets can push it
/// out. (An LRU map keyed by cookie could be flooded until the owner of a
/// listening socket was evicted, and an unknown owner is let in.)
#[btf_map]
static SOCK_OWNER: SkStorage<SockOwner> = SkStorage::new();

#[inline(always)]
fn sock_owner_map() -> *mut core::ffi::c_void {
    core::ptr::from_ref(&SOCK_OWNER).cast_mut().cast()
}

/// Where unconnected UDP sockets sent datagrams, and when.
#[map]
static SENT: LruHashMap<FlowKey, u64> = LruHashMap::with_max_entries(65536, 0);

/// Socket cookie -> when an inbound block on it was last reported.
#[map]
static REPORTED: LruHashMap<u64, u64> = LruHashMap::with_max_entries(4096, 0);

// ---------------------------------------------------------------------------
// Outbound
// ---------------------------------------------------------------------------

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

/// True for sockets in a network namespace other than the host's
/// (containers), which Phoswire leaves alone.
#[inline(always)]
fn foreign_netns(ctx: *mut core::ffi::c_void) -> bool {
    let host = config(cfg::NETNS_COOKIE);
    host != 0 && unsafe { bpf_get_netns_cookie(ctx) } != host
}

#[inline(always)]
fn rights_of(key: &ExeKey) -> u8 {
    if key.ino == 0 {
        return 0;
    }
    match unsafe { ALLOWED.get(key) } {
        Some(r) => *r,
        None => {
            let any = ExeKey { generation: GEN_ANY, ..*key };
            unsafe { ALLOWED.get(&any) }.copied().unwrap_or(0)
        }
    }
}

/// `V6` is fixed per program rather than read from the context: the
/// verifier rejects any code path in an IPv4 hook that so much as touches
/// the IPv6 address field, even one that can never run, and vice versa.
#[inline(always)]
fn decide<const V6: bool>(ctx: &SockAddrContext, hook: u8) -> i32 {
    let mode = config(cfg::MODE);
    if mode == MODE_DISABLED || foreign_netns(ctx.as_ptr()) {
        return ALLOW;
    }

    let sa = ctx.sock_addr;
    // Context fields must be read with plain loads of their own width; the
    // verifier rewrites them into reads of the real kernel structure.
    let (port, protocol) = unsafe {
        (core::ptr::read_volatile(&(*sa).user_port), core::ptr::read_volatile(&(*sa).protocol))
    };
    let port = u16::from_be(port as u16);
    let protocol = protocol as u8;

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

    let rights = rights_of(&key);
    let allowed = rights & allow::ALL != 0
        || (rights & allow::DNS != 0 && matches!(port, 53 | 853 | 5353 | 5355))
        || (rights & allow::DHCP != 0 && protocol == IPPROTO_UDP && (port == 67 || port == 547))
        || (rights & allow::CONNCHECK != 0 && protocol == IPPROTO_TCP && (port == 80 || port == 443));

    let learning = mode == MODE_LEARN;
    if !allowed {
        report(Event {
            pid: (bpf_get_current_pid_tgid() >> 32) as u32,
            uid: bpf_get_current_uid_gid() as u32,
            key,
            addr,
            comm: bpf_get_current_comm().unwrap_or([0; 16]),
            port,
            family,
            protocol,
            hook,
            verdict: if learning { verdict::LEARNED } else { verdict::BLOCKED },
            _pad: 0,
            local_port: 0,
            _pad2: [0; 6],
        });
        if !learning {
            return DENY;
        }
    }
    if hook == hook::SENDMSG && protocol == IPPROTO_UDP {
        note_sent(ctx, addr, port);
    }
    ALLOW
}

/// Remembers that an unconnected UDP socket sent to `addr`:`port`, so that
/// replies from there are let in.
#[inline(always)]
fn note_sent(ctx: &SockAddrContext, mut addr: [u8; 16], port: u16) {
    // A dual-stack socket sending to ::ffff:a.b.c.d gets its replies as
    // IPv4 packets: store the address the way those are read.
    if is_v4_mapped(&addr) {
        let v4 = [addr[12], addr[13], addr[14], addr[15]];
        addr = [0; 16];
        addr[..4].copy_from_slice(&v4);
    }
    // Replies to multicast or broadcast come from whoever answers.
    let group = addr[0] == 0xff
        || (addr[4..].iter().all(|&b| b == 0) && ((224..=239).contains(&addr[0]) || addr[..4] == [255; 4]));
    if group {
        addr = [0; 16];
    }
    let flow = FlowKey { cookie: unsafe { bpf_get_socket_cookie(ctx.as_ptr()) }, addr, port, _pad: [0; 6] };
    let now = unsafe { bpf_ktime_get_ns() };
    let _ = SENT.insert(&flow, &now, 0);
}

#[inline(always)]
fn is_v4_mapped(a: &[u8; 16]) -> bool {
    a[..10].iter().all(|&b| b == 0) && a[10] == 0xff && a[11] == 0xff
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

// ---------------------------------------------------------------------------
// Socket owners
// ---------------------------------------------------------------------------

#[cgroup_sock(sock_create)]
pub fn phoswire_sock_create(ctx: SockContext) -> i32 {
    let sk = ctx.sock;
    let (family, protocol) =
        unsafe { (core::ptr::read_volatile(&(*sk).family), core::ptr::read_volatile(&(*sk).protocol)) };
    let inet = family == AF_INET as u32 || family == AF_INET6 as u32;
    let filtered = protocol == IPPROTO_TCP as u32 || protocol == IPPROTO_UDP as u32;
    if !inet || !filtered || foreign_netns(ctx.as_ptr()) {
        return ALLOW;
    }
    if let Ok(Some(key)) = current_exe() {
        let mut owner = SockOwner { key, pid: (bpf_get_current_pid_tgid() >> 32) as u32, _pad: 0 };
        // In these hooks the context is the socket.
        unsafe {
            bpf_sk_storage_get(
                sock_owner_map(),
                ctx.as_ptr(),
                (&mut owner as *mut SockOwner).cast(),
                BPF_SK_STORAGE_GET_F_CREATE.into(),
            )
        };
    }
    ALLOW
}

#[cgroup_sock(sock_release)]
pub fn phoswire_sock_release(ctx: SockContext) -> i32 {
    // The owner goes with the socket by itself.
    let cookie = unsafe { bpf_get_socket_cookie(ctx.as_ptr()) };
    let _ = REPORTED.remove(&cookie);
    ALLOW
}

// ---------------------------------------------------------------------------
// Inbound
// ---------------------------------------------------------------------------

#[cgroup_skb(ingress)]
pub fn phoswire_ingress(ctx: SkBuffContext) -> i32 {
    inbound(&ctx)
}

#[inline(always)]
fn inbound(ctx: &SkBuffContext) -> i32 {
    let mode = config(cfg::MODE);
    if mode == MODE_DISABLED {
        return ALLOW;
    }
    let skb = ctx.as_ptr() as *mut __sk_buff;
    // From this machine to itself, whatever the address: always allowed.
    if unsafe { core::ptr::read_volatile(&(*skb).ingress_ifindex) } == LOOPBACK_IFINDEX {
        return ALLOW;
    }
    let sk: *mut bpf_sock = unsafe { core::ptr::read_volatile(&(*skb).__bindgen_anon_2.sk) };
    if sk.is_null() {
        return ALLOW;
    }
    let sk = unsafe { bpf_sk_fullsock(sk) };
    if sk.is_null() {
        return ALLOW;
    }
    let (protocol, state) =
        unsafe { (core::ptr::read_volatile(&(*sk).protocol), core::ptr::read_volatile(&(*sk).state)) };
    // Only something new is judged: a connection to a listening socket, or
    // a datagram to a socket not connected to one peer. Everything else
    // belongs to a connection already allowed.
    let udp = protocol == IPPROTO_UDP as u32;
    if protocol == IPPROTO_TCP as u32 {
        if state != STATE_LISTEN {
            return ALLOW;
        }
    } else if !udp || state == STATE_ESTABLISHED {
        return ALLOW;
    }

    let cookie = unsafe { bpf_get_socket_cookie(skb as *mut core::ffi::c_void) };
    // Sockets of unknown origin (from a container, or older than the
    // service where it could not look them up) are left alone.
    let owner = unsafe { bpf_sk_storage_get(sock_owner_map(), sk.cast(), core::ptr::null_mut(), 0) };
    if owner.is_null() {
        return ALLOW;
    }
    let owner = unsafe { *(owner as *const SockOwner) };

    let Some((family, addr, sport, dport)) = parse(ctx) else { return ALLOW };
    if (family == AF_INET && addr[0] == 127) || (family == AF_INET6 && is_loopback6(&addr)) {
        return ALLOW;
    }

    let rights = rights_of(&owner.key);
    if rights & allow::INBOUND != 0 {
        return ALLOW;
    }
    let now = unsafe { bpf_ktime_get_ns() };
    if udp {
        if replied(cookie, addr, sport, now) || replied(cookie, [0; 16], sport, now) {
            return ALLOW;
        }
        if (rights & allow::DHCP != 0 && (sport == 67 || sport == 547))
            || (rights & allow::DNS != 0 && (dport == 5353 || dport == 5355))
        {
            return ALLOW;
        }
    }

    let due = match unsafe { REPORTED.get(&cookie) } {
        Some(&last) => now.wrapping_sub(last) >= REPORT_INTERVAL_NS,
        None => true,
    };
    if due {
        let _ = REPORTED.insert(&cookie, &now, 0);
        report(Event {
            pid: owner.pid,
            uid: 0,
            key: owner.key,
            addr,
            comm: [0; 16],
            port: sport,
            family,
            protocol: protocol as u8,
            hook: hook::INBOUND,
            verdict: verdict::BLOCKED,
            _pad: 0,
            local_port: dport,
            _pad2: [0; 6],
        });
    }
    DENY
}

#[inline(always)]
fn replied(cookie: u64, addr: [u8; 16], port: u16, now: u64) -> bool {
    let flow = FlowKey { cookie, addr, port, _pad: [0; 6] };
    unsafe { SENT.get(&flow) }.is_some_and(|&at| now.wrapping_sub(at) < REPLY_WINDOW_NS)
}

/// The sender and the ports of an incoming packet, whose data starts at the
/// IP header in this hook. IPv4 addresses use the first four bytes.
#[inline(always)]
fn parse(ctx: &SkBuffContext) -> Option<(u16, [u8; 16], u16, u16)> {
    let ethertype = u16::from_be(unsafe { core::ptr::read_volatile(&(*(ctx.as_ptr() as *mut __sk_buff)).protocol) } as u16);
    let mut addr = [0u8; 16];
    let (family, l4) = if ethertype == ETH_P_IP {
        let vihl: u8 = ctx.load(0).ok()?;
        let src: [u8; 4] = ctx.load(12).ok()?;
        addr[..4].copy_from_slice(&src);
        (AF_INET, ((vihl & 0x0f) as usize) * 4)
    } else if ethertype == ETH_P_IPV6 {
        let next: u8 = ctx.load(6).ok()?;
        addr = ctx.load(8).ok()?;
        // With extension headers the ports are further on; judge without them.
        if next != IPPROTO_TCP && next != IPPROTO_UDP {
            return Some((AF_INET6, addr, 0, 0));
        }
        (AF_INET6, 40)
    } else {
        return None;
    };
    let ports: [u8; 4] = ctx.load(l4).ok()?;
    Some((family, addr, u16::from_be_bytes([ports[0], ports[1]]), u16::from_be_bytes([ports[2], ports[3]])))
}

// ---------------------------------------------------------------------------
// Shared
// ---------------------------------------------------------------------------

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
    let off_gen = config(cfg::OFF_INODE_GENERATION);
    if off_mm == 0 || off_exe == 0 || off_inode == 0 || off_ino == 0 || off_sb == 0 || off_gen == 0 {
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
        let generation: u32 = read(inode + off_gen)?;
        let sb: u64 = read(inode + off_sb)?;
        let dev: u32 = read(sb + off_dev)?;
        Ok(Some(ExeKey { dev: dev as u64, ino, generation, _pad: 0 }))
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
