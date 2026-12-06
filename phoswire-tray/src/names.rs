//! Host names for remote addresses, looked up on a thread of their own.
//!
//! The Windows version first searches the Windows DNS client's cache, which
//! holds the name a program actually asked for. Linux has no cache that an
//! unprivileged program can read (systemd-resolved keeps its own to
//! itself), so this uses reverse DNS only. That gives the server's own name
//! (`lhr25s34-in-f14.1e100.net` rather than `www.youtube.com`), which still
//! tells who is at the other end.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};

#[derive(Clone, Debug, PartialEq)]
pub enum Lookup {
    Pending,
    Found(String),
    NoName,
}

/// Most names remembered before the oldest are forgotten.
const MAX_KNOWN: usize = 4096;

pub struct Resolver {
    known: Arc<Mutex<HashMap<IpAddr, Lookup>>>,
    tx: Sender<IpAddr>,
}

impl Resolver {
    pub fn start() -> Resolver {
        let known = Arc::new(Mutex::new(HashMap::new()));
        let (tx, rx) = channel();
        let k = known.clone();
        std::thread::spawn(move || run(rx, k));
        Resolver { known, tx }
    }

    /// The name for `ip` if known; otherwise it is looked up, and a later
    /// call (the next refresh) gets it.
    pub fn get(&self, ip: IpAddr) -> Lookup {
        let mut known = self.known.lock().unwrap();
        if let Some(l) = known.get(&ip) {
            return l.clone();
        }
        if known.len() >= MAX_KNOWN {
            known.clear();
        }
        known.insert(ip, Lookup::Pending);
        let _ = self.tx.send(ip);
        Lookup::Pending
    }
}

fn run(rx: Receiver<IpAddr>, known: Arc<Mutex<HashMap<IpAddr, Lookup>>>) {
    for ip in rx {
        let result = match reverse_lookup(ip) {
            Some(name) => Lookup::Found(name),
            None => Lookup::NoName,
        };
        known.lock().unwrap().insert(ip, result);
    }
}

/// The name reverse DNS gives for `ip`, if any.
fn reverse_lookup(ip: IpAddr) -> Option<String> {
    let mut host = [0 as libc::c_char; 1025]; // NI_MAXHOST
    let rc = unsafe {
        match ip {
            IpAddr::V4(v4) => {
                let mut sa: libc::sockaddr_in = std::mem::zeroed();
                sa.sin_family = libc::AF_INET as libc::sa_family_t;
                sa.sin_addr.s_addr = u32::from_ne_bytes(v4.octets());
                getnameinfo((&sa as *const libc::sockaddr_in).cast(), size_of::<libc::sockaddr_in>(), &mut host)
            }
            IpAddr::V6(v6) => {
                let mut sa: libc::sockaddr_in6 = std::mem::zeroed();
                sa.sin6_family = libc::AF_INET6 as libc::sa_family_t;
                sa.sin6_addr.s6_addr = v6.octets();
                getnameinfo((&sa as *const libc::sockaddr_in6).cast(), size_of::<libc::sockaddr_in6>(), &mut host)
            }
        }
    };
    if rc != 0 {
        return None;
    }
    let name = unsafe { std::ffi::CStr::from_ptr(host.as_ptr()) }.to_string_lossy().into_owned();
    (!name.is_empty()).then_some(name)
}

unsafe fn getnameinfo(sa: *const libc::sockaddr, len: usize, host: &mut [libc::c_char]) -> libc::c_int {
    unsafe {
        libc::getnameinfo(
            sa,
            len as libc::socklen_t,
            host.as_mut_ptr(),
            host.len() as libc::socklen_t,
            std::ptr::null_mut(),
            0,
            libc::NI_NAMEREQD,
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn loopback_has_a_name() {
        // /etc/hosts names 127.0.0.1 on every system, without any network.
        assert!(reverse_lookup("127.0.0.1".parse().unwrap()).is_some());
    }
}
