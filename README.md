# Phoswire for Linux — proof of concept

A port of [Phoswire](https://github.com/FlashFennec22/Phoswire), the Windows
application firewall with a learning mode, to Linux. This first step only
shows that the core works. There is no service, tray or CLI yet.

It uses **no nftables, iptables or netfilter**. Instead, eBPF programs are
attached to a cgroup and run on every `connect()` and every `sendmsg()` with
a destination, for IPv4 and IPv6. A program not on the whitelist gets
`EPERM`. Traffic that passes still goes through whatever firewall the system
has, so both must allow it, as with Phoswire and Windows Firewall.

**Status (2026-12-06):** `scripts/demo.sh` passes on kernel 7.3 (Pop!_OS
26.04, ext4). That covers enforcement for TCP and UDP, learning with a saved
rules file, enforcement from learned rules, and fail-open after stopping.

## Layout

| Crate | What it is |
|---|---|
| `phoswire-ebpf` | The kernel side: four `cgroup/sock_addr` programs (`connect4/6`, `sendmsg4/6`). |
| `phoswire-common` | Types shared by both sides (`ExeKey`, `Event`, config slots). |
| `phoswire-poc` | Userspace: loads and attaches the programs, keeps the whitelist map up to date, prints blocks, learns. |

## How a program is identified

Phoswire on Windows trusts a *path*. In these hooks the kernel side can't
cheaply get a path, so it identifies a program by its *file*: it follows
`current->mm->exe_file->f_inode` to the inode number and its file system's
device. Userspace turns each whitelisted path into that pair, using
`statx` with the mount ID and then `/proc/self/mountinfo`, so the device
number matches the kernel's.

Rust eBPF can't yet use CO-RE relocations for kernel structs, so
`phoswire-poc` reads the field offsets from `/sys/kernel/btf/vmlinux` at
start (`src/btf.rs`) and passes them in through the `CONFIG` map. The same
binary works on any kernel with BTF.

## Building

Needs the nightly toolchain with `rust-src`, and `bpf-linker` in `PATH`:

```sh
rustup toolchain install nightly --component rust-src
# bpf-linker: see https://github.com/aya-rs/bpf-linker#installation, e.g.
cargo binstall bpf-linker        # or unpack the release tarball into ~/.local/bin
cargo build --release
```

`AYA_BUILD_SKIP=1 cargo build` skips the eBPF part. That's useful for
working on userspace code, but the resulting binary refuses to `run`.

## Trying it

```sh
./target/release/phoswire-poc offsets            # no root needed
./target/release/phoswire-poc key /usr/bin/curl  # no root needed
./scripts/demo.sh                                # asks for sudo once
```

`demo.sh` attaches only to a throwaway systemd scope, so the rest of the
machine is never filtered. It checks enforcement (TCP and UDP), learning
with a rules file, and that nothing stays blocked after the daemon stops.

To filter the whole machine (careful: in enforce mode with an empty
whitelist, nothing outside loopback can connect until you press Ctrl-C):

```sh
sudo ./target/release/phoswire-poc run --cgroup /sys/fs/cgroup --learn --rules rules.txt
```

## Known gaps (to address when porting the real service)

- **Learning has a race.** If a process exits before the daemon reads
  `/proc/PID/exe`, it is allowed for this run but its path is not saved.
  Fix: record exe paths at `exec` time (a `sched_process_exec` tracepoint)
  or keep a key→path cache.
- **Updates change the inode.** Rules are rechecked every 30 s and the old
  identity is kept while a file is briefly missing. Watching whitelisted
  paths with inotify or fanotify would make this immediate.
- **Interpreters.** Whitelisting `python3` allows every Python script.
  systemd cgroups (`app-….scope`, Flatpak app IDs) could add a finer identity.
- **Inbound** isn't filtered yet. The Windows version blocks inbound by
  default; that would need `cgroup/bind*` or `cgroup_skb/ingress`.
- **Kernel sockets** (kernel WireGuard, NFS) and VM tap traffic don't go
  through these hooks. Neither do raw sockets, or ICMP sockets used by `ping`.
- **btrfs**: subvolumes share one superblock device and can reuse inode
  numbers, so two files could look alike. Not an issue on ext4.
