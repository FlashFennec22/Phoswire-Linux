# Phoswire for Linux

A port of [Phoswire](https://github.com/FlashFennec22/Phoswire), the Windows
application firewall with a learning mode, to Linux. Work in progress: the
service and command line work; there is no tray or window yet.

It uses **no nftables, iptables or netfilter**. Instead, eBPF programs are
attached to a cgroup (the root one, so the whole machine) and run on every
`connect()` and every `sendmsg()` with a destination, for IPv4 and IPv6. A
program not on the whitelist gets `EPERM`. Traffic that passes still goes
through whatever firewall the system has, so both must allow it, as with
Phoswire and Windows Firewall.

## Using it

```sh
sudo phoswire install --learning --hours 8   # learn what is in use, then enforce
phoswire status                              # no root needed to look
phoswire list
phoswire blocked
phoswire connections
sudo phoswire allow /usr/bin/firefox
sudo phoswire remove 3
sudo phoswire mode normal|learning|disabled
sudo phoswire stop | start | uninstall
```

The commands and their output follow the Windows version. Differences:

- **Changing things needs root; looking doesn't.** Read-only commands use
  a socket anyone may open, as the tray will.
- **Name lookups and DHCP are always allowed**, but only for the programs
  that do them for everyone: systemd-resolved (and dnsmasq) for DNS, and
  NetworkManager, systemd-networkd, dhclient or dhcpcd for DHCP. These
  match Windows' DNS Client and DHCP rules, and `list` shows them.
- **Version patterns cover files as well as folders.** As on Windows, a
  rule for a program with a version number in its path follows it across
  updates: `/opt/app/app-1.2.3/bin/app` becomes `/opt/app/app-*/bin/app`.
  On Linux a file whose whole name is a version qualifies too, so Claude
  Code's `~/.local/share/claude/versions/2.1.337` becomes `.../versions/*`.
  Unlike on Windows, patterns are also made where users other than root
  can add versions; `list` marks those "unprotected path". `allow --exact`
  keeps a rule to the one version given.
- **No service-scoped rules.** They exist for svchost.exe, which Linux
  doesn't have.
- **Flatpak apps are whitelisted by their host path.** Inside its sandbox
  an app runs `/app/bin/...`. The service translates that with the
  sandbox's `.flatpak-info` into the app's folder on the host, through the
  `active` link Flatpak keeps pointing at the installed version. The rule
  (`~/.local/share/flatpak/app/<id>/x86_64/stable/active/files/bin/...`)
  therefore follows updates. A translated path is only accepted if the
  file there is the one actually running.
- **The service starts before the network does** (`network-pre.target`),
  so nothing gets out unfiltered while the machine boots.

Files: the whitelist is in `/var/lib/phoswire/config.json` (root only, same
format as on Windows). The sockets are in `/run/phoswire`, and the log is
in the journal (`journalctl -u phoswire`).

## Learning

As on Windows, learning has two sources. Each new connection by a
program not yet on the whitelist is one. The other is a scan, every 5 s,
for processes holding connections to other machines. It catches programs
whose connections were opened before learning started; the kernel hooks
never see those.

## How a program is identified

Phoswire on Windows trusts a *path*. In these hooks the kernel side can't
cheaply get a path, so it identifies a program by its *file*: it follows
`current->mm->exe_file->f_inode` to the inode number, the inode's
generation, and its file system's device. The service turns each
whitelisted path into that triple:

- **Device:** `statx` gives the mount ID, and `/proc/PID/mountinfo` turns
  it into the superblock's device, which is what the kernel sees.
- **Generation:** read with `FS_IOC_GETVERSION`. It keeps a file that
  happens to reuse a deleted program's inode number from inheriting its
  rule.

Because rules name paths, the service keeps the kernel's list in step with
the disk:

- **Updates:** a package update replaces the file. The service checks
  each rule's folder every second, and resolves the whitelist again as
  soon as one changes (and every 60 s regardless). When a whitelisted
  program's new version is blocked, it is allowed at once.
- **Old copies:** the old version of a program that is still running after
  an update stays allowed until it exits.
- **Missing files:** a rule whose file is briefly missing keeps the
  identity it had.

Rust eBPF can't yet use CO-RE relocations for kernel structs, so the
service reads the field offsets from `/sys/kernel/btf/vmlinux` at start
(`src/btf.rs`). The same binary works on any kernel with BTF.

## Layout

| Crate | What it is |
|---|---|
| `phoswire-ebpf` | The kernel side: four `cgroup/sock_addr` programs (`connect4/6`, `sendmsg4/6`). |
| `phoswire-common` | Types shared by both sides (`ExeKey`, `Event`, config slots, rights). |
| `phoswire` | The service and command line. `service.rs`, `config.rs`, `ipc.rs` and `conns.rs` mirror the Windows modules of the same names; `engine.rs` and `procs.rs` take the place of `wfp.rs` and `win.rs`; `systemd.rs` takes the place of the Windows service plumbing. |

## Building

Needs the nightly toolchain with `rust-src`, and `bpf-linker` in `PATH`:

```sh
rustup toolchain install nightly --component rust-src
# bpf-linker: see https://github.com/aya-rs/bpf-linker#installation
cargo build --release
cargo test --release
```

`AYA_BUILD_SKIP=1 cargo build` skips the eBPF part. That's useful for
working on userspace code, but the resulting binary can't filter.

## Testing without risk

`scripts/demo.sh` runs the service in the foreground (`phoswire run
--cgroup DIR`), attached only to a throwaway systemd scope. It keeps its
state and sockets in temporary folders (`PHOSWIRE_STATE_DIR`,
`PHOSWIRE_RUNTIME_DIR`), then drives it through the command line. It
checks blocking, allowing, root-only changes, learning, program updates,
removal, persistence across restarts and fail-open. Run it as your normal
user; it asks for sudo once.

## Known gaps

- **Inbound** isn't filtered yet. The Windows version blocks inbound by
  default; that would need `cgroup/bind*` or `cgroup_skb/ingress`.
- **Hard links share a rule.** Rules end up naming files, so every name of
  a hard-linked file counts as the same program. On Pop!_OS 26.04 the 116
  coreutils commands are all one file, so allowing `env` allows `ls`,
  `cat` and the rest too. `allow` warns when a file has other names.
- **Interpreters.** Whitelisting `python3` allows every Python script.
  systemd cgroups (`app-….scope`, Flatpak app IDs) could add a finer identity.
- **Programs that exit almost at once while learning.** If the process is
  gone before the service can read `/proc/PID/exe`, the program is not
  learned. It's listed in `status` as unresolved, as on Windows.
- **Not covered by these hooks:** kernel sockets (kernel WireGuard, NFS),
  VM tap traffic, raw sockets, and the ICMP sockets `ping` uses.
- **Hardening:** the systemd unit doesn't drop capabilities yet.
