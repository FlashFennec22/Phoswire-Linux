# Phoswire for Linux

A port of [Phoswire](https://github.com/FlashFennec22/Phoswire), the Windows
application firewall with a learning mode, to Linux: a service, a command
line, and a tray icon with windows (GTK 4).

It uses **no nftables, iptables or netfilter**. Instead, eBPF programs are
attached to the root cgroup, so they apply to every process on the machine:

- **Outbound:** they run on every `connect()` and every `sendmsg()` with a
  destination, for IPv4 and IPv6. A program not on the whitelist gets
  `EPERM`.
- **Inbound:** they drop new connections to listening sockets, and
  datagrams nobody asked for, unless the receiving program's rule allows
  inbound connections.

Traffic that passes still goes through whatever firewall the system has,
so both must allow it, as with Phoswire and Windows Firewall.

## Installing

```sh
curl -fsSL https://raw.githubusercontent.com/FlashFennec22/Phoswire-Linux/main/install.sh | sh
```

Run it as your normal user; it asks for your password through sudo. It
downloads the latest release, checks its SHA-256, installs the service, the
command line and the tray icon, and starts the tray in your session.

**A new install starts in learning mode for 24 hours.** Every program that
connects in that time is added to the whitelist, so use the programs you
normally use. Then Phoswire switches to normal mode by itself and blocks
everything it didn't see. Running the script again upgrades Phoswire and
keeps the whitelist and mode as they are.

Options go after `sh -s --`, for example
`curl -fsSL .../install.sh | sh -s -- --hours 48`:

| Option | |
|---|---|
| `--hours N` | learn for N hours instead of 24 |
| `--version TAG` | install that release (`v0.1.0`) instead of the latest |
| `--no-tray` | only the service and the command line |
| `--dry-run` | check the machine and download, but change nothing |

Needs: Linux 5.10 or newer with BTF (`/sys/kernel/btf/vmlinux`), cgroup v2,
systemd, glibc 2.39 or newer (Ubuntu 24.04, Debian 13, Fedora 40 or later),
on x86-64 or ARM64. The tray needs GTK 4.12 and libadwaita 1.5; the script
installs them with apt, dnf, zypper or pacman if they are missing, and
installs without the tray if it can't. On anything else, build from source
(below).

## Using it

```sh
sudo phoswire install --learning --hours 8   # learn what is in use, then enforce
phoswire status                              # no root needed to look
phoswire list
phoswire blocked
phoswire connections
sudo phoswire allow /usr/bin/firefox
sudo phoswire allow --inbound /usr/sbin/sshd  # a server: accept connections too
sudo phoswire remove 3
sudo phoswire mode normal|learning|disabled
sudo phoswire stop | start | uninstall
```

The commands and their output follow the Windows version. Differences:

- **Changing things needs root; looking doesn't.** Read-only commands use
  a socket anyone may open, as the tray will.
- **Name lookups and DHCP are always allowed**, but only for the programs
  that do them for everyone: systemd-resolved, dnsmasq and avahi-daemon
  for DNS and mDNS (`.local` names, printers and other devices on the
  network), and NetworkManager, systemd-networkd, dhclient or dhcpcd for DHCP. These
  match Windows' DNS Client and DHCP rules, and `list` shows them.
  NetworkManager may also make its connectivity check (TCP to port 80 or
  443) and its own name lookups. Without that check the desktop reports
  limited connectivity, and apps that ask NetworkManager whether they are
  online act offline even when they are whitelisted.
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
- **Snaps are whitelisted through their `current` link.** snapd mounts
  each revision of a snap under a number of its own
  (`/snap/firefox/5432/...`) and refreshes them several times a day, so a
  rule names `/snap/firefox/current/...` instead and follows refreshes.
  Rules saved for one revision are moved to the `current` form when the
  service starts; `allow --exact` keeps one revision.
- **The service starts before the network does** (`network-pre.target`),
  so nothing gets out unfiltered while the machine boots.

Files: the whitelist is in `/var/lib/phoswire/config.json` (root only, same
format as on Windows). Next to it, `history.json` remembers which files
the rules have stood for, so that the old copy of an updated program is
still recognised after the service restarts. The sockets are in `/run/phoswire`, and the log is
in the journal (`journalctl -u phoswire`).

## The tray icon

`phoswire-tray` puts the Windows version's pink neon ring in the system
tray (StatusNotifierItem, which COSMIC and KDE support; GNOME needs the
AppIndicator extension). `install` starts it at every sign-in.

- **Left click:** the connections window. Every whitelisted program is a row
  that folds open to show its connections: host name (reverse DNS),
  address, state, direction and PID. It refreshes every 2 s, keeping open
  rows open.
- **Menu:** Show connections, Manage whitelist…, Start/Stop Phoswire,
  Learning mode, and Exit tray icon.
- **Whitelist window:** lists every rule with its tags, an Inbound switch
  and a remove button, plus the built-in rules. "Add program…" opens the
  file dialog and warns before trusting a path users other than root can
  change.

Nothing graphical runs as root. The tray reads over the viewer socket, and
each change runs `phoswire` through `pkexec`. The polkit policy `install`
puts in place asks for an administrator's password, once for a few
minutes of changes, so the tray can do no more than the command line.

## Inbound

As on Windows, inbound is blocked unless a rule has `--inbound`
(`allow --outbound-only` takes it away again). Learning never adds it;
blocked attempts show in `phoswire blocked` marked `<-`. What counts as
inbound:

- **TCP:** a new connection to a listening socket. Packets on connections
  already made, in either direction, pass.
- **UDP:** a datagram to a socket that is not connected to one peer, unless
  the socket sent to that address and port in the last 5 minutes (so
  replies to games, QUIC and WebRTC get in). After sending to a multicast
  or broadcast address, replies from anyone on that port get in (LAN and
  mDNS discovery).
- **Never filtered:** traffic from this machine to itself, whatever the
  address. Also DHCP replies to the DHCP clients, and mDNS and LLMNR to
  systemd-resolved and avahi-daemon.

How it works: incoming packets are handled outside the receiving process,
so a hook on socket creation records which program opened each socket. A
`cgroup_skb/ingress` program then judges packets by that program's rule.
The owner is kept in storage that belongs to the socket
(`BPF_MAP_TYPE_SK_STORAGE`), so it goes when the socket does and no
number of other sockets can push it out. At start the service records
the owners of sockets that were already open, using `pidfd_getfd` to
borrow them.

**Containers:** sockets in another network namespace (Docker, Podman) are
not filtered in either direction. Their programs can't be identified from
the host, and they have networking of their own, like the VMs the Windows
version doesn't cover. Flatpak apps share the host's network and are
filtered.

**Socket-activated services:** systemd opens their listening sockets, so
inbound for them is judged by systemd's own rule. Allowing it inbound
allows every socket-activated service.

## Hardening

The service runs as root, but systemd takes away everything it doesn't
need (`phoswire unit` shows the unit as installed). systemd rates the
unit 2.5 ("OK") on its exposure scale, where a plain root service is 9.1
("UNSAFE"); check with `systemd-analyze security phoswire`.

- **Capabilities:** only five.
  - `CAP_BPF`: loading the programs.
  - `CAP_PERFMON`: reading kernel memory to identify programs.
  - `CAP_NET_ADMIN`: attaching networking hooks to cgroups.
  - `CAP_SYS_PTRACE`: reading other users' `/proc` entries, and borrowing
    their sockets with `pidfd_getfd` at start.
  - `CAP_DAC_READ_SEARCH`: finding whitelisted programs in private folders.
- **Filesystem:** everything is read-only except `/var/lib/phoswire` and
  `/run/phoswire`, and kernel tunables, modules, logs and cgroups are
  protected.
- **System calls** are limited to `@system-service` plus `bpf` and
  `pidfd_getfd`.
- **Sockets:** the service may only create Unix sockets, and systemd
  denies it all IP traffic of its own. Sockets it borrows from other
  programs to look at don't count, since the restriction is on creating
  sockets.
- **Watchdog:** the service tells systemd it is alive only while it gets
  work done (`WatchdogSec=30`), so one that gets stuck is restarted
  instead of leaving learning mode on for good. Files that other
  programs control (a sandbox's `.flatpak-info`, a rule's path) are only
  opened once they are known to be regular files, and only small ones are
  read, so a FIFO or a device can't make it hang.
- **Deliberately not set:** `PrivateTmp`, `ProtectHome=yes`,
  `ProtectProc`, `ProcSubset` and `PrivateNetwork`. The service must see
  every program where it really is, every process, `/proc/net`, and the
  host's network.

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
  an update stays allowed, with the same rights (inbound included), until
  it exits, even across restarts of the service. A deleted program's old path
  is not taken on trust, since anyone can run a file from `/usr/bin/curl`
  in a mount namespace of their own and delete it. It counts as the
  rule's only if the service saw that very file at the rule's path, or if
  it runs in the machine's own mount table (where nobody unprivileged
  can put a file at a path they couldn't write anyway). A program updated
  before the service ever saw its file, that runs in a sandbox, is
  blocked until it is restarted.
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
| `phoswire-tray` | The tray icon and its windows (GTK 4, libadwaita, ksni). `window.rs`, `manage.rs`, `names.rs`, `icon.rs` and `control.rs` mirror the Windows tray's `view.rs`, `manage.rs`, `names.rs`, `icon.rs` and `control.rs`. |
| `phoswire` | The service and command line. `service.rs`, `config.rs`, `ipc.rs` and `conns.rs` mirror the Windows modules of the same names; `engine.rs` and `procs.rs` take the place of `wfp.rs` and `win.rs`; `systemd.rs` takes the place of the Windows service plumbing. |

## Building

Needs the nightly toolchain with `rust-src`, and `bpf-linker` in `PATH`.
The tray also needs the GTK 4 and libadwaita development files:

```sh
rustup toolchain install nightly --component rust-src
# bpf-linker: see https://github.com/aya-rs/bpf-linker#installation
sudo apt install libgtk-4-dev libadwaita-1-dev     # for the tray
cargo build --release        # without GTK: cargo build --release -p phoswire
cargo test --release
sudo ./target/release/phoswire install --learning --hours 8   # installs the tray too
```

Releases are built by `.github/workflows/release.yml`: pushing a tag such
as `v0.1.0` (matching the version in `phoswire/Cargo.toml`) builds both
architectures on Ubuntu 24.04 and publishes the archives `install.sh`
downloads.

`AYA_BUILD_SKIP=1 cargo build` skips the eBPF part. That's useful for
working on userspace code, but the resulting binary can't filter.

## Testing without risk

`scripts/demo.sh` runs the service (`phoswire run --cgroup DIR`) as a
transient systemd service with the installed unit's hardening, attached
only to a throwaway systemd scope. It keeps its
state and sockets in temporary folders (`PHOSWIRE_STATE_DIR`,
`PHOSWIRE_RUNTIME_DIR`), then drives it through the command line. It
checks blocking, allowing, root-only changes, learning, program updates,
inbound connections (from a throwaway network namespace standing in for
another machine), removal, persistence across restarts and fail-open. It
also tries to get around the whitelist: a deleted program posing as a
whitelisted one, a socket flood against inbound filtering, and a sandbox
whose `.flatpak-info` is a FIFO, and it reports how ICMP ping sockets fare
on this kernel. Run it as your normal user; it asks for sudo once. It
refuses to run while an installed Phoswire is learning, which would add
the demo's test programs to the real whitelist.

`scripts/nm-test.sh` checks, on the machine's real network, that
NetworkManager works with only the rights Phoswire always gives it, and
with no more: a forced connectivity check, a fresh DHCP lease (the
connection is brought down and up, so the network drops for a few
seconds), and a connectivity check moved to port 8080, which must be
blocked. It removes NetworkManager's own whitelist rule if learning added
one, and puts it back if anything fails.

## Known gaps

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
  VM tap traffic, raw sockets, and the ICMP sockets `ping` uses. Where
  `net.ipv4.ping_group_range` lets every user open those (as many
  distributions do), any program can send and receive ICMP echo, which can
  carry data. Recent kernels run the connect hook for them (so `connect()`
  then `send()` is filtered) but not the sendmsg one (so `sendto()` is
  not); the demo shows which applies here.
