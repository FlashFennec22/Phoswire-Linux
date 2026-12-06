#!/bin/sh
# Installs Phoswire for Linux from the latest GitHub release:
#
#   curl -fsSL https://raw.githubusercontent.com/FlashFennec22/Phoswire-Linux/main/install.sh | sh
#
# A machine that has never had Phoswire starts in learning mode for 24 hours:
# every program that connects in that time is whitelisted, then Phoswire
# switches to normal mode and blocks the rest. An existing whitelist and mode
# are kept, so running this again upgrades without reopening the firewall.
#
# Run it as your normal user; it uses sudo for the steps that need root, and
# starts the tray icon in your session at the end. Options, after `sh -s --`
# when piped:
#
#   --hours N        learn for N hours instead of 24
#   --version TAG    install that release (e.g. v0.1.0) instead of the latest
#   --no-tray        install only the service and the command line
#   --dry-run        check this machine and download, but change nothing
#
# Everything is inside main(), so a download cut off halfway runs nothing.

set -eu

REPO="FlashFennec22/Phoswire-Linux"
# For mirrors and testing: where the release files are, instead of GitHub.
BASE_URL="${PHOSWIRE_BASE_URL:-}"

HOURS=24
VERSION=latest
TRAY=1
DRY_RUN=0

if [ -t 1 ]; then
    BOLD=$(printf '\033[1m'); RED=$(printf '\033[31m'); YELLOW=$(printf '\033[33m'); RESET=$(printf '\033[0m')
else
    BOLD=""; RED=""; YELLOW=""; RESET=""
fi

say() { printf '%s==>%s %s\n' "$BOLD" "$RESET" "$*"; }
warn() { printf '%swarning:%s %s\n' "$YELLOW" "$RESET" "$*" >&2; }
die() { printf '%serror:%s %s\n' "$RED" "$RESET" "$*" >&2; exit 1; }

usage() {
    cat <<EOF
Installs Phoswire for Linux. A new install learns for 24 hours, then blocks
every program it didn't see. Run it as your normal user; it uses sudo.

  --hours N        learn for N hours instead of 24
  --version TAG    install that release (e.g. v0.1.0) instead of the latest
  --no-tray        install only the service and the command line
  --dry-run        check this machine and download, but change nothing
EOF
}

parse_args() {
    while [ $# -gt 0 ]; do
        case "$1" in
            --hours)
                [ $# -ge 2 ] || die "--hours needs a number"
                HOURS=$2; shift ;;
            --hours=*) HOURS=${1#*=} ;;
            --version)
                [ $# -ge 2 ] || die "--version needs a release tag, such as v0.1.0"
                VERSION=$2; shift ;;
            --version=*) VERSION=${1#*=} ;;
            --no-tray) TRAY=0 ;;
            --dry-run) DRY_RUN=1 ;;
            -h|--help) usage; exit 0 ;;
            *) die "unknown option: $1 (see --help)" ;;
        esac
        shift
    done
    case "$HOURS" in
        ''|*[!0-9]*|0) die "--hours must be a whole number of hours, at least 1" ;;
    esac
}

# "5.15.0-91-generic" -> 5 and 15; true if at least $2.$3.
version_at_least() {
    have_major=${1%%.*}
    rest=${1#*.}
    have_minor=${rest%%[!0-9]*}
    [ "$have_major" -gt "$2" ] || { [ "$have_major" -eq "$2" ] && [ "${have_minor:-0}" -ge "$3" ]; }
}

check_machine() {
    [ "$(uname -s)" = Linux ] || die "Phoswire for Linux runs on Linux only"

    case "$(uname -m)" in
        x86_64|amd64) ARCH=x86_64 ;;
        aarch64|arm64) ARCH=aarch64 ;;
        *) die "no Phoswire release for $(uname -m); build it from source (see the README)" ;;
    esac

    # Socket release hooks (5.9) and network namespace cookies for socket
    # hooks (5.8) are the newest kernel features used; 5.10 is the LTS after.
    kernel=$(uname -r)
    version_at_least "$kernel" 5 10 || die "Phoswire needs Linux 5.10 or newer; this is $kernel"

    [ -r /sys/kernel/btf/vmlinux ] ||
        die "this kernel has no BTF (/sys/kernel/btf/vmlinux), which Phoswire reads to find kernel structures; it needs a kernel built with CONFIG_DEBUG_INFO_BTF=y"

    [ "$(stat -fc %T /sys/fs/cgroup 2>/dev/null)" = cgroup2fs ] ||
        die "Phoswire needs the unified cgroup hierarchy (cgroup v2) at /sys/fs/cgroup"

    [ -d /run/systemd/system ] || die "Phoswire runs as a systemd service, and this system was not started by systemd"

    # The release is built on Ubuntu 24.04.
    glibc=$(getconf GNU_LIBC_VERSION 2>/dev/null | awk '{print $2}') || glibc=""
    [ -n "$glibc" ] || die "the Phoswire release needs glibc, which this system doesn't seem to have; build it from source (see the README)"
    version_at_least "$glibc" 2 39 || die "the Phoswire release needs glibc 2.39 or newer (Ubuntu 24.04, Debian 13, Fedora 40 or later); this system has $glibc"

    if [ "$(id -u)" -eq 0 ]; then
        SUDO=""
    elif command -v sudo >/dev/null 2>&1; then
        SUDO=sudo
    else
        die "run this as root, or install sudo"
    fi
}

# download URL FILE. Only over HTTPS, unless PHOSWIRE_BASE_URL says otherwise.
download() {
    if command -v curl >/dev/null 2>&1; then
        case "$1" in
            https://*) curl --proto '=https' --tlsv1.2 -fsSL --retry 3 -o "$2" "$1" ;;
            *) curl -fsSL -o "$2" "$1" ;;
        esac
    elif command -v wget >/dev/null 2>&1; then
        case "$1" in
            https://*) wget -q --https-only -O "$2" "$1" ;;
            *) wget -q -O "$2" "$1" ;;
        esac
    else
        die "neither curl nor wget is installed"
    fi
}

fetch_release() {
    asset="phoswire-$ARCH-linux.tar.gz"
    if [ -n "$BASE_URL" ]; then
        url="$BASE_URL"
    elif [ "$VERSION" = latest ]; then
        url="https://github.com/$REPO/releases/latest/download"
    else
        url="https://github.com/$REPO/releases/download/$VERSION"
    fi

    say "Downloading $asset ($VERSION)"
    download "$url/$asset" "$TMP/$asset" || die "could not download $url/$asset"
    download "$url/$asset.sha256" "$TMP/$asset.sha256" || die "could not download $url/$asset.sha256"

    (cd "$TMP" && sha256sum -c --quiet "$asset.sha256") >/dev/null 2>&1 ||
        die "the download is damaged: its SHA-256 doesn't match $asset.sha256"

    tar -xzf "$TMP/$asset" -C "$TMP"
    PKG="$TMP/phoswire-$ARCH"
    [ -x "$PKG/phoswire" ] || die "the release archive has no phoswire binary"
    say "Downloaded $("$PKG/phoswire" --version)"
}

# The tray links GTK 4 (4.12 or newer) and libadwaita (1.5 or newer).
# `ldd -r` reports missing libraries and, for ones too old, missing symbols.
tray_runs() {
    out=$(ldd -r "$PKG/phoswire-tray" 2>&1) || return 1
    ! printf '%s\n' "$out" | grep -q -e 'not found' -e 'undefined symbol'
}

install_tray_libraries() {
    if command -v apt-get >/dev/null 2>&1; then
        set -- apt-get install -y libgtk-4-1 libadwaita-1-0
    elif command -v dnf >/dev/null 2>&1; then
        set -- dnf install -y gtk4 libadwaita
    elif command -v zypper >/dev/null 2>&1; then
        set -- zypper --non-interactive install libgtk-4-1 libadwaita-1-0
    elif command -v pacman >/dev/null 2>&1; then
        set -- pacman -S --needed --noconfirm gtk4 libadwaita
    else
        return 1
    fi
    if [ "$DRY_RUN" -eq 1 ]; then
        say "(dry run: would install GTK 4 and libadwaita for the tray icon: $*)"
        return 1
    fi
    say "Installing GTK 4 and libadwaita for the tray icon: $*"
    $SUDO "$@" </dev/null
}

check_tray() {
    if [ "$TRAY" -eq 0 ]; then
        rm -f "$PKG/phoswire-tray"
        return
    fi
    [ -f "$PKG/phoswire-tray" ] || { TRAY=0; return; }
    if ! tray_runs; then
        if ! { install_tray_libraries && tray_runs; }; then
            warn "the tray icon needs GTK 4.12+ and libadwaita 1.5+, which this system doesn't have; installing without it (the command line works the same)"
            rm -f "$PKG/phoswire-tray"
            TRAY=0
        fi
    fi
}

install_phoswire() {
    if [ "$DRY_RUN" -eq 1 ]; then
        say "(dry run: would now run \`sudo phoswire install --learning --hours $HOURS\`)"
        return
    fi
    # `install --learning` sets learning mode only on a machine with no
    # configuration yet; this is just to say which it will be.
    if $SUDO test -e /var/lib/phoswire/config.json; then
        FRESH=0
        say "Upgrading: the whitelist and mode in /var/lib/phoswire are kept"
    else
        FRESH=1
        say "Installing: learning mode for $HOURS hours, then normal mode"
    fi
    $SUDO "$PKG/phoswire" install --learning --hours "$HOURS" </dev/null
}

start_tray() {
    [ "$TRAY" -eq 1 ] && [ "$DRY_RUN" -eq 0 ] || return 0
    # Only from a user's graphical session; it starts at every sign-in anyway.
    if [ "$(id -u)" -ne 0 ] && { [ -n "${WAYLAND_DISPLAY:-}" ] || [ -n "${DISPLAY:-}" ]; }; then
        # --hidden does nothing if it is already running.
        nohup /usr/local/bin/phoswire-tray --hidden >/dev/null 2>&1 &
    fi
}

main() {
    parse_args "$@"
    check_machine
    TMP=$(mktemp -d)
    trap 'rm -rf "$TMP"' EXIT
    trap 'exit 1' INT TERM HUP
    fetch_release
    check_tray
    install_phoswire
    start_tray

    [ "$DRY_RUN" -eq 1 ] && { echo; say "Dry run finished; nothing was changed."; return; }
    echo
    if [ "$FRESH" -eq 1 ]; then
        cat <<EOF
${BOLD}Phoswire is running in learning mode.${RESET} For the next $HOURS hours every
program that connects is added to the whitelist. Use the programs you
normally use (browser, mail, updates, games...) so they are learned. Then
Phoswire switches to normal mode by itself and blocks everything else.

  phoswire status                       what it is doing, and when learning ends
  phoswire list                         the whitelist
  sudo phoswire mode learning --hours 8 learn again later
  sudo phoswire uninstall               remove it (the whitelist is kept)
EOF
    else
        echo "${BOLD}Phoswire is upgraded and running.${RESET} \`phoswire status\` shows its mode."
    fi
    if [ "$TRAY" -eq 1 ]; then
        echo
        echo "The tray icon starts at every sign-in; click it to see connections."
    fi
}

main "$@"
