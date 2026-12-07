#!/usr/bin/env bash
# End-to-end check of the service and command line, without risking this
# machine's network: the firewall is attached only to a throwaway systemd
# scope, the test commands are moved into that scope before they run, and
# the service keeps its state and sockets in temporary folders of its own
# (not /var/lib/phoswire or /run/phoswire).
#
# Run it as your normal user from a terminal; it uses sudo for what needs
# root. Output also goes to demo.log.

set -u
cd "$(dirname "$0")/.."
exec > >(tee demo.log) 2>&1

BIN=$PWD/target/release/phoswire
UNIT=phoswire-demo
WORK=$(mktemp -d)                      # ours: test programs live here
STATE=$(mktemp -u /tmp/phoswire-demo-state.XXXXXX)   # created by the service, as root
export PHOSWIRE_RUNTIME_DIR=$(mktemp -u /tmp/phoswire-demo-run.XXXXXX)
FAILED=0
SVC=""   # pattern matching the service process while it runs

[ -x "$BIN" ] || { echo "build first: cargo build --release"; exit 1; }
if [ -n "$(find phoswire phoswire-common phoswire-ebpf -name '*.rs' -newer "$BIN" -print -quit)" ]; then
    echo "the binary is older than the source; run cargo build --release first"; exit 1
fi
# An installed Phoswire is attached to the root cgroup, so it sees the
# demo's test programs too: while it is learning, it would add them to the
# real whitelist, where their paths in /tmp are anyone's to fill.
if env -u PHOSWIRE_RUNTIME_DIR "$BIN" status 2>/dev/null | grep -q '^ *mode: *learning'; then
    echo "the installed Phoswire is in learning mode and would learn the demo's test programs."
    echo "Run the demo once learning is over, or switch now: sudo phoswire mode normal"
    exit 1
fi
sudo -v || exit 1

cleanup() {
    [ -n "$SVC" ] && stop
    systemctl --user stop "$UNIT.scope" 2>/dev/null
    sudo ip netns del pwtest 2>/dev/null
    sudo ip netns del pwsrv 2>/dev/null
    sudo rm -rf "$STATE" "$PHOSWIRE_RUNTIME_DIR"
    rm -rf "$WORK"
}
trap cleanup EXIT

systemd-run --user --scope --unit="$UNIT" -q sleep infinity &
for _ in $(seq 50); do
    CG=$(systemctl --user show -p ControlGroup --value "$UNIT.scope" 2>/dev/null)
    [ -n "$CG" ] && break; sleep 0.1
done
CG=/sys/fs/cgroup$CG
echo "test cgroup: $CG"

pw() { sudo env PHOSWIRE_STATE_DIR="$STATE" PHOSWIRE_RUNTIME_DIR="$PHOSWIRE_RUNTIME_DIR" "$BIN" "$@" 2>&1 | sed 's/^/    | /'; }
pw_user() { "$BIN" "$@" 2>&1 | sed 's/^/    | /'; }


# The service runs as a transient systemd service under the same hardening
# as the installed one (capabilities, read-only system, syscall filter...),
# so that the demo also shows it still works with only what it is given.
# The demo's own state and sockets are in /tmp, so /tmp is writable here.
HARDENING=()
while IFS= read -r line; do HARDENING+=(-p "$line"); done < <("$BIN" hardening)
RUNS=0

# start [NETNS]: starts the service, inside network namespace NETNS if given.
start() {
    local netns=()
    [ -n "${1:-}" ] && netns=(-p NetworkNamespacePath=/run/netns/"$1")
    RUNS=$((RUNS + 1))
    sudo systemd-run --quiet --collect --pipe --wait --unit="phoswire-demo-$$-$RUNS" \
        "${HARDENING[@]}" -p ReadWritePaths=/tmp "${netns[@]}" \
        -E PHOSWIRE_STATE_DIR="$STATE" -E PHOSWIRE_RUNTIME_DIR="$PHOSWIRE_RUNTIME_DIR" \
        "$BIN" run --cgroup "$CG" 2>&1 | sed 's/^/    [service] /' &
    SVC="^$BIN run --cgroup $CG\$"
    # Ready once it answers: requests are served only after the hooks are attached.
    for _ in $(seq 100); do "$BIN" status >/dev/null 2>&1 && return; sleep 0.1; done
    echo "the service did not start; stopping the demo."; exit 1
}
stop() {
    sudo pkill -INT -f "$SVC"
    while pgrep -f "$SVC" >/dev/null; do sleep 0.1; done
    SVC=""; sleep 0.2
}

# Runs a command inside the test cgroup.
in_scope() { sh -c 'echo $$ > "$1/cgroup.procs" && shift && exec "$@"' sh "$CG" "$@"; }
# The same, inside network namespace pwsrv (phase 5c), as this user.
in_srv() { sudo nsenter --net=/run/netns/pwsrv runuser -u "$USER" -- sh -c 'echo $$ > "$1/cgroup.procs" && shift && exec "$@"' sh "$CG" "$@"; }
RUN=in_scope   # how `expect` runs its command

# expect ok|blocked NAME COMMAND...: runs COMMAND in the test cgroup and
# checks whether its connection went through.
expect() {
    local want=$1 name=$2; shift 2
    local out got
    out=$($RUN "$@" 2>&1); [ $? -eq 0 ] && got=ok || got=blocked
    if [ "$got" = "$want" ]; then echo "  PASS  $name: $got"
    else echo "  FAIL  $name: expected $want, got $got"; echo "$out" | tail -2 | sed 's/^/        /'; FAILED=1; fi
}
CURL=(curl -sS -m 8 -o /dev/null https://example.com)
PYTCP=(python3 -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)")
PYUDP=(python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('9.9.9.9', 53))")

# Inbound needs another machine: traffic from this one to itself is always
# allowed. And the system's own firewall (ufw here) judges inbound traffic
# too, so to test Phoswire alone, phase 5c runs the service and the
# receiving programs in a network namespace of their own (pwsrv,
# 10.199.0.1), cabled by a veth pair to another (pwtest, 10.199.0.2) that
# plays the other machine. Neither has any firewall rules; both are removed
# at the end. Phoswire's hooks belong to the cgroup, so they apply there too.
# Commands enter the namespaces with `nsenter --net`, which switches only the
# network: `ip netns exec` also remounts /sys, hiding /sys/fs/cgroup.
HERE=10.199.0.1; THERE=10.199.0.2
setup_peer() {
    sudo ip netns add pwsrv && sudo ip netns add pwtest &&
    sudo ip -n pwsrv link add pw0 type veth peer name pw1 netns pwtest &&
    sudo ip -n pwsrv addr add $HERE/24 dev pw0 && sudo ip -n pwsrv link set pw0 up && sudo ip -n pwsrv link set lo up &&
    sudo ip -n pwtest addr add $THERE/24 dev pw1 && sudo ip -n pwtest link set pw1 up && sudo ip -n pwtest link set lo up
}
there() { sudo nsenter --net=/run/netns/pwtest python3 -c "$1"; }
# serve_tcp PROGRAM PORT SECONDS: a TCP server here, in the test cgroup,
# waiting that long for one connection.
serve_tcp() { in_srv "$1" -c "import socket; s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('$HERE', $2)); s.listen(); s.settimeout($3); s.accept()" >/dev/null 2>&1 & }
# expect_in ok|blocked NAME PORT: connects from the other machine.
expect_in() {
    local got
    there "import socket; socket.create_connection(('$HERE', $3), 3)" >/dev/null 2>&1 && got=ok || got=blocked
    if [ "$got" = "$1" ]; then echo "  PASS  $2: $got"; else echo "  FAIL  $2: expected $1, got $got"; FAILED=1; fi
}
# expect_reported NAME PROGRAM: Phoswire's blocked list has an inbound entry
# for PROGRAM, so the block above was Phoswire's and nothing else's.
expect_reported() {
    if "$BIN" blocked | grep -F -- "$2" | grep -q -- " <- "; then echo "  PASS  $1: reported"
    else echo "  FAIL  $1: no inbound entry in \`phoswire blocked\`"; "$BIN" blocked | sed 's/^/        /'; FAILED=1; fi
}

echo; echo "=== 1. Fresh start: normal mode, empty whitelist"
start
expect blocked "curl" "${CURL[@]}"
expect blocked "python udp" "${PYUDP[@]}"
pw blocked

echo; echo "=== 2. Whitelisting by hand"
pw allow /usr/bin/curl
expect ok "curl" "${CURL[@]}"
expect blocked "python tcp" "${PYTCP[@]}"

echo; echo "=== 3. Without root: looking works, changing does not"
pw_user list
pw_user allow /usr/bin/python3

echo; echo "=== 4. Learning mode"
pw mode learning
expect ok "python tcp (learning)" "${PYTCP[@]}"
sleep 0.5
pw mode normal
expect ok "python tcp (learned)" "${PYTCP[@]}"
pw list

echo; echo "=== 4b. Learning a program whose connection was already open"
cp "$(readlink -f /usr/bin/python3)" "$WORK/held"
pw mode disabled
expect ok "unknown program while disabled" "$WORK/held" -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)"
# Connects while nothing is filtered and keeps the connection open, so the
# kernel hooks never see it while learning: only the socket scan can.
in_scope "$WORK/held" -c "import socket, time; s = socket.create_connection(('1.1.1.1', 443), 5); time.sleep(9)" &
HELD=$!
sleep 1
pw mode learning
sleep 7      # the scan runs every 5 seconds
pw mode normal
wait $HELD
expect ok "program learned from its open connection" "$WORK/held" -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)"

echo; echo "=== 5. Updating a whitelisted program"
cp "$(readlink -f /usr/bin/python3)" "$WORK/py"
pw allow "$WORK/py"
# An old copy starts, then the file is replaced (as a package update does)
# while it runs; it must still be allowed after the whitelist is resolved
# again, and so must the new copy.
in_scope "$WORK/py" -c "import socket, time; time.sleep(3); socket.create_connection(('1.1.1.1', 443), 5)" \
    > "$WORK/old.out" 2>&1 && echo ok >> "$WORK/old.out" &
OLD=$!
sleep 0.5
cp "$WORK/py" "$WORK/py.new" && mv "$WORK/py.new" "$WORK/py"
pw allow /usr/bin/env    # any change makes the service resolve the whitelist again
wait $OLD
if grep -q '^ok$' "$WORK/old.out"; then echo "  PASS  old copy after update: ok"
else echo "  FAIL  old copy after update: blocked"; sed 's/^/        /' "$WORK/old.out"; FAILED=1; fi
expect ok "new copy after update" "$WORK/py" -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)"

echo; echo "=== 5b. Programs that install each version under a new name (like Claude Code)"
mkdir -p "$WORK/versions"
cp "$(readlink -f /usr/bin/python3)" "$WORK/versions/1.0.0"
pw allow "$WORK/versions/1.0.0"
expect ok "version 1.0.0" "$WORK/versions/1.0.0" -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)"
cp "$WORK/versions/1.0.0" "$WORK/versions/1.0.1"
sleep 1.5   # the service notices the folder changed within a second
expect ok "version 1.0.1, new since the rule" "$WORK/versions/1.0.1" -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)"
cp "$WORK/versions/1.0.0" "$WORK/versions/notaversion"
sleep 1.5
expect blocked "a file that is not a version" "$WORK/versions/notaversion" -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)"

echo; echo "=== 5c. Inbound connections"
stop
if setup_peer; then
    # A server that was listening before the service started is covered too.
    cp "$(readlink -f /usr/bin/python3)" "$WORK/early"
    serve_tcp "$WORK/early" 8768 30; sleep 0.5
    start pwsrv
    RUN=in_srv
    expect_in blocked "TCP to a server older than the service" 8768
    expect_reported "that block" "$WORK/early"
    pw allow --inbound "$WORK/early"
    expect_in ok "the same after allow --inbound" 8768

    cp "$(readlink -f /usr/bin/python3)" "$WORK/srv"
    serve_tcp "$WORK/srv" 8765 10; sleep 0.5
    expect_in blocked "TCP to a program with no rule" 8765
    expect_reported "that block" "$WORK/srv"
    pw allow --inbound "$WORK/srv"
    expect_in ok "TCP after allow --inbound" 8765
    serve_tcp "$WORK/srv" 8765 10; sleep 0.5
    pw allow --outbound-only "$WORK/srv"
    expect_in blocked "TCP after allow --outbound-only" 8765

    # UDP: replies to what a program sent are let in; anything else is not.
    cp "$(readlink -f /usr/bin/python3)" "$WORK/udp"
    pw allow "$WORK/udp"
    there "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('$THERE', 9999)); s.settimeout(8); d, a = s.recvfrom(100); s.sendto(b'pong', a)" >/dev/null 2>&1 &
    sleep 0.5
    expect ok "UDP reply to a datagram the program sent" "$WORK/udp" -c "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('$HERE', 8766)); s.sendto(b'ping', ('$THERE', 9999)); s.settimeout(3); s.recvfrom(100)"
    (sleep 1; there "import socket, time
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(3): s.sendto(b'hello', ('$HERE', 8767)); time.sleep(0.5)" >/dev/null 2>&1) &
    SENDER=$!
    expect blocked "UDP nobody asked for" "$WORK/udp" -c "import socket; s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind(('$HERE', 8767)); s.settimeout(4); s.recvfrom(100)"
    wait $SENDER
    expect_reported "that block" "$WORK/udp"

    # However many other sockets are open, Phoswire must not forget who
    # owns a listening one: owners used to live in a map of 65536 that
    # dropped the oldest, and a socket of unknown owner is let in.
    cp "$(readlink -f /usr/bin/python3)" "$WORK/flood"
    in_srv "$WORK/flood" -c "
import resource, socket
soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
n = min(70000, hard - 100)
resource.setrlimit(resource.RLIMIT_NOFILE, (hard, hard))
s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind(('$HERE', 8769)); s.listen()
others = [socket.socket(socket.AF_INET, socket.SOCK_DGRAM) for _ in range(n)]
open('$WORK/flood.n', 'w').write(str(n))
s.settimeout(15); s.accept()" >/dev/null 2>&1 &
    for _ in $(seq 150); do [ -s "$WORK/flood.n" ] && break; sleep 0.1; done
    FLOODN=$(cat "$WORK/flood.n" 2>/dev/null || echo 0)
    if [ "$FLOODN" -gt 65536 ]; then
        expect_in blocked "TCP to a listener after $FLOODN other sockets were opened" 8769
        expect_reported "that block" "$WORK/flood"
    else
        echo "  SKIP  socket flood: only $FLOODN sockets could be opened (ulimit -Hn)"
    fi
    RUN=in_scope
    stop
else
    echo "  FAIL  could not set up the test network"; FAILED=1
fi
start

echo; echo "=== 5d. Getting around the whitelist"
# A program that is not on the whitelist runs from /usr/bin/curl (which
# is) inside a mount namespace of its own, deletes its file, and tries
# twice: Phoswire must not take it for an old copy of curl left running
# by an update.
cat > "$WORK/spoof.sh" <<'EOF'
set -e
T=$(mktemp -d)
cp -L /usr/bin/python3 "$T/py"
mount -t tmpfs none /usr/bin
exec "$T/py" -c '
import os, shutil, sys
shutil.copy(sys.argv[1], "/usr/bin/curl")
os.execv("/usr/bin/curl", ["/usr/bin/curl", "-c", """
import os, socket, time
os.unlink("/usr/bin/curl")
def attempt():
    try:
        socket.create_connection(("1.1.1.1", 443), 5).close()
        return True
    except OSError:
        return False
first = attempt()
time.sleep(2)
raise SystemExit(0 if first or attempt() else 1)
"""])' "$T/py"
EOF
expect blocked "a deleted program posing as /usr/bin/curl" unshare -rm --fork sh "$WORK/spoof.sh"

# A sandbox whose /.flatpak-info is a FIFO nobody writes to: looking up the
# program behind a blocked connection must not hang the service.
if command -v bwrap >/dev/null 2>&1; then
    mkfifo "$WORK/fifo"
    in_scope bwrap --ro-bind /usr /usr --symlink usr/lib /lib --symlink usr/lib64 /lib64 --symlink usr/bin /bin \
        --proc /proc --dev /dev --bind "$WORK/fifo" /.flatpak-info \
        /usr/bin/bash -c ': 2>/dev/null 3<>/dev/tcp/1.1.1.1/443; sleep 6' &
    FIFOJOB=$!
    sleep 2
    if timeout 5 "$BIN" status >/dev/null 2>&1 && "$BIN" blocked | grep -q '^/usr/bin/bash '; then
        echo "  PASS  sandbox with a FIFO for .flatpak-info: blocked, and the service still answers"
    else
        echo "  FAIL  sandbox with a FIFO for .flatpak-info: the service did not answer, or did not report bash"
        FAILED=1
    fi
    wait $FIFOJOB 2>/dev/null
else
    echo "  SKIP  FIFO sandbox: bwrap is not installed"
fi

# A chrooted program (as avahi-daemon is, in /etc/avahi): its mountinfo
# leaves out the mount its own file is on, which once kept Phoswire from
# naming it at all ("program not identified").
mkdir -p "$WORK/jail"
cp "$(readlink -f /usr/bin/python3)" "$WORK/jailed"
in_scope unshare -r "$WORK/jailed" -c "import os, socket, encodings.idna   # the codec cannot be loaded after chroot
os.chroot('$WORK/jail')
try: socket.create_connection(('1.1.1.1', 443), 5)
except OSError: pass" >/dev/null 2>&1
sleep 0.5
if "$BIN" blocked | grep -q -F -- "$WORK/jailed "; then echo "  PASS  chrooted program: blocked and named"
else echo "  FAIL  chrooted program: not named in \`phoswire blocked\`"; "$BIN" blocked | sed 's/^/        /'; FAILED=1; fi

# ICMP ping sockets, which any user may open where net.ipv4.ping_group_range
# covers them. The README lists them as not covered; this shows how far
# that goes on this kernel.
# Information only: neither outcome fails the demo.
cp "$(readlink -f /usr/bin/python3)" "$WORK/pinger"
ICMP_PROBE='import socket, sys
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
s.settimeout(3)
packet = bytes([8, 0, 0, 0, 0, 1, 0, 1]) + b"phoswire"
try:
    if sys.argv[1] == "connect":
        s.connect(("1.1.1.1", 0)); s.send(packet)
    else:
        s.sendto(packet, ("1.1.1.1", 0))
except PermissionError:
    print("blocked by Phoswire (EPERM)"); sys.exit()
try:
    s.recv(100); print("NOT blocked: the echo went out and the reply came back")
except socket.timeout:
    print("NOT blocked: the echo went out (no reply came back)")'
echo "  ping_group_range: $(cat /proc/sys/net/ipv4/ping_group_range)"
for how in connect sendto; do
    echo "  INFO  ICMP echo from a program with no rule, $how: $(in_scope "$WORK/pinger" -c "$ICMP_PROBE" "$how" 2>&1 | tail -1)"
done

echo; echo "=== 6. Removing a rule"
pw remove /usr/bin/curl
expect blocked "curl" "${CURL[@]}"
pw status
stop

echo; echo "=== 7. Restart: the whitelist was saved"
start
expect ok "python tcp" "${PYTCP[@]}"
expect blocked "curl" "${CURL[@]}"

# An old copy of $WORK/py runs in a mount namespace of its own (as daemons
# under systemd's sandboxing and Flatpak apps do). The service stops, py is
# updated, and the service starts again: the old copy's file is now deleted
# and was never seen by this run of the service, which must still know it
# from the history it saved.
echo; echo "=== 7b. An old copy of an updated program, across a restart"
sudo unshare -m runuser -u "$USER" -- sh -c 'echo $$ > "$1/cgroup.procs" && shift && exec "$@"' sh "$CG" \
    "$WORK/py" -c "import os, socket, time
while not os.path.exists('$WORK/go'): time.sleep(0.1)
socket.create_connection(('1.1.1.1', 443), 5)" > "$WORK/old2.out" 2>&1 && echo ok >> "$WORK/old2.out" &
OLD=$!
sleep 0.5
stop
cp "$WORK/py" "$WORK/py.new" && mv "$WORK/py.new" "$WORK/py"
start
touch "$WORK/go"
wait $OLD
if grep -q '^ok$' "$WORK/old2.out"; then echo "  PASS  sandboxed old copy after update and restart: ok"
else echo "  FAIL  sandboxed old copy after update and restart: blocked"; sed 's/^/        /' "$WORK/old2.out"; FAILED=1; fi
expect ok "new copy after update and restart" "$WORK/py" -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)"
stop

echo; echo "=== 8. Fail-open: after stopping, nothing is filtered"
expect ok "python tcp" "${PYTCP[@]}"
expect ok "curl" "${CURL[@]}"

echo
[ $FAILED -eq 0 ] && echo "ALL PASSED" || echo "SOME CHECKS FAILED"
