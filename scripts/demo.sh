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
sudo -v || exit 1

cleanup() {
    [ -n "$SVC" ] && stop
    systemctl --user stop "$UNIT.scope" 2>/dev/null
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


start() {
    sudo env PHOSWIRE_STATE_DIR="$STATE" PHOSWIRE_RUNTIME_DIR="$PHOSWIRE_RUNTIME_DIR" "$BIN" run --cgroup "$CG" 2>&1 \
        | sed 's/^/    [service] /' &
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

# expect ok|blocked NAME COMMAND...: runs COMMAND in the test cgroup and
# checks whether its connection went through.
expect() {
    local want=$1 name=$2; shift 2
    local out got
    out=$(in_scope "$@" 2>&1); [ $? -eq 0 ] && got=ok || got=blocked
    if [ "$got" = "$want" ]; then echo "  PASS  $name: $got"
    else echo "  FAIL  $name: expected $want, got $got"; echo "$out" | tail -2 | sed 's/^/        /'; FAILED=1; fi
}
CURL=(curl -sS -m 8 -o /dev/null https://example.com)
PYTCP=(python3 -c "import socket; socket.create_connection(('1.1.1.1', 443), 5)")
PYUDP=(python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('9.9.9.9', 53))")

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

echo; echo "=== 6. Removing a rule"
pw remove /usr/bin/curl
expect blocked "curl" "${CURL[@]}"
pw status
stop

echo; echo "=== 7. Restart: the whitelist was saved"
start
expect ok "python tcp" "${PYTCP[@]}"
expect blocked "curl" "${CURL[@]}"
stop

echo; echo "=== 8. Fail-open: after stopping, nothing is filtered"
expect ok "python tcp" "${PYTCP[@]}"
expect ok "curl" "${CURL[@]}"

echo
[ $FAILED -eq 0 ] && echo "ALL PASSED" || echo "SOME CHECKS FAILED"
