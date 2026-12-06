#!/usr/bin/env bash
# End-to-end check of the proof of concept, without risking this machine's
# network: Phoswire is attached only to a throwaway systemd scope, and the
# test commands are moved into that scope before they run. Everything
# outside it is untouched.
#
# Run it as your normal user from a terminal; it calls sudo for the one
# command that needs root. Output also goes to demo.log.

set -u
cd "$(dirname "$0")/.."
exec > >(tee demo.log) 2>&1

BIN=./target/release/phoswire-poc
UNIT=phoswire-demo
RULES=$(mktemp)
PW=""

[ -x "$BIN" ] || { echo "build first: cargo build --release"; exit 1; }
sudo -v || exit 1

cleanup() {
    [ -n "$PW" ] && sudo kill -INT "$PW" 2>/dev/null && wait "$PW" 2>/dev/null
    systemctl --user stop "$UNIT.scope" 2>/dev/null
    rm -f "$RULES"
}
trap cleanup EXIT

systemd-run --user --scope --unit="$UNIT" -q sleep infinity &
for _ in $(seq 50); do
    CG=$(systemctl --user show -p ControlGroup --value "$UNIT.scope" 2>/dev/null)
    [ -n "$CG" ] && break; sleep 0.1
done
CG=/sys/fs/cgroup$CG
echo "test cgroup: $CG"

# Runs a command inside the test cgroup.
in_scope() { sh -c 'echo $$ > "$1/cgroup.procs" && shift && exec "$@"' sh "$CG" "$@"; }

start() {
    sudo "$BIN" run --cgroup "$CG" "$@" &
    PW=$!
    sleep 1.5
    if [ ! -d "/proc/$PW" ]; then
        PW=""
        echo "phoswire-poc did not start; stopping the demo."
        exit 1
    fi
}
stop() { sudo kill -INT "$PW"; wait "$PW"; PW=""; }

tcp_py() { in_scope python3 -c "import socket; socket.create_connection(('1.1.1.1', 443), 5); print('    python tcp: connected')" 2>&1 | tail -1; }
udp_py() { in_scope python3 -c "import socket; socket.socket(socket.AF_INET, socket.SOCK_DGRAM).sendto(b'x', ('9.9.9.9', 53)); print('    python udp: sent')" 2>&1 | tail -1; }
# Stays alive a moment so the daemon can still read /proc/PID/exe (see README).
tcp_py_slow() { in_scope python3 -c "import socket, time; socket.create_connection(('1.1.1.1', 443), 5); time.sleep(1); print('    python tcp: connected')" 2>&1 | tail -1; }
curl_t() { in_scope curl -sS -m 8 -o /dev/null -w '    curl: HTTP %{http_code}\n' https://example.com 2>&1 | sed 's/^curl:/    curl:/'; }

echo; echo "=== 1. Enforcing, only curl whitelisted"
start --allow /usr/bin/curl
echo "  expect curl to work, python to get PermissionError:"
curl_t; tcp_py; udp_py
echo "  expect a process outside the test cgroup to be unaffected:"
python3 -c "import socket; socket.create_connection(('1.1.1.1', 443), 5); print('    python outside scope: connected')" 2>&1 | tail -1
stop

echo; echo "=== 2. Learning mode, saving to a rules file"
start --learn --rules "$RULES"
tcp_py_slow
stop
echo "  rules file now holds:"; sed 's/^/    /' "$RULES"

echo; echo "=== 3. Enforcing with the learned rules"
start --rules "$RULES"
echo "  expect python to work now, curl to be blocked:"
tcp_py; curl_t
stop

echo; echo "=== 4. Fail-open: after stopping, nothing is filtered"
tcp_py; curl_t
