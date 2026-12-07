#!/usr/bin/env bash
# Checks on this machine's real network that NetworkManager works with only
# the rights Phoswire always gives it (DHCP, name lookups and its
# connectivity check), and with no more than those.
#
# Removes NetworkManager's own whitelist rule if it has one (learning adds
# one), and leaves it removed if everything passes; if something fails it
# is put back. To put it back by hand: sudo phoswire allow /usr/sbin/NetworkManager
#
# The connection carrying the default route is brought down and up again
# to get a fresh DHCP lease, so the network drops for a few seconds.
#
# Run it as your normal user from a terminal, with Phoswire installed and
# in normal mode; it uses sudo for what needs root. Output also goes to
# nm-test.log.

set -u
cd "$(dirname "$0")/.."
exec > >(tee nm-test.log) 2>&1

NM=/usr/sbin/NetworkManager
CONF=/etc/NetworkManager/conf.d/99-phoswire-test.conf
FAILED=0
check() { if [ "$2" = "$3" ]; then echo "  PASS  $1: $3"; else echo "  FAIL  $1: expected $2, got $3"; FAILED=1; fi; }
nm_blocks() { phoswire blocked | grep -c -F -- "$NM "; }
cleanup() { [ -e "$CONF" ] && sudo rm -f "$CONF" && sudo nmcli general reload conf; }
trap cleanup EXIT

command -v phoswire >/dev/null && phoswire status >/dev/null 2>&1 || { echo "Phoswire is not installed or not running"; exit 1; }
phoswire status | grep -q '^ *mode: *normal' || { echo "Phoswire is not in normal mode, so this would show nothing: sudo phoswire mode normal"; exit 1; }
[ -x "$NM" ] && pgrep -x NetworkManager >/dev/null || { echo "NetworkManager is not running from $NM"; exit 1; }
DEV=$(ip route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
[ -n "$DEV" ] || DEV=$(ip -6 route show default | awk '{for (i = 1; i < NF; i++) if ($i == "dev") { print $(i + 1); exit }}')
CON=$(nmcli -g GENERAL.CONNECTION device show "$DEV" 2>/dev/null)
[ -n "$DEV" ] && [ -n "$CON" ] || { echo "no NetworkManager connection carries the default route"; exit 1; }
METHOD=$(nmcli -g ipv4.method connection show "$CON")
URI=$(NetworkManager --print-config 2>/dev/null | sed -n '/^\[connectivity\]/,/^\[/{s/^uri=//p}')
ENABLED=$(NetworkManager --print-config 2>/dev/null | sed -n '/^\[connectivity\]/,/^\[/{s/^enabled=//p}')
[ "$ENABLED" = false ] && URI=""
echo "connection: $CON on $DEV (IPv4 $METHOD); connectivity check: ${URI:-none}"
sudo -v || exit 1

echo; echo "=== Before"
phoswire list | grep -F -- " $NM " | sed 's/^/    /'
[ -n "$URI" ] && check "connectivity" full "$(nmcli networking connectivity check)"

echo; echo "=== 1. Remove NetworkManager's own rule"
N=$(phoswire list | awk -v nm="$NM" '$1 ~ /^[0-9]+$/ && $2 == nm {print $1}')
if [ -n "$N" ]; then sudo phoswire remove "$N" | sed 's/^/    /'
else echo "    (it has none: testing the built-in rights as they are)"; fi
BEFORE=$(nm_blocks)

echo; echo "=== 2. Connectivity check, built-in rights only"
if [ -n "$URI" ]; then check "forced connectivity check" full "$(nmcli networking connectivity check)"
else echo "  SKIP  NetworkManager has no connectivity check configured"; fi

echo; echo "=== 3. Bring $CON down and up again (the network drops for a few seconds)"
SINCE=$(date '+%Y-%m-%d %H:%M:%S')
sudo nmcli connection up "$CON" >/dev/null
for _ in $(seq 30); do [ "$(nmcli -g GENERAL.STATE device show "$DEV")" = "100 (connected)" ] && break; sleep 1; done
check "$DEV state" "100 (connected)" "$(nmcli -g GENERAL.STATE device show "$DEV")"
if [ -n "$URI" ]; then
    for _ in $(seq 15); do [ "$(nmcli -g CONNECTIVITY general)" = full ] && break; sleep 1; done
    check "connectivity" full "$(nmcli -g CONNECTIVITY general)"
fi
echo "    addresses: $(nmcli -g IP4.ADDRESS,IP6.ADDRESS device show "$DEV" | tr '\n' ' ')"
if [ "$METHOD" = auto ]; then
    LEASE=$(journalctl -u NetworkManager --since "$SINCE" --no-pager -o cat | grep -E "dhcp4 \($DEV\): state changed new lease" | tail -1)
    if [ -n "$LEASE" ]; then echo "  PASS  fresh DHCP lease: ${LEASE##*state changed }"
    else echo "  FAIL  no new DHCP lease in the journal"; FAILED=1; fi
else
    echo "  SKIP  DHCP: IPv4 on $CON is $METHOD"
fi
WL=$(phoswire list | awk '$1 ~ /^[0-9]+$/ {print $2}' | grep -x -m1 -E '/usr/bin/(curl|wget)')
if [ -n "$WL" ]; then
    case $WL in
        */curl) GET=("$WL" -sS -m 8 -o /dev/null https://example.com) ;;
        *) GET=("$WL" -q -T 8 -O /dev/null https://example.com) ;;
    esac
    "${GET[@]}" && echo "  PASS  a whitelisted program ($WL) still gets out" || { echo "  FAIL  $WL could not connect"; FAILED=1; }
fi

echo; echo "=== 4. Nothing of NetworkManager's was blocked"
check "new NetworkManager entries in phoswire blocked" "$BEFORE" "$(nm_blocks)"

echo; echo "=== 5. The rights are narrow: a connectivity check on another port is blocked"
if [ -n "$URI" ]; then
    # The same host on port 8080, which is neither 80 nor 443.
    ODD=$(printf '%s' "$URI" | sed -E 's#^(https?://[^/:]+)(:[0-9]+)?#\1:8080#')
    printf '[connectivity]\nuri=%s\n' "$ODD" | sudo tee "$CONF" >/dev/null
    sudo nmcli general reload conf
    sleep 1
    GOT=$(nmcli networking connectivity check)
    if [ "$GOT" != full ]; then echo "  PASS  check against $ODD: $GOT (not full)"
    else echo "  FAIL  check against $ODD came back full"; FAILED=1; fi
    phoswire blocked | grep -F -- "$NM " | sed 's/^/    /'
    cleanup
    sleep 1
    check "connectivity with the configuration put back" full "$(nmcli networking connectivity check)"
else
    echo "  SKIP  NetworkManager has no connectivity check configured"
fi

echo
if [ $FAILED -eq 0 ]; then
    echo "ALL PASSED"; [ -n "$N" ] && echo "NetworkManager's own rule stays removed: it does not need it."
else
    echo "SOME CHECKS FAILED"
    [ -n "$N" ] && { echo "Putting NetworkManager's rule back:"; sudo phoswire allow "$NM" | sed 's/^/    /'; }
fi
