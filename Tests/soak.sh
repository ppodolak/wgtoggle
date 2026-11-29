#!/bin/bash
# Long-running stability test (CI: weekly and on demand). Repeats mixed WireGuard work for SOAK_MINUTES (default 20):
# a real handshake between two tunnels, global DNS taken and given back, the kill switch following connects and
# disconnects, multi-tunnel up/down; then the OpenVPN end-to-end suite with a mixed-protocol run (OpenVPN and two
# WireGuard tunnels up together for MIXED_MINUTES, default 10, with CPU and memory of the tunnel processes). After every round the system must be back
# where it started: no tunnel interfaces, routes, wireguard-go processes, runtime state or DNS changes left.
# Needs: wireguard-go, openvpn, ./build.sh done, passwordless sudo.
set -euo pipefail
cd "$(dirname "$0")/.."
APP=build/WGToggle.app
W="$APP/Contents/Resources/wgtoggle"
CONF_DIR="$(brew --prefix)/etc/wireguard"
MIN=${SOAK_MINUTES:-20}
fail() { echo "FAIL (round $round): $*" >&2; exit 1; }
SVC=$(networksetup -listallnetworkservices | tail -n +2 | grep -v '^\*' | head -1)
DNS0=$(networksetup -getdnsservers "$SVC"); SEARCH0=$(networksetup -getsearchdomains "$SVC")
mkdir -p "$CONF_DIR"
KA=$("$W" genkey); KB=$("$W" genkey); PA=$(echo "$KA" | "$W" pubkey); PB=$(echo "$KB" | "$W" pubkey)
printf '[Interface]\nPrivateKey = %s\nListenPort = 51911\nAddress = 10.87.0.1/32\nDNS = 10.87.0.53, soak.test\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:51912\nAllowedIPs = 10.87.1.0/24\nPersistentKeepalive = 1\n' "$KA" "$PB" > "$CONF_DIR/soaka.conf"
printf '[Interface]\nPrivateKey = %s\nListenPort = 51912\nAddress = 10.87.2.1/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:51911\nAllowedIPs = 10.87.3.0/24\nPersistentKeepalive = 1\n' "$KB" "$PA" > "$CONF_DIR/soakb.conf"
chmod 600 "$CONF_DIR"/soak?.conf
baseline() {
  [ "$(ifconfig -l | tr ' ' '\n' | grep -c '^utun' || true)" = "$UTUN0" ] || fail "tunnel interfaces left: $(ifconfig -l)"
  ! netstat -rn | grep -q '10\.87\.' || fail "routes left"
  ! pgrep -x wireguard-go > /dev/null || fail "wireguard-go left running"
  [ -z "$(ls /var/run/wgtoggle-wg/*.state 2>/dev/null)" ] || fail "runtime state left"
  [ "$(networksetup -getdnsservers "$SVC")" = "$DNS0" ] && [ "$(networksetup -getsearchdomains "$SVC")" = "$SEARCH0" ] || fail "DNS not restored"
  [ ! -e /var/db/wgtoggle-globaldns/state.json ] || fail "DNS backup left"
}
UTUN0=$(ifconfig -l | tr ' ' '\n' | grep -c '^utun' || true)
end=$(( $(date +%s) + MIN * 60 )); round=0
while [ "$(date +%s)" -lt "$end" ]; do
  round=$((round + 1))
  "$W" killswitch on soakb > /dev/null
  "$W" up soaka soakb > /dev/null
  [ "$(networksetup -getdnsservers "$SVC")" = 10.87.0.53 ] || fail "global DNS not applied"
  ok=0; for i in $(seq 1 15); do
    sudo "$APP/Contents/MacOS/WGToggle" wgcore status | awk '$1=="soaka" && $3>0 {a=1} $1=="soakb" && $3>0 {b=1} END {exit !(a&&b)}' && { ok=1; break; }
    sleep 1
  done
  [ $ok = 1 ] || fail "no handshake"
  "$W" killswitch verify > /dev/null || fail "kill switch not enforced while up"
  "$W" down soaka soakb > /dev/null
  "$W" killswitch verify > /dev/null || fail "kill switch not enforced while down"
  "$W" killswitch disable > /dev/null
  baseline
  [ $((round % 10)) = 0 ] && echo "round $round: ok ($(( (end - $(date +%s)) / 60 )) min left)"
done
rm -f "$CONF_DIR"/soak?.conf
echo "WireGuard soak: $round rounds clean"
MIXED_MINUTES=${MIXED_MINUTES:-10} Tests/openvpn-integration.sh
echo "SOAK PASSED"
