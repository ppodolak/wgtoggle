#!/bin/bash
# Real-system test (CI runner with passwordless sudo): a real WireGuard tunnel via WGToggle's own core, the CLI, the real
# passwordless helper install, helper-driven up/down, and uninstall. Needs: wireguard-go (not wireguard-tools), ./build.sh done.
set -euo pipefail
cd "$(dirname "$0")/.."
APP=build/WGToggle.app
W="$APP/Contents/Resources/wgtoggle"
CONF_DIR="$(brew --prefix)/etc/wireguard"
fail() { echo "FAIL: $*" >&2; exit 1; }
state() { "$W" status --json | python3 -c "import json,sys; print({t['name']: t['state'] for t in json.load(sys.stdin)['tunnels']}.get('$1', 'missing'))"; }

mkdir -p "$CONF_DIR"
cat > "$CONF_DIR/ci.conf" <<CONF
[Interface]
PrivateKey = $("$W" genkey)
Address = 10.99.0.2/32

[Peer]
PublicKey = $("$W" genkey | "$W" pubkey)
Endpoint = 127.0.0.1:51820
AllowedIPs = 10.99.1.0/24
CONF
chmod 600 "$CONF_DIR/ci.conf"

echo "== CLI (WGToggle's own WireGuard core, no wg-quick)"
! command -v wg-quick > /dev/null || fail "wg-quick must not be installed for this test"
[[ "$(state ci)" == down ]] || fail "expected down before up"
"$W" up ci
[[ "$(state ci)" == up ]] || fail "expected up after wgtoggle up"
grep -q "10.99.1.0/24" <<< "$("$W" routes)" || fail "routes missing AllowedIPs"
"$W" status --strict > /dev/null || fail "strict status should be 0 when every state is known"
grep -q "10.99.1" <<< "$(netstat -rn -f inet)" || fail "route not installed"
"$W" down ci
[[ "$(state ci)" == down ]] || fail "expected down after wgtoggle down"

echo "== multi-hop: hopb reaches its server through ci"
cat > "$CONF_DIR/hopb.conf" <<CONF
[Interface]
PrivateKey = $("$W" genkey)
Address = 10.97.0.2/32

[Peer]
PublicKey = $("$W" genkey | "$W" pubkey)
Endpoint = 192.0.2.10:51820
AllowedIPs = 10.97.1.0/24
CONF
chmod 600 "$CONF_DIR/hopb.conf"
"$W" up ci
CI_IF=$(route -n get 10.99.1.1 | awk '/interface:/ {print $2}')
"$W" hop hopb ci
"$W" up hopb
[[ "$(state hopb)" == up ]] || fail "hopb not up"
[[ "$(route -n get 192.0.2.10 | awk '/interface:/ {print $2}')" == "$CI_IF" ]] || fail "hopb's server isn't routed through ci ($CI_IF)"
"$W" down ci
[[ "$(state hopb)" == down && "$(state ci)" == down ]] || fail "taking ci down should take hopb down first"
[[ "$(route -n get 192.0.2.10 2>/dev/null | awk '/interface:/ {print $2}')" != "$CI_IF" ]] || fail "hop route left behind"
"$W" hop hopb --clear
rm -f "$CONF_DIR/hopb.conf"

echo "== private keys in the Keychain"
"$W" keys on
grep -qi "^PrivateKey" "$CONF_DIR/ci.conf" && fail "key still in the config file"
"$W" up ci
[[ "$(state ci)" == up ]] || fail "up with the key from the Keychain"
ls "${TMPDIR:-/tmp}"/wgtoggle-key.* > /dev/null 2>&1 && fail "temporary full config left behind"
"$W" down ci
[[ "$(state ci)" == down ]] || fail "down with keys in the Keychain"
"$W" keys off
grep -qi "^PrivateKey" "$CONF_DIR/ci.conf" || fail "key not restored to the file"

echo "== kill switch (real pf): a protected tunnel that's down blocks its networks"
cat > "$CONF_DIR/ks.conf" <<CONF
[Interface]
PrivateKey = $("$W" genkey)
Address = 10.98.0.2/32

[Peer]
PublicKey = $("$W" genkey | "$W" pubkey)
Endpoint = 127.0.0.1:51821
AllowedIPs = 1.1.1.1/32
CONF
chmod 600 "$CONF_DIR/ks.conf"
curl -sm8 -o /dev/null https://1.1.1.1 || fail "1.1.1.1 not reachable before the test"
"$W" killswitch on ks
grep -q "1.1.1.1/32" <<< "$("$W" killswitch status)" || fail "kill switch not active"
if curl -sm5 -o /dev/null https://1.1.1.1; then fail "kill switch didn't block the protected network"; fi
curl -sm8 -o /dev/null https://example.com || fail "kill switch blocked unrelated internet"
"$W" killswitch disable
curl -sm8 -o /dev/null https://1.1.1.1 || fail "still blocked after turning the kill switch off"
grep -q "not active" <<< "$("$W" killswitch status)" || fail "kill switch still reported active"
rm -f "$CONF_DIR/ks.conf"

echo "== passwordless helper: real install"
"$APP/Contents/MacOS/WGToggle" --diagnose --print-installer > /tmp/wgt-install.sh
sudo /bin/bash /tmp/wgt-install.sh
[[ -f /etc/wireguard/ci.conf && "$(stat -f %u /etc/wireguard/ci.conf)" == 0 ]] || fail "config not migrated to root-owned /etc/wireguard"
rm -f "$CONF_DIR/ci.conf"   # the app does this after a successful install
H=/Library/PrivilegedHelperTools/wgtoggle/wgtoggle-helper
[[ "$(sudo -n $H version)" == "$(grep -o 'currentVersion = [0-9]*' Sources/Helper.swift | grep -o '[0-9]*')" ]] || fail "helper version"
grep -qi privatekey <<< "$(sudo -n $H meta ci)" && fail "meta leaked a key"
sudo -n $H up '../x' && fail "helper accepted a bad name" || true
[[ "$(sudo -n $H status | tail -1)" == "end 0" ]] || fail "status end marker"

echo "== helper-driven up/down via the CLI"
"$W" up ci
[[ "$(state ci)" == up ]] || fail "expected up via helper"
grep -qE '^ci utun[0-9]+ ' <<< "$(sudo -n $H status)" || fail "helper status missing ci"
grep -q '"interface"' <<< "$("$W" status --json)" || fail "no interface in status"
"$W" down ci
[[ "$(state ci)" == down ]] || fail "expected down via helper"

echo "== reinstall over an existing install (the app's update path), then uninstall"
"$APP/Contents/MacOS/WGToggle" --diagnose --print-installer > /tmp/wgt-install.sh
sudo /bin/bash /tmp/wgt-install.sh
[[ -f /etc/wireguard/ci.conf ]] || fail "config lost on reinstall"
"$W" up ci; [[ "$(state ci)" == up ]] || fail "up after reinstall"; "$W" down ci
[[ ! -e /var/db/wgtoggle-install.journal ]] || fail "journal left after a committed install"
echo "== connectivity check and settings"
"$W" check ci 127.0.0.1:9 > /dev/null
[[ "$("$W" check ci)" == "127.0.0.1:9" ]] || fail "check not stored"
"$W" check ci --clear > /dev/null
sudo rm -f /etc/sudoers.d/wgtoggle && sudo rm -rf /Library/PrivilegedHelperTools/wgtoggle /etc/wireguard/ci.conf
echo "INTEGRATION PASSED"
