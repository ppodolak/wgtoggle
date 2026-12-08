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

mkconf() {   # mkconf NAME OCTET [extra Interface lines…]
  local n=$1 o=$2; shift 2
  { echo "[Interface]"; echo "PrivateKey = $("$W" genkey)"; echo "Address = 10.$o.0.2/32"; for l in "$@"; do echo "$l"; done
    echo; echo "[Peer]"; echo "PublicKey = $("$W" genkey | "$W" pubkey)"; echo "Endpoint = 127.0.0.1:5$o"; echo "AllowedIPs = 10.$o.1.0/24"; } > "$CONF_DIR/$n.conf"
  chmod 600 "$CONF_DIR/$n.conf"
  defaults write local.wgtoggle approvedHookHashes -array-add "$(shasum -a 256 "$CONF_DIR/$n.conf" | cut -c1-64)"
}
ifaces() { ifconfig -l | tr ' ' '\n' | grep -c '^utun' || true; }

echo "== real WireGuard: two tunnels on this machine complete a handshake and exchange encrypted packets"
KA=$("$W" genkey); KB=$("$W" genkey); PA=$(echo "$KA" | "$W" pubkey); PB=$(echo "$KB" | "$W" pubkey)
printf '[Interface]\nPrivateKey = %s\nListenPort = 51901\nAddress = 10.88.0.1/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:51902\nAllowedIPs = 10.88.0.2/32\nPersistentKeepalive = 1\n' "$KA" "$PB" > "$CONF_DIR/wgpa.conf"
printf '[Interface]\nPrivateKey = %s\nListenPort = 51902\nAddress = 10.88.0.2/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:51901\nAllowedIPs = 10.88.0.1/32\nPersistentKeepalive = 1\n' "$KB" "$PA" > "$CONF_DIR/wgpb.conf"
chmod 600 "$CONF_DIR/wgpa.conf" "$CONF_DIR/wgpb.conf"
"$W" up wgpa; "$W" up wgpb
ok=0
for i in $(seq 1 20); do
  st=$(sudo "$APP/Contents/MacOS/WGToggle" wgcore status)
  if awk '$1=="wgpa" && $3>0 && $4>0 {a=1} $1=="wgpb" && $3>0 && $4>0 {b=1} END {exit !(a&&b)}' <<< "$st"; then ok=1; break; fi
  sleep 1
done
[ $ok = 1 ] || fail "no WireGuard handshake between the two tunnels: $st"
echo "$st" | grep -E '^wgp'
"$W" down wgpa; "$W" down wgpb
rm -f "$CONF_DIR/wgpa.conf" "$CONF_DIR/wgpb.conf"

echo "== a failing PostUp hook rolls the connect back"
mkconf hookfail 91 "PostUp = false"
before=$(ifaces)
if "$W" up hookfail 2> /dev/null; then fail "up succeeded although PostUp failed"; fi
[[ "$(state hookfail)" == down && "$(ifaces)" == "$before" ]] || fail "failed connect left an interface behind"
! grep -q "10.91.1" <<< "$(netstat -rn -f inet)" || fail "failed connect left routes behind"
rm -f "$CONF_DIR/hookfail.conf"

echo "== a route another tunnel already owns fails the connect"
mkconf rta 92; mkconf rtb 93
sed -i '' 's|^AllowedIPs = 10.93.1.0/24|AllowedIPs = 10.92.1.0/24|' "$CONF_DIR/rtb.conf"
"$W" up rta
if "$W" up rtb 2> /dev/null; then fail "rtb came up without its route"; fi
[[ "$(state rtb)" == down && "$(state rta)" == up ]] || fail "route conflict: wrong states"
"$W" down rta
rm -f "$CONF_DIR/rta.conf" "$CONF_DIR/rtb.conf"

echo "== global DNS: shared by two tunnels, original servers and search domains restored"
SVC=$(networksetup -listallnetworkservices | tail -n +2 | grep -v '^\*' | head -1)
sudo networksetup -setdnsservers "$SVC" 9.9.9.9 && sudo networksetup -setsearchdomains "$SVC" home.test
mkconf gda 94 "DNS = 10.94.0.53, a.test"; mkconf gdb 95 "DNS = 10.95.0.53, b.test"
"$W" up gda; "$W" up gdb
[[ "$(networksetup -getdnsservers "$SVC")" == 10.95.0.53 && "$(networksetup -getsearchdomains "$SVC")" == b.test ]] || fail "newest tunnel's DNS not applied"
"$W" down gda
[[ "$(networksetup -getdnsservers "$SVC")" == 10.95.0.53 ]] || fail "taking A down overwrote B's DNS"
"$W" down gdb
[[ "$(networksetup -getdnsservers "$SVC")" == 9.9.9.9 && "$(networksetup -getsearchdomains "$SVC")" == home.test ]] || fail "original DNS/search not restored: $(networksetup -getdnsservers "$SVC") / $(networksetup -getsearchdomains "$SVC")"
echo "== global DNS after a crash or reboot (runtime state gone, DNS still changed)"
"$W" up gda
sudo pkill -9 -f "wgcore monitor gda" || true
sudo pkill -9 -x wireguard-go || true
sleep 1; sudo rm -rf /var/run/wgtoggle-wg
[[ "$(networksetup -getdnsservers "$SVC")" == 10.94.0.53 ]] || fail "crash simulation: DNS should still be the tunnel's"
"$W" dns repair > /dev/null
[[ "$(networksetup -getdnsservers "$SVC")" == 9.9.9.9 && "$(networksetup -getsearchdomains "$SVC")" == home.test ]] || fail "dns repair didn't restore the original DNS"
sudo networksetup -setdnsservers "$SVC" Empty; sudo networksetup -setsearchdomains "$SVC" Empty
rm -f "$CONF_DIR/gda.conf" "$CONF_DIR/gdb.conf"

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

echo "== split DNS: two tunnels share a domain (hooks written for wg-quick still work)"
D=wgtoggle-ci.test
for n in 1 2; do
  cat > "$CONF_DIR/sd$n.conf" <<'CONF'
[Interface]
PrivateKey = KEY
Address = 10.96.N.2/32
PostUp = mkdir -p /etc/resolver /var/db/wgtoggle-dns && if [ -e /etc/resolver/DOM ] && ! ls /var/db/wgtoggle-dns/DOM.if.* >/dev/null 2>&1; then cp -p /etc/resolver/DOM /var/db/wgtoggle-dns/DOM.orig; fi
PostUp = printf 'nameserver 10.96.N.53\n' > '/var/db/wgtoggle-dns/DOM.if.%i@%I' && cp '/var/db/wgtoggle-dns/DOM.if.%i@%I' /etc/resolver/DOM
PostDown = rm -f '/var/db/wgtoggle-dns/DOM.if.%i@%I'
PostDown = for m in $(ls -t /var/db/wgtoggle-dns/DOM.if.* 2>/dev/null); do if { x="utun${m##*.if.utun}"; i="${x%%@*}"; n="${x#*@}"; [ -S "/var/run/wireguard/$i.sock" ] && { [ "$x" = "$i" ] || [ "$(cat "/var/run/wireguard/$n.name" 2>/dev/null)" = "$i" ]; }; }; then cp "$m" /etc/resolver/DOM; exit 0; fi; rm -f "$m"; done; if [ -e /var/db/wgtoggle-dns/DOM.orig ]; then mv /var/db/wgtoggle-dns/DOM.orig /etc/resolver/DOM; else rm -f /etc/resolver/DOM; fi

[Peer]
PublicKey = PUB
Endpoint = 127.0.0.1:5183N
AllowedIPs = 10.96.N.0/24
CONF
  sed -i '' "s|KEY|$("$W" genkey)|; s|PUB|$("$W" genkey | "$W" pubkey)|; s|DOM|$D|g; s|\.N\.|.$n.|g; s|5183N|5183$n|" "$CONF_DIR/sd$n.conf"
  chmod 600 "$CONF_DIR/sd$n.conf"
  defaults write local.wgtoggle approvedHookHashes -array-add "$(shasum -a 256 "$CONF_DIR/sd$n.conf" | cut -c1-64)"
done
"$W" up sd1; sleep 1; "$W" up sd2
grep -q 10.96.2.53 /etc/resolver/$D || fail "resolver should be the newest tunnel's"
"$W" dns repair > /dev/null
grep -q 10.96.2.53 /etc/resolver/$D || fail "dns repair dropped a live tunnel's resolver"
"$W" down sd2
grep -q 10.96.1.53 /etc/resolver/$D || fail "after sd2 goes down, sd1 (still up) must keep the domain: $(cat /etc/resolver/$D 2>&1)"
"$W" down sd1
[[ ! -e /etc/resolver/$D ]] || fail "resolver left behind after both tunnels went down"
rm -f "$CONF_DIR"/sd1.conf "$CONF_DIR"/sd2.conf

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
# a connection opened BEFORE the kill switch must not keep sending afterwards, even when another anchor gave it
# a pf state (states are checked before rules, so the kill switch has to remove them)
TOKEN_TEST=$(sudo pfctl -E 2>&1 | sed -n 's/.*Token : //p')
echo "pass out quick proto tcp from any to 1.1.1.1 port 80 keep state" | sudo pfctl -q -a com.apple/zz-wgtoggle-test -f -
rm -f /tmp/ks-ready /tmp/ks-go /tmp/ks-result
python3 - <<'PY' &
import os, socket, time
s = socket.create_connection(("1.1.1.1", 80), timeout=8)
open("/tmp/ks-ready", "w").close()
while not os.path.exists("/tmp/ks-go"): time.sleep(0.2)
try:
    s.settimeout(6); s.sendall(b"GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
    r = "got" if s.recv(100) else "closed"
except Exception as e:
    r = "blocked " + type(e).__name__
open("/tmp/ks-result", "w").write(r)
PY
for i in $(seq 1 40); do [ -e /tmp/ks-ready ] && break; sleep 0.25; done
[ -e /tmp/ks-ready ] || fail "couldn't open the test connection"
sudo pfctl -s states 2>/dev/null | grep -q "1.1.1.1:80" || fail "test setup: no pf state for the test connection"
"$W" killswitch on ks
! sudo pfctl -s states 2>/dev/null | grep -q "1.1.1.1:80" || fail "pf state to the protected host survived the kill switch"
grep -q "1.1.1.1/32" <<< "$("$W" killswitch status)" || fail "kill switch not active"
if curl -sm5 -o /dev/null https://1.1.1.1; then fail "kill switch didn't block the protected network"; fi
touch /tmp/ks-go; wait
[[ "$(cat /tmp/ks-result)" != got ]] || fail "a connection opened before the kill switch still got through"
echo "existing connection: $(cat /tmp/ks-result)"
sudo pfctl -q -a com.apple/zz-wgtoggle-test -F all; sudo pfctl -q -X "$TOKEN_TEST" 2>/dev/null || true
rules=$(sudo pfctl -a com.apple/wgtoggle -s rules 2>/dev/null)
grep -q "no state" <<< "$rules" || fail "pass rules keep state"
"$W" killswitch verify > /dev/null || fail "freshly loaded rules don't verify"
# rules changed behind WGToggle's back are noticed (the app checks this every minute and reloads)
echo "block drop out quick inet from any to 192.0.2.77" | sudo pfctl -q -a com.apple/wgtoggle -f -
if "$W" killswitch verify > /dev/null 2>&1; then fail "tampered rules passed verification"; fi
"$W" killswitch apply > /dev/null
"$W" killswitch verify > /dev/null || fail "reloaded rules don't verify"
# another firewall's "pass … quick" checked before Apple's anchors would win over ours: reported, not hidden
# (pf wants filter rules after scrub/nat/rdr, so it goes right before Apple's anchor line)
awk '/^anchor "com.apple\/\*"/ { print "pass out quick inet proto udp from any to 192.0.2.250 port 9 no state" } { print }' /etc/pf.conf \
  | sudo pfctl -q -f - 2>/dev/null || fail "couldn't load a test rule ahead of Apple's anchors"
"$W" killswitch apply > /dev/null   # loading the main ruleset may have reset the anchors
out=$("$W" killswitch verify 2>&1) && fail "a rule ahead of ours passed verification"
grep -q "bypassed" <<< "$out" || fail "override not reported: $out"
sudo pfctl -q -f /etc/pf.conf 2>/dev/null || fail "couldn't restore /etc/pf.conf"
"$W" killswitch apply > /dev/null
"$W" killswitch verify > /dev/null || fail "rules don't verify after the other rule is gone"
reachable() { for i in 1 2 3; do curl -sm10 -o /dev/null "$1" && return 0; sleep 2; done; return 1; }   # runner networks hiccup
reachable https://example.com || fail "kill switch blocked unrelated internet"
rules=$(sudo pfctl -a com.apple/wgtoggle -s rules 2>/dev/null)
grep -q "block return out quick inet from any to 1.1.1.1" <<< "$rules" || fail "no block rule for the down tunnel: $rules"
! grep -qE "on (en|bridge)[0-9]" <<< "$rules" || fail "rules name physical interfaces (new adapters wouldn't be covered)"
# while ks is up, its network may leave only through ks's own interface (not through any other VPN)
"$W" up ks
KS_IF=$(route -n get 1.1.1.1 | awk '/interface:/ {print $2}')
rules=$(sudo pfctl -a com.apple/wgtoggle -s rules 2>/dev/null)
grep -q "pass out quick on $KS_IF inet from any to 1.1.1.1" <<< "$rules" || fail "rules not bound to ks's interface $KS_IF: $rules"
[[ "$(grep -c "^pass out quick on utun" <<< "$rules")" == 1 ]] || fail "another tunnel interface is allowed too: $rules"
"$W" down ks
grep -q "pass out quick on utun" <<< "$(sudo pfctl -a com.apple/wgtoggle -s rules 2>/dev/null)" && fail "rules still allow the old interface after down"
# pf flushed behind our back: the status check notices
sudo pfctl -a com.apple/wgtoggle -F rules 2>/dev/null
echo "== kill switch, IPv6: packets to a protected IPv6 network can't leave through another interface"
cat >> "$CONF_DIR/ks.conf" <<CONF

[Peer]
PublicKey = $("$W" genkey | "$W" pubkey)
AllowedIPs = fd99:77::/64
CONF
"$W" killswitch apply > /dev/null
cat > "$CONF_DIR/v6t.conf" <<CONF
[Interface]
PrivateKey = $("$W" genkey)
Address = fd98::2/128

[Peer]
PublicKey = $("$W" genkey | "$W" pubkey)
Endpoint = 127.0.0.1:51830
AllowedIPs = fd98:1::/64
CONF
chmod 600 "$CONF_DIR/v6t.conf"
"$W" up v6t
V6IF=$(route -n get -inet6 fd98:1::1 | awk '/interface:/ {print $2}')
[[ "$V6IF" == utun* ]] || fail "v6t's interface not found ($V6IF)"
sudo route -q -n add -inet6 fd99:77::/64 -interface "$V6IF"
before=$(sudo pfctl -a com.apple/wgtoggle -vs rules | grep -A1 "to fd99:77::/64" | grep -A1 block | sed -n 's/.*Packets: \([0-9]*\).*/\1/p' | head -1)
ping6 -c 3 -i 0.2 fd99:77::5 > /dev/null 2>&1 || true
after=$(sudo pfctl -a com.apple/wgtoggle -vs rules | grep -A1 "to fd99:77::/64" | grep -A1 block | sed -n 's/.*Packets: \([0-9]*\).*/\1/p' | head -1)
echo "IPv6 block rule packets: ${before:-0} -> ${after:-0}"
[ "${after:-0}" -gt "${before:-0}" ] || fail "IPv6 packets to the protected network weren't blocked by pf"
sudo route -q -n delete -inet6 fd99:77::/64 > /dev/null 2>&1 || true
"$W" down v6t; rm -f "$CONF_DIR/v6t.conf"
echo "== full-tunnel kill switch (strict): an existing connection outside the tunnel is cut"
# Every IPv4 network except 1.1.1.1 (and all of IPv6) is an exception, so the runner keeps working while
# strict full-tunnel protection really loads; 1.1.1.1 stands for "the internet".
"$W" killswitch disable > /dev/null
cat > "$CONF_DIR/fullt.conf" <<CONF
[Interface]
PrivateKey = $("$W" genkey)
Address = 10.86.0.2/32

[Peer]
PublicKey = $("$W" genkey | "$W" pubkey)
Endpoint = 127.0.0.1:51850
AllowedIPs = 0.0.0.0/0, ::/0
CONF
chmod 600 "$CONF_DIR/fullt.conf"
EXC=$(python3 -c "import ipaddress; print(' '.join(str(n) for n in ipaddress.ip_network('0.0.0.0/0').address_exclude(ipaddress.ip_network('1.1.1.1/32'))))")
"$W" killswitch allow $EXC ::/1 8000::/1 > /dev/null
"$W" killswitch mode strict > /dev/null
TOKEN_TEST=$(sudo pfctl -E 2>&1 | sed -n 's/.*Token : //p')
echo "pass out quick proto tcp from any to 1.1.1.1 port 80 keep state" | sudo pfctl -q -a com.apple/zz-wgtoggle-test -f -
rm -f /tmp/ks-ready /tmp/ks-go /tmp/ks-result
python3 - <<'PY' &
import os, socket, time
s = socket.create_connection(("1.1.1.1", 80), timeout=8)
open("/tmp/ks-ready", "w").close()
while not os.path.exists("/tmp/ks-go"): time.sleep(0.2)
try:
    s.settimeout(6); s.sendall(b"GET / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n")
    r = "got" if s.recv(100) else "closed"
except Exception as e:
    r = "blocked " + type(e).__name__
open("/tmp/ks-result", "w").write(r)
PY
for i in $(seq 1 40); do [ -e /tmp/ks-ready ] && break; sleep 0.25; done
sudo pfctl -s states 2>/dev/null | grep -q "1.1.1.1:80" || fail "test setup: no pf state for the test connection"
"$W" killswitch on fullt > /dev/null || fail "full-tunnel kill switch didn't load"
! sudo pfctl -s states 2>/dev/null | grep -q "1.1.1.1:80" || fail "pf state survived full-tunnel protection"
touch /tmp/ks-go; wait
[[ "$(cat /tmp/ks-result)" != got ]] || fail "a connection opened before full-tunnel protection still got through"
echo "existing connection (full tunnel): $(cat /tmp/ks-result)"
grep -q "block return out quick all" <<< "$(sudo pfctl -a com.apple/wgtoggle -s rules 2>/dev/null)" || fail "full-tunnel block rule missing"
reachable https://example.com || fail "exceptions not honoured"
"$W" killswitch disable > /dev/null
"$W" killswitch disallow $EXC ::/1 8000::/1 > /dev/null
"$W" killswitch mode standard > /dev/null
sudo pfctl -q -a com.apple/zz-wgtoggle-test -F all; sudo pfctl -q -X "$TOKEN_TEST" 2>/dev/null || true
rm -f "$CONF_DIR/fullt.conf"

"$W" killswitch disable
curl -sm8 -o /dev/null https://1.1.1.1 || fail "still blocked after turning the kill switch off"
grep -q "not active" <<< "$("$W" killswitch status)" || fail "kill switch still reported active"
[ -z "$(sudo pfctl -a com.apple/wgtoggle -s rules 2>/dev/null)" ] || fail "rules left in the anchor after turning off"
[ ! -e /var/run/wgtoggle-killswitch ] || fail "state left after turning off"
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

echo "== kill switch enforced from startup (simulated: the LaunchDaemon's command)"
"$W" killswitch on ci > /dev/null
"$W" killswitch boot on
[ -f /Library/LaunchDaemons/com.wgtoggle.killswitch.plist ] || fail "boot LaunchDaemon not installed"
plutil -lint /Library/LaunchDaemons/com.wgtoggle.killswitch.plist > /dev/null || fail "boot plist invalid"
sudo grep -qx "net:10.99.1.0/24" /var/db/wgtoggle-killswitch.boot || fail "boot policy missing ci's network: $(sudo cat /var/db/wgtoggle-killswitch.boot)"
! sudo grep -q "@utun" /var/db/wgtoggle-killswitch.boot || fail "boot policy names interfaces (at startup every tunnel is down)"
# a server known only by name: the startup run resolves it again (its address may have changed)
echo "host:udp:51860:localhost=192.0.2.201" | sudo tee -a /var/db/wgtoggle-killswitch.boot > /dev/null
# once WGToggle loaded its own policy after startup, a startup run (e.g. on a DNS change) leaves it alone
sudo /usr/bin/lockf -k -t 30 /var/run/wgtoggle-root.lock /bin/bash /Library/PrivilegedHelperTools/wgtoggle/killswitch.sh --boot | grep -q "leaving it" || fail "boot run overrode the app's policy"
# simulate a fresh start: no runtime state, empty anchor
sudo rm -f /var/run/wgtoggle-killswitch /var/run/wgtoggle-killswitch.source /var/run/wgtoggle-killswitch.sum
sudo pfctl -q -a com.apple/wgtoggle -F all
sudo /usr/bin/lockf -k -t 30 /var/run/wgtoggle-root.lock /bin/bash /Library/PrivilegedHelperTools/wgtoggle/killswitch.sh --boot > /dev/null
rules=$(sudo pfctl -a com.apple/wgtoggle -s rules 2>/dev/null)
grep -q "block return out quick inet from any to 10.99.1.0/24" <<< "$rules" || fail "boot run didn't load the rules"
grep -q "to 127.0.0.1 port = 51860" <<< "$rules" || fail "boot run didn't resolve the server known by name: $rules"
! grep -q "192.0.2.201" <<< "$rules" || fail "boot run kept the server's old address next to the new one: $rules"
grep -q "/usr/bin/lockf" /Library/LaunchDaemons/com.wgtoggle.killswitch.plist || fail "boot run doesn't take the root lock"
"$W" killswitch boot off
[ ! -f /Library/LaunchDaemons/com.wgtoggle.killswitch.plist ] || fail "boot LaunchDaemon left behind"
"$W" killswitch disable > /dev/null
grep -q "bottles\|local Homebrew" /Library/PrivilegedHelperTools/wgtoggle/PROVENANCE || fail "no provenance record"
cat /Library/PrivilegedHelperTools/wgtoggle/PROVENANCE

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
