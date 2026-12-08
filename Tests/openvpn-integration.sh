#!/bin/bash
# Real OpenVPN end to end (CI runner with passwordless sudo): builds a PKI, starts real OpenVPN servers on
# 127.0.0.1 and connects through `wgtoggle` with every login type: certificate only, username/password,
# static challenge (OTP), dynamic challenge (CRV1), encrypted private key; then wrong password, pushed
# split DNS and routes, and the same via the passwordless helper. Needs: openvpn, ./build.sh done.
set -euo pipefail
cd "$(dirname "$0")/.."
APP="$PWD/build/WGToggle.app"
W="$APP/Contents/Resources/wgtoggle"
OVPN=$(command -v openvpn || echo "$(brew --prefix)/sbin/openvpn")
SSL=$(ls "$(brew --prefix)"/opt/openssl*/bin/openssl 2>/dev/null | head -1); SSL=${SSL:-/usr/bin/openssl}
CDIR="$(brew --prefix)/etc/openvpn"
T=$(mktemp -d /tmp/ovpnit.XXXXXX); chmod 755 "$T"
fail() { echo "FAIL: $*" >&2; for f in "$T"/srv-*.log; do echo "--- $f"; sudo tail -30 "$f" || true; done; exit 1; }
state() { "$W" status --json | python3 -c "import json,sys; print({t['name']: t['state'] for t in json.load(sys.stdin)['tunnels']}.get('$1', 'missing'))"; }
cleanup() { for p in "$T"/srv-*.pid; do [ -f "$p" ] && sudo kill "$(cat "$p")" 2>/dev/null || true; done; }
trap cleanup EXIT

echo "== PKI"
cd "$T"
$SSL req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 2 -subj /CN=wgtoggle-test-ca 2>/dev/null
cat > srv.ext <<X
extendedKeyUsage=serverAuth
keyUsage=digitalSignature,keyEncipherment
X
cat > cli.ext <<X
extendedKeyUsage=clientAuth
keyUsage=digitalSignature
X
$SSL req -newkey rsa:2048 -nodes -keyout server.key -out server.csr -subj /CN=server 2>/dev/null
$SSL x509 -req -in server.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out server.crt -days 2 -extfile srv.ext 2>/dev/null
$SSL req -newkey rsa:2048 -nodes -keyout client.key -out client.csr -subj /CN=client1 2>/dev/null
$SSL x509 -req -in client.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client.crt -days 2 -extfile cli.ext 2>/dev/null
$SSL req -newkey rsa:2048 -keyout client2.key -passout pass:keypass -out client2.csr -subj /CN=client2 2>/dev/null
$SSL x509 -req -in client2.csr -CA ca.crt -CAkey ca.key -CAcreateserial -out client2.crt -days 2 -extfile cli.ext 2>/dev/null
grep -q ENCRYPTED client2.key || fail "client2 key not encrypted"

echo "== servers"
cat > verify.sh <<'X'
#!/bin/bash
# alice/secret plain; alice SCRV1 secret + OTP 123456; bob/secret then CRV1 challenge answered with 4321
u=$(sed -n 1p "$1"); p=$(sed -n 2p "$1")
b64() { echo "$1" | base64 -D 2>/dev/null; }
case "$p" in
  SCRV1:*) IFS=: read -r _ pw otp <<< "$p"; [ "$u" = alice ] && [ "$(b64 "$pw")" = secret ] && [ "$(b64 "$otp")" = 123456 ] && exit 0; exit 1 ;;
  CRV1::*) [ "$u" = bob ] && [ "${p##*::}" = 4321 ] && exit 0; exit 1 ;;
esac
[ "$u" = alice ] && [ "$p" = secret ] && exit 0
if [ "$u" = bob ] && [ "$p" = secret ]; then
  echo "CRV1:R,E:sid-123:$(printf bob | base64):Enter PIN" > "$auth_failed_reason_file"; exit 1
fi
exit 1
X
chmod 755 verify.sh
common="proto udp
dev tun
ca $T/ca.crt
cert $T/server.crt
key $T/server.key
dh none
topology subnet
keepalive 2 10
verb 3"
cat > srv-a.conf <<X
port 11941
$common
server 10.77.0.0 255.255.255.0
push "route 10.77.10.0 255.255.255.0"
push "dhcp-option DNS 10.77.0.1"
push "dhcp-option DOMAIN ovpn-a.test"
X
cat > srv-b.conf <<X
port 11942
$common
server 10.78.0.0 255.255.255.0
push "route 10.78.10.0 255.255.255.0"
verify-client-cert none
username-as-common-name
script-security 2
auth-user-pass-verify $T/verify.sh via-file
X
for s in a b; do sudo "$OVPN" --config "$T/srv-$s.conf" --daemon "srv-$s" --writepid "$T/srv-$s.pid" --log "$T/srv-$s.log"; done
sleep 3

echo "== client configs"
mkdir -p "$CDIR"
client() {   # client NAME PORT [extra lines…]
  local n=$1 port=$2; shift 2
  { echo "client"; echo "dev tun"; echo "proto udp"; echo "remote 127.0.0.1 $port"; echo "nobind"; echo "remote-cert-tls server"
    echo "connect-retry 1"; echo "verb 3"; echo "ca ca.crt"; for l in "$@"; do echo "$l"; done; } > "$T/$n.ovpn"
}
client ovpn-cert 11941 "cert client.crt" "key client.key"
client ovpn-key 11941 "cert client2.crt" "key client2.key"
client ovpn-pass 11942 "auth-user-pass"
client ovpn-otp 11942 "auth-user-pass" 'static-challenge "Enter OTP" 0'
client ovpn-crv 11942 "auth-user-pass"
# same as the app's import: referenced cert/key files get inlined
for n in ovpn-cert ovpn-key ovpn-pass ovpn-otp ovpn-crv; do "$W" import "$T/$n.ovpn" || fail "import $n"; done
grep -q "<ca>" "$CDIR/ovpn-cert.ovpn" || fail "import didn't inline the CA"
cd - > /dev/null

up_down() {   # up_down NAME [env…]: connect, check, disconnect
  local n=$1; shift
  env "$@" "$W" up "$n" || fail "$n: up"
  [[ "$(state "$n")" == up ]] || fail "$n: not up"
  "$W" down "$n" || fail "$n: down"
  sleep 1
  [[ "$(state "$n")" == down ]] || fail "$n: still up after down"
  echo "ok  $n"
}

echo "== certificate only, pushed routes and split DNS"
"$W" up ovpn-cert || fail "ovpn-cert up"
[[ "$(state ovpn-cert)" == up ]] || fail "ovpn-cert not up"
grep -q "10.77.10" <<< "$(netstat -rn -f inet)" || fail "pushed route missing"
[[ "$(cat /etc/resolver/ovpn-a.test 2>/dev/null)" == "nameserver 10.77.0.1" ]] || fail "pushed DNS not applied as split DNS"
grep -q '"rxBytes"' <<< "$("$W" status --json)" || fail "no traffic counters"
grep -q "10.77.10.0/24" <<< "$("$W" routes)" && true
"$W" down ovpn-cert || fail "ovpn-cert down"
sleep 1
[[ ! -e /etc/resolver/ovpn-a.test ]] || fail "resolver left after disconnect"
echo "ok  ovpn-cert"

echo "== daemon log is private; a stale pid file never makes another process 'the tunnel'"
[[ "$(sudo stat -f %Lp /var/run/wgtoggle-ovpn/ovpn-cert.log)" == 600 ]] || fail "daemon log isn't 0600"
sleep 300 & SLEEPER=$!
echo "$SLEEPER" | sudo tee /var/run/wgtoggle-ovpn/ovpn-cert.pid > /dev/null
[[ "$(state ovpn-cert)" == down ]] || fail "reused PID reported as a running tunnel"
"$W" down ovpn-cert > /dev/null 2>&1 || true
kill -0 "$SLEEPER" || fail "down signalled an unrelated process"
kill "$SLEEPER"; sudo rm -f /var/run/wgtoggle-ovpn/ovpn-cert.pid
echo "ok  pid identity"

echo "== option policy"
printf 'client\ndev tun\nremote 127.0.0.1 11941\nstatus /tmp/wgt-status\n' > "$T/bad.ovpn"
if "$W" import "$T/bad.ovpn" 2> /dev/null; then fail "config with 'status FILE' imported"; fi
echo "ok  refused at import"

echo "== logins"
up_down ovpn-key WGTOGGLE_OVPN_KEY_PASSPHRASE=keypass
up_down ovpn-pass WGTOGGLE_OVPN_USERNAME=alice WGTOGGLE_OVPN_PASSWORD=secret
up_down ovpn-otp WGTOGGLE_OVPN_USERNAME=alice WGTOGGLE_OVPN_PASSWORD=secret WGTOGGLE_OVPN_OTP=123456
up_down ovpn-crv WGTOGGLE_OVPN_USERNAME=bob WGTOGGLE_OVPN_PASSWORD=secret WGTOGGLE_OVPN_CHALLENGE=4321

if [ -n "${MIXED_MINUTES:-}" ]; then
  echo "== mixed protocols: OpenVPN and two WireGuard tunnels up together for $MIXED_MINUTES min, with CPU and memory"
  WGD="$(brew --prefix)/etc/wireguard"; mkdir -p "$WGD"
  KA=$("$W" genkey); KB=$("$W" genkey); PA=$(echo "$KA" | "$W" pubkey); PB=$(echo "$KB" | "$W" pubkey)
  printf '[Interface]\nPrivateKey = %s\nListenPort = 51921\nAddress = 10.85.0.1/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:51922\nAllowedIPs = 10.85.1.0/24\nPersistentKeepalive = 1\n' "$KA" "$PB" > "$WGD/mixa.conf"
  printf '[Interface]\nPrivateKey = %s\nListenPort = 51922\nAddress = 10.85.2.1/32\n\n[Peer]\nPublicKey = %s\nEndpoint = 127.0.0.1:51921\nAllowedIPs = 10.85.3.0/24\nPersistentKeepalive = 1\n' "$KB" "$PA" > "$WGD/mixb.conf"
  chmod 600 "$WGD"/mix?.conf
  "$W" up ovpn-cert; "$W" up mixa mixb
  # the tunnel daemons, plus the WGToggle app when it's running (a self-hosted run with the app open)
  pids() { echo "$(sudo cat /var/run/wgtoggle-ovpn/ovpn-cert.pid) $(pgrep -x wireguard-go | tr '\n' ' ') $(pgrep -x WGToggle | tr '\n' ' ')"; }
  rss() { ps -o rss= -p "$(pids | xargs | tr ' ' ',')" | awk '{s+=$1} END {print s}'; }
  cpu() { ps -o time= -p "$(pids | xargs | tr ' ' ',')" | awk -F'[:.]' '{s+=$1*60+$2} END {print s}'; }
  rx() { "$W" status --json | python3 -c "import json,sys; print(sum(t.get('rxBytes',0) for t in json.load(sys.stdin)['tunnels'] if t['name']=='$1'))"; }
  # each WireGuard tunnel: a status record with a real, recent handshake, and received bytes still growing
  wgrx() { awk -v n="$1" -v now="$(date +%s)" '$1 == n { if ($3 > 0 && now - $3 <= 180) { print $4; found=1 } } END { if (!found) print "none" }' <<< "$2"; }
  RSS0=$(rss); CPU0=$(cpu); RSSMAX=$RSS0; OV0=$(rx ovpn-cert); START=$(date +%s); END=$(( START + MIXED_MINUTES * 60 ))
  RXA=0; RXB=0
  while [ "$(date +%s)" -lt "$END" ]; do
    sleep 30
    for n in ovpn-cert mixa mixb; do [[ "$(state $n)" == up ]] || fail "$n dropped during the mixed run"; done
    st=$(sudo "$APP/Contents/MacOS/WGToggle" wgcore status)
    a=$(wgrx mixa "$st"); b=$(wgrx mixb "$st")
    [[ "$a" != none && "$b" != none ]] || fail "a WireGuard tunnel has no record or no handshake in the last 3 minutes: $st"
    [[ "$a" -gt "$RXA" && "$b" -gt "$RXB" ]] || fail "a WireGuard tunnel received nothing since the last check (mixa $RXA -> $a, mixb $RXB -> $b)"
    RXA=$a; RXB=$b
    r=$(rss); [ "$r" -gt "$RSSMAX" ] && RSSMAX=$r
  done
  OV1=$(rx ovpn-cert); RSS1=$(rss); CPU1=$(cpu); SECS=$(( $(date +%s) - START ))
  [ "$OV1" -gt "$OV0" ] || fail "no OpenVPN traffic during the mixed run"
  echo "mixed run: ${SECS}s, OpenVPN received $((OV1 - OV0)) bytes; tunnel processes: memory ${RSS0} KB -> ${RSS1} KB (max ${RSSMAX} KB), CPU $((CPU1 - CPU0)) s"
  [ "$RSS1" -le $(( RSS0 * 2 + 20480 )) ] || fail "tunnel processes' memory grew from ${RSS0} KB to ${RSS1} KB"
  # CPU: at most MIXED_MAX_CPU percent of one core on average (idle tunnels with 1 s keepalives use far less)
  [ $(( (CPU1 - CPU0) * 100 )) -le $(( SECS * ${MIXED_MAX_CPU:-10} )) ] || fail "tunnel processes used $((CPU1 - CPU0)) s CPU in ${SECS} s (limit ${MIXED_MAX_CPU:-10}%)"
  "$W" down mixa mixb ovpn-cert
  rm -f "$WGD"/mix?.conf
fi

echo "== wrong password"
if WGTOGGLE_OVPN_USERNAME=alice WGTOGGLE_OVPN_PASSWORD=nope "$W" up ovpn-pass; then fail "wrong password accepted"; fi
sleep 1
[[ "$(state ovpn-pass)" == down ]] || fail "daemon left running after a failed login"
echo "ok  wrong password rejected, daemon stopped"

echo "== passwordless helper"
"$APP/Contents/MacOS/WGToggle" --diagnose --print-installer > /tmp/wgt-ovpn-install.sh
sudo /bin/bash /tmp/wgt-ovpn-install.sh
[[ -f /etc/openvpn/ovpn-cert.ovpn && "$(stat -f %u /etc/openvpn/ovpn-cert.ovpn)" == 0 ]] || fail ".ovpn not migrated"
rm -f "$CDIR"/ovpn-*.ovpn
H=/Library/PrivilegedHelperTools/wgtoggle/wgtoggle-helper
[[ -x /Library/PrivilegedHelperTools/wgtoggle/openvpn ]] || fail "openvpn not bundled into the helper"
grep -q "PRIVATE KEY" <<< "$(sudo -n $H meta ovpn-key)" && fail "meta leaked key material"
grep -q "remote 127.0.0.1" <<< "$(sudo -n $H meta ovpn-key)" || fail "meta missing remote"
up_down ovpn-cert
up_down ovpn-pass WGTOGGLE_OVPN_USERNAME=alice WGTOGGLE_OVPN_PASSWORD=secret
sudo cp "$T/bad.ovpn" /etc/openvpn/ovpn-bad.ovpn && sudo chmod 600 /etc/openvpn/ovpn-bad.ovpn
if sudo -n $H ovpn-up ovpn-bad 2> /dev/null; then fail "helper started a refused config"; fi
sudo rm -f /etc/openvpn/ovpn-bad.ovpn
echo "ok  helper enforces the policy"
# root stop path: SIGTERM via the helper; the daemon's DNS script takes the root lock without deadlocking
"$W" up ovpn-cert || fail "ovpn-cert up (helper)"
[[ -e /etc/resolver/ovpn-a.test ]] || fail "split DNS missing (helper)"
sudo -n $H ovpn-down ovpn-cert || fail "helper ovpn-down"
for i in $(seq 1 40); do [[ "$(state ovpn-cert)" == down ]] && break; sleep 0.25; done
[[ "$(state ovpn-cert)" == down ]] || fail "helper ovpn-down didn't stop the daemon"
sleep 1
[[ ! -e /etc/resolver/ovpn-a.test ]] || fail "resolver left after a root stop"
echo "ok  root stop path"
sudo rm -f /etc/sudoers.d/wgtoggle && sudo rm -rf /Library/PrivilegedHelperTools/wgtoggle /etc/openvpn/ovpn-*.ovpn
echo "OPENVPN INTEGRATION PASSED"
