#!/bin/bash
# End-to-end self-test, run ON the stick as root (after ./deploy.sh):
#   ssh user@192.168.5.1 'sudo bash -s' < scripts/selftest.sh
#
# A fake "phone" lives in a network namespace behind a veth pair, and a second
# mitmstick instance (own ports, own nftables table, temp data dir) treats that veth
# like the Wi-Fi hotspot. Exercises the real kernel path: nftables DNAT,
# SO_ORIGINAL_DST, DNS interception, TLS interception, plain HTTP, the port guard,
# and timed-capture stop. The production service on wlan0 is not touched.
set -euo pipefail
BIN=${BIN:-/usr/local/bin/mitmstick}
NS=smphone
DIR=$(mktemp -d)
PID=
pass=0; fail=0
ok()  { echo "  ok    $*"; pass=$((pass+1)); }
bad() { echo "  FAIL  $*"; fail=$((fail+1)); }
cleanup() {
  [ -n "$PID" ] && kill "$PID" 2>/dev/null && wait "$PID" 2>/dev/null || true
  ip netns del $NS 2>/dev/null || true
  ip link del smtest0 2>/dev/null || true
  rm -rf "$DIR" /etc/netns/$NS
}
trap cleanup EXIT
cleanup; DIR=$(mktemp -d)

ip link add smtest0 type veth peer name smphone0
ip netns add $NS
ip link set smphone0 netns $NS
ip addr add 10.77.0.1/24 dev smtest0
ip link set smtest0 up
ip netns exec $NS ip addr add 10.77.0.2/24 dev smphone0
ip netns exec $NS ip link set smphone0 up
ip netns exec $NS ip link set lo up
ip netns exec $NS ip route add default via 10.77.0.1
mkdir -p /etc/netns/$NS
echo "nameserver 10.77.0.1" > /etc/netns/$NS/resolv.conf
phone() { ip netns exec $NS "$@"; }

WIFI_IFACE=smtest0 DATA_DIR="$DIR" NFT_TABLE=mitmstick_selftest UI_PASSWORD=selftest MDNS_NAME=off \
HTTP_PORT=18080 HTTPS_PORT=18443 PROXY_PORT=19080 DNS_PORT=19053 \
DNS_UPSTREAM=127.0.0.1:53 "$BIN" >"$DIR/log" 2>&1 &
PID=$!
for i in $(seq 50); do curl -sf -o /dev/null http://127.0.0.1:18080/ && break; sleep 0.2; done

API="curl -sf -u x:selftest -H X-Mitmstick:1"
echo "mitmstick self-test ($($BIN -version))"

phone curl -sf -o "$DIR/ca.pem" http://10.77.0.1:18080/ca.pem && grep -q "BEGIN CERTIFICATE" "$DIR/ca.pem" \
  && ok "phone downloads the CA from the install page" || bad "CA download"
code=$(curl -s -o /dev/null -w '%{http_code}' http://127.0.0.1:18080/api/status)
[ "$code" = 401 ] && ok "dashboard API needs the password" || bad "API without password returned $code"

$API -d '{"minutes":2}' http://127.0.0.1:18080/api/capture/start >"$DIR/start.json" \
  && ok "capture started" || bad "start capture"
SID=$(sed -n 's/.*"id":"\([0-9-]*\)".*/\1/p' "$DIR/start.json")

out=$(phone curl -s --max-time 20 --cacert "$DIR/ca.pem" https://example.com/ || true)
echo "$out" | grep -q "Example Domain" && ok "HTTPS through the proxy with the stick CA (DNS + TLS + DNAT)" \
  || bad "HTTPS via proxy: $(echo "$out" | head -c 200)"
out=$(phone curl -s --max-time 20 http://example.com/ || true)
echo "$out" | grep -q "Example Domain" && ok "plain HTTP through the proxy" || bad "plain HTTP"
phone curl -s --max-time 20 -o /dev/null https://example.com/ 2>/dev/null \
  && bad "curl without the CA should fail" || ok "client without the CA rejects the certificate"
sleep 1

flows=$($API "http://127.0.0.1:18080/api/sessions/$SID/flows")
echo "$flows" | grep -q '"url":"https://example.com/"' && echo "$flows" | grep -q '"status":200' \
  && ok "HTTPS request recorded" || bad "HTTPS flow not recorded"
echo "$flows" | grep -q '"kind":"dns"' && ok "DNS query recorded" || bad "DNS flow not recorded"
echo "$flows" | grep -q '"kind":"tls-fail"' && ok "rejected handshake recorded" || bad "tls-fail not recorded"
FID=$(echo "$flows" | grep -o '"id":[0-9]*,"rev":[0-9]*,"kind":"http","state":"done"[^}]*"url":"https://example.com/"' | head -1 | sed 's/"id":\([0-9]*\).*/\1/')
[ -n "$FID" ] && $API "http://127.0.0.1:18080/api/sessions/$SID/flows/$FID/body/res" | grep -q "Example Domain" \
  && ok "response body stored and decoded" || bad "response body"
$API -o "$DIR/s.har" "http://127.0.0.1:18080/api/sessions/$SID/har" && grep -q '"entries":\[{' "$DIR/s.har" \
  && ok "HAR export" || bad "HAR export"

$API -X POST http://127.0.0.1:18080/api/capture/stop >/dev/null && ok "capture stopped" || bad "stop"
out=$(phone curl -s --max-time 5 --cacert "$DIR/ca.pem" https://example.com/ 2>&1 || true)
echo "$out" | grep -q "Example Domain" && bad "still intercepting after stop" || ok "no interception after stop"

echo "$pass passed, $fail failed"
[ "$fail" = 0 ] || { echo "--- log"; cat "$DIR/log"; exit 1; }
