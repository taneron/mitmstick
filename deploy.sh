#!/bin/bash
# Build mitmstick for the OpenStick (linux/arm64) and install it over SSH.
# usage: ./deploy.sh [user@host]   (default: user@192.168.5.1, the USB link)
set -euo pipefail
HOST=${1:-user@192.168.5.1}
ROOT=$(cd "$(dirname "$0")" && pwd)
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT

VERSION=$(git -C "$ROOT" describe --always --dirty 2>/dev/null || echo dev)
echo "building mitmstick $VERSION (linux/arm64)"
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags="-s -w -X main.version=$VERSION -X main.buildUnix=$(date +%s)" -o "$STAGE/mitmstick" .)
cp "$ROOT/deploy/mitmstick.service" "$ROOT/deploy/mitmstick.env.example" "$STAGE/"

COPYFILE_DISABLE=1 tar czf - -C "$STAGE" . | ssh "$HOST" 'set -e
  tmp=$(mktemp -d); tar xzf - -C "$tmp" 2>/dev/null
  # Upgrading from the old name (stickmitm): keep the password, the CA and the sessions,
  # so phones that already trust the CA keep working.
  if [ -f /etc/systemd/system/stickmitm.service ]; then
    sudo systemctl disable --now stickmitm >/dev/null 2>&1 || true
    if [ -f /etc/stickmitm.env ] && [ ! -f /etc/mitmstick.env ]; then sudo mv /etc/stickmitm.env /etc/mitmstick.env; fi
    if [ -d /var/lib/stickmitm ] && [ ! -e /var/lib/mitmstick ]; then sudo mv /var/lib/stickmitm /var/lib/mitmstick; fi
    sudo rm -f /etc/systemd/system/stickmitm.service /usr/local/bin/stickmitm
    echo "migrated from stickmitm (password, CA and sessions kept)"
  fi
  sudo install -m 755 "$tmp/mitmstick" /usr/local/bin/mitmstick
  sudo install -m 644 "$tmp/mitmstick.service" /etc/systemd/system/mitmstick.service
  if [ ! -f /etc/mitmstick.env ]; then
    pw=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 16)
    # Fill it in inside the private temp dir and install it with 0600, so the
    # password is never in a world-readable file, not even briefly.
    (umask 077; sed "s/^UI_PASSWORD=.*/UI_PASSWORD=$pw/" "$tmp/mitmstick.env.example" >"$tmp/mitmstick.env")
    sudo install -m 600 -o root -g root "$tmp/mitmstick.env" /etc/mitmstick.env
    echo "created /etc/mitmstick.env with a random dashboard password"
  fi
  rm -rf "$tmp"
  # mitmstick answers <name>.local over mDNS itself. This also lets the hotspot dnsmasq
  # answer it over plain DNS, for devices that do not use mDNS (takes effect the next
  # time the hotspot starts).
  wifi=$(sudo sed -n "s/^WIFI_IFACE=//p" /etc/mitmstick.env | grep . || echo wlan0)
  name=$(sudo sed -n "s/^MDNS_NAME=//p" /etc/mitmstick.env | grep . || echo mitmstick)
  name=${name%.}; name=${name%.local}
  case "$name" in
    off|none|-) sudo rm -f /etc/NetworkManager/dnsmasq-shared.d/mitmstick.conf ;;
    *) if [ -d /etc/NetworkManager ]; then
         sudo mkdir -p /etc/NetworkManager/dnsmasq-shared.d
         echo "interface-name=$name.local,$wifi/4" | sudo tee /etc/NetworkManager/dnsmasq-shared.d/mitmstick.conf >/dev/null
       fi ;;
  esac
  sudo systemctl daemon-reload
  sudo systemctl enable mitmstick >/dev/null 2>&1
  sudo systemctl restart mitmstick
  sleep 2
  echo "mitmstick: $(systemctl is-active mitmstick) ($(/usr/local/bin/mitmstick -version))"
  ip=$(ip -4 -o addr show "$(sudo sed -n "s/^WIFI_IFACE=//p" /etc/mitmstick.env | grep . || echo wlan0)" | awk "{print \$4}" | cut -d/ -f1)
  case "$name" in off|none|-) ;; *) echo "join the hotspot, then open  http://$name.local/  (or http://$ip/)";; esac
  echo "dashboard: http://$ip/app"
  echo "dashboard password: $(sudo sed -n "s/^UI_PASSWORD=//p" /etc/mitmstick.env)"'
