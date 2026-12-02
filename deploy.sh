#!/bin/bash
# Build stickmitm for the OpenStick (linux/arm64) and install it over SSH.
# usage: ./deploy.sh [user@host]   (default: user@192.168.5.1, the USB link)
set -euo pipefail
HOST=${1:-user@192.168.5.1}
ROOT=$(cd "$(dirname "$0")" && pwd)
STAGE=$(mktemp -d); trap 'rm -rf "$STAGE"' EXIT

VERSION=$(git -C "$ROOT" describe --always --dirty 2>/dev/null || echo dev)
echo "building stickmitm $VERSION (linux/arm64)"
(cd "$ROOT" && CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -trimpath \
  -ldflags="-s -w -X main.version=$VERSION -X main.buildUnix=$(date +%s)" -o "$STAGE/stickmitm" .)
cp "$ROOT/deploy/stickmitm.service" "$ROOT/deploy/stickmitm.env.example" "$STAGE/"

COPYFILE_DISABLE=1 tar czf - -C "$STAGE" . | ssh "$HOST" 'set -e
  tmp=$(mktemp -d); tar xzf - -C "$tmp" 2>/dev/null
  sudo install -m 755 "$tmp/stickmitm" /usr/local/bin/stickmitm
  sudo install -m 644 "$tmp/stickmitm.service" /etc/systemd/system/stickmitm.service
  if [ ! -f /etc/stickmitm.env ]; then
    pw=$(tr -dc A-Za-z0-9 </dev/urandom | head -c 16)
    # Fill it in inside the private temp dir and install it with 0600, so the
    # password is never in a world-readable file, not even briefly.
    (umask 077; sed "s/^UI_PASSWORD=.*/UI_PASSWORD=$pw/" "$tmp/stickmitm.env.example" >"$tmp/stickmitm.env")
    sudo install -m 600 -o root -g root "$tmp/stickmitm.env" /etc/stickmitm.env
    echo "created /etc/stickmitm.env with a random dashboard password"
  fi
  rm -rf "$tmp"
  sudo systemctl daemon-reload
  sudo systemctl enable stickmitm >/dev/null 2>&1
  sudo systemctl restart stickmitm
  sleep 2
  echo "stickmitm: $(systemctl is-active stickmitm) ($(/usr/local/bin/stickmitm -version))"
  ip=$(ip -4 -o addr show "$(sudo sed -n "s/^WIFI_IFACE=//p" /etc/stickmitm.env | grep . || echo wlan0)" | awk "{print \$4}" | cut -d/ -f1)
  echo "join the hotspot, then open  http://$ip/  (dashboard: http://$ip/app)"
  echo "dashboard password: $(sudo sed -n "s/^UI_PASSWORD=//p" /etc/stickmitm.env)"'
