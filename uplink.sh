#!/bin/bash
# Give the stick internet through this laptop when it has no LTE (no SIM, no signal).
# Opens a SOCKS5 proxy on the stick (127.0.0.1:1080) that exits through this machine;
# stickmitm uses it automatically while there is no default route. Ctrl-C to stop.
# usage: ./uplink.sh [user@host]
set -euo pipefail
HOST=${1:-user@192.168.5.1}
# The stick has no RTC battery: bring its clock in line first (TLS needs it).
ssh "$HOST" "timedatectl show -p NTPSynchronized --value | grep -q yes || sudo date -u -s @$(date +%s) >/dev/null"
echo "uplink up: stick → $(hostname) (Ctrl-C to stop)"
exec ssh -N -o ExitOnForwardFailure=yes -o ServerAliveInterval=15 -R 127.0.0.1:1080 "$HOST"
