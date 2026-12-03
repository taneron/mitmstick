<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/wordmark-dark.svg">
    <img src="assets/wordmark.svg" alt="mitmstick" height="64">
  </picture>
</p>

<p align="center"><b>See what your apps really send.</b><br>
A pocket-sized Wi-Fi HTTPS inspector for phones, on a 4G USB stick.</p>

<p align="center">
  <img alt="Go" src="https://img.shields.io/badge/Go-single_binary-0b0b0c?style=flat-square&logo=go&logoColor=white">
  <img alt="Platform" src="https://img.shields.io/badge/runs_on-OpenStick_·_any_Linux_hotspot-0b0b0c?style=flat-square">
  <img alt="RAM" src="https://img.shields.io/badge/RAM-~11_MB-ee0000?style=flat-square">
</p>

<p align="center"><img src="assets/hero.png" alt="The mitmstick dashboard showing decrypted requests from a phone app, next to the certificate install page on a phone"></p>

mitmstick is a small, self-hosted HTTPS-intercepting proxy for finding out what a phone app sends.
It runs on an [OpenStick](https://github.com/taneron/openstick-setup) (UZ801 4G dongle on Debian)
or on any Linux box with a Wi-Fi hotspot. It is a single Go binary using about 11 MB of RAM, with no runtime dependencies.
Phones join its Wi-Fi, open **`http://mitmstick.local/`**, install its certificate, and you watch the traffic in the browser.

<p align="center"><img src="assets/how-it-works.svg" alt="How it works: the phone joins the stick's Wi-Fi; while a capture runs the stick logs DNS, mints a certificate per server name, records HTTP/1.1, HTTP/2, WebSocket and raw TCP, and forwards everything over LTE"></p>

## Features

- **Install page**: phones on the hotspot open `http://mitmstick.local/` (or `http://192.168.4.1/`) to install the stick's own root CA
  (an iOS profile, an Android `.crt` or a PEM file). The page also tells you whether the device trusts it yet.
- **Timed captures**: nothing is intercepted until you press *Start* in the dashboard. Each capture stops
  by itself after the chosen time, and you can limit it to selected devices.
- **Web UI**: lists flows (HTTP/1.1, HTTP/2, WebSocket messages, DNS queries, raw TCP/TLS) with headers and
  decoded bodies (gzip/br/zstd/deflate, JSON pretty-printing, images, hex). It also has a per-host summary,
  *Copy as cURL*, HAR export and a ZIP of the raw dump.
- **`mitmstick.local`**: a built-in mDNS responder answers the name on the hotspot, so nobody has to remember the IP.
- **Hotspot only**: the UI, proxy and DNS ports are firewalled to the Wi-Fi (and loopback). They are never
  reachable over LTE or Tailscale. The dashboard is password protected, because the app you are
  investigating sits on the same Wi-Fi.

<details>
<summary>The packet path in detail</summary>

```
 phone ──Wi-Fi──► stick (wlan0 192.168.4.1)
                   │  only while a capture runs (nftables table "mitmstick"):
                   │   udp/53  ─DNAT─► :9053  DNS forwarder ── logs queries + answers
                   │   tcp/*   ─DNAT─► :9080  transparent proxy
                   │                     ├─ TLS?  → cert for the SNI, signed by the stick CA
                   │                     │          → HTTP/1.1 / HTTP/2 / WebSocket, or raw decrypted stream
                   │                     ├─ HTTP? → proxied and recorded
                   │                     └─ other → raw TCP tunnel, bytes recorded
                   │   udp/443 → rejected (no QUIC, so apps fall back to TCP+TLS)
                   │   old TCP connections → reset, so apps reconnect through the proxy
                   │   IPv6 from the hotspot → rejected, so apps fall back to IPv4
                   └──► LTE (or the laptop, see "No SIM")
```

</details>

## Screenshots

<table>
  <tr>
    <td width="72%"><img src="assets/dashboard-light.png" alt="Dashboard in light mode with a decrypted analytics request open"></td>
    <td><img src="assets/install-light.png" alt="Certificate install page on a phone"></td>
  </tr>
  <tr>
    <td><img src="assets/hosts-dark.png" alt="Hosts tab: every domain the app talked to, with bytes sent and received and which ones rejected the certificate"></td>
    <td><img src="assets/install-dark.png" alt="Install page in dark mode"></td>
  </tr>
</table>

Both pages follow the device's light or dark setting until you flip the switch in the corner. The screenshots show made-up demo traffic.

## Install

You need Go on the machine you deploy from, and SSH access to the stick (`user@192.168.5.1` over USB).

```bash
./deploy.sh                  # or ./deploy.sh user@<tailscale-ip>
```

This builds for linux/arm64, installs `/usr/local/bin/mitmstick` and the systemd unit, and creates
`/etc/mitmstick.env` with a random dashboard password, which it prints. Re-running it upgrades the binary and keeps the config.
It also adds a one-line dnsmasq drop-in so the hotspot answers `mitmstick.local` over plain DNS too, for devices that don't use mDNS
(it takes effect the next time the hotspot starts).

**Upgrading from `stickmitm`** (the old name): just run `./deploy.sh`. It stops and removes the old service and moves
`/etc/stickmitm.env` and `/var/lib/stickmitm` over, so the password, the CA and your sessions are kept, and phones that already
trust the CA keep working.

Check it end-to-end on the stick. A fake phone in a network namespace goes through a second,
throw-away instance, and the real service is not touched:

```bash
ssh user@192.168.5.1 'sudo bash -s' < scripts/selftest.sh
```

## Use

1. Join the stick's Wi-Fi with the phone and **turn off mobile data**, so the app can't go around the Wi-Fi.
2. Open `http://mitmstick.local/` (or `http://192.168.4.1/`) and install the certificate:
   - **iPhone**: download the profile in Safari, then Settings → *Profile Downloaded* → Install
     ("Not signed" is expected). **Then switch on full trust, or nothing gets decrypted:**
     Settings → General → About → *Certificate Trust Settings* (at the very bottom) → switch on the mitmstick CA.
     Installing the profile alone does **not** make iOS trust it for HTTPS.
   - **Android**: download the `.crt` file, then Settings → Security → Encryption & credentials → Install a certificate → CA certificate.
   - Reload the page: the dot turns green once the device trusts the certificate.
3. Open `http://mitmstick.local/app` (any user name plus the password), pick a duration and optionally the phone, then *Start capture*.
4. Force-quit and reopen the app. Requests appear within a second or two.
5. *Stop* (or let the timer run out). Sessions stay on the stick until you delete them. Export them as HAR
   (for Charles, Proxyman, Chrome DevTools, HAR viewers) or ZIP.
6. When you're done, remove the profile/certificate from the phone.

### What you will and won't see

| Situation | Shows up as |
|---|---|
| App trusts the CA | Full requests and responses (`GET`/`POST`/…, `WS`) |
| App pins its certificate, or ignores user CAs | `TLS ✗` (rejected during the handshake) or `TLS ?` (handshake OK, then hung up). You still get the **server name**, and DNS shows every lookup |
| Non-HTTP protocol (MQTT, custom binary) | `TCP` / `TLS` rows with the bytes in each direction |
| DNS | Every query from the device with its answers. Raw TCP rows are labelled with the name that resolved to their IP |

**IPv6** isn't intercepted. If the hotspot hands out IPv6 addresses, all IPv6 from the hotspot (forwarded
traffic and DNS to the stick) is rejected while a capture runs, for every device on the hotspot, so apps
fall back to IPv4, which is recorded.

**Android 7+** apps don't trust user-installed CAs unless they opt in. Chrome does; most apps don't.
To decrypt an Android app you need a rooted phone (CA in the system store) or a patched or debug build of the app.
**iOS** apps trust the profile once you enable full trust, unless they pin certificates.

The *Hosts* tab is the quickest overview for a suspicious app: every domain it talked to, how much it
sent, and which domains refused the certificate.

### Nothing decrypts, apps have no internet during a capture

Almost always the certificate isn't trusted yet. Every app shows `TLS ✗` rows, and the install page doesn't turn green.

- **iPhone**: Settings → General → VPN & Device Management should list the mitmstick profile. If it does, the switch in
  Settings → General → About → **Certificate Trust Settings** is still off. If it doesn't, the downloaded profile
  wasn't installed in time (iOS discards it after a few minutes): download it again and install it right away.
- **Safari works but apps don't**: you probably tapped through Safari's "not private" warning. That only unlocks that
  one website in Safari.
- **Only some hosts fail** (Apple services like iCloud, App Store and push always do): those apps pin their certificates.

## No SIM? Use the laptop as uplink

mitmstick sends traffic out over the stick's default route (LTE). With no default route, it falls back to
a SOCKS5 proxy on `127.0.0.1:1080`, which `uplink.sh` opens through the USB SSH link:

```bash
./uplink.sh          # keep it running; Ctrl-C to stop
```

In this mode the phone has internet only while a capture runs: TCP through the proxy, and DNS over
TCP through the tunnel to 1.1.1.1. UDP other than DNS doesn't get out.

## Configuration

`/etc/mitmstick.env` (then `sudo systemctl restart mitmstick`):

| Variable | Default | |
|---|---|---|
| `UI_PASSWORD` | random | dashboard password, any user name |
| `WIFI_IFACE` | `wlan0` | hotspot interface |
| `UI_IFACES` | — | extra interfaces for the UI, e.g. `usb0` to use the dashboard from the laptop on the cable |
| `MDNS_NAME` | `mitmstick` | answered as `<name>.local` over mDNS on the hotspot (and `UI_IFACES`); `off` disables it |
| `MAX_MINUTES` | `240` | longest capture |
| `BODY_LIMIT_MB` | `4` | stored bytes per HTTP body (bigger bodies are counted, not kept) |
| `SKIP_BODIES` | `video/,audio/` | Content-Type prefixes whose HTTP bodies aren't stored (still listed with their size); add `image/` to skip images too, `none` keeps everything |
| `STREAM_LIMIT_KB` | `512` | stored bytes per direction of raw TCP / WebSocket |
| `UPSTREAM_SOCKS` | `127.0.0.1:1080` | fallback uplink when there's no default route |
| `DNS_UPSTREAM` | hotspot dnsmasq | where intercepted DNS goes |
| `HTTP_PORT` `HTTPS_PORT` `PROXY_PORT` `DNS_PORT` | 80 443 9080 9053 | |

Data lives in `/var/lib/mitmstick/`: `ca.pem` and `ca-key.pem`, and `sessions/<id>/{meta.json,flows.jsonl,bodies/}`.
When free disk space is below 300 MB at the start of a capture, the oldest sessions are deleted first.
During a capture, free space is checked every 15 seconds: below 150 MB old sessions are deleted, and if that
isn't enough, bodies are no longer stored (requests are still listed). Below 50 MB the capture stops.
To get a **new CA**, stop the service, delete `ca.pem` and `ca-key.pem`, start it again, and reinstall on the phones.

## How it fits the OpenStick

- The stick's kernel has no nft `redirect`, so interception uses DNAT to the hotspot IP. `SO_ORIGINAL_DST`
  still reports the real destination. Rules are installed over netlink (no `nft` binary needed) in their own
  table, which is removed on stop, on exit, and by `ExecStopPost` if the process dies.
- The stick has no RTC battery. Certificates are minted with `max(now, build time)`, so a stale clock after
  boot doesn't produce expired certs. Until NTP syncs, the clock is corrected from an HTTP `Date` header, or
  from your browser when you open the dashboard. [openstick-setup](https://github.com/taneron/openstick-setup)
  also restarts timesyncd as soon as LTE comes up.
- `mitmstick.local` comes from a tiny built-in mDNS responder (A records for one name, RFC 6762), so the stick
  needs no avahi. If avahi-daemon is running, both share UDP 5353.
- Runs as root with only `CAP_NET_ADMIN`, `CAP_NET_BIND_SERVICE` and `CAP_SYS_TIME`, with a read-only
  filesystem except its state directory.

## Develop

```bash
go test -race ./...    # MITM over HTTP/2 and 1.1, plain HTTP, WebSocket, raw TCP, TLS rejection, DNS, certs, sessions
go vet ./... && GOOS=linux GOARCH=arm64 go vet ./...
```

The proxy core builds and its tests run on macOS. Transparent interception (`SO_ORIGINAL_DST`, nftables) is Linux-only.

To work on the web UI locally, run the binary without the firewall and open `http://127.0.0.1:8080/` (on Linux use `WIFI_IFACE=lo`):

```bash
go build -o /tmp/mitmstick . && WIFI_IFACE=lo0 NO_FIREWALL=1 DATA_DIR=/tmp/mitmstick-data \
  HTTP_PORT=8080 HTTPS_PORT=8443 PROXY_PORT=19080 DNS_PORT=19053 UI_PASSWORD= /tmp/mitmstick
```

The UI is plain HTML, CSS and JavaScript in `web/`, embedded into the binary. Text is set in
[Alpha Lyrae](https://github.com/vegaprotocol/alpha-lyrae) (SIL Open Font License, `web/fonts/OFL.txt`), served from the stick
so the pages work offline, with the system's monospace font for labels and data. The logo, wordmark and dot texture
come from `scripts/logo.py`, `scripts/wordmark.py` and `scripts/halftone.py`.

| File | |
|---|---|
| `proxy.go` | accepts DNAT'ed connections, sniffs TLS/HTTP, terminates TLS, proxies and records |
| `firewall_linux.go` | nftables guard and capture rules over netlink |
| `dns.go` | logging DNS forwarder and the IP→name cache |
| `ca.go` | root CA, per-host leaf certificates, iOS `.mobileconfig` |
| `store.go` | sessions on disk, flow snapshots, capped body files |
| `capture.go` | timed start/stop/extend, cutting proxied connections on stop |
| `web.go`, `web/` | install page, dashboard, JSON API, HAR/ZIP export |
| `upstream.go` | LTE vs SOCKS uplink |

Only use this on devices and apps you own or are allowed to inspect.
