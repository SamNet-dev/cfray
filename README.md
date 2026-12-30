<div align="center">

# ⚡ cfray

### Cloudflare Proxy Toolkit

**Scan configs + Find clean IPs + Deploy Xray servers + Pipeline test with DPI bypass + Worker proxy**

[![Python 3.8+](https://img.shields.io/badge/Python-3.8+-blue.svg)](https://python.org)
[![Zero Dependencies](https://img.shields.io/badge/Dependencies-Zero-green.svg)](#)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Version 1.3](https://img.shields.io/badge/Version-1.3-orange.svg)](#)

[English](#-english) • [فارسی](#-فارسی)

<p align="center">
  <a href="https://packetspan.com">
    <picture>
      <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/SamNet-dev/SamNet-dev/main/assets/packetspan-dark.png">
      <img src="https://raw.githubusercontent.com/SamNet-dev/SamNet-dev/main/assets/packetspan-light.png" width="640" alt="PacketSpan: learn networking with free CCNA labs in your browser">
    </picture>
  </a>
  <br>
  <sub>From the maker of cfray: <a href="https://packetspan.com">packetspan.com</a> &nbsp;·&nbsp; <a href="https://packetspan.com/fa">نسخه فارسی</a></sub>
</p>

---

</div>

## 🇬🇧 English

### 📖 What is cfray?

cfray is a single-file Python proxy toolkit for VLESS/VMess configs behind Cloudflare. What started as an IP scanner is now a full suite:

- **Config Scanner** — test hundreds of IPs for latency + download speed, rank by score, export the best configs
- **Clean IP Finder** — search Cloudflare's ~1.5M IPv4 addresses for IPs you can reach (Mega mode: ~3M probes on 2 ports)
- **Xray Pipeline Test** — 3-stage pipeline that scans IPs, puts them into your config, and tries TLS fragments against DPI/firewall blocks
- **Deploy Xray Server** — set up an xray-core server on a Linux VPS with systemd, TLS certificates or REALITY keys, and several configs
- **Worker Proxy** — generate a Cloudflare Worker script for a fresh `workers.dev` SNI on a WebSocket config
- **Connection Manager** — manage inbounds, users and client links of the server, or uninstall it
- **WARP WireGuard Gen** — create a free, anonymous Cloudflare WARP profile for WireGuard (`--warp`)
- **Local Sub Server** — serve scanned configs over a built-in HTTP server (`--serve-sub`)
- **Sub Deduplicator** — remove broken and duplicate subscription links (`--clean-subs`)
- **Advanced Networking** — DNS over HTTPS (`--doh`), Cloudflare data centre and its country (`--geo`), jitter and loss (`--jitter`), HTTP/2 check (`--alpn-h2`), UDP and blocked-site tests in the pipeline (`--udp`, `--check-censorship`), Discord/Telegram alerts (`--notify`), repeated scans (`--watch`), sing-box/Clash Meta profiles (`--export-client`), Telegram proxy links (`--export-tg`), and a config inspector (`--inspect`)

**Zero dependencies.** Just Python 3.8+ and one file. (The pipeline test and the server also use xray-core, which cfray downloads for you.)

---

### 🚀 Quick Start

```bash
# Download
git clone https://github.com/SamNet-dev/cfray.git
cd cfray

# Run interactive TUI
python3 scanner.py

# That's it! Pick your input, choose a mode, and watch the results.
```

---

### 📥 Input Methods

cfray supports **5 ways** to load your configs:

#### 1️⃣ Config File `[1-9]`
A `.txt` file with one VLESS or VMess URI per line:
```
vless://uuid@domain1.ir:443?type=ws&host=sni.com&path=/dl&security=tls#config-1
vless://uuid@domain2.ir:443?type=ws&host=sni.com&path=/dl&security=tls#config-2
vmess://eyJ2IjoiMiIsImFkZCI6...
```
Start cfray in the folder with your file and it shows up in the menu. For a file somewhere else press `P` and type its path.

#### 2️⃣ Subscription URL `[S]`
Paste a remote URL that serves VLESS/VMess configs:
```bash
# Interactive
python3 scanner.py
# Press S, paste URL

# CLI
python3 scanner.py --sub https://example.com/sub.txt
```
Supports both **plain text** (one URI per line) and **base64-encoded** subscriptions.

#### 3️⃣ Template + Address List `[T]`
Have ONE working config but want to test it against many Cloudflare IPs? This is for you.

**How it works:**
1. You give a VLESS/VMess config as a **template**
2. You give a `.txt` file with **Cloudflare IPs or domains** (one per line)
3. cfray creates a config for **each address** by replacing the address in your template
4. Tests them all and finds the fastest

```bash
# Interactive
python3 scanner.py
# Press T, paste your config, enter path to address list

# CLI
python3 scanner.py --template 'vless://uuid@placeholder:443?type=ws&...' -i addresses.txt
```

**Example address list** (`addresses.txt`):
```
104.21.12.206
188.114.96.7
172.67.132.102
172.67.166.192
```
The list can also hold `address:port`, IPv6 addresses, ranges like `104.16.0.0/24`, and comments that start with `#`.

#### 4️⃣ Domain JSON File
A JSON file with domain + IP data. It has no configs in it, so the result is a ranked list of IPs:
```json
{"data": [
  {"domain": "example.ir", "ipv4": "104.21.x.x"},
  {"domain": "other.ir", "ipv4": "172.67.x.x"}
]}
```

#### 5️⃣ Clean IP Finder `[F]`
Don't have any IPs? cfray can **scan Cloudflare's IP ranges** for edge IPs that you can reach, and then speed test your config on them.

**How it works:**
1. Takes IPs from all 15 Cloudflare IPv4 ranges (~1.5M IPs)
2. Makes a TLS connection to each IP. All modes except Quick also check that Cloudflare answers there
3. Shows the IPs that answered, sorted by latency, and saves them
4. Press `T` to put them into a config and run a full speed test

**Scan modes:**

| Mode      | IPs Tested   | Ports       | Est. Time   | Description                              |
|-----------|-------------|-------------|-------------|------------------------------------------|
| Quick     | ~6,000      | 443         | ~30 sec     | 1 random IP per /24 block                |
| Normal    | ~18,000     | 443         | ~2 min      | 3 IPs per /24 + CF verify (recommended)  |
| Full      | ~1,500,000  | 443         | 20+ min     | All IPs + CF verify                      |
| Mega      | ~1,500,000  | 443 + 8443  | 30-60 min   | All IPs on 2 ports (~3M probes)          |

Cloudflare publishes [15 IPv4 ranges](https://www.cloudflare.com/ips-v4/) with **1,524,736 addresses**. Full and Mega modes scan all of them, except the first and the last address of each /24 block. **Mega mode** tests every IP on both port 443 and 8443 (another HTTPS port of Cloudflare). This is useful when some IPs are blocked on one port but reachable on another. Results include the port (e.g., `104.16.5.20:8443`).

```bash
# Interactive
python3 scanner.py
# Press F, choose scan mode

# CLI
python3 scanner.py --find-clean --no-tui --clean-mode mega

# With custom ranges
python3 scanner.py --find-clean --no-tui --subnets "104.16.0.0/13,172.64.0.0/13"

# Find IPs, then speed test a config on them
python3 scanner.py --find-clean --no-tui --template 'vless://...'
```

Found IPs are saved to `results/clean_ips.txt`, also when you stop the scan with Ctrl+C.

---

### 🔬 How the Scan Works

```
Step 1: 🔍 DNS Resolution
  Resolve all domains to IPs
  Group configs by IP and port (many domains share the same CF edge)

Step 2: 📡 Latency Test
  TCP connect + TLS handshake to each unique IP, on the port of the config
  Mark alive/dead, measure ping & connection time

Step 3: 📊 Speed Test (progressive rounds)
  With more than 50 alive IPs, the slowest part is left out first
  R1: Small file (1-5MB)   → test the fastest IPs (at most 100 in Quick mode, 200 in Normal)
  R2: Medium file (5-25MB) → test top candidates
  R3: Large file (20-50MB) → test the best ones (not in Quick mode)

Step 4: 🏆 Scoring & Export
  Score = Latency (35%) + Speed (50%) + TTFB (15%), at most 100
  Export top configs ranked by score
```

The scan measures the **Cloudflare IP**, not your own server behind it. To test the whole config, use the [Xray Pipeline Test](#-xray-pipeline-test-x).

With `--skip-download` only the latency counts for the score. `--alpn-h2` adds 5 points for HTTP/2, and `--jitter` takes points off for loss and jitter.

---

### ⚙️ Scan Modes

| Mode           | Rounds              | Est. Data | Est. Time  | Best For               |
|----------------|----------------------|-----------|------------|------------------------|
| ⚡ Quick       | 1MB → 5MB           | ~200 MB   | ~2-3 min   | Fast check             |
| 🔄 Normal      | 1MB → 5MB → 20MB    | ~850 MB   | ~5-10 min  | Balanced (recommended) |
| 🔬 Thorough    | 5MB → 25MB → 50MB   | ~5-10 GB  | ~20-45 min | Maximum accuracy       |

The data and time depend on how many IPs are alive.

---

### 🖥️ Dashboard Controls

Ctrl+C stops a running scan and keeps the results so far. After the scan, you get an interactive dashboard:

| Key   | Action                                     |
|-------|--------------------------------------------|
| `S`   | 🔄 Cycle sort: score → latency → speed     |
| `C`   | 📋 View all VLESS/VMess URIs for an IP     |
| `D`   | 🌐 View domains for an IP                  |
| `E`   | 💾 Export results (CSV + top N configs)    |
| `A`   | 📦 Export ALL working configs, best → worst |
| `J/K` | ⬇️⬆️ Scroll down/up (or the arrow keys)    |
| `N/P` | 📄 Page down/up (or PgDn/PgUp)             |
| `B`   | ◀️ Back to main menu (new scan)            |
| `H`   | ❓ Help                                    |
| `Q`   | 🚪 Quit                                    |

The results are saved as soon as the scan ends. `E` and `A` save them again in the current order.

---

### 🔧 CLI Options

```bash
python3 scanner.py [options]
```

| Option              | Description                              | Default  |
|---------------------|------------------------------------------|----------|
| `-i, --input`       | Input file (VLESS/VMess URIs or .json)   | —        |
| `--sub`             | Subscription URL                         | —        |
| `--template`        | VLESS/VMess template URI (use with `-i` or `--find-clean`) | — |
| `-m, --mode`        | `quick` / `normal` / `thorough`          | `normal` |
| `--rounds`          | Custom rounds, e.g. `"1MB:200,5MB:50"`   | from mode |
| `-w, --workers`     | Latency tests at the same time           | 50       |
| `--speed-workers`   | Downloads at the same time               | 10       |
| `--timeout`         | Latency timeout (seconds)                | 5        |
| `--speed-timeout`   | Longest time for one download (seconds)  | 30       |
| `--skip-download`   | Latency only, no speed test              | off      |
| `--top`             | Export top N configs (0 = all)           | 50       |
| `--no-tui`          | Headless mode (plain text output)        | off      |
| `-o, --output`      | CSV output path (with `--no-tui`)        | auto     |
| `--output-configs`  | Config file output path (with `--no-tui`) | auto    |
| `--find-clean`      | Find clean Cloudflare IPs                | off      |
| `--clean-mode`      | `quick` / `normal` / `full` / `mega`     | `normal` |
| `--subnets`         | Custom ranges for `--find-clean` (file or comma-separated), or the IPs for `--xray` | all CF |
| `--warp`            | Create a free WARP WireGuard profile     | off      |
| `--serve-sub`       | Start a local HTTP subscription server (optional: port) | 8080 |
| `--serve-lan`       | With `--serve-sub`: let your network connect | off  |
| `--clean-subs`      | Clean a subscription URL or file         | —        |
| `--watch`           | Scan again after this many seconds (with `--no-tui`) | off |
| `--notify`          | Webhook alert URL (Discord/Telegram)     | —        |
| `--geo`             | Add the Cloudflare data centre and its country | off |
| `--doh`             | Resolve DNS via Cloudflare DoH           | off      |
| `--export-client`   | Write only the `singbox` or only the `clash` profile | both |
| `--export-tg`       | Also write a file with Telegram proxy links | off   |
| `--inspect`         | Check a VLESS/VMess URI for mistakes     | —        |
| `--jitter`          | Also measure jitter & connection loss    | off      |
| `--alpn-h2`         | Also check for HTTP/2 support            | off      |

The options for the pipeline and for deploying are [further down](#-pipeline-and-deploy-options). `python3 scanner.py --help` lists everything.

**Exit codes:** 0 = success, 1 = error or nothing found, 2 = wrong options, 130 = stopped with Ctrl+C, 143 = stopped by the system.

---

### 💡 Examples

```bash
# Interactive TUI — easiest way
python3 scanner.py

# Quick scan with subscription
python3 scanner.py --sub https://example.com/sub.txt --mode quick

# Template: test one config against 500 IPs
python3 scanner.py --template 'vless://uuid@x:443?type=ws&host=sni.com&security=tls#test' -i ips.txt

# Headless mode for scripts/cron
python3 scanner.py -i configs.txt --no-tui --mode normal -o results.csv

# Latency only (no download test)
python3 scanner.py -i configs.txt --skip-download

# Custom rounds
python3 scanner.py -i configs.txt --rounds "2MB:100,10MB:30,50MB:10"

# Find clean Cloudflare IPs (interactive)
python3 scanner.py   # Press F

# Find clean IPs (headless, mega mode — ~3M probes)
python3 scanner.py --find-clean --no-tui --clean-mode mega
```

---

### 📁 Output Files

Results are saved to the `results/` folder, in the folder where you start cfray:

| File                 | Contents                                |
|----------------------|-----------------------------------------|
| `*_results.csv`      | All working IPs with all metrics        |
| `*_top50.txt`        | Top 50 VLESS/VMess URIs (ready to use)  |
| `*_full_sorted.txt`  | ALL configs sorted best → worst, dead ones last |
| `*_all_sorted.txt`   | All working configs (`A` or `--top 0`)  |
| `*_singbox.json`     | Profile for sing-box                    |
| `*_clash.yaml`       | Profile for Clash Meta / Mihomo         |
| `*_telegram.txt`     | Telegram proxy links (`--export-tg`)    |
| `clean_ips.txt`      | Clean Cloudflare IPs from IP finder     |
| `cleaned_sub.txt`    | Result of the subscription cleaner      |
| `warp.conf`          | WARP WireGuard profile                  |
| `xray_*`             | Results of the pipeline test            |
| `deploy_*.txt`       | Client links of a deployed server       |

If no IP answers, the files of earlier scans are not overwritten.

---

### 🛡️ Rate Limiting & CDN Fallback

Cloudflare limits how often one connection may use its speed test:
- cfray counts its requests (550 per 10-minute window)
- When the limit is reached (429), it switches to a **CDN mirror** (`cloudflaremirrors.com`), through the same Cloudflare IP
- When Cloudflare refuses a large download (403), it retries through the mirror

---

### 🌟 What's New in v1.2 (Step-by-Step Guide)

v1.2 adds these tools. Here is how to use each of them step by step:

#### 1️⃣ Config Inspector `[I]`
Paste any VLESS or VMess link to see what is in it and what is wrong with it.
- **What it checks**: user ID, port (1–65535), transport and security, that WebSocket paths start with `/`, and the REALITY public key (`pbk`) and short ID. It does not connect to the server.
- **How to use**: Press `I` on the main TUI menu (it also takes a file or a subscription URL) or run in terminal:
  ```bash
  python3 scanner.py --inspect "vless://uuid@domain:443?type=ws&..."
  ```

#### 2️⃣ Anonymous Cloudflare WARP WireGuard Generator `[W]`
Register a free, anonymous Cloudflare WARP device and save a WireGuard profile (`results/warp.conf`). The file contains your private key, so do not share it.
- **How to use**: Press `W` on the main TUI menu or run:
  ```bash
  python3 scanner.py --warp
  ```
  Then import the file into a WireGuard app.

#### 3️⃣ Local Subscription Web Server `[G]`
Serve your best scanned configs over a small built-in HTTP server.
- **How to use**: Press `G` on the main TUI menu or run:
  ```bash
  python3 scanner.py --serve-sub 8080
  ```
  Then add `http://localhost:8080/` as a subscription in a client on the same computer (`http://localhost:8080/b64` for clients that want base64).
- **For your phone**: only this computer can connect by default. Allow your network with `--serve-lan` and use the address that cfray shows, e.g. `http://192.168.1.20:8080/`. Everybody on that network can then read your configs while the server runs.
  ```bash
  python3 scanner.py --serve-sub 8080 --serve-lan
  ```

#### 4️⃣ Subscription Deduplicator & Cleaner `[L]`
Remove broken and duplicate links from a remote subscription or a local file. Two links are duplicates when they differ only in the name.
- **How to use**: Press `L` on the main TUI menu or run:
  ```bash
  python3 scanner.py --clean-subs https://example.com/sub.txt
  ```
  The result is saved to `results/cleaned_sub.txt`.

#### 5️⃣ Automated Client Exporters (`Sing-box`, `Clash Meta`, `Telegram`)
With every export `cfray` also builds client files in `results/`:
- **`*_singbox.json`**: a profile for sing-box clients.
- **`*_clash.yaml`**: a profile for Clash Meta / Mihomo.
- **`*_telegram.txt`** (only with `--export-tg`): Telegram proxy links for the local SOCKS port of a client that already runs one of the configs.

Use `--export-client singbox` or `--export-client clash` to write only that profile.

#### 6️⃣ More Measurements & Automation
```bash
# Jitter and loss + HTTP/2 check + DNS over HTTPS + data centre and country
python3 scanner.py -i configs.txt --jitter --alpn-h2 --doh --geo

# Scan every hour and send a summary to Discord
python3 scanner.py -i configs.txt --no-tui --watch 3600 --notify https://discord.com/api/webhooks/...

# The same with a Telegram bot
python3 scanner.py -i configs.txt --no-tui --watch 3600 --notify 'https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>'
```
`--geo` shows the Cloudflare data centre that answers (e.g. `FRA`) and the country of that data centre, and adds both to the config names. This is not the location of your own server.

---

### ⚡ Xray Pipeline Test `[X]`

A 3-stage pipeline that takes a single VLESS/VMess config and looks for the best way to connect through it — including TLS fragmentation against DPI.

Your server must be behind Cloudflare (CDN, Tunnel or Worker), or use REALITY. A REALITY config connects directly to its own server, so only that address is tested.

**How it works:**

```
Stage 1: 🔍 IP Scan
  Tests thousands of Cloudflare IPs in parallel via TLS handshake
  and keeps the ones that answer.

Stage 2: 🧪 Base Test
  Puts the fastest of these IPs (at most 120) into your config and
  tests if it actually passes traffic. Filters down to IPs that work
  with your config.

Stage 3: 🔧 Expansion
  Tries fragments on the working IPs (on the 20 fastest IPs if none
  works yet). An XHTTP config is also tried in the other XHTTP modes.
  - light:  100-200 byte fragments, 10-20ms interval
  - medium: 50-200 byte fragments, 10-40ms interval (2 settings)
  - heavy:  10-300 byte fragments, 5-50ms interval (3 settings)
  - all:    without fragments and with three sizes
```

**Use case:** You have a config that doesn't connect (blocked by DPI/firewall). Instead of trying IPs and fragment settings by hand, the pipeline looks for combinations that work.

**Good to know:**
- Fragments need a config with TLS. They are not used with REALITY or XTLS Vision.
- VLESS over WebSocket without fragments is tested by cfray itself. That test measures the delay, not the speed. Everything else runs through xray-core.
- A link cannot hold fragment settings. For such a result cfray also saves a complete client config: `results/xray_*_client1.json`. Start it with `xray run -c FILE` (an xray that cfray installed is in `~/.cfray/bin/`) and use the SOCKS proxy `127.0.0.1:10808`. With `--output-configs` it is saved next to that file.
- Current Xray versions refuse VLESS without TLS on public addresses. cfray tells you when your Xray refuses a config that works.

**xray-core** is required — cfray downloads it to `~/.cfray/bin/` on first use, or you can install it beforehand:

```bash
# Install xray-core for cfray
python3 scanner.py --xray-install

# Interactive pipeline
python3 scanner.py    # Press X

# CLI — test a specific config
python3 scanner.py --xray 'vless://uuid@domain:443?type=ws&security=tls#myconfig'

# CLI — only heavy fragments, keep top 5
python3 scanner.py --xray 'vless://...' --xray-frag heavy --xray-keep 5

# CLI — plain text output, for scripts
python3 scanner.py --xray 'vless://...' --no-tui
```

---

### 🚀 Deploy Xray Server `[D]`

Set up an Xray proxy server on a Linux VPS. The wizard walks you through every step — protocol, security, transport, port — and gives you client URIs. Run it on the server itself, as root.

**What it sets up:**
- Downloads and installs **xray-core**
- Generates server config with your chosen protocol/transport/security
- Creates a **systemd service** that starts on boot
- Gets **TLS certificates** via certbot (for TLS security), or uses your own
- Generates an **x25519 keypair** (for REALITY security)
- Outputs client VLESS/VMess URIs you can import directly into your app

**Supported options:**

| Category   | Options                                      |
|------------|----------------------------------------------|
| Protocol   | VLESS, VMess                                 |
| Transport  | TCP, WebSocket, gRPC, XHTTP                  |
| Security   | REALITY, TLS, None                           |
| Ports      | Any port (default 443)                       |

> **Note:** REALITY needs VLESS and works with the TCP, gRPC and XHTTP transports. WebSocket is available with TLS or None security. The old HTTP/2 transport was removed from Xray; use XHTTP instead.

**REALITY** is the recommended security mode for a direct connection — it doesn't need a domain or TLS certificates. It uses an x25519 key and the name of another website as SNI, so the traffic looks like normal HTTPS to that site. It does not work through a CDN.

**TLS** needs a domain that points to your server. For the certificate from certbot, port 80 must be free and reachable, also later for the renewals.

**XHTTP** (also called SplitHTTP) sends the traffic as ordinary HTTP requests, so it also works behind Cloudflare and other CDN providers.

**Without encryption (None)** use the server only for tests. Xray clients refuse VLESS without TLS or REALITY, so cfray uses VMess in that case.

**Multi-config deploy:** You can deploy several configs in a single session. For example, TCP+REALITY on port 443 *and* WS+TLS on port 444 on the same server. Each config gets its own UUID and port. REALITY keys and TLS certificates are generated once and reused across configs.

A deploy replaces the Xray config that is on the server. The old one is backed up first, and comes back if the new one does not start.

```bash
# Interactive wizard (recommended)
python3 scanner.py    # Press D

# CLI — deploy TCP+REALITY
python3 scanner.py --deploy --deploy-transport tcp --deploy-security reality

# CLI — deploy WS+TLS with custom domain
python3 scanner.py --deploy --deploy-transport ws --deploy-security tls --deploy-sni yourdomain.com

# CLI — VMess over gRPC with TLS on another port
python3 scanner.py --deploy --deploy-protocol vmess --deploy-transport grpc --deploy-security tls --deploy-sni yourdomain.com --deploy-port 8443

# CLI — server for an existing link, or for a file with links
python3 scanner.py --deploy 'vless://...'
```

With a link, a file or any `--deploy-*` option there are no questions. A link decides the protocol, transport and security itself. Plain `--deploy` starts the wizard.

**After deploy,** the wizard shows a menu:
- **[V] View URIs** — display all generated client configs again
- **[M] Connection Manager** — jump straight to managing the server
- **[Q] Back** — return to main menu

---

### ☁️ Worker Proxy `[O]`

Get a fresh **Cloudflare Workers** SNI for a WebSocket config. cfray generates a Worker script that passes WebSocket traffic on to your server — you deploy it to your Cloudflare account and get a `workers.dev` name.

**How it works:**
1. You provide a working VLESS or VMess config (WebSocket transport required)
2. cfray generates a JavaScript Worker script that relays WebSocket connections to your server
3. cfray shows the script + step-by-step instructions to deploy it on `dash.cloudflare.com`
4. You paste the resulting Worker address back into cfray
5. cfray outputs a new config with your `*.workers.dev` domain as SNI

**Use case:** Your config works but the SNI/domain is blocked in your region. Instead of buying a new domain, you use the name of a Worker. In some networks `workers.dev` itself is blocked; then a Worker on another domain of yours can help.

**Requirements:**
- A Cloudflare account (the free plan allows 100,000 requests a day)
- Your original config must use **WebSocket** transport

```bash
# Interactive
python3 scanner.py    # Press O

# The wizard:
# 1. Asks for your config URI
# 2. Shows the script and how to deploy it
# 3. Asks for your Worker address (after you deploy it on dash.cloudflare.com)
```

---

### 🔧 Connection Manager `[C]`

Manage the Xray server on this machine — add/remove inbounds, add users, view client URIs, and uninstall. Run it as root.

**What you can do:**

| Key | Action |
|-----|--------|
| `A` | **Add inbound** — create a new protocol/transport/port |
| `V` | **View** — view inbound JSON details (private keys are hidden) |
| `U` | **Add user** — add a new user to an existing inbound |
| `X` | **Remove inbound** — delete an existing inbound |
| `S` | **Show URIs** — display all client URIs for every user |
| `R` | **Restart xray** — restart the xray service |
| `L` | **Logs** — view xray service logs |
| `D` | **Uninstall** — remove the server that cfray installed |
| `B` | **Back** — return to main menu |

Every change is checked first and the old config is backed up. If Xray does not start with the new config, the old one comes back.

**Show URIs** generates client URIs from the server's config file for every inbound and every user. This is useful when you've deployed multiple configs and need to share the URIs with users, or when you've lost the original URIs from deploy time.

**Uninstall** removes only what cfray installed: it stops the xray service and deletes the binary, the config, the systemd service and the `~/.cfray/` folder. An Xray that something else installed stays, and so do the certificates and your `results/` folder. You have to type "uninstall" to confirm.

```bash
# Interactive
python3 scanner.py    # Press C

# Uninstall from the command line (--yes skips the question)
python3 scanner.py --uninstall
```

---

### 🔧 Pipeline and Deploy Options

| Option              | Description                                  | Default       |
|---------------------|----------------------------------------------|---------------|
| `--xray URI`        | Test a VLESS/VMess URI through the pipeline  | —             |
| `--xray-frag`       | Fragment preset: `none`/`light`/`medium`/`heavy`/`all` | `all` |
| `--xray-bin PATH`   | Path to xray binary                          | auto          |
| `--xray-install`    | Download and install xray-core to `~/.cfray/bin/` | off      |
| `--xray-keep N`     | Export top N pipeline results (0 = all)      | 10            |
| `--udp`             | With `--xray`: also test UDP through the proxy | off         |
| `--check-censorship`| With `--xray`: also open a commonly blocked site | off       |
| `--deploy`          | Deploy an Xray server on this Linux VPS (optional: URI or file) | — |
| `--deploy-port`     | Server listen port                           | 443, or from the URI |
| `--deploy-protocol` | `vless` / `vmess`                            | `vless`       |
| `--deploy-transport`| `tcp` / `ws` / `grpc` / `xhttp`              | `tcp`         |
| `--deploy-security` | `reality` / `tls` / `none`                   | `reality`     |
| `--deploy-sni`      | Your domain (TLS), or the site to imitate (REALITY) | —      |
| `--deploy-cert`     | Path to TLS certificate                      | certbot       |
| `--deploy-key`      | Path to TLS private key                      | certbot       |
| `--deploy-ip`       | Address of the server in the client links    | auto          |
| `--uninstall`       | Remove what cfray installed                  | off           |
| `--yes`             | With `--uninstall`: do not ask               | off           |

---

### 💡 More Examples

```bash
# Install xray-core (needed for Pipeline Test)
python3 scanner.py --xray-install

# Pipeline test — find working IP + fragment combo for a blocked config
python3 scanner.py --xray 'vless://uuid@blocked-domain:443?type=ws&security=tls#config'

# Pipeline test — only try heavy fragments, export top 3
python3 scanner.py --xray 'vless://...' --xray-frag heavy --xray-keep 3

# Deploy — wizard (press Enter for a TCP+REALITY server)
python3 scanner.py --deploy

# Deploy — WS+TLS for CDN routing
python3 scanner.py --deploy --deploy-transport ws --deploy-security tls --deploy-sni example.com

# Uninstall what cfray installed
python3 scanner.py --uninstall
```

---

## 🇮🇷 فارسی

### 📖 ابزار cfray چیه؟

یه ابزار پایتونی تک‌فایلی برای کانفیگ‌های VLESS/VMess پشت کلادفلر. اولش فقط یه اسکنر آی‌پی بود، ولی حالا همه‌ی این کارها رو انجام میده:

- **اسکنر کانفیگ** — تست پینگ و سرعت دانلود صدها آی‌پی، رتبه‌بندی و خروجی گرفتن از بهترین کانفیگ‌ها
- **جستجوگر آی‌پی تمیز** — گشتن بین حدود ۱.۵ میلیون آی‌پی IPv4 کلادفلر برای پیدا کردن آی‌پی‌هایی که از شبکه‌ی شما جواب میدن (حالت Mega: حدود ۳ میلیون تست روی ۲ پورت)
- **تست پایپلاین Xray** — سه مرحله: اسکن آی‌پی، گذاشتن آی‌پی‌ها توی کانفیگ شما، و امتحان کردن فرگمنت TLS برای رد شدن از DPI/فایروال
- **دیپلوی سرور Xray** — راه‌اندازی سرور xray-core روی VPS لینوکسی با systemd، گواهی TLS یا کلید REALITY، و چند کانفیگ همزمان
- **پروکسی ورکر** — ساخت اسکریپت Worker کلادفلر برای گرفتن یه SNI تازه‌ی `workers.dev` روی کانفیگ WebSocket
- **مدیریت اتصالات** — مدیریت اینباندها، کاربرها و لینک‌های سرور، یا حذف نصبش
- **تولیدکننده‌ی WARP** — ساخت پروفایل رایگان و ناشناس Cloudflare WARP برای وایرگارد (<span dir="ltr">`--warp`</span>)
- **سرور اشتراک محلی** — ارائه‌ی کانفیگ‌های اسکن‌شده با وب‌سرور داخلی (<span dir="ltr">`--serve-sub`</span>)
- **پاک‌کننده‌ی اشتراک** — حذف لینک‌های خراب و تکراری از اشتراک‌ها (<span dir="ltr">`--clean-subs`</span>)
- **امکانات پیشرفته‌ی شبکه** — تبدیل دامنه با DNS over HTTPS (<span dir="ltr">`--doh`</span>)، دیتاسنتر کلادفلر و کشورش (<span dir="ltr">`--geo`</span>)، جیتر و قطعی اتصال (<span dir="ltr">`--jitter`</span>)، بررسی HTTP/2 (<span dir="ltr">`--alpn-h2`</span>)، تست UDP و سایت فیلترشده توی پایپلاین (<span dir="ltr">`--udp`</span>، <span dir="ltr">`--check-censorship`</span>)، فرستادن خبر به Discord/Telegram (<span dir="ltr">`--notify`</span>)، تکرار خودکار اسکن (<span dir="ltr">`--watch`</span>)، پروفایل sing-box/Clash Meta (<span dir="ltr">`--export-client`</span>)، لینک پروکسی تلگرام (<span dir="ltr">`--export-tg`</span>) و بازرس کانفیگ (<span dir="ltr">`--inspect`</span>)

**بدون نیاز به نصب چیز اضافه.** فقط <span dir="ltr">Python 3.8+</span> و یه فایل. (تست پایپلاین و سرور به xray-core هم احتیاج دارن که خود cfray دانلودش می‌کنه.)

---

### 🚀 شروع سریع

```bash
# دانلود
git clone https://github.com/SamNet-dev/cfray.git
cd cfray

# اجرا
python3 scanner.py
```

---

### 📥 روش‌های ورودی

برای وارد کردن کانفیگ‌ها **۵ روش** دارید:

#### 1️⃣ فایل کانفیگ <span dir="ltr">`[1-9]`</span>
یه فایل <span dir="ltr">`.txt`</span> که هر خطش یه لینک VLESS یا VMess داره:
```
vless://uuid@domain1.ir:443?type=ws&host=sni.com&path=/dl&security=tls#config-1
vless://uuid@domain2.ir:443?type=ws&host=sni.com&path=/dl&security=tls#config-2
vmess://eyJ2IjoiMiIsImFkZCI6...
```

اگه cfray رو توی همون پوشه‌ای اجرا کنید که فایلتون هست، فایل توی منو میاد. برای فایلی که جای دیگه‌ست کلید `P` رو بزنید و مسیرش رو بنویسید.

#### 2️⃣ لینک اشتراک (Subscription) <span dir="ltr">`[S]`</span>
یه لینک بدید که توش کانفیگ‌های VLESS/VMess هست:
```bash
# تعاملی
python3 scanner.py
# کلید S
# بعد لینک رو پیست کنید

# خط فرمان
python3 scanner.py --sub https://example.com/sub.txt
```

هم **متن ساده** (هر خط یه لینک) و هم اشتراک **base64** پشتیبانی میشه.

#### 3️⃣ قالب + لیست آدرس (Template) <span dir="ltr">`[T]`</span>
یه کانفیگ سالم دارید و می‌خواید با کلی آی‌پی کلادفلر تستش کنید؟ این روش مال شماست.

**چطوری کار می‌کنه:**
1. یه کانفیگ VLESS/VMess به عنوان **قالب** میدید
2. یه فایل <span dir="ltr">`.txt`</span> با **آی‌پی‌ها یا دامنه‌های کلادفلر** میدید (هر خط یکی)
3. برای **هر آدرس** یه کانفیگ ساخته میشه: آدرس قالب با اون آدرس عوض میشه
4. همه تست میشن و سریع‌ترین پیدا میشه

```bash
# تعاملی
python3 scanner.py
# کلید T
# بعد کانفیگ رو پیست کنید و مسیر فایل آدرس‌ها رو بدید

# خط فرمان
python3 scanner.py --template 'vless://uuid@placeholder:443?type=ws&...' -i addresses.txt
```

**نمونه‌ی فایل آدرس** (`addresses.txt`):
```
104.21.12.206
188.114.96.7
172.67.132.102
172.67.166.192
```

توی این لیست `address:port`، آدرس IPv6، رنج‌هایی مثل `104.16.0.0/24` و توضیحاتی که با <span dir="ltr">`#`</span> شروع میشن هم قبول میشه.

#### 4️⃣ فایل JSON دامنه‌ها
یه فایل JSON با دامنه و آی‌پی. چون توش کانفیگ نیست، نتیجه فقط لیست رتبه‌بندی‌شده‌ی آی‌پی‌هاست:
```json
{"data": [
  {"domain": "example.ir", "ipv4": "104.21.x.x"},
  {"domain": "other.ir", "ipv4": "172.67.x.x"}
]}
```

#### 5️⃣ پیدا کردن آی‌پی تمیز کلادفلر <span dir="ltr">`[F]`</span>
آی‌پی ندارید؟ این بخش **رنج‌های آی‌پی کلادفلر** رو می‌گرده تا آی‌پی‌هایی رو پیدا کنه که از شبکه‌ی شما جواب میدن. بعدش می‌تونید سرعت کانفیگتون رو روی همون‌ها تست کنید.

**چطوری کار می‌کنه:**
1. آی‌پی‌ها رو از هر ۱۵ رنج IPv4 کلادفلر برمی‌داره (حدود ۱.۵ میلیون آی‌پی)
2. به هر آی‌پی اتصال TLS می‌زنه. همه‌ی حالت‌ها به جز Quick چک می‌کنن که واقعاً کلادفلر جواب بده
3. آی‌پی‌هایی که جواب دادن رو به ترتیب پینگ نشون میده و ذخیره می‌کنه
4. با کلید `T` می‌تونید اون‌ها رو توی کانفیگتون بذارید و تست سرعت کامل بگیرید

**حالت‌های اسکن:**

<div dir="rtl">

| حالت | تعداد آی‌پی | پورت | زمان تقریبی | توضیحات |
|------|------------|------|------------|---------|
| Quick | حدود ۶٬۰۰۰ | 443 | حدود ۳۰ ثانیه | ۱ آی‌پی تصادفی از هر بلاک <span dir="ltr">/24</span> |
| Normal | حدود ۱۸٬۰۰۰ | 443 | حدود ۲ دقیقه | ۳ آی‌پی از هر بلاک <span dir="ltr">/24</span> + تأیید کلادفلر (پیشنهادی) |
| Full | حدود ۱٬۵۰۰٬۰۰۰ | 443 | بیشتر از ۲۰ دقیقه | همه‌ی آی‌پی‌ها + تأیید کلادفلر |
| Mega | حدود ۱٬۵۰۰٬۰۰۰ | <span dir="ltr">443 + 8443</span> | ۳۰ تا ۶۰ دقیقه | همه‌ی آی‌پی‌ها روی ۲ پورت (حدود ۳ میلیون تست) |

</div>

کلادفلر [۱۵ رنج IPv4](https://www.cloudflare.com/ips-v4/) با **۱٬۵۲۴٬۷۳۶ آدرس** منتشر کرده. حالت‌های Full و Mega همه‌شون رو اسکن می‌کنن، به جز اولین و آخرین آدرس هر بلاک <span dir="ltr">/24</span>. **حالت Mega** هر آی‌پی رو هم روی پورت 443 و هم روی پورت 8443 (یه پورت HTTPS دیگه‌ی کلادفلر) تست می‌کنه. این حالت وقتی به درد می‌خوره که بعضی آی‌پی‌ها روی یه پورت بسته‌ان ولی روی اون یکی جواب میدن. نتیجه‌ها همراه پورت نوشته میشن (مثلاً `104.16.5.20:8443`).

```bash
# تعاملی
python3 scanner.py
# کلید F
# بعد حالت اسکن رو انتخاب کنید

# خط فرمان
python3 scanner.py --find-clean --no-tui --clean-mode mega

# با رنج‌های دلخواه
python3 scanner.py --find-clean --no-tui --subnets "104.16.0.0/13,172.64.0.0/13"

# پیدا کردن آی‌پی و بعد تست سرعت یه کانفیگ روی اون‌ها
python3 scanner.py --find-clean --no-tui --template 'vless://...'
```

آی‌پی‌های پیداشده توی `results/clean_ips.txt` ذخیره میشن، حتی اگه وسط کار اسکن رو با Ctrl+C نگه دارید.

---

### 🔬 اسکن چطوری کار می‌کنه؟

<div dir="rtl">

```
مرحله ۱: 🔍 تبدیل دامنه به آی‌پی (DNS)
  آی‌پی هر دامنه رو پیدا می‌کنه
  کانفیگ‌هایی که آی‌پی و پورت مشترک دارن رو گروه می‌کنه

مرحله ۲: 📡 تست پینگ (Latency)
  اتصال TCP و TLS به هر آی‌پی، روی پورت خود کانفیگ
  زنده یا مرده بودن مشخص میشه و پینگ اندازه‌گیری میشه

مرحله ۳: 📊 تست سرعت (دانلود مرحله‌ای)
  اگه بیشتر از ۵۰ آی‌پی زنده باشه، اول کندترین‌ها کنار گذاشته میشن
  دور ۱: فایل کوچک (۱ تا ۵ مگابایت) برای سریع‌ترین آی‌پی‌ها (حداکثر ۱۰۰ تا در حالت Quick و ۲۰۰ تا در حالت Normal)
  دور ۲: فایل متوسط (۵ تا ۲۵ مگابایت) برای آی‌پی‌های بهتر
  دور ۳: فایل بزرگ (۲۰ تا ۵۰ مگابایت) برای بهترین‌ها (حالت Quick این دور رو نداره)

مرحله ۴: 🏆 امتیازدهی و خروجی
  امتیاز = پینگ (۳۵٪) + سرعت (۵۰٪) + زمان اولین بایت یا TTFB (۱۵٪)، حداکثر ۱۰۰
  بهترین کانفیگ‌ها به ترتیب امتیاز ذخیره میشن
```

</div>

این اسکن **آی‌پی کلادفلر** رو می‌سنجه، نه سرور شما رو که پشتشه. برای تست کل کانفیگ از [تست پایپلاین Xray](#-تست-پایپلاین-xray-x) استفاده کنید.

با گزینه‌ی <span dir="ltr">`--skip-download`</span> امتیاز فقط از روی پینگ حساب میشه. گزینه‌ی <span dir="ltr">`--alpn-h2`</span> برای HTTP/2 پنج امتیاز اضافه می‌کنه و <span dir="ltr">`--jitter`</span> به خاطر قطعی و جیتر امتیاز کم می‌کنه.

---

### ⚙️ حالت‌های اسکن

<div dir="rtl">

| حالت | مراحل | حجم تقریبی | زمان تقریبی | مناسب برای |
|------|-------|-----------|------------|-----------|
| ⚡ سریع (Quick) | <span dir="ltr">1MB → 5MB</span> | <span dir="ltr">~200 MB</span> | ۲ تا ۳ دقیقه | بررسی سریع |
| 🔄 معمولی (Normal) | <span dir="ltr">1MB → 5MB → 20MB</span> | <span dir="ltr">~850 MB</span> | ۵ تا ۱۰ دقیقه | متعادل (پیشنهادی) |
| 🔬 دقیق (Thorough) | <span dir="ltr">5MB → 25MB → 50MB</span> | <span dir="ltr">~5-10 GB</span> | ۲۰ تا ۴۵ دقیقه | بیشترین دقت |

</div>

حجم و زمان به تعداد آی‌پی‌های زنده بستگی داره.

---

### 🖥️ کلیدهای داشبورد

با Ctrl+C اسکن در حال اجرا متوقف میشه و نتیجه‌هایی که تا اون لحظه به دست اومده می‌مونن. بعد از اسکن یه داشبورد تعاملی دارید:

<div dir="rtl">

| کلید | عملکرد |
|------|--------|
| `S` | 🔄 عوض کردن ترتیب: امتیاز، پینگ، سرعت |
| `C` | 📋 نمایش همه‌ی لینک‌های VLESS/VMess یه آی‌پی |
| `D` | 🌐 نمایش دامنه‌های یه آی‌پی |
| `E` | 💾 خروجی گرفتن (CSV + بهترین کانفیگ‌ها) |
| `A` | 📦 خروجی همه‌ی کانفیگ‌های سالم، از بهترین به بدترین |
| `J/K` | ⬇️⬆️ پایین/بالا (یا کلیدهای جهت‌دار) |
| `N/P` | 📄 صفحه‌ی بعد/قبل (یا PgDn/PgUp) |
| `B` | ◀️ برگشت به منوی اصلی (اسکن جدید) |
| `H` | ❓ راهنما |
| `Q` | 🚪 خروج |

</div>

نتیجه‌ها همون موقع که اسکن تموم میشه ذخیره میشن. کلیدهای `E` و `A` دوباره با ترتیب فعلی ذخیره‌شون می‌کنن.

---

### 🔧 گزینه‌های خط فرمان

```bash
python3 scanner.py [options]
```

<div dir="rtl">

| گزینه | توضیحات | پیش‌فرض |
|-------|---------|--------|
| <span dir="ltr">`-i, --input`</span> | فایل ورودی (لینک‌های VLESS/VMess یا فایل <span dir="ltr">`.json`</span>) | — |
| <span dir="ltr">`--sub`</span> | لینک اشتراک | — |
| <span dir="ltr">`--template`</span> | کانفیگ قالب (همراه <span dir="ltr">`-i`</span> یا <span dir="ltr">`--find-clean`</span>) | — |
| <span dir="ltr">`-m, --mode`</span> | حالت اسکن: `quick` / `normal` / `thorough` | `normal` |
| <span dir="ltr">`--rounds`</span> | مراحل دلخواه، مثلاً <span dir="ltr">`"1MB:200,5MB:50"`</span> | طبق حالت |
| <span dir="ltr">`-w, --workers`</span> | تعداد تست پینگ همزمان | 50 |
| <span dir="ltr">`--speed-workers`</span> | تعداد دانلود همزمان | 10 |
| <span dir="ltr">`--timeout`</span> | مهلت تست پینگ (ثانیه) | 5 |
| <span dir="ltr">`--speed-timeout`</span> | حداکثر زمان هر دانلود (ثانیه) | 30 |
| <span dir="ltr">`--skip-download`</span> | فقط تست پینگ، بدون تست سرعت | خاموش |
| <span dir="ltr">`--top`</span> | تعداد کانفیگ‌های برتر توی خروجی (0 یعنی همه) | 50 |
| <span dir="ltr">`--no-tui`</span> | اجرا بدون رابط تعاملی (خروجی متنی ساده) | خاموش |
| <span dir="ltr">`-o, --output`</span> | مسیر فایل CSV (همراه <span dir="ltr">`--no-tui`</span>) | خودکار |
| <span dir="ltr">`--output-configs`</span> | مسیر فایل کانفیگ‌ها (همراه <span dir="ltr">`--no-tui`</span>) | خودکار |
| <span dir="ltr">`--find-clean`</span> | پیدا کردن آی‌پی تمیز کلادفلر | خاموش |
| <span dir="ltr">`--clean-mode`</span> | حالت جستجو: `quick` / `normal` / `full` / `mega` | `normal` |
| <span dir="ltr">`--subnets`</span> | رنج‌های دلخواه برای <span dir="ltr">`--find-clean`</span> (فایل یا جداشده با کاما)، یا آی‌پی‌های <span dir="ltr">`--xray`</span> | همه‌ی رنج‌ها |
| <span dir="ltr">`--warp`</span> | ساخت پروفایل رایگان WARP برای وایرگارد | خاموش |
| <span dir="ltr">`--serve-sub`</span> | راه‌اندازی سرور اشتراک محلی (شماره‌ی پورت اختیاریه) | 8080 |
| <span dir="ltr">`--serve-lan`</span> | همراه <span dir="ltr">`--serve-sub`</span>: اجازه‌ی اتصال به دستگاه‌های شبکه‌تون | خاموش |
| <span dir="ltr">`--clean-subs`</span> | پاک‌سازی یه لینک یا فایل اشتراک | — |
| <span dir="ltr">`--watch`</span> | تکرار اسکن بعد از این تعداد ثانیه (همراه <span dir="ltr">`--no-tui`</span>) | خاموش |
| <span dir="ltr">`--notify`</span> | آدرس وب‌هوک برای خبر دادن (Discord/Telegram) | — |
| <span dir="ltr">`--geo`</span> | اضافه کردن دیتاسنتر کلادفلر و کشورش | خاموش |
| <span dir="ltr">`--doh`</span> | تبدیل دامنه به آی‌پی با DoH کلادفلر | خاموش |
| <span dir="ltr">`--export-client`</span> | فقط پروفایل `singbox` یا فقط `clash` ساخته بشه | هر دو |
| <span dir="ltr">`--export-tg`</span> | ساخت فایل لینک‌های پروکسی تلگرام | خاموش |
| <span dir="ltr">`--inspect`</span> | پیدا کردن ایرادهای یه لینک VLESS/VMess | — |
| <span dir="ltr">`--jitter`</span> | اندازه‌گیری جیتر و قطعی اتصال | خاموش |
| <span dir="ltr">`--alpn-h2`</span> | بررسی پشتیبانی از HTTP/2 | خاموش |

</div>

گزینه‌های پایپلاین و دیپلوی پایین‌تر، توی یه جدول جدا اومدن. لیست کامل رو با `python3 scanner.py --help` ببینید.

**کدهای خروج:** 0 یعنی موفق، 1 یعنی خطا یا بدون نتیجه، 2 یعنی گزینه‌ی اشتباه، 130 یعنی توقف با Ctrl+C و 143 یعنی توقف توسط سیستم.

---

### 📁 فایل‌های خروجی

نتیجه‌ها توی پوشه‌ی <span dir="ltr">`results/`</span> ذخیره میشن، داخل همون پوشه‌ای که cfray رو اجرا کردید:

<div dir="rtl">

| فایل | محتوا |
|------|-------|
| <span dir="ltr">`*_results.csv`</span> | همه‌ی آی‌پی‌های سالم با تمام اندازه‌گیری‌ها |
| <span dir="ltr">`*_top50.txt`</span> | ۵۰ کانفیگ برتر (آماده‌ی استفاده) |
| <span dir="ltr">`*_full_sorted.txt`</span> | همه‌ی کانفیگ‌ها از بهترین به بدترین، خراب‌ها آخر لیست |
| <span dir="ltr">`*_all_sorted.txt`</span> | همه‌ی کانفیگ‌های سالم (کلید `A` یا <span dir="ltr">`--top 0`</span>) |
| <span dir="ltr">`*_singbox.json`</span> | پروفایل sing-box |
| <span dir="ltr">`*_clash.yaml`</span> | پروفایل Clash Meta / Mihomo |
| <span dir="ltr">`*_telegram.txt`</span> | لینک‌های پروکسی تلگرام (با <span dir="ltr">`--export-tg`</span>) |
| `clean_ips.txt` | آی‌پی‌های تمیز کلادفلر |
| `cleaned_sub.txt` | نتیجه‌ی پاک‌کننده‌ی اشتراک |
| `warp.conf` | پروفایل وایرگارد WARP |
| <span dir="ltr">`xray_*`</span> | نتیجه‌های تست پایپلاین |
| `deploy_*.txt` | لینک‌های کلاینت سروری که دیپلوی کردید |

</div>

اگه هیچ آی‌پی‌ای جواب نده، فایل‌های اسکن‌های قبلی دست نمی‌خورن.

---

### 🛡️ مدیریت محدودیت کلادفلر

کلادفلر تعداد دفعات استفاده از تست سرعتش رو محدود می‌کنه:
- تعداد درخواست‌ها شمرده میشه (۵۵۰ درخواست در هر ۱۰ دقیقه)
- وقتی به محدودیت بخوره (429)، از طریق همون آی‌پی کلادفلر میره سراغ **سرور کمکی** (`cloudflaremirrors.com`)
- وقتی کلادفلر دانلود فایل بزرگ رو رد کنه (403)، دوباره از سرور کمکی امتحان می‌کنه

---

### 🌟 قابلیت‌های جدید در v1.2 (راهنمای گام به گام)

این ابزارها توی نسخه‌ی v1.2 اضافه شدن. روش استفاده از هر کدوم:

#### 1️⃣ بازرس کانفیگ <span dir="ltr">`[I]`</span>
لینک VLESS یا VMess رو بدید تا ببینید توش چیه و چه ایرادی داره.
- **چی بررسی میشه:** شناسه‌ی کاربر (UUID)، پورت (۱ تا ۶۵۵۳۵)، ترنسپورت و امنیت، شروع شدن مسیر وب‌سوکت با <span dir="ltr">`/`</span>، و کلید عمومی (`pbk`) و short ID در REALITY. به سرور وصل نمیشه.
- **روش استفاده:** کلید `I` توی منوی اصلی (فایل و لینک اشتراک هم قبول می‌کنه) یا این دستور:

```bash
python3 scanner.py --inspect "vless://uuid@domain:443?type=ws&..."
```

#### 2️⃣ تولیدکننده‌ی پروفایل WARP WireGuard <span dir="ltr">`[W]`</span>
یه دستگاه رایگان و ناشناس Cloudflare WARP ثبت می‌کنه و پروفایل وایرگاردش رو ذخیره می‌کنه (`results/warp.conf`). کلید خصوصی شما توی این فایله، پس با کسی به اشتراک نذاریدش.
- **روش استفاده:** کلید `W` توی منوی اصلی یا این دستور:

```bash
python3 scanner.py --warp
```

بعد فایل رو توی اپ وایرگارد وارد کنید.

#### 3️⃣ سرور محلی اشتراک <span dir="ltr">`[G]`</span>
بهترین کانفیگ‌های اسکن‌شده رو با یه وب‌سرور کوچک داخلی در اختیار کلاینت‌ها می‌ذاره.
- **روش استفاده:** کلید `G` توی منوی اصلی یا این دستور:

```bash
python3 scanner.py --serve-sub 8080
```

بعد <span dir="ltr">`http://localhost:8080/`</span> رو توی کلاینت همون کامپیوتر به عنوان اشتراک اضافه کنید (برای کلاینت‌هایی که base64 می‌خوان: <span dir="ltr">`http://localhost:8080/b64`</span>).
- **برای گوشی:** به صورت پیش‌فرض فقط همین کامپیوتر می‌تونه وصل بشه. با <span dir="ltr">`--serve-lan`</span> به شبکه‌تون اجازه بدید و آدرسی رو که cfray نشون میده توی گوشی بزنید، مثلاً <span dir="ltr">`http://192.168.1.20:8080/`</span>. تا وقتی سرور روشنه، هر کسی توی اون شبکه می‌تونه کانفیگ‌هاتون رو بخونه.

```bash
python3 scanner.py --serve-sub 8080 --serve-lan
```

#### 4️⃣ پاک‌کننده‌ی اشتراک و لینک‌های تکراری <span dir="ltr">`[L]`</span>
لینک‌های خراب و تکراری رو از یه لینک اشتراک یا فایل حذف می‌کنه. دو لینک وقتی تکراری حساب میشن که فقط اسمشون فرق داشته باشه.
- **روش استفاده:** کلید `L` توی منوی اصلی یا این دستور:

```bash
python3 scanner.py --clean-subs https://example.com/sub.txt
```

نتیجه توی `results/cleaned_sub.txt` ذخیره میشه.

#### 5️⃣ خروجی خودکار برای کلاینت‌ها (`Sing-box`، `Clash Meta`، `Telegram`)
با هر خروجی، این فایل‌ها هم توی پوشه‌ی <span dir="ltr">`results/`</span> ساخته میشن:
- فایل <span dir="ltr">`*_singbox.json`</span>: پروفایل برای کلاینت‌های sing-box.
- فایل <span dir="ltr">`*_clash.yaml`</span>: پروفایل برای Clash Meta / Mihomo.
- فایل <span dir="ltr">`*_telegram.txt`</span> (فقط با <span dir="ltr">`--export-tg`</span>): لینک‌های پروکسی تلگرام برای پورت SOCKS محلی کلاینتی که یکی از این کانفیگ‌ها روش روشنه.

با <span dir="ltr">`--export-client singbox`</span> یا <span dir="ltr">`--export-client clash`</span> فقط همون پروفایل ساخته میشه.

#### 6️⃣ اندازه‌گیری‌های بیشتر و اجرای خودکار
```bash
# همه‌ی اندازه‌گیری‌های اضافه با هم
python3 scanner.py -i configs.txt --jitter --alpn-h2 --doh --geo

# اسکن هر یک ساعت و فرستادن خلاصه به دیسکورد
python3 scanner.py -i configs.txt --no-tui --watch 3600 --notify https://discord.com/api/webhooks/...

# همون کار با ربات تلگرام
python3 scanner.py -i configs.txt --no-tui --watch 3600 --notify 'https://api.telegram.org/bot<TOKEN>/sendMessage?chat_id=<ID>'
```

گزینه‌ی <span dir="ltr">`--geo`</span> دیتاسنتر کلادفلری رو که جواب میده (مثلاً `FRA`) و کشور همون دیتاسنتر رو نشون میده و به اسم کانفیگ‌ها اضافه می‌کنه. این محل سرور خودتون نیست.

---

### ⚡ تست پایپلاین Xray <span dir="ltr">`[X]`</span>

یه پایپلاین سه‌مرحله‌ای که یه کانفیگ VLESS/VMess می‌گیره و دنبال بهترین راه وصل شدن باهاش می‌گرده، از جمله فرگمنت TLS برای رد شدن از DPI.

سرورتون باید پشت کلادفلر باشه (CDN، Tunnel یا Worker) یا از REALITY استفاده کنه. کانفیگ REALITY مستقیم به سرور خودش وصل میشه، پس فقط همون آدرس تست میشه.

**چطوری کار می‌کنه:**

<div dir="rtl">

```
مرحله ۱: 🔍 اسکن آی‌پی
  هزاران آی‌پی کلادفلر رو همزمان با اتصال TLS تست می‌کنه
  و اون‌هایی که جواب میدن رو نگه می‌داره.

مرحله ۲: 🧪 تست پایه
  سریع‌ترین‌های این آی‌پی‌ها (حداکثر ۱۲۰ تا) رو توی کانفیگتون می‌ذاره
  و می‌بینه واقعاً ترافیک رد می‌کنه یا نه. فقط آی‌پی‌هایی می‌مونن که
  با کانفیگ شما کار می‌کنن.

مرحله ۳: 🔧 گسترش
  روی آی‌پی‌های سالم فرگمنت‌های مختلف رو امتحان می‌کنه (اگه هنوز
  هیچ‌کدوم کار نکرده، روی ۲۰ تا آی‌پی سریع‌تر). کانفیگ XHTTP با
  حالت‌های دیگه‌ی XHTTP هم امتحان میشه.
  - سبک (light): تکه‌های ۱۰۰ تا ۲۰۰ بایتی، فاصله‌ی ۱۰ تا ۲۰ میلی‌ثانیه
  - متوسط (medium): تکه‌های ۵۰ تا ۲۰۰ بایتی، فاصله‌ی ۱۰ تا ۴۰ میلی‌ثانیه (۲ تنظیم)
  - سنگین (heavy): تکه‌های ۱۰ تا ۳۰۰ بایتی، فاصله‌ی ۵ تا ۵۰ میلی‌ثانیه (۳ تنظیم)
  - همه (all): بدون فرگمنت و با سه اندازه‌ی مختلف
```

</div>

**کاربرد:** کانفیگی دارید که وصل نمیشه (DPI یا فایروال بسته‌ش). به جای اینکه آی‌پی و تنظیمات فرگمنت رو دستی امتحان کنید، پایپلاین دنبال ترکیبی می‌گرده که کار کنه.

**خوبه بدونید:**
- فرگمنت فقط برای کانفیگ‌هاییه که TLS دارن. با REALITY و XTLS Vision استفاده نمیشه.
- کانفیگ VLESS با WebSocket و بدون فرگمنت رو خود cfray تست می‌کنه. این تست تأخیر رو اندازه می‌گیره، نه سرعت رو. بقیه‌ی حالت‌ها با xray-core تست میشن.
- تنظیمات فرگمنت توی لینک جا نمیشه. برای این نتیجه‌ها یه کانفیگ کامل کلاینت هم ذخیره میشه: `results/xray_*_client1.json`. با `xray run -c FILE` اجراش کنید (اگه خود cfray نصبش کرده باشه، xray توی پوشه‌ی <span dir="ltr">`~/.cfray/bin/`</span> هست) و از پروکسی SOCKS روی `127.0.0.1:10808` استفاده کنید. اگه `--output-configs` داده باشید، کنار همون فایل ذخیره میشه.
- نسخه‌های جدید Xray کانفیگ VLESS بدون TLS رو روی آدرس‌های عمومی قبول نمی‌کنن. اگه Xray شما کانفیگی رو که کار می‌کنه رد کنه، cfray بهتون میگه.

برای این تست **xray-core** لازمه. بار اول خودکار توی <span dir="ltr">`~/.cfray/bin/`</span> دانلود میشه، یا می‌تونید از قبل نصبش کنید:

```bash
# نصب هسته‌ی xray-core
python3 scanner.py --xray-install

# پایپلاین تعاملی
python3 scanner.py    # کلید X

# خط فرمان — تست یه کانفیگ خاص
python3 scanner.py --xray 'vless://uuid@domain:443?type=ws&security=tls#myconfig'

# خط فرمان — فقط فرگمنت سنگین، ۵ نتیجه‌ی برتر
python3 scanner.py --xray 'vless://...' --xray-frag heavy --xray-keep 5

# خط فرمان — خروجی متنی ساده، برای اسکریپت‌ها
python3 scanner.py --xray 'vless://...' --no-tui
```

---

### 🚀 دیپلوی سرور Xray <span dir="ltr">`[D]`</span>

یه سرور پروکسی Xray روی VPS لینوکسی راه بندازید. ویزارد قدم به قدم جلو میره (پروتکل، ترنسپورت، امنیت، پورت) و آخرش لینک‌های کلاینت رو میده. باید روی خود سرور و با کاربر root اجرا بشه.

**چه کارهایی می‌کنه:**
- دانلود و نصب **xray-core**
- ساخت کانفیگ سرور با پروتکل، ترنسپورت و امنیت دلخواه شما
- ساخت **سرویس systemd** که با روشن شدن سرور اجرا میشه
- گرفتن **گواهی TLS** با certbot (برای امنیت TLS) یا استفاده از گواهی خودتون
- ساخت **کلید x25519** (برای امنیت REALITY)
- دادن لینک‌های VLESS/VMess که مستقیم وارد اپ می‌کنید

**گزینه‌های پشتیبانی‌شده:**

<div dir="rtl">

| دسته | گزینه‌ها |
|------|---------|
| پروتکل | VLESS, VMess |
| ترنسپورت | TCP, WebSocket, gRPC, XHTTP |
| امنیت | REALITY, TLS, None |
| پورت | هر پورتی (پیش‌فرض 443) |

</div>

> **توجه:** حالت REALITY فقط با پروتکل VLESS و ترنسپورت‌های TCP، gRPC و XHTTP کار می‌کنه. WebSocket رو با امنیت TLS یا None میشه استفاده کرد. ترنسپورت قدیمی HTTP/2 از Xray حذف شده؛ به جاش از XHTTP استفاده کنید.

**حالت REALITY** برای اتصال مستقیم پیشنهاد میشه، چون دامنه و گواهی TLS نمی‌خواد. از یه کلید x25519 و اسم یه سایت دیگه به عنوان SNI استفاده می‌کنه تا ترافیک شبیه HTTPS عادی به همون سایت باشه. این حالت از پشت CDN کار نمی‌کنه.

**حالت TLS** یه دامنه می‌خواد که به سرورتون اشاره کنه. برای گرفتن گواهی با certbot باید پورت 80 آزاد و از بیرون در دسترس باشه؛ برای تمدیدهای بعدی هم همین‌طور.

**ترنسپورت XHTTP** (همون SplitHTTP) ترافیک رو به شکل درخواست‌های معمولی HTTP می‌فرسته، برای همین پشت کلادفلر و CDNهای دیگه هم کار می‌کنه.

**حالت بدون رمزنگاری (None)** فقط برای تست خوبه. کلاینت‌های Xray کانفیگ VLESS بدون TLS یا REALITY رو قبول نمی‌کنن، برای همین cfray توی این حالت از VMess استفاده می‌کنه.

**دیپلوی چند کانفیگ:** می‌تونید توی یه نشست چند کانفیگ راه بندازید. مثلاً TCP+REALITY روی پورت 443 *و* WS+TLS روی پورت 444 روی همون سرور. هر کانفیگ UUID و پورت خودش رو داره. کلید REALITY و گواهی TLS یک بار ساخته میشن و برای بقیه‌ی کانفیگ‌ها هم به کار میرن.

دیپلوی جدید جای کانفیگ Xray قبلی سرور رو می‌گیره. اول از کانفیگ قبلی نسخه‌ی پشتیبان گرفته میشه و اگه کانفیگ جدید اجرا نشه، همون برمی‌گرده.

```bash
# ویزارد تعاملی (پیشنهادی)
python3 scanner.py    # کلید D

# خط فرمان — TCP+REALITY
python3 scanner.py --deploy --deploy-transport tcp --deploy-security reality

# خط فرمان، با دامنه‌ی خودتون — WS+TLS
python3 scanner.py --deploy --deploy-transport ws --deploy-security tls --deploy-sni yourdomain.com

# خط فرمان، روی یه پورت دیگه — VMess+gRPC+TLS
python3 scanner.py --deploy --deploy-protocol vmess --deploy-transport grpc --deploy-security tls --deploy-sni yourdomain.com --deploy-port 8443

# خط فرمان — ساخت سرور برای یه لینک موجود، یا فایلی از لینک‌ها
python3 scanner.py --deploy 'vless://...'
```

اگه لینک، فایل یا یکی از گزینه‌های <span dir="ltr">`--deploy-*`</span> رو بدید، دیگه سؤالی پرسیده نمیشه. وقتی لینک می‌دید، پروتکل و ترنسپورت و امنیت از روی خود لینک مشخص میشه. دستور <span dir="ltr">`--deploy`</span> به تنهایی ویزارد رو باز می‌کنه.

**بعد از دیپلوی** ویزارد یه منو نشون میده:
- **نمایش لینک‌ها [V]** — نمایش دوباره‌ی همه‌ی کانفیگ‌های ساخته‌شده
- **مدیریت اتصالات [M]** — رفتن مستقیم به مدیریت سرور
- **برگشت [Q]** — برگشت به منوی اصلی

---

### ☁️ پروکسی ورکر <span dir="ltr">`[O]`</span>

یه SNI تازه از **Cloudflare Workers** برای کانفیگ WebSocket بگیرید. یه اسکریپت Worker ساخته میشه که ترافیک WebSocket رو به سرور شما می‌رسونه؛ خودتون اون رو روی حساب کلادفلرتون دیپلوی می‌کنید و یه اسم `workers.dev` می‌گیرید.

**چطوری کار می‌کنه:**
1. یه کانفیگ VLESS یا VMess سالم میدید (ترنسپورت باید WebSocket باشه)
2. یه اسکریپت جاوااسکریپت ساخته میشه که اتصال‌های WebSocket رو به سرورتون می‌رسونه
3. اسکریپت و راهنمای قدم به قدم دیپلوی روی `dash.cloudflare.com` نمایش داده میشه
4. آدرس Worker رو توی cfray پیست می‌کنید
5. یه کانفیگ جدید با دامنه‌ی <span dir="ltr">`*.workers.dev`</span> خودتون به عنوان SNI می‌گیرید

**کاربرد:** کانفیگتون کار می‌کنه ولی SNI یا دامنه‌ش توی منطقه‌ی شما بسته شده. به جای خریدن دامنه‌ی جدید، از اسم یه Worker استفاده می‌کنید. توی بعضی شبکه‌ها خود `workers.dev` هم بسته‌ست؛ اون موقع Worker روی یه دامنه‌ی دیگه‌ی خودتون می‌تونه کمک کنه.

**نیازمندی‌ها:**
- حساب کلادفلر (طرح رایگان روزی ۱۰۰٬۰۰۰ درخواست اجازه میده)
- کانفیگ اصلی باید ترنسپورت **WebSocket** داشته باشه

```bash
# تعاملی
python3 scanner.py    # کلید O

# ویزارد:
# ۱. لینک کانفیگتون رو می‌پرسه
# ۲. اسکریپت و روش دیپلوی رو نشون میده
# ۳. بعد از دیپلوی، آدرس ورکر رو می‌پرسه
```

---

### 🔧 مدیریت اتصالات (Connection Manager) <span dir="ltr">`[C]`</span>

سرور Xray همین دستگاه رو مدیریت کنید: اضافه و حذف اینباند، اضافه کردن کاربر، دیدن لینک‌های کلاینت و حذف نصب. باید با کاربر root اجرا بشه.

**کلیدهای مدیریت:**

<div dir="rtl">

| کلید | عملکرد |
|------|--------|
| `A` | **اضافه کردن اینباند** — پروتکل/ترنسپورت/پورت جدید |
| `V` | **مشاهده** — جزئیات JSON اینباند (کلیدهای خصوصی نشون داده نمیشن) |
| `U` | **اضافه کردن کاربر** — کاربر جدید برای یه اینباند موجود |
| `X` | **حذف اینباند** — پاک کردن یه اینباند موجود |
| `S` | **نمایش لینک‌ها** — لینک کلاینت همه‌ی کاربرها |
| `R` | **ری‌استارت** — ری‌استارت سرویس xray |
| `L` | **لاگ‌ها** — دیدن لاگ‌های سرویس xray |
| `D` | **حذف نصب** — حذف سروری که cfray نصب کرده |
| `B` | **برگشت** — برگشت به منوی اصلی |

</div>

هر تغییری اول بررسی میشه و از کانفیگ قبلی نسخه‌ی پشتیبان گرفته میشه. اگه Xray با کانفیگ جدید اجرا نشه، قبلی برمی‌گرده.

**نمایش لینک‌ها** از روی فایل کانفیگ سرور، برای هر اینباند و هر کاربر لینک کلاینت می‌سازه. وقتی چند کانفیگ دارید و می‌خواید لینک‌ها رو به کاربرها بدید، یا لینک‌های اولیه رو گم کردید، به کار میاد.

**حذف نصب** فقط چیزهایی رو پاک می‌کنه که cfray نصب کرده: سرویس xray رو متوقف می‌کنه و فایل اجرایی، کانفیگ، سرویس systemd و پوشه‌ی <span dir="ltr">`~/.cfray/`</span> رو حذف می‌کنه. اگه Xray رو برنامه‌ی دیگه‌ای نصب کرده باشه، بهش دست نمی‌زنه. گواهی‌ها و پوشه‌ی <span dir="ltr">`results/`</span> هم می‌مونن. برای تأیید باید کلمه‌ی `uninstall` رو تایپ کنید.

```bash
# تعاملی
python3 scanner.py    # کلید C

# حذف نصب از خط فرمان، بدون پرسیدن: --yes
python3 scanner.py --uninstall
```

---

### 🔧 گزینه‌های پایپلاین و دیپلوی

<div dir="rtl">

| گزینه | توضیحات | پیش‌فرض |
|-------|---------|--------|
| <span dir="ltr">`--xray URI`</span> | تست یه لینک VLESS/VMess با پایپلاین | — |
| <span dir="ltr">`--xray-frag`</span> | فرگمنت: `none`/`light`/`medium`/`heavy`/`all` | `all` |
| <span dir="ltr">`--xray-bin PATH`</span> | مسیر فایل اجرایی xray | خودکار |
| <span dir="ltr">`--xray-install`</span> | دانلود و نصب xray-core توی <span dir="ltr">`~/.cfray/bin/`</span> | خاموش |
| <span dir="ltr">`--xray-keep N`</span> | تعداد نتیجه‌های برتر پایپلاین توی خروجی (0 یعنی همه) | 10 |
| <span dir="ltr">`--udp`</span> | همراه <span dir="ltr">`--xray`</span>: تست UDP از داخل پروکسی | خاموش |
| <span dir="ltr">`--check-censorship`</span> | همراه <span dir="ltr">`--xray`</span>: باز کردن یه سایت که معمولاً فیلتره | خاموش |
| <span dir="ltr">`--deploy`</span> | دیپلوی سرور Xray روی همین VPS لینوکسی (لینک یا فایل اختیاریه) | — |
| <span dir="ltr">`--deploy-port`</span> | پورت سرور | 443 یا پورت لینک |
| <span dir="ltr">`--deploy-protocol`</span> | پروتکل: `vless` / `vmess` | `vless` |
| <span dir="ltr">`--deploy-transport`</span> | ترنسپورت: `tcp` / `ws` / `grpc` / `xhttp` | `tcp` |
| <span dir="ltr">`--deploy-security`</span> | امنیت: `reality` / `tls` / `none` | `reality` |
| <span dir="ltr">`--deploy-sni`</span> | دامنه‌ی خودتون (TLS) یا سایتی که تقلید میشه (REALITY) | — |
| <span dir="ltr">`--deploy-cert`</span> | مسیر گواهی TLS | certbot |
| <span dir="ltr">`--deploy-key`</span> | مسیر کلید خصوصی TLS | certbot |
| <span dir="ltr">`--deploy-ip`</span> | آدرس سرور توی لینک‌های کلاینت | خودکار |
| <span dir="ltr">`--uninstall`</span> | حذف چیزهایی که cfray نصب کرده | خاموش |
| <span dir="ltr">`--yes`</span> | همراه <span dir="ltr">`--uninstall`</span>: بدون پرسیدن | خاموش |

</div>

---

### 💡 مثال‌های بیشتر

```bash
# اسکن سریع از لینک اشتراک
python3 scanner.py --sub https://example.com/sub.txt --mode quick

# اجرای بدون رابط تعاملی، برای اسکریپت‌ها
python3 scanner.py -i configs.txt --no-tui --mode normal -o results.csv

# فقط پینگ، بدون تست دانلود
python3 scanner.py -i configs.txt --skip-download

# مراحل دلخواه
python3 scanner.py -i configs.txt --rounds "2MB:100,10MB:30,50MB:10"

# نصب هسته، لازم برای تست پایپلاین
python3 scanner.py --xray-install

# تست پایپلاین — پیدا کردن ترکیب آی‌پی + فرگمنت برای کانفیگ بسته‌شده
python3 scanner.py --xray 'vless://uuid@domain:443?type=ws&security=tls#config'

# فقط فرگمنت سنگین، ۳ نتیجه‌ی برتر
python3 scanner.py --xray 'vless://...' --xray-frag heavy --xray-keep 3

# دیپلوی با ویزارد
python3 scanner.py --deploy

# دیپلوی برای استفاده پشت سی‌دی‌ان — WS+TLS
python3 scanner.py --deploy --deploy-transport ws --deploy-security tls --deploy-sni example.com

# ساخت پروفایل وایرگارد WARP
python3 scanner.py --warp

# حذف لینک‌های خراب و تکراری از اشتراک
python3 scanner.py --clean-subs sub.txt

# راه‌اندازی سرور محلی کانفیگ
python3 scanner.py --serve-sub 8080

# حذف نصب
python3 scanner.py --uninstall
```

---

<div align="center">

### ⭐ Made by Sam — SamNet Technologies

</div>
