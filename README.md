# netrecon

A cross-platform, zero-root local network reconnaissance tool and live dashboard in Python designed for **Windows**, **Linux**, **macOS**, and **Android Termux**.

## Features

- **Auto-Subnet Detection**: Automatically detects your active local IPv4 address, default gateway, and CIDR subnet (override anytime with `--subnet`).
- **Fast Unprivileged Host Discovery**: Native Windows `iphlpapi.dll` (`IcmpSendEcho`, zero subprocesses) / POSIX `ping`, parallel non-blocking `select()` TCP connect probes (treating active `ECONNREFUSED` RST replies as live), and ARP-aware two-stage sweeping—scanning a full `/22` (1,022 IPs) in ~14 seconds without root.
- **Rich Device Fingerprinting**:
  - Hostnames & friendly names via Reverse DNS, unicast mDNS (`.local`), NetBIOS (`UDP/137`), **SSDP/UPnP** XML device descriptors, and **mDNS service browsing** (Google Cast, AirPlay, IPP Printers, HomeKit, Spotify Connect).
  - MAC-to-vendor resolution via bundled OUI prefixes + full `/24`, `/28`, `/36` Wireshark `manuf` / IEEE `oui.txt` support (`--update-oui` downloads 59,000+ entries locally).
  - Automatic device-type classification (Router/Mesh, PC, Mobile, Smart TV, Smart Speaker, Console, IoT, Printer, Server) and randomized MAC detection.
- **Targeted & On-Demand Deep Port Scanning**: Scans common LAN ports by default (`21, 22, 23, 53, 80, 139, 443, 445, 554, 3389, 5000, 8080, 8443`), captures HTTP titles, `Server` headers, **X.509 DER TLS certificate CN/SAN/Org**, and SSH/FTP/RTSP/Telnet banners—plus an on-demand **Top-100 Ports Deep Scan** per host in the web UI.
- **Dual Output Modes**:
  - **Terminal Mode**: Modern neon blue/purple live-updating `rich` table with automatic plain-text fallback (`--no-rich` or when `rich` is absent), plus continuous `--watch <seconds>` alerting.
  - **Web Dashboard (`--web`)**: Single-file local `http.server` dashboard on `http://localhost:8080` with a cyberpunk neon blue/purple security-ops UI featuring:
    - **Hosts Table**, interactive **Topology Map**, and live **Activity Log** views
    - **Plain-English Hover Hints** on every technical button, filter, and column (with a persistent **Hints: On / Off** toggle for everyday users and pros alike)
    - **Host Detail Drawer**: custom device nicknames, Trusted tags, notes (persisted to `devices.json`), clickable HTTP/HTTPS links, and single-host Top-100 Deep Port Scan
    - **Auto-Watch** interval selector + optional browser desktop alerts for new devices
    - Live search (`/` shortcut), quick filter chips, click-to-copy IP/MAC, and JSON/CSV export
- **Diff / New-Device Alerting**: Saves each scan to `scan_history.json` and flags newly appeared MAC addresses, newly opened ports, and offline hosts.

---

## Quick Start

### Install Anywhere (CLI Entrypoint)

```bash
pip install git+https://github.com/case-node/netrecon.git
# Optional: enable neon Rich terminal tables
pip install "netrecon[rich] @ git+https://github.com/case-node/netrecon.git"

netrecon --update-oui --web
```

### Windows (PowerShell / Command Prompt)

```powershell
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt

# One-time: download full 59,000+ OUI vendor database and launch dashboard
python netrecon.py --update-oui --web

# Or double-click start-netrecon-web.bat for LAN-accessible dashboard (port 8080)
```

### Linux / macOS

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt

# Download full OUI vendor DB + start web dashboard accessible from phones/tablets
python3 netrecon.py --update-oui --web --web-host 0.0.0.0 --web-port 8080

# Or use the launcher script
chmod +x start-netrecon.sh && ./start-netrecon.sh
```

### Android Termux (No Root)

```bash
pkg update && pkg install python iproute2
pip install -r requirements.txt

# Download full OUI DB + launch local web UI (open http://localhost:8080 on Android)
python netrecon.py --update-oui --web
```

> **Android 11+ Termux Note**: Android 11+ SELinux policies restrict unprivileged apps from reading `/proc/net/arp` and `ip neigh`. `netrecon.py` handles this gracefully—host discovery, hostname/SSDP/mDNS resolution, port scanning, TLS cert & banner grabbing, and the web dashboard all continue to work without root, while MAC/vendor fields display as `N/A` / `Restricted`.

---

## Common CLI Options

```text
--subnet 192.168.1.0/24      Override auto-detected CIDR subnet
--ports 22,80,443,8000-8010  Scan custom ports or ranges
--skip-ports                 Host discovery + fingerprinting only
--timeout 1.0                Socket/probe timeout in seconds (default: 1.0)
--workers 64                 Max concurrent threads (default: 64)
--web                        Launch web dashboard after scan (http://localhost:8080)
--web-host 0.0.0.0           Bind dashboard to all interfaces (for phone/tablet LAN access)
--web-port 8080              Change web dashboard port
--watch 60                   Auto-rescan every N seconds and log joins/leaves/new ports
--history scan_history.json  Path to scan history file for diff alerts
--devices devices.json       Path to saved custom device labels/trusted tags
--oui-file manuf             Load a specific Wireshark manuf, IEEE oui.txt, or nmap-mac-prefixes file
--update-oui                 Download/refresh the full Wireshark manuf / IEEE OUI database locally
--json-out report.json       Save results directly to a JSON file
--csv-out report.csv         Save results directly to a CSV file
--no-rich                    Force plain-text terminal output
```

---

## Running Tests

```bash
python -m unittest discover -s tests -v
```

---

## Usage Notice

Only run `netrecon.py` on networks you own or have explicit authorization to scan.
