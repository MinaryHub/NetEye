# NetEye — Passive OT/ICS Network Security Monitor

> **English** | [한국어](README.ko.md)

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-teal.svg)](LICENSE)
[![Releases](https://img.shields.io/github/v/release/MinaryHub/NetEye?color=blue)](https://github.com/MinaryHub/NetEye/releases)
[![Platforms](https://img.shields.io/badge/Platforms-Windows%20%7C%20macOS%20%7C%20Linux%20%7C%20Android-1f2937)](#download--install)

**NetEye** is a lightweight, zero-touch **passive OT/ICS network security monitor** (similar in scope to Nozomi Guardian and Claroty CTD) written in **Rust**. It analyzes switch mirror (SPAN/TAP) traffic, uploaded PCAP/PCAPNG captures, or non-root local Wi-Fi/LAN scans to provide real-time industrial asset visibility, protocol deep packet inspection, Purdue Model topology, anomaly detection, and offline vulnerability matching.

![NetEye Live Demo](screenshots/neteye-demo.gif)

> See [`screenshots/`](screenshots/README.md) for full desktop, Android phone screenshots, and the [mobile walkthrough GIF](screenshots/neteye-mobile-demo.gif).

---

## Key Capabilities

- **Industrial Protocol DPI**: Deeply dissects Modbus/TCP & Schneider UMAS, Siemens S7comm / ISO-TSAP, EtherNet/IP & CIP, DNP3, IEC 60870-5-104, IEC 61850 (GOOSE, MMS, Sampled Values), PROFINET DCP/RT, OPC UA, BACnet/IP, Omron FINS, and Mitsubishi MELSEC. Messages split over several TCP segments or IP fragments are reassembled first.
- **Passive Asset & OS Identification**: Extracts vendor, model/order number, firmware, serial number, and station name directly from protocol responses, plus passive OS/hostname fingerprinting (DHCP, NetBIOS, mDNS, LLMNR, HTTP, SSH, SSDP, TCP SYN).
- **Real-Time Network Topology**: High-FPS interactive Canvas map supporting **Subnet Groups**, **Purdue Model (L0–L5)**, and **Force-Directed** layouts with live packet flow animation.
- **Activity Timeline & Insights**: Traffic, device-changing commands and detections on one zoomable time axis (up to 90 days, and per imported capture), a client/server **communication matrix**, rankings of protocols, command senders and alert sources, and the course of each process value against its learned range.
- **Policy, Baseline & Process-Value Anomaly Detection**:
  - Alerts immediately on risky industrial commands (PLC Stop, program download/upload, firmware updates, CIP Identity Reset, DCP Factory Reset, DNP3 Cold Restart, IEC 104 Remote Control).
  - Learns normal assets, links, commands, traffic volume/polling cadence, and **process register/tag value ranges** to catch setpoint tampering and unlearned writes.
- **Network Attack Detection**: Reports ARP spoofing and duplicate addresses, port scans, and network sweeps straight from mirrored traffic.
- **Self-Monitoring Sensor**: Warns when the capture interface goes silent, loses its link, or drops packets, reconnects by itself, and keeps results in memory while the database is unavailable.
- **Offline CISA CSAF & KEV Vulnerability Matching**: Matches discovered OT assets against bundled CISA ICS advisories and the CISA KEV catalog completely offline.
- **External Internet Risk Analysis**: Attributes public IPs via bundled IP-to-ASN data, TLS SNI / DNS names, and threat blocklists (Feodo Tracker / Spamhaus DROP); flags OT devices talking to the internet or inbound industrial exposure.
- **Non-Root `Scan LAN` Discovery**: Works on laptops and Android phones without root or SPAN ports — supports auto-detected subnet scanning, custom CIDR ranges, live percentage progress, and periodic auto-scan.
- **CSV / JSON Exports & SIEM Integration**: One-click export for Assets, Alerts, Vulnerabilities, External Comms (CSV), or Full Snapshot (JSON), plus real-time CEF / JSON Syslog forwarding (`NETEYE_SYSLOG`).
- **RBAC Security & Verified Auto-Updates**: Deny-by-default authentication (`viewer` / `operator` / `admin`), Argon2id hashing, audit logging, and SHA-256 verified updates from GitHub Releases. Packet payloads are never written to disk.

---

## Download & Install

Pre-built installers for all 4 platforms are published on [**GitHub Releases**](https://github.com/MinaryHub/NetEye/releases):

| Platform | Package | Notes |
| --- | --- | --- |
| **Windows** (x64) | `NetEye-Setup-<ver>.exe` / `NetEye-<ver>-x64.msi` | Installs as a Windows Service (WinSW) with optional Npcap |
| **macOS** (Universal) | `NetEye-<ver>-macos-universal.pkg` / `.tar.gz` | Apple Silicon (`arm64`) + Intel (`x86_64`) with LaunchDaemon |
| **Linux** (x64) | `neteye_<ver>_amd64.deb` / `.tar.gz` | `systemd` service with `CAP_NET_RAW` (non-root capture) |
| **Android** (ARM64) | `NetEye-<ver>-android-arm64.apk` / `.aab` | Self-contained app with embedded Rust sensor, BangDB & WebView |

### First Sign-In
On first launch, NetEye generates a one-time random initial password for `admin` in `initial-admin-password.txt` inside the data directory (also shown in the Android app startup screen). You will be prompted to set your own password immediately on first sign-in.

---

## Building from Source

### Prerequisites
- **Rust** (stable, edition 2024)
- **Go 1.24+** (for building the embedded [BangDB](https://github.com/MinaryHub/BangDB) storage binary)
- **Python 3.12+** (for offline data builders & packaging)
- **Linux**: `libpcap-dev`

### Run Locally
```bash
# 1. Build the pinned BangDB storage engine next to the sensor binary
python3 tools/build_bangdb.py --out sensor/target/debug

# 2. (Optional) Build offline vulnerability & IP-ASN databases
python3 tools/vulndb_build.py
python3 tools/ipasn_build.py

# 3. Run the NetEye sensor (opens web UI at http://127.0.0.1:8000)
cargo run --manifest-path sensor/Cargo.toml -- serve
```

### Run Tests
```bash
NETEYE_BANGDB_BIN="$PWD/sensor/target/debug/bangdb" \
  cargo test --manifest-path sensor/Cargo.toml
```

### Package Installers
```bash
python3 tools/package.py linux    # .deb + .tar.gz
python3 tools/package.py macos    # Universal .pkg + .tar.gz
python3 tools/package.py windows  # .msi + Setup.exe
python3 tools/package.py android  # ARM64 .apk + .aab
```

---

## Key Environment Variables

| Variable | Default | Description |
| --- | --- | --- |
| `NETEYE_HOST` / `NETEYE_PORT` | `127.0.0.1` / `8000` | Web dashboard bind address and port |
| `NETEYE_INTERFACE` | *(none)* | Live capture interface (SPAN/TAP port) |
| `NETEYE_DB` | `data/neteye.bdb` | BangDB database path |
| `NETEYE_VULNDB` | `data/vulndb.json` | Offline CISA CSAF/KEV vulnerability DB |
| `NETEYE_IPASN` | `data/ip2asn-v4.tsv.gz` | Offline IP-to-ASN database |
| `NETEYE_SYSLOG` | *(none)* | SIEM forwarding destinations (e.g., `udp://host:514,tcp://host:601`) |
| `NETEYE_UPDATE_REPO` | `MinaryHub/NetEye` | GitHub repository for SHA-256 verified updates |

For the full technical deep-dive (protocol details, storage schema, SIEM CEF fields, and performance benchmarks), see [README.ko.md](README.ko.md).

---

## Support & Community

- **Bug Reports & Feature Requests**: [GitHub Issues](https://github.com/MinaryHub/NetEye/issues/new/choose)
- **Questions & Community Q&A**: [GitHub Discussions](https://github.com/MinaryHub/NetEye/discussions)
- **Security Disclosures**: See [SECURITY.md](SECURITY.md)
- **Changelog**: See [CHANGELOG.md](CHANGELOG.md)

## License

Licensed under the **Apache License 2.0** — see [LICENSE](LICENSE) for details. Third-party component licenses are listed in [packaging/THIRD-PARTY.txt](packaging/THIRD-PARTY.txt).
