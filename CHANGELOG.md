# Changelog

All notable changes to NetEye will be documented in this file.

## [0.1.7] - 2026-12-25
### Visualization
- **Activity**: Traffic, commands that change a device, and detections by severity on one time axis, from the last hour to 90 days or for each imported capture. Drag to zoom, click a column to list the alerts of that time, or switch to a table. Times without capture stay empty instead of reading as zero.
- **Communication Matrix**: Who starts conversations with whom, by packets or by commands only, grouped by subnet, with open alerts marked.
- **Rankings**: Protocols, command senders, alert sources by severity, and assets at risk; each entry leads to the map or the alerts.
- **Process values**: The asset panel draws the recent course of each register or tag against its learned range. Values outside it are marked and listed first.
- **Network Map**: Links show their protocols, packets and commands when pointed at; the main assets keep a readable name when zoomed out; the side panel follows the map's height.
- The sensor keeps this history within fixed limits (10 s steps for 6 hours, 1 min for 2 days, 1 h for 90 days) and in the database. New: `GET /api/history`, `GET /api/points`, and `commands` per link in the snapshot.

### Detection
- **Reassembly**: Industrial messages split over several TCP segments (Modbus, S7/MMS, EtherNet/IP, DNP3, IEC 104, FINS, SLMP, and the TLS ClientHello), S7 messages split over COTP packets, and IPv4 fragments are now put together before analysis. Previously a PLC Stop cut in two raised no alert. If the end of a message is never captured, its beginning is still checked for dangerous commands. All flows and buffers are bounded.
- **BACnet/IP and Omron FINS**: Full dissection instead of detection by port: control, program and configuration commands raise alerts, vendor/model/firmware are read, and present values or memory writes are learned.
- **Network attacks**: New alerts for ARP spoofing or duplicate addresses, an address moving to another network card, port scans, and network sweeps (SIEM: `NE-NET-ARPSPOOF`, `NE-NET-MACMOVE`, `NE-NET-SCAN`, `NE-NET-SWEEP`). The sensor's own `Scan LAN` is not reported.
- **DNP3**: Continuation segments are no longer read as commands, which caused false "Cold Restart" alerts.

### Reliability
- **Live capture**: An interface that fails or is not there yet is reopened automatically; before, capture ended without notice. Loss of traffic, link or packets is shown in the dashboard and raises an alert (SIEM: `NE-SENSOR-HEALTH`).
- **Live capture on Linux**: The last packets of a burst are analysed at once instead of when the next packet arrives.
- **Shutdown**: SIGTERM (systemd, launchd) now saves results before exit, like Ctrl-C.
- **Database failures**: Changes that could not be written are kept and written later; a managed BangDB that died is restarted. Before, they were lost.
- **Capture files**: Truncated files are analysed up to the damage; Linux cooked (SLL, SLL2), raw IP, loopback and netANALYZER captures are supported.
- **Limits**: At most 100,000 assets and 300,000 links are tracked, so forged addresses cannot exhaust memory.

### Security
- **Content-Security-Policy** on every response: only the dashboard's own scripts run.

### Tools
- `tools/differential.py` no longer compares wording: the reference engine is in Korean and the sensor in English, so every capture with alerts was reported as different.

### Upgrade notes
- Activity history and command counts start with this version; they cannot be derived from older data.
- BACnet and FINS commands now have real names. Sites already in detection mode will see each of them once as a new command: use `Learn`, or relearn the baseline.
- Isolated cells that reuse the same IP addresses without distinct VLANs, mirrored to one sensor, can appear as duplicate addresses.

## [0.1.6] - 2026-12-21
### Performance
- **Backend Snapshot Caching & Gzip Compression**: Reused cached snapshot JSON for 10s when idle (instead of rebuilding every second), added lazy per-generation `gzip` compression (`Content-Encoding: gzip`, `Vary: Accept-Encoding`) for `/api/snapshot`, skipped `spawn_blocking` on unchanged WebSocket ticks, and eliminated redundant `AssetKey::to_string()` allocations and MAC sorting allocations in `Engine::snapshot_json`.
- **Faster LAN Discovery**: Parallelized SSDP, mDNS, EtherNet/IP, and BACnet UDP discovery probes, increased TCP sweep workers (`32 -> 64`) with `200ms` connect/banner timeouts, reordered common/OT ports first, and exited dead hosts earlier.
- **Idle-Zero Frontend Canvas**: Switched `NetGraph` to on-demand `requestAnimationFrame` scheduling (`scheduleFrame` + `visibilitychange`), cached canvas bounding rects, replaced per-frame fade polling with a one-shot timer, cached `searchText` via `WeakMap`, debounced search inputs (`80ms`), and applied incremental panel updates.

### Added & Fixed
- **Bulk Alert Acknowledgement**: Added `POST /api/alerts/ack-all` (Operator+) with source/severity filtering, plus alert search, severity filter, and `Ack Visible (N)` button in the dashboard.
- **Inventory Filters, Sort & Quick Actions**: Added asset filter chips (`All` / `OT` / `Risk` / `Alerts` / `Online`), sort selector (`IP` / `Risk` / `Traffic` / `Recent`), map-focus (`⌖`) and copy-address buttons in Asset Detail, and `/` + `Esc` keyboard shortcuts.
- **Drag-and-Drop PCAP Upload**: Drop `.pcap`, `.pcapng`, or `.cap` files anywhere in the dashboard window (Operator+) to analyze immediately.
- **Fixes**: Fixed LAN scan popover detected subnet display (`default_cidr`), Alerts CSV acknowledgement column (`status === "acknowledged"`), and Vulnerabilities CSV affected versions column (`versions`).

### UI/UX
- **Sticky Section Navigation & Quick-Jump KPIs**: Added a sticky blurred topbar, pill section navigation bar with live count badges, and clickable KPI stat cards that jump directly to the relevant panel/filter.
- **Non-Blocking Toast Notifications & Readability**: Replaced all browser `alert()` popups with toast notifications, bumped dense table/metadata font sizes, and added custom dark scrollbars, `:focus-visible` outlines, and improved mobile wrapping.

## [0.1.5] - 2026-12-11
### Added
- **Standalone Desktop App Window (`neteye-app`)**: Added a dedicated GUI-subsystem desktop launcher (`neteye-app.exe` on Windows, `/Applications/NetEye.app` on macOS, `neteye-app` on Linux) that launches NetEye in a frameless standalone app window (no browser tabs or URL bar, dedicated app icon, dark `#0b1220` titlebar, isolated profile, and zero console flash on Windows) using Microsoft Edge / Chrome / Brave `--app=` mode with automatic browser fallback.
- **Desktop & Web App Branding Icons**: Bundled multi-resolution `neteye.ico` (Windows Desktop/Start Menu shortcuts and Add/Remove Programs icon), `NetEye.icns` (macOS `/Applications/NetEye.app`), and PWA metadata (`/manifest.json`, `/favicon.ico`, `/assets/icon-192.png`, `/assets/icon-512.png`).

## [0.1.4] - 2026-12-11
### Fixed
- **Windows Antivirus (`LNK/Autorun.Gen`) False Positive**: Replaced all `powershell.exe -WindowStyle Hidden` `.lnk` shortcuts in `Package.wxs` with native `neteye.exe` subcommands (`neteye open`, `neteye open-password`, `neteye open-config`) using Win32 `ShellExecuteW`, eliminating false-positive blocking by AhnLab V3 and other endpoint AV engines.

## [0.1.3] - 2026-12-10
### Fixed & Improved
- **Automatic Port Fallback**: When the configured port (default `8000`) is already in use (`AddrInUse` / Windows `os error 10048`), NetEye now automatically binds the next available port (`8001..8020`) and writes the active URL to `active-url.txt` (disable with `NETEYE_PORT_STRICT=1`).
- **Windows Launcher & Desktop Shortcut**: Added `open-dashboard.ps1` plus a **Desktop** and **Start Menu** `NetEye Dashboard` shortcut that automatically starts the `NetEye` service if stopped and opens the exact active port from `%ProgramData%\NetEye\public\active-url.txt` without requiring admin elevation.
- **Standalone Windows Binary (`+crt-static`)**: Built `neteye.exe` with static MSVC CRT so it runs on clean Windows installations without requiring the Visual C++ Redistributable.
- **Windows Installer Localization**: Localized Windows MSI/Setup.exe shortcuts, installer labels, and `neteye.conf` comments to English, and expanded environment variables in `NETEYE_CONFIG`.

## [0.1.2] - 2026-11-26
### Added
- **CSV / JSON Report Export**: One-click export dropdown (`Export ▾`) for Assets Inventory, Security Alerts, Vulnerabilities, External Comms (RFC-4180 CSV with formula-injection protection), and Full Snapshot (JSON).
- **Enhanced `Scan LAN`**: Split options popover supporting custom CIDR subnet input, live scan progress percentage, and periodic Auto-Scan intervals (5 / 15 / 30 min).
- **Android Play Store `.aab` Packaging & Release Signing**: Added `bundleRelease` (`.aab`) output and optional keystore secrets support in `.github/workflows/release.yml`.
- **Open-Source & CI Essentials**: Apache License 2.0 (`LICENSE`), cross-platform CI workflow (`.github/workflows/ci.yml`), GitHub Issue form templates (`.github/ISSUE_TEMPLATE/`), `SECURITY.md`, `CHANGELOG.md`, and bilingual `README.md` (English) / `README.ko.md` (Korean).
- Animated desktop and mobile walkthrough GIFs (`screenshots/neteye-demo.gif`, `screenshots/neteye-mobile-demo.gif`).

### Changed
- Completed full English localization across Rust sensor alerts, OS fingerprinting, protocol dissectors, account/audit APIs, and CLI messages.
- Migrated repository, auto-update default target, and support links to `MinaryHub/NetEye` and `MinaryHub/BangDB`.
- Improved mobile topbar responsive layout on narrow screens so Support, Password, and Sign Out remain cleanly accessible.
- Refreshed all desktop, Android, and store screenshots for `v0.1.2`.

## [0.1.1] - 2026-11-22
### Added
- Non-root Wi-Fi / LAN discovery (`Scan LAN`) for Android and desktop (`GET/POST /api/discover`), including Android `ConnectivityManager` active subnet detection.
- Bundled offline CISA CSAF/KEV vulnerability DB and IP-to-ASN DB inside Android APK assets.

## [0.1.0] - 2026-11-21
### Added
- Initial 4-platform release packaging: Windows (`.msi`, `Setup.exe`), macOS Universal (`.pkg`, `.tar.gz`), Linux (`.deb`, `.tar.gz`), and Android ARM64 (`.apk`).
- English web dashboard UI, version management (`neteye version`, `GET /api/version`), SHA-256 verified auto-update, and GitHub Issues/Discussions support menu.
- Passive OT/ICS DPI engine (Modbus/UMAS, S7comm, EtherNet/IP·CIP, DNP3, IEC 60870-5-104, IEC 61850 GOOSE/MMS/SV, PROFINET DCP/RT, OPC UA, BACnet/IP, MELSEC), Purdue Model topology, baseline & process-value anomaly detection, and SIEM (CEF/Syslog) forwarding.
