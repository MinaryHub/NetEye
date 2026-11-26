# Changelog

All notable changes to NetEye will be documented in this file.

## [Unreleased]
### Changed
- Completed full English localization across Rust sensor alerts, OS fingerprinting, protocol dissectors, account/audit APIs, and CLI messages.
- Migrated repository, auto-update default target, and support links to `MinaryHub/NetEye` and `MinaryHub/BangDB`.
- Improved mobile topbar responsive layout on narrow screens so Support, Password, and Sign Out remain cleanly accessible.
- Refreshed desktop, Android, and store screenshots and added animated walkthrough GIFs (`screenshots/neteye-demo.gif`, `screenshots/neteye-mobile-demo.gif`).

### Added
- GitHub Actions CI workflow (`.github/workflows/ci.yml`) for cross-platform Rust tests, Clippy, Python tool syntax checks, and Android Kotlin compilation.
- GitHub Issue templates (`.github/ISSUE_TEMPLATE/`), `SECURITY.md`, and `CHANGELOG.md`.

## [0.1.1] - 2026-11-22
### Added
- Non-root Wi-Fi / LAN discovery (`Scan LAN`) for Android and desktop (`GET/POST /api/discover`), including Android `ConnectivityManager` active subnet detection.
- Bundled offline CISA CSAF/KEV vulnerability DB and IP-to-ASN DB inside Android APK assets.

## [0.1.0] - 2026-11-21
### Added
- Initial 4-platform release packaging: Windows (`.msi`, `Setup.exe`), macOS Universal (`.pkg`, `.tar.gz`), Linux (`.deb`, `.tar.gz`), and Android ARM64 (`.apk`).
- English web dashboard UI, version management (`neteye version`, `GET /api/version`), SHA-256 verified auto-update, and GitHub Issues/Discussions support menu.
- Passive OT/ICS DPI engine (Modbus/UMAS, S7comm, EtherNet/IP·CIP, DNP3, IEC 60870-5-104, IEC 61850 GOOSE/MMS/SV, PROFINET DCP/RT, OPC UA, BACnet/IP, MELSEC), Purdue Model topology, baseline & process-value anomaly detection, and SIEM (CEF/Syslog) forwarding.
