# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `0.1.x` (latest) | Yes |

## Reporting a Vulnerability

Because NetEye is designed for industrial OT/ICS environments, please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities responsibly through one of the following channels:

1. **GitHub Private Vulnerability Reporting** (preferred):  
   https://github.com/MinaryHub/NetEye/security/advisories/new
2. If private advisories are unavailable, open a minimal discussion post on https://github.com/MinaryHub/NetEye/discussions requesting a private contact channel without sharing exploit details.

### What to Include
- Affected NetEye version and platform (Windows, macOS, Linux, or Android)
- Clear description of the issue and potential impact
- Minimal reproduction steps or sanitized PCAP/request example

We aim to acknowledge reports within 72 hours and provide a fix or mitigation plan as quickly as possible.

## Security Architecture Notes
- NetEye never stores raw packet payloads on disk.
- All authenticated endpoints enforce deny-by-default RBAC (`viewer` / `operator` / `admin`) with Argon2id password hashing and per-source login throttling.
- Automatic updates verify SHA-256 checksums from `SHA256SUMS.txt` before replacing any binary.
