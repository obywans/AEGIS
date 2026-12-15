# Roadmap

Items here are **not implemented** in version 0.1.

## 0.2
- Docker checks: privileged containers, mounted Docker socket, containers that run as root.
- systemd unit and timer changes; new SUID files.
- Watch SSH `authorized_keys` for every user, not only root.
- YARA rules for files in quarantine.
- Indicator list import with source and date for each entry.

## 0.3
- Agent mode: several Linux computers send snapshots to one central A.E.G.I.S. (mutual TLS).
- Device map in the dashboard.
- PostgreSQL storage.
- Signed audit log export to another machine.

## 0.4
- Windows collector (Event Log, Defender status, services).
- macOS collector (unified log, launch agents, Gatekeeper).

## Later
- Phishing analysis of email files (`.eml`) on request.
- Network sensor mode (Suricata or Zeek integration).
- More dashboard languages.
- Vulnerability matching of installed package versions against the EU Vulnerability Database.
