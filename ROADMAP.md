# Roadmap

Items here are **not implemented** in version 0.3. Version 0.3 added macOS as a preview, before the items planned for 0.3; the plan moved one version later.

## 0.4
- Docker checks: privileged containers, mounted Docker socket, containers that run as root, added capabilities, host mounts, exposed ports. Read-only access to the Docker API from the root monitor only.
- Correlation across rules and scans (same address, same process).
- TypedDict types for snapshot, finding and plan (then `mypy --strict`).
- systemd unit and timer changes; new SUID files.
- Watch SSH `authorized_keys` for every user, not only root.
- YARA rules for files in quarantine.
- Indicator list import with source and date for each entry.

## 0.5
- Agent mode: several Linux computers send snapshots to one central A.E.G.I.S. (mutual TLS).
- Device map in the dashboard.
- PostgreSQL storage.
- Automatic audit anchor upload to another machine (manual export and signature exist in 0.2).

## 0.6
- Windows collector (Event Log, Defender status, services).

## macOS after the preview
- Dashboard service with an unprivileged user (launchd).
- Full Disk Access check, XProtect status, configuration profiles, login items.
- Endpoint Security events instead of periodic snapshots.

## Later
- Phishing analysis of email files (`.eml`) on request.
- Network sensor mode (Suricata or Zeek integration).
- More dashboard languages.
- Vulnerability matching of installed package versions against the EU Vulnerability Database.
