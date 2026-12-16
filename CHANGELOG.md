# Changelog

## 0.2.0 - 2026-12-15

Security hardening release. Each item has a test; details in docs/ENGINEERING_REPORT.md.

### Security
- Quarantine: no TOCTOU through a swapped folder or file (directory file descriptors, `O_NOFOLLOW`, inode and SHA-256 checks); restore with `O_EXCL`, never restores setuid/setgid bits; refuses the A.E.G.I.S. data folder.
- Rollback checks an HMAC signature (root-only key `shield.key`) and the plan validators before it acts.
- Dashboard service runs as the unprivileged user `aegis`; its scan button queues a request that the root monitor runs.
- CSRF from another local port blocked (Origin and Sec-Fetch-Site on every write; API writes need the Bearer header).
- Server-side sessions; the token never goes into a cookie; login limit; more security headers; no open redirect.
- harden-sshd: tested temporary file, atomic rename, refuses without `sshd`, keeps later admin edits on rollback.
- suspend: refuses critical processes, kernel threads and its own parent processes; pidfd on Linux.
- AI output validation in code: strict schema, Unicode checks, grounding of IPs/PIDs/paths, no commands, markup, claims of action, certainty or dismissal as fact.
- Token and database files are created private in one step.

### Fixed
- Concurrent audit writers could fork the chain and cause a false "BROKEN" result.
- An interrupted shield action left no record; actions are now recorded as `pending` first.
- A partial (non-root) scan closed findings and could create the baseline.
- Read-only image mounts (snap squashfs, ISO) caused one "disk almost full" finding each.
- Reasoning models (Qwen 3.5) returned empty answers through Ollama; requests now send `think: false`.

### Added
- `aegis audit --export` and `aegis audit --verify --anchor`.
- `aegis baseline --diff`, `--history`; the first baseline is recorded as not approved.
- docs/RULES.md, docs/ENGINEERING_REPORT.md; coverage and mypy in CI.

### Changed (compatibility)
- Rollback of actions recorded by 0.1.0 is refused (they have no signature); A.E.G.I.S. prints the manual undo commands.
- Quarantine copies have mode 0400 (root read only), not mode 000. The key, lock, quarantine and backups moved to `<data>/private/` (root, 0700). Files that 0.1.0 put in `<data>/quarantine/` and `<data>/backups/` stay where they are.
- Upgrade: follow docs/INSTALL.md, section "Privilege separation".

## 0.1.0 - 2026-12-15

First public version.

- Linux collector: processes, sockets, SSH auth logs (file or journald), protected file hashes, accounts, sshd settings, pending security updates, resources.
- 14 detection rules with evidence, confidence, type and MITRE ATT&CK IDs.
- AI explanations with a local Ollama model. Escaped input, validated output, safe fallback.
- 10-section defensive guides in English and Spanish.
- SHIELD: block an IP (nftables), freeze a process, quarantine a file, harden sshd. Dry run, undo, verification.
- Verification of findings and actions.
- Hash-chained audit log.
- Reports: technical and simple, English and Spanish.
- Web dashboard and JSON API with token authentication.
- Vulnerability catalogue sync: ENISA EUVD (primary), CISA KEV (complement).
- Isolated Docker lab, unit tests, CI, Dependabot.
