# Changelog

## 0.6.2 - 2026-12-30

### Changed
- The tests use httpx2, because Starlette deprecates httpx in its test client. This affects developers only.
- The project is tested with the current dependencies, among them FastAPI 0.170.4. The program does not change, except for the version number.

## 0.6.1 - 2026-12-22

### Fixed
- The command line, the dashboard and the API report the release version. Version 0.6.0 reported 0.5.0.

### Changed
- CI also tests Python 3.15, the version of the runtime image.
- The user guide lists all 18 rules.

## 0.6.0 - 2026-12-22

### Changed
- Runtime image bumped from Python 3.12-slim to 3.15-slim.

### Added
- Workflow that rebuilds the project page from the README. It always builds from the default branch; release events use the tag.

### Fixed
- Pages generator line lengths.

## 0.5.0 - 2026-12-16

### Added
- R-DATA-001: a secret or key file, a source repository or a backup sits inside a folder that a web server usually serves. AEGIS reads names, sizes and modes only, never the content, and does not follow links. Folders are set with `web_roots` in the config. The rule gives data-leak exposure a place in the scan: it can warn about the kind of mistake that lets someone download documents from a server. It does not detect an attack in progress, and it cannot say if the web server really publishes the file. It has a guide, a positive, a negative and a false-positive test, and collector tests. It is not tested on a real web server or in the lab.

### Fixed
- `accept_baseline` counted files from a value that `mypy` 2.5 types as `object`. It now counts them from the snapshot.

## 0.4.0 - 2026-12-16

Found by a real installation on an Ubuntu 26.04 host. Linux and macOS behaviour is otherwise unchanged.

### Added
- R-CFG-005: a sudo rule gives a user or group root without a password (`NOPASSWD` with the command `ALL`). Linux only. The collector reads `/etc/sudoers` and `/etc/sudoers.d` as root. The rule has a guide, a positive, a negative and a false-positive test, and a lab test with a real sudoers file.

### Fixed
- `AEGIS_HOME` now wins over `data_dir` in the config file. Before, a copy of `config.example.toml` made the variable useless, so a test run could write to the real data folder.
- INSTALL.md: the dashboard port is now explained. It appears as a new listening port when the baseline was recorded before the dashboard started. The group-access step now applies to every install that ran a root scan first.

## 0.3.0 - 2026-12-16

macOS support as a preview. Linux behaviour is unchanged.

### Added
- macOS collector (`aegis/collectors/macos.py`): processes, sockets, sshd lines from the unified log (info level), accounts from `dscl`, LaunchAgents and LaunchDaemons, firewall, FileVault, SIP and Gatekeeper state, the local software update cache (no network), disks.
- R-CFG-004: a macOS protection is off. R-PERS-001: a LaunchAgent or LaunchDaemon was added or changed since the baseline.
- Shield on macOS: block-ip with pf (anchor `com.apple/aegis`; one pf enable reference taken and released; never `pfctl -d`, never edits `/etc/pf.conf`). harden-sshd needs no reload on macOS.
- macOS commands in every guide. `packaging/org.aegis.watch.plist` (launchd).
- CI job `macos`: unit tests and a root lab on a disposable macOS runner (pf with real traffic, freeze, quarantine, sshd on a copy, rollback, audit chain, failed SSH logins in the unified log).

### Changed
- R-PROC-001 also covers `/private/tmp`, `/private/var/tmp` and the macOS per-user temp folder (`AppTranslocation` excluded).
- Quarantine refuses macOS system paths (`/private/etc`, `/private/var/db`, `/private/var/root`, `/System`, `/Library/Apple`). Suspend refuses core macOS processes.
- On macOS the default data folder is `/Library/Application Support/AEGIS`.

### Fixed
- A malformed plist (broken XML) stopped the macOS collector. Found by a test before release.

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
