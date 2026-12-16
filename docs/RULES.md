# Detection rules

Each rule reads one snapshot (and the baseline) and gives findings with evidence, severity, confidence and a type. No rule reports a confirmed attack.

## Levels of a finding

| Level | How A.E.G.I.S. shows it |
|---|---|
| Normal activity | No finding |
| Anomaly | Type `anomaly`: unusual, often harmless |
| Suspicious activity | Type `suspicious`: matches an attack pattern |
| Likely threat | Type `suspicious` with severity `high` or `critical` and confidence 70 % or more |
| Confirmed incident | Only a person confirms an incident. A.E.G.I.S. never sets this level |

Other types: `misconfiguration`, `vulnerability`, `integrity` (a protected file changed).

## Rules

| ID | Purpose | Evidence | Severity | Confidence | False-positive scenarios | ATT&CK | Verification |
|---|---|---|---|---|---|---|---|
| R-AUTH-001 | Password guessing on SSH | Count of failed logins from one address (threshold `bruteforce_threshold`, default 5) and up to 8 log lines | medium; high at 10x threshold | 0.5 to 0.95 by count | Shared address (office NAT, VPN); a user who mistypes. Below the threshold: no finding | T1110.001, T1021.004 | `aegis verify`; `nft list table inet aegis` after a block |
| R-AUTH-002 | Successful login after many failures from the same address | Failure count, accepted user, the accepted log line | critical | 0.7 | An administrator who mistyped many times and then succeeded | T1078, T1110 | `last -n 20 <user>` |
| R-PROC-001 | Program runs from `/tmp`, `/var/tmp` or `/dev/shm` (macOS: `/private/tmp`, `/private/var/tmp` and the per-user temp folder; `AppTranslocation` is excluded) | Process record (PID, exe, user, command line) | high | 0.6 | Installers and build tools that run from `/tmp` | T1036 | `ps -o pid,stat,cmd -p <pid>` |
| R-PROC-002 | Running program whose file was deleted | Process record | medium (low for system paths) | 0.6 (0.3 for system paths, type anomaly) | Package upgrades: old binaries stay in memory until restart | T1070.004 | `ls -l /proc/<pid>/exe` |
| R-NET-001 | New listening port since the baseline | Socket record (protocol, address, port, process) | medium; low on loopback | 0.5 | A new service that you installed; approve it with `baseline --accept` | T1571 | `ss -lntup` |
| R-NET-002 | Connection to an address in your indicator file | Socket record and the indicator | high | 0.8 | Stale or shared indicators (CDN addresses) | T1071 | `ss -tnp` |
| R-FIM-001 | Protected file created, changed or deleted | Path, change, before and after (hash, mode, owner, size, link target) | high or critical for key files; medium otherwise | 0.9 | Package updates, user changes made by an administrator. Unreadable files are never reported | T1098.004, T1053.003, T1574.006, T1136.001, T1548.003, T1565.001 | `aegis baseline --diff` |
| R-ACC-001 | Extra UID 0 account not in the baseline | `/etc/passwd` entry | critical | 0.8 | An administrator who added it on purpose; approve with `baseline --accept` | T1136.001 | `awk -F: '$3==0' /etc/passwd` |
| R-ACC-002 | Account with an empty password field | Account name from `/etc/shadow` | high | 0.95 | None known; locked accounts (`!`, `*`) are not empty | T1078 | `passwd -S <user>` |
| R-CFG-001 | `PermitRootLogin yes` in sshd | Effective first value (Include files followed) | medium | 0.95 | Lab or rescue systems on purpose | T1021.004, T1110 | `sshd -T | grep permitrootlogin` |
| R-CFG-002 | `PermitEmptyPasswords yes` in sshd | Effective first value | critical | 0.95 | None known | T1078 | `sshd -T | grep permitemptypasswords` |
| R-CFG-003 | `/etc/passwd`, `/etc/shadow` or `/etc/sudoers` writable by all users | Mode of the file | critical | 0.95 | None known | T1136.001 | `stat -c %a /etc/passwd` |
| R-CFG-005 | A sudo rule gives a user or group root without a password (`NOPASSWD` with the command `ALL`). Linux only; needs root to read `/etc/sudoers` | Rule line, file and user or group (the root user is ignored) | low | 0.9 | Many personal servers and cloud images do this on purpose. A short list of commands after `NOPASSWD` is not reported. If no sudoers file can be read, there is no finding | T1548.003 | `sudo grep -rn NOPASSWD /etc/sudoers /etc/sudoers.d` |
| R-VULN-001 | Security updates not installed (apt or dnf) | Package manager output (local index) | medium; high above 10 | 0.9 | Old local package index: run `apt-get update` | T1190 | `apt list --upgradable` |
| R-DATA-001 | A file or folder that can give away data sits inside a folder that a web server usually serves: a secret or key file (`.env`, `.htpasswd`, `id_rsa`, `*.key`, private `*.pem`), a source repository (`.git`, `.svn`, `.hg`) or a backup (`*.sql`, `*.bak`, `*.dump`, an archive named like a backup). Default folders: `/var/www`, `/srv/www`, `/srv/http`, `/usr/share/nginx/html` (macOS: `/Library/WebServer/Documents`, Homebrew `www` folders); change them with `web_roots` in the config | Path, kind, size, mode, modified time. AEGIS never opens the file and does not follow links | high (secret, repository); medium (backup) | 0.6 | The file is in the folder but the web server does not publish it; a deliberate download of a database sample. A public certificate (`.pem` without a private-key name) or a plain `.zip` is not reported. AEGIS cannot test if the server really serves the file | T1552.001, T1213, T1005 | `ls -ld <path>`, then the web server logs |
| R-RES-001 | Disk 90 % full or more | Mount point and percent | low | 0.95 | Large planned downloads or backups | - | `df -h` |
| R-CFG-004 | macOS only. A built-in protection is off: firewall, FileVault, System Integrity Protection (SIP) or Gatekeeper | Output of `socketfilterfw`, `fdesetup`, `csrutil` and `spctl`, read as on, off or unknown | high (SIP); medium (FileVault, Gatekeeper); low (firewall) | 0.95 | A developer Mac with SIP off on purpose; a desktop behind a home router with the firewall off. "unknown" (tool missing, no rights) never gives a finding | T1562.001, T1553.001, T1562.004 | The check command in the guide (for example `fdesetup status`) |
| R-PERS-001 | macOS only. LaunchAgent or LaunchDaemon added or changed since the baseline | Path, SHA-256, owner, `Label`, program and arguments of the plist | medium; high when the program is in a temporary folder or a hidden folder | 0.5 (type anomaly); 0.8 (type suspicious) | Installs and updates add helper daemons and agents: approve them with `baseline --accept`. No finding without a baseline | T1543.001, T1543.004 | `plutil -p <path>` |

Each rule has a positive test, a negative test and a test of its false-positive scenario in `tests/test_rules_matrix.py`. Each rule has a bilingual guide in `aegis/guide.py` (a test fails if a rule has no guide).

## macOS notes (preview)

- Accounts come from Directory Services (`dscl`). Password hashes are not readable as a file, so R-ACC-002 never fires on macOS.
- R-VULN-001 reads the local cache of the last automatic update check of macOS (`/Library/Preferences/com.apple.SoftwareUpdate.plist`). It does not contact Apple. Apple does not mark security updates, so each recommended update counts.
- R-AUTH-001 and R-AUTH-002 read sshd lines from the unified log (`log show --last 24h --info`). sshd writes the address in clear text at the info level (checked on the GitHub macOS runner with real failed logins). Remote Login is off by default on macOS; then these rules have no data.
- R-RES-001 checks the Data volume and external disks. It skips the sealed system volume and the internal APFS volumes.
- R-FIM-001 watches `/etc/sudoers`, `/etc/ssh/sshd_config`, `/etc/pam.d/sudo`, `/etc/pam.d/sshd`, `/etc/hosts`, `/etc/crontab`, `/var/root/.ssh/authorized_keys`, `/etc/passwd` and `/etc/group`.
- R-PROC-002 (deleted program file) is not verified on macOS.

## Not done

- Correlation across rules (for example the same address in R-AUTH-001 and R-NET-002, or a process from R-PROC-001 that also opened R-NET-001) and history across scans beyond "new" and "resolved".
- A declarative rule format (YAML with a schema). Rules are Python generators today. A schema format is worth it only when users add rules without code; see ROADMAP.md.
