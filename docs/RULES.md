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
| R-PROC-001 | Program runs from `/tmp`, `/var/tmp` or `/dev/shm` | Process record (PID, exe, user, command line) | high | 0.6 | Installers and build tools that run from `/tmp` | T1036 | `ps -o pid,stat,cmd -p <pid>` |
| R-PROC-002 | Running program whose file was deleted | Process record | medium (low for system paths) | 0.6 (0.3 for system paths, type anomaly) | Package upgrades: old binaries stay in memory until restart | T1070.004 | `ls -l /proc/<pid>/exe` |
| R-NET-001 | New listening port since the baseline | Socket record (protocol, address, port, process) | medium; low on loopback | 0.5 | A new service that you installed; approve it with `baseline --accept` | T1571 | `ss -lntup` |
| R-NET-002 | Connection to an address in your indicator file | Socket record and the indicator | high | 0.8 | Stale or shared indicators (CDN addresses) | T1071 | `ss -tnp` |
| R-FIM-001 | Protected file created, changed or deleted | Path, change, before and after (hash, mode, owner, size, link target) | high or critical for key files; medium otherwise | 0.9 | Package updates, user changes made by an administrator. Unreadable files are never reported | T1098.004, T1053.003, T1574.006, T1136.001, T1548.003, T1565.001 | `aegis baseline --diff` |
| R-ACC-001 | Extra UID 0 account not in the baseline | `/etc/passwd` entry | critical | 0.8 | An administrator who added it on purpose; approve with `baseline --accept` | T1136.001 | `awk -F: '$3==0' /etc/passwd` |
| R-ACC-002 | Account with an empty password field | Account name from `/etc/shadow` | high | 0.95 | None known; locked accounts (`!`, `*`) are not empty | T1078 | `passwd -S <user>` |
| R-CFG-001 | `PermitRootLogin yes` in sshd | Effective first value (Include files followed) | medium | 0.95 | Lab or rescue systems on purpose | T1021.004, T1110 | `sshd -T | grep permitrootlogin` |
| R-CFG-002 | `PermitEmptyPasswords yes` in sshd | Effective first value | critical | 0.95 | None known | T1078 | `sshd -T | grep permitemptypasswords` |
| R-CFG-003 | `/etc/passwd`, `/etc/shadow` or `/etc/sudoers` writable by all users | Mode of the file | critical | 0.95 | None known | T1136.001 | `stat -c %a /etc/passwd` |
| R-VULN-001 | Security updates not installed (apt or dnf) | Package manager output (local index) | medium; high above 10 | 0.9 | Old local package index: run `apt-get update` | T1190 | `apt list --upgradable` |
| R-RES-001 | Disk 90 % full or more | Mount point and percent | low | 0.95 | Large planned downloads or backups | - | `df -h` |

Each rule has a positive test, a negative test and a test of its false-positive scenario in `tests/test_rules_matrix.py`. Each rule has a bilingual guide in `aegis/guide.py` (a test fails if a rule has no guide).

## Not done

- Correlation across rules (for example the same address in R-AUTH-001 and R-NET-002, or a process from R-PROC-001 that also opened R-NET-001) and history across scans beyond "new" and "resolved".
- A declarative rule format (YAML with a schema). Rules are Python generators today. A schema format is worth it only when users add rules without code; see ROADMAP.md.
