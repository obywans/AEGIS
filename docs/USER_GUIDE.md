# User guide

## 1. First scan

```sh
sudo aegis scan
```

The first scan records a reference state (baseline): hashes of protected files, listening ports and UID 0 accounts. This baseline is **not approved** and is **not proof that the system is clean**: if the system was already compromised, the baseline contains the compromise. Changes to protected files and new listening ports appear from the second scan.

Review it:

```sh
sudo aegis baseline            # shows the baseline and whether a person approved it
sudo aegis findings            # check the findings of the first scan
sudo aegis baseline --accept   # approve after your review
```

## 2. Read the findings

```sh
sudo aegis findings          # open findings
sudo aegis show <id>         # full evidence
```

Each finding has:
- **Severity**: info, low, medium, high, critical.
- **Confidence**: how sure the rule is, from 0 to 100%.
- **Type**: anomaly (unusual), suspicious (matches an attack pattern), misconfiguration, vulnerability, integrity (a protected file changed).

A finding is not a confirmed attack. You decide that from the evidence.

## 3. Get an explanation

```sh
sudo aegis analyze <id> --lang es
```

The output shows `"source": "llm:<model>"` when a local model wrote it, or `"source": "rules"` when it comes from the knowledge base. Hypotheses are guesses, not facts.

## 4. Follow the guide

```sh
sudo aegis guide <id> --lang es
```

The guide has 10 sections: description, evidence, plain explanation, severity and confidence, consequences, steps, system, risks, recovery and final check. Read the risk of each step before you run it.

## 5. Apply a defence

Each command first shows what it will do. Add `--confirm` to apply it.

```sh
sudo aegis shield block-ip 203.0.113.50 --finding <id>             # dry run
sudo aegis shield block-ip 203.0.113.50 --finding <id> --confirm   # apply
sudo aegis shield suspend <pid> --finding <id> --confirm           # freeze a process
sudo aegis shield quarantine /tmp/file --finding <id> --confirm    # move a file to quarantine
sudo aegis shield harden-sshd --finding <id> --confirm             # PermitRootLogin no
sudo aegis shield list
sudo aegis shield rollback <action-id>                             # undo
```

Warning: before `harden-sshd`, make sure that you can log in as a normal user with sudo.

### Recovery after a failed or interrupted action

`aegis shield list` shows each action with its status:

| Status | Meaning | What to do |
|---|---|---|
| `applied` | The change is active | `aegis shield rollback <id>` undoes it |
| `pending` | The command stopped during the change (crash, power loss, Ctrl+C). The state is unknown | Run `aegis shield rollback <id>`. If the change did not happen, rollback fails without damage; then the system is already in the old state |
| `failed` | The change did not happen, or A.E.G.I.S. removed its partial work | Nothing |
| `rolled-back` | The change was undone | Nothing |

When rollback refuses or fails, A.E.G.I.S. prints the reason and the manual undo commands, and writes `shield.rollback_refused` or `shield.rollback_failed` in the audit log. Examples:
- **harden-sshd:** you edited `sshd_config` after the change. Your edits stay. The original file is in `/var/lib/aegis/private/backups/`.
- **quarantine:** a new file with the same name exists. A.E.G.I.S. does not overwrite it. The quarantine copy stays in `/var/lib/aegis/private/quarantine/`.
- **block-ip:** the block does not survive a reboot. After a reboot, rollback fails because the block is already gone.

## 6. Verify

```sh
sudo aegis verify <id>
```

Results: `resolved` (the condition is gone), `mitigated` (the condition is still visible, for example old log lines, but the defence is active and checked), `open`.

## 7. False positives

```sh
sudo aegis dismiss <id> --reason "backup job"
sudo aegis baseline --diff          # what changed since the baseline
sudo aegis baseline --accept        # approve all current changes (shows them first)
sudo aegis baseline --history       # who created or approved each baseline, with its SHA-256
```

Approve a legitimate change (for example a package update that changed `/etc/passwd`) with `baseline --accept`. Protection stays on: the next change to the same file produces a new finding. `--accept` needs root, because a partial view would hide real changes later.

If the baseline is damaged or was changed outside A.E.G.I.S., `aegis scan` prints a warning, records `baseline.error` in the audit log and turns off the change-based rules. It does not replace the baseline by itself. Review the system, then run `baseline --accept`.

## 8. Reports and audit

```sh
sudo aegis report --lang es --simple --out informe.md
sudo aegis report                       # technical version
sudo aegis audit                        # last events
sudo aegis audit --verify               # check the hash chain
sudo aegis audit --export /root/anchor-$(date +%F).json   # anchor: copy it to another machine
sudo aegis audit --verify --anchor anchor-2026-12-15.json  # also detects deleted last entries and a rebuilt chain
```

The hash chain alone cannot see the removal of the last entries or a full rebuild. Keep anchors on another machine. Details: [ARCHITECTURE.md](ARCHITECTURE.md#audit-log).

## 9. Dashboard

```sh
sudo aegis serve --show-token
```

Open http://127.0.0.1:8742 and enter the token. Use "Simple view" for plain explanations and "Expert view" for evidence and ATT&CK details. The EN/ES link changes the language.

## 10. Other commands

```sh
sudo aegis watch --interval 300          # scan in a loop
sudo aegis knowledge sync                # download the vulnerability catalogues (network)
aegis knowledge lookup CVE-2024-3094
sudo aegis scan-file /path/file          # ClamAV scan
```

## Rules

Details (evidence, confidence, false positives, verification): [RULES.md](RULES.md).

| ID | Detects | ATT&CK |
|---|---|---|
| R-AUTH-001 | Many failed SSH logins from one address | T1110.001, T1021.004 |
| R-AUTH-002 | Successful login after many failures | T1078, T1110 |
| R-PROC-001 | Program running from /tmp, /var/tmp or /dev/shm | T1036 |
| R-PROC-002 | Running program whose file was deleted | T1070.004 |
| R-NET-001 | New listening port | T1571 |
| R-NET-002 | Connection to an address in your indicator list | T1071 |
| R-FIM-001 | Protected file created, changed or deleted | T1098.004, T1053.003, T1574.006, T1136.001, T1548.003, T1565.001 |
| R-ACC-001 | Extra UID 0 account | T1136.001 |
| R-ACC-002 | Account without a password | T1078 |
| R-CFG-001 | sshd PermitRootLogin yes | T1021.004, T1110 |
| R-CFG-002 | sshd PermitEmptyPasswords yes | T1078 |
| R-CFG-003 | /etc/passwd, /etc/shadow or /etc/sudoers writable by all users | T1136.001 |
| R-CFG-004 | macOS: firewall, FileVault, SIP or Gatekeeper is off | T1562.001, T1553.001, T1562.004 |
| R-CFG-005 | Linux: a sudo rule gives root without a password | T1548.003 |
| R-DATA-001 | Secret, repository or backup inside a folder that a web server serves | T1552.001, T1213, T1005 |
| R-PERS-001 | macOS: LaunchAgent or LaunchDaemon added or changed | T1543.001, T1543.004 |
| R-VULN-001 | Security updates not installed (apt or dnf) | T1190 |
| R-RES-001 | Disk 90% full or more | - |
