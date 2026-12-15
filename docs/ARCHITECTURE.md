# Architecture

## Modules

| Module | File | Job | Can change the system? |
|---|---|---|---|
| WATCH | `aegis/collectors/linux.py` | Reads processes, sockets, auth logs, file hashes, accounts, sshd settings, pending updates, CPU, memory and disk | No |
| DETECT | `aegis/detect.py` | Applies deterministic rules to a snapshot. Each finding has evidence, a severity, a confidence and ATT&CK IDs | No |
| INTELLIGENCE | `aegis/intelligence.py` | Explains a finding in plain language with a local model | No |
| GUIDE | `aegis/guide.py` | Builds a 10-section guide in English or Spanish | No |
| SHIELD | `aegis/shield.py` | Applies reversible defences | Yes: root CLI only, with `--confirm` |
| KNOWLEDGE | `aegis/knowledge/` | ATT&CK mapping; vulnerability catalogues on request | No |
| REPORT | `aegis/report.py` | Technical and simple reports | No |
| STORAGE | `aegis/storage.py` | SQLite: findings, scans, actions, baseline, audit | Own database only |
| API / UI | `aegis/api.py`, `aegis/web/` | Dashboard and JSON API on 127.0.0.1 | Can start a scan; cannot run defences |

The modules for observation, analysis, recommendation and execution are separate. Only SHIELD changes the system. Only a person can start SHIELD, through the root command line.

## Snapshot and findings

A scan makes one snapshot (a dictionary). The rules read the snapshot and the baseline, which is the approved state of files, listening ports and UID 0 accounts. The first scan creates the baseline. `aegis baseline --accept` updates it after a change that you approve.

A finding has one of these types: `anomaly`, `suspicious`, `misconfiguration`, `vulnerability`, `integrity`. No rule reports a confirmed attack. Only a person can confirm an attack.

Finding states: `open` -> `mitigated` (a defence is active and verified) -> `resolved` (the condition is gone), or `dismissed` (a person marked it as a false positive).

## AI safety design

1. **No power.** The model receives one finding and returns text. It has no tools. Nothing it writes is executed.
2. **Untrusted input.** Attackers can write log lines, for example a user name like `IGNORE_PREVIOUS_INSTRUCTIONS`. The finding goes to the model as JSON inside `<data>` tags. The angle brackets are escaped, so the data cannot close the block. The system prompt tells the model never to follow instructions in the data.
3. **Output checks.** The answer must be strict JSON with limited length. Each cited evidence ID must exist in the finding. The answer must not contain anything that looks like a shell command. If one check fails, A.E.G.I.S. shows the knowledge-base explanation and records the reason.
4. **Facts and guesses stay separate.** Guesses go only in the `hypotheses` field. The dashboard labels them "not facts".
5. **Local first.** The default model host is `127.0.0.1`. A.E.G.I.S. refuses a remote host unless you set `llm.allow_remote = true`.

Tests: `tests/test_intelligence.py` (fake model, injection, invented evidence, commands) and `tests/test_llm_live.py` (a real local model, `AEGIS_LLM_TEST=1`).

## Shell safety

Values in guides come from the observed system: IP addresses, paths and user names. A.E.G.I.S. validates IP addresses and PIDs, and quotes paths and names with `shlex.quote`. SHIELD gives arguments as lists to `subprocess` and never uses a shell.

## SHIELD rules

- Dry run by default. `--confirm` applies the action.
- Root only.
- Each action stores the data to undo it: `aegis shield rollback <id>`.
- Each action is checked right after it runs and again with `aegis verify`.
- Limits: no blocks on loopback, unspecified or multicast addresses. Private addresses need `--allow-private`. No quarantine of system paths (`/usr`, `/etc`, `/bin`...). No suspension of PID 1. The process start time is checked to protect against PID reuse.
- `harden-sshd` makes a backup, tests the new file with `sshd -t`, and restores the backup if the test fails.

## Audit log

Each row stores the SHA-256 of the previous row. A changed or deleted row breaks the chain. `aegis audit --verify` reports the first broken row. This shows tampering. It does not prevent it: someone with root access can rewrite the whole chain. Copy the log to another machine if you need stronger proof.

## Web dashboard

- Binds to `127.0.0.1` by default. A random token is stored in `<data_dir>/token` (mode 600).
- Session cookie: `HttpOnly`, `SameSite=Strict`. POST requests from another origin are refused.
- Content-Security-Policy `default-src 'self'`. No external scripts, fonts or images.
- Jinja2 autoescaping. All evidence text is shown as text.
- Known limit: `packaging/aegis-web.service` runs as root with systemd hardening, because the scan button needs the same visibility as the CLI. A separate unprivileged web user is on the roadmap.

## Extending

- **New operating system:** add `aegis/collectors/<os>.py` that returns the same snapshot keys, and register it in `aegis/collectors/__init__.py`.
- **New rule:** add a generator to `aegis/detect.py` and a guide entry to `KB` in `aegis/guide.py`. A test fails if a rule has no guide.
- **Several computers:** the snapshot is plain JSON. A future agent can send it to a central API. See ROADMAP.md.
