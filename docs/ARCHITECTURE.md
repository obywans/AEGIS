# Architecture

## Modules

| Module | File | Job | Can change the system? |
|---|---|---|---|
| WATCH | `aegis/collectors/linux.py`, `aegis/collectors/macos.py` (preview) | Reads processes, sockets, auth logs, file hashes, accounts, sshd settings, pending updates, CPU, memory and disk | No |
| DETECT | `aegis/detect.py` | Applies deterministic rules to a snapshot. Each finding has evidence, a severity, a confidence and ATT&CK IDs | No |
| INTELLIGENCE | `aegis/intelligence.py` | Explains a finding in plain language with a local model | No |
| GUIDE | `aegis/guide.py` | Builds a 10-section guide in English or Spanish | No |
| SHIELD | `aegis/shield.py` | Applies reversible defences | Yes: root CLI only, with `--confirm` |
| KNOWLEDGE | `aegis/knowledge/` | ATT&CK mapping; vulnerability catalogues on request | No |
| REPORT | `aegis/report.py` | Technical and simple reports | No |
| STORAGE | `aegis/storage.py` | SQLite: findings, scans, actions, baseline, audit | Own database only |
| API / UI | `aegis/api.py`, `aegis/web/` | Dashboard and JSON API on 127.0.0.1 | No. As a non-root user it only queues a scan request; it cannot run defences |

The modules for observation, analysis, recommendation and execution are separate. Only SHIELD changes the system. Only a person can start SHIELD, through the root command line.

## Snapshot and findings

A scan makes one snapshot (a dictionary). The rules read the snapshot and the baseline, which is the reference state of files, listening ports and UID 0 accounts. The first scan creates the baseline as **not approved**: it is not proof that the system was clean. `aegis baseline --accept` approves the current state after your review.

A finding has one of these types: `anomaly`, `suspicious`, `misconfiguration`, `vulnerability`, `integrity`. No rule reports a confirmed attack. Only a person can confirm an attack.

Finding states: `open` -> `mitigated` (a defence is active and verified) -> `resolved` (the condition is gone), or `dismissed` (a person marked it as a false positive).

## AI safety design

1. **No power.** The model receives one finding and returns text. It has no tools. Nothing it writes is executed.
2. **Untrusted input.** Attackers can write log lines, for example a user name like `IGNORE_PREVIOUS_INSTRUCTIONS`. The finding goes to the model as JSON inside `<data>` tags. The angle brackets are escaped, so the data cannot close the block. The system prompt tells the model never to follow instructions in the data.
3. **Output checks in code, not in the prompt** (`validate()` in `aegis/intelligence.py`). The prompt asks for good behaviour, but only the code decides. The answer is refused when:
   - it is larger than 16 kB, is not a JSON object, or has missing or extra keys;
   - a field is empty, too long (more than 150 words), or has the wrong type;
   - after NFKC normalisation it contains hidden characters (zero-width, bidi, control) or non-Latin look-alike letters;
   - it contains command-like text (`sudo`, `$(`, `&&`, `| sh`, `bash -c`, `python -c`, `> /path`...), markup, or an instruction override ("ignore previous instructions");
   - it claims an action ("I have blocked...");
   - a fact field states certainty ("confirmed attack", "compromised") or dismisses the finding ("all clear", "false positive"). A hypothesis may say "possible false positive";
   - it names an IP address, PID or path that is not in the finding;
   - it cites an evidence ID that does not exist, or cites the same ID twice.

   If one check fails, A.E.G.I.S. shows the knowledge-base explanation and records the reason. Tests: `tests/test_ai_safety.py` (46 adversarial cases).
4. **Facts and guesses stay separate.** Guesses go only in the `hypotheses` field. The dashboard labels them "not facts".
5. **Local first.** The default model host is `127.0.0.1`. A.E.G.I.S. refuses a remote host unless you set `llm.allow_remote = true`, and refuses any scheme other than http(s).
6. **Feeds are data.** Records from vulnerability catalogues are reduced to plain JSON types with size and depth limits and no control characters. They are marked `"untrusted": true`, shown as text, and never sent to the model.

Residual risk: a pattern list cannot recognise every harmful sentence. A model answer can still be wrong in plain words. For this reason the answer is advice only, it carries its source (`llm:<model>`), and no code path turns it into an action.

Tests: `tests/test_intelligence.py` (fake model, injection, invented evidence, commands) and `tests/test_llm_live.py` (a real local model, `AEGIS_LLM_TEST=1`).

## Shell safety

Values in guides come from the observed system: IP addresses, paths and user names. A.E.G.I.S. validates IP addresses and PIDs, and quotes paths and names with `shlex.quote`. SHIELD gives arguments as lists to `subprocess` and never uses a shell.

## SHIELD rules

Every action follows the same cycle:

1. **Plan (dry run).** Shows the effect, the commands and the undo commands. Changes nothing.
2. **Pre-check.** Refuses when the target changed since the plan or when the action is already active.
3. **State capture.** The plan stores what rollback needs: file hash, inode, mode, owner, backup path.
4. **Authorisation.** `--confirm` and root.
5. **Pending record.** The action row is written *before* the change. An interrupted action stays visible as `pending` in `aegis shield list` and can be rolled back.
6. **Execution.** One shield operation at a time (lock file `shield.lock`).
7. **Post-check.** Reads the real system state, not the exit code.
8. **Audit record** for each step: `shield.plan`, `shield.start`, `shield.applied`, `shield.failed`, `shield.refused`, `shield.rollback`, `shield.rollback_failed`, `shield.rollback_refused`.

Rollback checks the stored action before it acts:
- An HMAC signature with a root-only key (`shield.key`). A row written into the database by another process is refused.
- The same validators as the plan (paths, folders, addresses).

Limits per action:
- **block-ip:** no loopback, unspecified or multicast addresses. Private addresses need `--allow-private`. The block is not kept after a reboot.
- **suspend:** refuses PID 1, kernel threads, its own parent processes (your shell or session), the main `sshd` and core system services (`systemd*`, `dbus`, `polkitd`...). On Linux 5.3+ the signal goes through a pidfd, so a reused PID cannot be hit. macOS has no pidfd: the start time is checked just before the signal (residual risk: a PID reused between the check and the signal). On macOS it also refuses `launchd`, `kernel_task`, `WindowServer`, `loginwindow` and other core services.
- **quarantine:** refuses system paths (`/usr`, `/etc`, `/bin`...) and the A.E.G.I.S. data folder. It opens the folder and the file without following symlinks and checks the inode and the SHA-256 again before it deletes. Restore uses `O_EXCL` in the same verified folder and never restores setuid or setgid bits.
- **harden-sshd:** needs the `sshd` binary. It writes a new file next to the live file, tests it with `sshd -t`, and then renames it over the live file (atomic). The live file never holds an untested configuration. Rollback refuses when you edited the file after the change; the original stays in the backup.

## Audit log

Each row stores the SHA-256 of the previous row: `sha256(prev | ts | actor | event | detail)`. One write transaction (`BEGIN IMMEDIATE`) reads the last hash and inserts the new row, so several writers (monitor, CLI, dashboard) cannot fork the chain.

`aegis audit --verify` recomputes the chain.

| Attack on the local file | Detected by `--verify` | Detected by `--verify --anchor` |
|---|---|---|
| Change one byte, a timestamp, an actor or an event | Yes | Yes |
| Delete a row inside the chain | Yes ("gap") | Yes |
| Reorder rows | Yes | Yes |
| Replace a row and give it a valid hash | Yes (next link breaks) | Yes |
| Wrong link to the previous row | Yes | Yes |
| Delete the last rows (truncation) | **No** | Yes |
| Rebuild the whole chain with new hashes | **No** | Yes |
| Delete the database | No (nothing to check) | Yes (anchor rows missing) |

What the chain protects: it shows edits made without rebuilding the chain. What it does not protect: anyone who can write the database (root, or the `aegis` user of the dashboard) can rebuild the chain or delete the end. Local hash chaining alone is **not** tamper-proof storage.

Stronger proof needs a copy that the attacker cannot reach:

1. `aegis audit --export /path/anchor-DATE.json` writes all rows and the head hash. It never overwrites a file.
2. Optional signature with OpenSSH (no extra software): `ssh-keygen -Y sign -n aegis-audit -f ~/.ssh/id_ed25519 anchor-DATE.json`.
3. Copy the file (and `.sig`) to another machine or to append-only storage, for example with a daily timer.
4. Later: `aegis audit --verify --anchor anchor-DATE.json`. Every row of the anchor must still exist unchanged. New rows after the anchor are allowed.
5. Verify the signature: `ssh-keygen -Y verify -f allowed_signers -I aegis -n aegis-audit -s anchor-DATE.json.sig < anchor-DATE.json`.

Backup and recovery: back up `/var/lib/aegis/aegis.db` with SQLite (`sqlite3 aegis.db ".backup copy.db"`), not with `cp` while the monitor writes. If `--verify` reports a break, keep the damaged file for analysis, compare it with the last anchor, and start a new log only after you record the incident.

Remote append-only storage is not built into A.E.G.I.S.; steps 3-4 are the supported procedure.

## Web dashboard

- Binds to `127.0.0.1` by default. A random token is stored in `<data_dir>/token` (mode 600).
- Login: the token gives a random session ID (12 hours). The token itself never goes into a cookie. Log out deletes the session on the server. After 10 failed logins in one minute, the login page answers HTTP 429 for one minute; each failure is audited (`login.failed`).
- Session cookie: `HttpOnly`, `SameSite=Strict`, `Secure` behind HTTPS. Every state-changing request checks `Origin` and `Sec-Fetch-Site`, because another port on 127.0.0.1 counts as the same site for cookies. API writes (`POST /api/...`) accept only the `Authorization: Bearer` header, never the cookie.
- Headers on every response: Content-Security-Policy `default-src 'self'; frame-ancestors 'none'`, `X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer`, `Cache-Control: no-store`. No external scripts, fonts or images.
- The status card never shows a reassuring state that the data does not support: after a partial scan or with a damaged baseline it shows "Limited view"; an automatic baseline shows "not approved".
- `aegis serve --host` with an address other than loopback prints a warning (no TLS).
- No route starts a defensive action (a test lists every write route).
- Jinja2 autoescaping. All evidence text is shown as text.
- `packaging/aegis-web.service` runs as the user `aegis`, not root. The scan button queues a request in the `requests` table. The root monitor (`aegis watch`) runs only the allowlisted operation `scan`. See docs/INSTALL.md.
- Trust boundary: the `aegis` user can write the database. It can therefore change findings, analyses and audit rows (the audit chain shows edits, but a writer can rebuild the chain; see "Audit log"). It cannot make root run a rollback, because each action carries an HMAC from a key that only root can read. The key, the lock, the quarantine and the backups are in `private/` (root, 0700); A.E.G.I.S. refuses that folder when it is a symlink, has another owner or gives group or other access, so files planted by the dashboard user are never trusted.

## Extending

- **New operating system:** add `aegis/collectors/<os>.py` that returns the same snapshot keys, and register it in `aegis/collectors/__init__.py`.
- **New rule:** add a generator to `aegis/detect.py` and a guide entry to `KB` in `aegis/guide.py`. A test fails if a rule has no guide.
- **Several computers:** the snapshot is plain JSON. A future agent can send it to a central API. See ROADMAP.md.
