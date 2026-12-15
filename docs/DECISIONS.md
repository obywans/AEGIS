# Design decisions

## D1. Licence: EUPL-1.2

| Option | For | Against |
|---|---|---|
| **EUPL-1.2** (chosen) | EU licence, official in all EU languages. Copyleft that also covers network use. Compatible with GPL, AGPL, MPL and others. | Less known outside Europe. |
| Apache-2.0 | Well known, explicit patent grant. | Permissive: a company can close a modified version. |
| AGPL-3.0 | Strong copyleft, covers network use. | Some organisations do not allow it. |

A defensive tool for everyone must stay open. The EUPL keeps changes open, also when they are offered as a network service. It is the licence of the European Union.

## D2. Vulnerability sources: European source first

`aegis knowledge sync` downloads:

1. **ENISA EU Vulnerability Database**, exploited vulnerabilities, all pages of the search API: primary source.
2. **CISA Known Exploited Vulnerabilities**: complement.

Every file stores its URL, fetch time and SHA-256. MITRE ATT&CK is used only as a set of public technique IDs. It is a static file with a date (`aegis/knowledge/attack.json`). A.E.G.I.S. never downloads anything on its own.

## D3. Python 3.11+, FastAPI, SQLite, psutil, Jinja2

Few dependencies and no JavaScript build. psutil also works on Windows and macOS, which helps future collectors. SQLite needs no server. The schema is plain SQL, so a later move to PostgreSQL is simple.

## D4. Rules detect, the AI explains

Detection is deterministic. It gives the same result every time and you can test it. A language model can be wrong or be manipulated, so it only explains. This keeps the evidence chain clean.

## D5. Defences only from the root command line

The web dashboard can read, scan and explain. It cannot change the system. A stolen browser session therefore cannot block traffic or move files.

## D6. Baseline on the first scan

The first scan records the current state as approved. If the computer is already compromised, A.E.G.I.S. accepts that state. Install A.E.G.I.S. on a clean system, or check the first report with care. The log, process, account and configuration rules do not use the baseline, so they work from the first scan.
