<p align="center"><img src="docs/img/banner.jpg" alt="A.E.G.I.S. banner" width="100%"></p>

# A.E.G.I.S.

**Autonomous Engine for Guarding Infrastructure & Systems**

[![CI](https://github.com/obywans/AEGIS/actions/workflows/ci.yml/badge.svg)](https://github.com/obywans/AEGIS/actions/workflows/ci.yml)
[![License: EUPL-1.2](https://img.shields.io/badge/license-EUPL--1.2-blue)](LICENSE)

A.E.G.I.S. is an open-source defensive tool for Linux and macOS (macOS is a preview). It watches one computer, reports suspicious activity and explains each finding in plain language. When you ask, it applies a defence that you can undo, and then checks that the defence works. Everything runs on your machine. A.E.G.I.S. sends no data to anyone.

> Use A.E.G.I.S. only on systems that you own or that you have written permission to monitor.

## What it does

1. **Watch.** Read-only collectors look at processes, network sockets, SSH logins, protected files, accounts, sshd settings, sudo rules, pending updates and disk use.
2. **Detect.** 18 rules (2 for macOS only) report a finding with evidence, a confidence level and a MITRE ATT&CK ID. See [docs/RULES.md](docs/RULES.md).
3. **Explain.** `aegis guide <id>` gives a ten-section guide: what happened, the risk, the steps and how to undo them. An optional local AI model (Ollama) adds a short explanation. Code checks every answer from the model.
4. **Protect.** `aegis shield` can block an IP address, freeze a process, quarantine a file or harden sshd. Each action is a dry run until you add `--confirm`, and each action has a rollback.
5. **Prove.** `aegis verify <id>` checks that a defence works. `aegis audit --verify` shows whether anyone edited the audit log.

Guides and reports come in English and Spanish (`--lang es`).

## What is tested

| Area | Evidence |
|---|---|
| Install | Linux: Debian container (Python 3.12), CI on Ubuntu (Python 3.11 to 3.14) and a real Ubuntu 26.04 host (Python 3.14). macOS: CI runner and one MacBook (preview) |
| Rules | Every rule has a positive test, a negative test and a false-positive test |
| AI safety | 46 prompt-injection tests. Without a model, A.E.G.I.S. falls back to its knowledge base |
| Shield | A lab as root on a real Linux container and on a macOS runner: block, freeze, quarantine, sshd hardening and rollback |
| Audit log | A hash chain shows edits. An off-host anchor also shows truncation |

Not built yet: Windows, several computers, Docker container checks, phishing analysis and YARA rules. See [ROADMAP.md](ROADMAP.md).

## Quick start

```sh
git clone https://github.com/obywans/AEGIS.git && cd AEGIS
sudo apt-get install -y python3-venv     # Debian and Ubuntu. Fedora and RHEL already have it.
sudo python3 -m venv /opt/aegis
sudo /opt/aegis/bin/pip install .
sudo ln -sf /opt/aegis/bin/aegis /usr/local/bin/aegis
sudo aegis scan                          # the first scan records a baseline that is not yet approved
sudo aegis findings
sudo aegis guide <finding-id>
```

For the dashboard and continuous monitoring, follow [docs/INSTALL.md](docs/INSTALL.md). For AI explanations, install [Ollama](https://ollama.com) and run `ollama pull llama3.2:3b`.

To try A.E.G.I.S. without risk, run the isolated lab: `./lab/run_lab.sh`.

## How it works

```
 WATCH (collectors, read only) -> DETECT (rules) -> INTELLIGENCE (AI explains, has no power)
                                      |                      |
                                      v                      v
                                STORAGE + AUDIT  <-  GUIDE (steps, risks, recovery)
                                      ^
                SHIELD (root command line only, dry run first, undo, verify)
```

The dashboard service runs as an unprivileged user and cannot apply defences. The AI module has no tools and cannot run commands. Log text can contain an attacker's instructions, so the module treats it as data and rejects any answer that cites missing evidence or contains a command. See [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Documentation

- [Installation](docs/INSTALL.md)
- [User guide](docs/USER_GUIDE.md)
- [Detection rules](docs/RULES.md)
- [Architecture and security design](docs/ARCHITECTURE.md)
- [Design decisions](docs/DECISIONS.md) and [engineering report](docs/ENGINEERING_REPORT.md)
- [Roadmap](ROADMAP.md) and [changelog](CHANGELOG.md)
- [Security policy](SECURITY.md), [contributing](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md)

## Licence

[EUPL-1.2](LICENSE), the open-source licence of the European Union. The reasons are in [docs/DECISIONS.md](docs/DECISIONS.md).

Pages automation test marker 20261216.
