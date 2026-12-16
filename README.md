<p align="center"><img src="docs/img/banner.jpg" alt="A.E.G.I.S. - Autonomous Engine for Guarding Infrastructure &amp; Systems" width="100%"></p>

# A.E.G.I.S.

**Autonomous Engine for Guarding Infrastructure & Systems. AI Defensive Intelligence for Everyone.**

[![CI](https://github.com/obywans/AEGIS/actions/workflows/ci.yml/badge.svg)](https://github.com/obywans/AEGIS/actions/workflows/ci.yml)
[![License: EUPL-1.2](https://img.shields.io/badge/license-EUPL--1.2-blue)](LICENSE)

**Detect. Understand. Explain. Protect. Teach.**

A.E.G.I.S. is an open-source defensive tool for Linux and macOS (macOS support is a preview). It watches your computer, finds suspicious activity, and explains each finding in plain language. It gives you a step-by-step guide and applies reversible defences when you ask. It then checks that the defence works. Everything runs on your machine. There is no telemetry.

> Use A.E.G.I.S. only on systems that you own or that you have written permission to monitor.

## In plain words

**What it does:** A security guard for a computer with Linux or macOS. It watches the computer and warns you when something looks suspicious. It explains each warning in simple words and gives you a step-by-step guide. When you ask, it blocks the danger. You can undo every action. Nothing leaves your computer.

**For whom:** People who have a Linux computer or server, or a Mac.

**Can I use it?** On Linux, and on macOS as a preview. You must install it. Windows is not supported yet.

**En palabras sencillas (español):** Un vigilante de seguridad para un ordenador con Linux o macOS. Vigila el ordenador y te avisa cuando algo parece sospechoso. Explica cada aviso con palabras sencillas y te da una guía paso a paso. Si se lo pides, bloquea el peligro. Puedes deshacer cada acción. Nada sale de tu ordenador.

**Para quién:** Personas que tienen un ordenador o un servidor con Linux, o un Mac.

**¿Puedo usarlo?** En Linux, y en macOS como versión preliminar. Hay que instalarlo. Todavía no funciona en Windows.

New to these words? A short glossary (repository, open source, plugin, Docker and more) is on https://obywans.github.io/

¿No conoces estas palabras? Hay un glosario corto (repositorio, código abierto, plugin, Docker y más) en https://obywans.github.io/

## What version 0.3 does

Every item in this table has an automated test. The lab test runs it on a real Linux container (`lab/run_lab.sh`) and, for macOS, on a disposable GitHub Actions macOS runner as root. Version 0.3 adds macOS as a preview. Version 0.2 was a security hardening release: [docs/ENGINEERING_REPORT.md](docs/ENGINEERING_REPORT.md) lists each defect found and fixed, with its test.

| Step | Command | Status |
|---|---|---|
| 1. Install | Python virtual environment in `/opt/aegis`, or Docker | ✅ tested in the lab image (Debian, Python 3.12), in CI (Ubuntu, Python 3.11-3.14; macOS, Python 3.12) and on a real Ubuntu 26.04 host (Python 3.14) |
| 2. Monitor Linux | `aegis scan`, `aegis watch` | ✅ processes, sockets, SSH logins, protected files, accounts, sshd, updates, disk |
| 2b. Monitor macOS (preview) | `aegis scan`, `aegis watch` | ✅ processes, sockets, SSH logins (unified log), protected files, accounts (`dscl`), launch agents and daemons, firewall, FileVault, SIP, Gatekeeper, updates (local cache), disk. Tested on a MacBook without root and on the macOS CI runner as root |
| 3. Detect | 16 rules (2 only on macOS) with evidence, confidence and MITRE ATT&CK IDs ([docs/RULES.md](docs/RULES.md)) | ✅ positive, negative and false-positive test for each rule |
| 4. AI analysis | `aegis analyze <id>` with a local Ollama model | ✅ output checked by code (46 prompt-injection tests); safe fallback when no model is present |
| 5. Defensive guide | `aegis guide <id> --lang es` | ✅ 10 sections, English and Spanish |
| 6. Protection | `aegis shield ...` | ✅ block an IP (nftables on Linux, pf on macOS), freeze a process, quarantine a file, harden sshd. Dry run by default; pre-check, pending record, post-check and signed rollback for every action |
| 7. Verification | `aegis verify <id>` | ✅ |
| 8. Audit log | `aegis audit --verify`, `--export`, `--anchor` | ✅ hash chain that shows edits; an off-host anchor also shows truncation and a rebuilt chain |
| 9. Baseline | `aegis baseline --diff / --accept / --history` | ✅ the first baseline is not approved and is not proof of a clean system |

Not in 0.3: Windows, several computers, Docker container checks, phishing analysis and YARA rules. See [ROADMAP.md](ROADMAP.md). The dashboard does not show anything that is not implemented.

## Screenshots

| Dashboard (Spanish) | Finding with guide and evidence |
|---|---|
| <img src="docs/img/dashboard.png" alt="A.E.G.I.S. dashboard" width="420"> | <img src="docs/img/finding.png" alt="A.E.G.I.S. finding page" width="420"> |

The screenshots come from the isolated lab. The address 203.0.113.50 is a documentation address (RFC 5737).

## Quick start

```sh
git clone https://github.com/obywans/AEGIS.git && cd AEGIS
sudo apt-get install -y python3-venv     # Debian/Ubuntu (Fedora/RHEL: already present)
sudo python3 -m venv /opt/aegis
sudo /opt/aegis/bin/pip install .
sudo ln -sf /opt/aegis/bin/aegis /usr/local/bin/aegis
sudo aegis scan                       # first run: records a reference state (baseline), not approved
sudo aegis findings
sudo aegis guide <finding-id> --lang es
sudo aegis serve --show-token         # dashboard on http://127.0.0.1:8742
```

For the optional AI explanations, install [Ollama](https://ollama.com) and run `ollama pull llama3.2:3b`. If no model is available, A.E.G.I.S. uses the explanations in its knowledge base.

Try it without risk in the isolated lab:

```sh
./lab/run_lab.sh
```

## How it works

```
 WATCH (collectors, read only) -> DETECT (rules) -> INTELLIGENCE (AI explains, no power)
                                       |                      |
                                       v                      v
                                 STORAGE + AUDIT  <-  GUIDE (steps, risks, recovery)
                                       ^
                 SHIELD (root CLI only, dry run first, undo, verify)
```

The packaged dashboard service runs as an unprivileged user and cannot apply defences. The AI module has no tools and cannot run commands. Log text can contain an attacker's instructions, so the module treats it as data. It checks every answer from the model. If an answer cites evidence that does not exist or contains a command, A.E.G.I.S. rejects it. Details: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

## Documentation

- [Installation](docs/INSTALL.md)
- [User guide](docs/USER_GUIDE.md) · [Guía rápida en español](docs/GUIA_RAPIDA_ES.md)
- [Architecture and security design](docs/ARCHITECTURE.md)
- [Design decisions](docs/DECISIONS.md)
- [Roadmap](ROADMAP.md) · [Changelog](CHANGELOG.md)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) · [Code of conduct](CODE_OF_CONDUCT.md)

## Español

A.E.G.I.S. es una herramienta defensiva de código abierto para Linux y macOS (macOS en versión preliminar). Vigila el equipo, detecta actividad sospechosa y explica cada hallazgo con palabras sencillas. Da una guía paso a paso y aplica defensas reversibles cuando usted lo pide. Después comprueba que la defensa funciona. Todo se ejecuta en su equipo, sin telemetría. Guía: [docs/GUIA_RAPIDA_ES.md](docs/GUIA_RAPIDA_ES.md).

## License

[EUPL-1.2](LICENSE), the open-source licence of the European Union. The reasons are in [docs/DECISIONS.md](docs/DECISIONS.md).
