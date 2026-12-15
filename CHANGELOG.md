# Changelog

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
