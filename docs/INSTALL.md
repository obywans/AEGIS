# Installation

## Requirements

- Linux (Debian, Ubuntu, RHEL, Fedora or similar), or macOS (preview, see [macOS](#macos-preview)). Python 3.11 or newer.
- Root access for full visibility: auth logs, `/etc/shadow` and the processes of every user.
- Optional: `nftables` (to block IP addresses), `openssh-server` (`sshd -t` check), ClamAV (`aegis scan-file`), Ollama (AI explanations).

## Native install (recommended)

```sh
git clone https://github.com/obywans/AEGIS.git
cd AEGIS
sudo apt-get install -y python3-venv     # Debian/Ubuntu (Fedora/RHEL: already present)
sudo python3 -m venv /opt/aegis
sudo /opt/aegis/bin/pip install .
sudo ln -sf /opt/aegis/bin/aegis /usr/local/bin/aegis
sudo mkdir -p /etc/aegis && sudo cp packaging/config.example.toml /etc/aegis/config.toml
sudo aegis scan
```

## Continuous monitoring and dashboard (systemd)

### Privilege separation

Two services run with different rights:

| Service | User | Can do |
|---|---|---|
| `aegis-watch` | root | Reads the whole system, runs scans, runs the scan requests from the dashboard |
| `aegis-web` | `aegis` (no root) | Shows findings, guides and reports; asks for a scan; asks the AI for an explanation |

The dashboard cannot apply defences. Defences stay in the root command line (`sudo aegis shield ...`).

Do these steps once. They create the `aegis` user and a shared data folder (group `aegis`, setgid bit):

```sh
sudo useradd --system --no-create-home --shell /usr/sbin/nologin aegis
sudo install -d -m 2770 -o root -g aegis /var/lib/aegis
# Only if you already ran "aegis scan" or "aegis serve" as root: give the group access to the files that exist
sudo chgrp aegis /var/lib/aegis/aegis.db /var/lib/aegis/token
sudo chmod 0660 /var/lib/aegis/aegis.db && sudo chmod 0640 /var/lib/aegis/token
```

The shield key, the lock file, the quarantine folder and the backups are in `/var/lib/aegis/private`. Root creates this folder with mode 0700. A.E.G.I.S. refuses to use it if it is a symlink, has another owner, or gives access to the group or to others.

### Start the services

```sh
sudo cp packaging/aegis-watch.service packaging/aegis-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now aegis-watch aegis-web
sudo cat /var/lib/aegis/token     # dashboard token
```

The dashboard listens on port 8742, and a baseline that was recorded before the dashboard started does not know this port. The first scan after the start then reports it as a new listening port (R-NET-001, low). Review the finding, then run `sudo aegis baseline --accept`.

The scan button of the dashboard puts a request in the database. `aegis-watch` runs it within 5 seconds.

The dashboard listens on `127.0.0.1:8742`. For remote access, use an SSH tunnel: `ssh -L 8742:127.0.0.1:8742 server`. Do not expose it to the internet without TLS.

## Local AI model (optional)

```sh
curl -fsSL https://ollama.com/install.sh | sh    # read the script first
ollama pull llama3.2:3b
sudo aegis analyze <finding-id>
```

A small model needs about 2 GB of disk and 4 GB of RAM. Without a model, A.E.G.I.S. works the same and uses its knowledge base for explanations.

## Docker

```sh
docker build -t aegis .
docker run --rm aegis --help
```

A container sees only itself. To watch a host, use the native install.

## Lab

```sh
./lab/run_lab.sh
```

The lab builds a Debian container without network access. It creates suspicious conditions, then runs detection, defence, verification, rollback and the audit check.

## macOS (preview)

Tested on macOS 27.3 (a MacBook, scan without root) and on the GitHub Actions macOS runner (the full cycle as root: detection, pf block with real traffic, freeze, quarantine, sshd on a copy, rollback, audit chain). It is a preview: it was not run for a long time on a real Mac.

macOS has Python 3.9 only. Install Python 3.11 or newer from python.org or Homebrew first.

```sh
git clone https://github.com/obywans/AEGIS.git
cd AEGIS
sudo python3 -m venv /opt/aegis
sudo /opt/aegis/bin/pip install .
sudo mkdir -p /usr/local/bin && sudo ln -sf /opt/aegis/bin/aegis /usr/local/bin/aegis
sudo aegis scan
```

- The data folder is `/Library/Application Support/AEGIS`.
- Without `sudo` the scan is partial: no network sockets, no baseline. To try it without root: `AEGIS_HOME=~/aegis-test aegis scan`.
- **Block an IP:** A.E.G.I.S. uses pf. Its rules go into the anchor `com.apple/aegis`, which the default `/etc/pf.conf` evaluates. A.E.G.I.S. never edits `/etc/pf.conf` and never turns pf off: it takes one pf enable reference and releases only that reference on rollback. If your `/etc/pf.conf` has no `com.apple/*` anchor, block-ip refuses and changes nothing.
- **Freeze a process:** macOS has no pidfd. A.E.G.I.S. checks the process start time just before the signal. A reused PID in the short time between the check and the signal is a residual risk.
- **harden-sshd:** macOS starts sshd for each connection, so no reload is needed.
- If a watched file shows as unreadable, macOS privacy controls (Full Disk Access) can be the cause. This was not tested.

### Continuous monitoring (launchd)

`packaging/org.aegis.watch.plist` runs `aegis watch` as root:

```sh
sudo cp packaging/org.aegis.watch.plist /Library/LaunchDaemons/
sudo launchctl bootstrap system /Library/LaunchDaemons/org.aegis.watch.plist
sudo aegis baseline --accept     # the new plist is itself a new LaunchDaemon (R-PERS-001)
```

The plist passes `plutil -lint`. It was not loaded on a real Mac. There is no dashboard service with an unprivileged user for macOS yet: use the command line.

## Uninstall

```sh
sudo systemctl disable --now aegis-watch aegis-web
sudo nft delete table inet aegis 2>/dev/null
sudo rm -rf /opt/aegis /usr/local/bin/aegis
```

The data stays in `/var/lib/aegis` until you delete it.

macOS:

```sh
sudo launchctl bootout system/org.aegis.watch 2>/dev/null
sudo rm -f /Library/LaunchDaemons/org.aegis.watch.plist
sudo pfctl -a com.apple/aegis -F all 2>/dev/null
sudo rm -rf /opt/aegis /usr/local/bin/aegis
```

The data stays in `/Library/Application Support/AEGIS` until you delete it.
