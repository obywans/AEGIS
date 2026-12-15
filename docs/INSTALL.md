# Installation

## Requirements

- Linux (Debian, Ubuntu, RHEL, Fedora or similar). Python 3.11 or newer.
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

```sh
sudo cp packaging/aegis-watch.service packaging/aegis-web.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now aegis-watch aegis-web
sudo cat /var/lib/aegis/token     # dashboard token
```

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

## Uninstall

```sh
sudo systemctl disable --now aegis-watch aegis-web
sudo nft delete table inet aegis 2>/dev/null
sudo rm -rf /opt/aegis /usr/local/bin/aegis
```

The data stays in `/var/lib/aegis` until you delete it.
