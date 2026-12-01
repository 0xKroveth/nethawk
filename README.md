# NetHawk — by 0xKroveth

An interactive **network recon scanner** written in Python: host discovery,
asynchronous TCP port scanning, and service fingerprinting by banner — a
focused, nmap-lite tool for the reconnaissance phase of an **authorized**
assessment.

Part of the Hawk toolkit alongside
[VulnHawk](https://github.com/0xKroveth/vulnhawk) (web scanning) and
[HoneyHawk](https://github.com/0xKroveth/honeyhawk) (honeypot). Built as a
portfolio project: asyncio concurrency, CIDR handling, banner fingerprinting,
and clean reporting.

> **Legal.** NetHawk sends connection probes to the hosts you give it. Scanning
> networks you do not own or lack written permission to test may be illegal. It
> refuses to run until you confirm authorization. Use it on your own hosts,
> labs, and engagements you are authorized for.

## Features

- **Host discovery** — TCP-connect liveness check (no root needed); dead hosts
  are skipped before the port sweep.
- **Async port scanning** — `asyncio` connect probes with a concurrency cap;
  ports reported as open / closed / filtered.
- **Service fingerprinting** — port-to-service map refined by banner signatures
  (OpenSSH, nginx, Apache, IIS, vsftpd, Postfix, MySQL/MariaDB, Redis, …), with
  an HTTP `GET` probe for web ports.
- **Flexible targets** — single host, hostname, CIDR (`10.0.0.0/24`), or a comma
  list; CIDR expansion is capped for safety.
- **Flexible ports** — `top` (curated common set), `all`, ranges (`1-1024`),
  lists (`22,80,443`), or any combination.
- **Reports** — terminal tables plus `report.json` and a purple `report.html`.

## Install

```bash
git clone https://github.com/0xKroveth/nethawk.git
cd nethawk
python3 -m venv .venv && source .venv/bin/activate
pip install -e .
```

## Usage

It's **interactive** — run it and answer the prompts:

```bash
nethawk
```

```
Targets (host, 10.0.0.0/24, or comma list): 127.0.0.1
Confirm you are authorized to scan 1 host(s) (127.0.0.1). Type 'yes': yes
Ports top (top | all | 1-1024 | 22,80,443):
```

Reports land in `./nethawk-report/`.

### Skipping the prompts (automation)

| Flag | Purpose |
|------|---------|
| `--target SPEC` | Hosts to scan (host / CIDR / list) |
| `--ports SPEC` | `top` \| `all` \| `1-1024` \| `22,80,443` |
| `--i-am-authorized` | Skip the authorization prompt |
| `--timeout S` | Per-probe timeout (default 1.5s) |
| `--concurrency N` | Max simultaneous probes (default 300) |
| `--no-banners` | Skip banner grabbing |
| `--no-discovery` | Scan every host without a liveness pre-check |
| `--out DIR` | Report output directory |

```bash
nethawk --target 192.168.1.0/24 --ports top --i-am-authorized
```

## Architecture

```
nethawk/
├── targets.py   host/CIDR + port-spec parsing
├── services.py  port->service map + banner fingerprinting
├── scanner.py   asyncio scan engine (discovery, port scan, banner grab)
├── report.py    terminal + JSON + HTML reporting
└── cli.py       interactive prompts + authorization gate
```

## Development

```bash
pip install -e ".[dev]"
pytest        # parses specs and scans a real local socket end-to-end
```

## License

MIT — see [LICENSE](LICENSE).
