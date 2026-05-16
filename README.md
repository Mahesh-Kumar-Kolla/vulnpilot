# VulnPilot

> A CLI-based Python security toolkit for reconnaissance, port scanning, and CVE mapping.

VulnPilot automates the early phases of a security assessment: it takes a
target, runs DNS/WHOIS reconnaissance, performs an Nmap service scan, maps
each detected service version to known CVEs from the NVD database, and
generates clean reports in JSON, TXT, and HTML formats.

![Python](https://img.shields.io/badge/python-3.9%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-linux%20%7C%20macos%20%7C%20windows-lightgrey)

---

## Features

- **Reconnaissance** — DNS lookups (A, AAAA, MX, NS, TXT) and WHOIS data
- **Service detection** — wraps Nmap with version detection (`-sV`) and supports `connect`, `syn`, and `udp` scan types
- **CVE mapping** — queries the NVD CVE 2.0 API, with CPE-2.3 construction from product/version metadata for accuracy
- **Severity filtering** — limit results by `--min-severity` (LOW / MEDIUM / HIGH / CRITICAL)
- **Multi-format reports** — JSON for automation, TXT for terminals, HTML with a dark security-themed UI for sharing
- **Built-in safety rails** — explicit `--confirm` authorization flag, privilege checks for SYN/UDP scans
- **Cross-platform** — works on Linux, macOS, and Windows

---

## Installation

### 1. Install Nmap

VulnPilot uses the system Nmap binary.

```bash
# Ubuntu / Debian / Kali
sudo apt install nmap

# macOS
brew install nmap

# Windows
# Download from https://nmap.org/download.html
```

### 2. Install VulnPilot

```bash
git clone https://github.com/Mahesh-Kumar-Kolla/vulnpilot.git
cd vulnpilot
pip install -r requirements.txt
```

### 3. (Optional) Get an NVD API key

CVE queries without an API key are rate-limited to 5 requests / 30 seconds.
A free key bumps this to 50 requests / 30 seconds.

Request one at: https://nvd.nist.gov/developers/request-an-api-key

```bash
export NVD_API_KEY=your-key-here
```

---

## Usage

```bash
python main.py scan <target> --confirm
```

### Examples

```bash
# Standard scan against Nmap's authorized test target
python main.py scan scanme.nmap.org --confirm

# Specific ports
python main.py scan 192.168.1.1 --confirm --ports 22,80,443,3306

# Only show HIGH and CRITICAL CVEs
python main.py scan example.com --confirm --min-severity HIGH

# UDP scan (requires root)
sudo python main.py scan 10.0.0.1 --confirm --scan-type udp

# Use API key for faster CVE lookups
python main.py scan example.com --confirm --api-key YOUR_KEY
```

### Options

| Flag | Description | Default |
|---|---|---|
| `--confirm` | Confirm authorization (required to run) | off |
| `--scan-type` | `connect` / `syn` / `udp` | `connect` |
| `--ports` | Port range, e.g. `22,80,443` or `1-65535` | `1-1024` |
| `--output-dir` | Directory for generated reports | `./vulnpilot_reports` |
| `--format` | `json` / `html` / `txt` / `all` | `all` |
| `--min-severity` | `NONE` / `LOW` / `MEDIUM` / `HIGH` / `CRITICAL` | `NONE` |
| `--verbose`, `-v` | Detailed output during scan | off |
| `--api-key` | NVD API key (or `NVD_API_KEY` env var) | none |

---

## Sample Output

```
  VulnPilot v0.1.0
  ────────────────────────────────────────

[*] Target : scanme.nmap.org
[*] Ports  : 22,80
[*] Scan   : connect

[1/4] Running reconnaissance...
      Resolved: 45.33.32.156
[2/4] Running Nmap scan...
      Found 2 open port(s):
        22/tcp  ssh          OpenSSH 6.6.1p1 Ubuntu 2ubuntu2.13
        80/tcp  http         Apache httpd 2.4.7
[3/4] Querying CVEs from NVD...
      [1/2] OpenSSH 6.6.1p1...
      [2/2] Apache httpd 2.4.7...
      Found 40 CVE(s) across 2 service(s).
[4/4] Generating reports...
      Saved: vulnpilot_reports/scanme.nmap.org_*.json
      Saved: vulnpilot_reports/scanme.nmap.org_*.txt
      Saved: vulnpilot_reports/scanme.nmap.org_*.html

  ────────────────────────────────────────
  SUMMARY
  Open ports  : 2
  Total CVEs  : 40
  CRITICAL    : 1
  HIGH        : 9
  MEDIUM      : 27
  LOW         : 3
  Highest CVSS: 9.8
  ────────────────────────────────────────
```

---

## Project Structure

```
vulnpilot/
├── vulnpilot/
│   ├── __init__.py       # Version + custom exceptions
│   ├── cli.py            # Typer CLI + orchestration
│   ├── recon.py          # DNS + WHOIS
│   ├── scanner.py        # Nmap wrapper (python-nmap)
│   ├── cve_mapper.py     # NVD API + CPE 2.3 construction
│   └── reporter.py       # JSON / TXT / HTML report generation
├── templates/
│   └── report.html.j2    # Jinja2 HTML report template
├── main.py               # Entry point
├── requirements.txt
└── README.md
```

---

## How It Works

```
  ┌─────────────────┐
  │  CLI (typer)    │  ← --confirm, --scan-type, --ports, --min-severity
  └────────┬────────┘
           │
  ┌────────▼────────┐
  │  Guards         │  ← nmap present?  root for SYN?  user confirmed?
  └────────┬────────┘
           │
  ┌────────▼────────┐
  │  Recon          │  ← DNS (A/AAAA/MX/NS/TXT), WHOIS, PTR for IPs
  └────────┬────────┘
           │
  ┌────────▼────────┐
  │  Scanner        │  ← nmap -sV → product/version/CPE per port
  └────────┬────────┘
           │
  ┌────────▼────────┐
  │  CVE Mapper     │  ← Build CPE 2.3 → query NVD → parse CVSS v3.1/v3.0/v2
  └────────┬────────┘
           │
  ┌────────▼────────┐
  │  Reporter       │  ← JSON + TXT + dark-themed HTML
  └─────────────────┘
```

### Why CPE 2.3 construction?

Nmap often reports an *operating system* CPE (e.g., `cpe:/o:linux:linux_kernel`)
for services even when it knows the application's product and version. Querying
NVD with that CPE returns Linux kernel CVEs, not OpenSSH ones. VulnPilot
maintains a small product→vendor mapping table and constructs a proper
CPE 2.3 application string (e.g., `cpe:2.3:a:openbsd:openssh:6.6.1:*:*:...`)
which dramatically improves CVE accuracy.

---

## Roadmap

- [ ] Pagination for services with > 20 CVEs
- [ ] Async/parallel CVE queries
- [ ] Local CVE cache to skip repeat NVD calls
- [ ] Subdomain enumeration module
- [ ] Scan profile presets (`--profile quick/full/stealth`)
- [ ] Optional CSV / PDF report formats

---

## Disclaimer

VulnPilot is intended for **authorized security assessment, CTF practice, and
educational use only**. Scanning systems you do not own or have explicit
written permission to test is **illegal** in most jurisdictions and unethical
regardless. The author accepts no liability for misuse of this tool.

---

## License

MIT — see [LICENSE](LICENSE) for details.

---

## Author

Built by [Mahesh Kumar Kolla](https://github.com/Mahesh-Kumar-Kolla) as a
portfolio project exploring CLI tooling, security automation, and the
NVD vulnerability database.
