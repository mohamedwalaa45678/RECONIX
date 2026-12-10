# RECONIX

**RECONIX** is a Python CLI reconnaissance pipeline for authorized security testing and bug bounty scope.

## Pipeline

1. Subdomain discovery — Subfinder + Assetfinder
2. Permutation and DNS resolution — Alterx + dnsx
3. Subdomain takeover candidate checks — Subzy (optional)
4. Port discovery — Naabu
5. HTTP probing and fingerprinting — httpx
6. URL discovery — Katana + GAU
7. JavaScript intelligence — JS URL collection and bounded route/keyword indicators
8. Endpoint analysis — parameter extraction and endpoint classification
9. Vulnerability scanning — Nuclei against live HTTP URLs (optional; critical/high/medium templates)
10. Final report — JSON summary and execution logs

## Data quality between stages

After each tool output, RECONIX normalizes, deduplicates, and sorts the data before it is consumed by the next stage:

- Hosts: lowercase, trailing-dot removal, in-scope filtering, unique sorted entries.
- URLs: lowercase scheme/host, default-port removal, fragment removal, stable query ordering, unique sorted entries. Paths and query values are retained.
- Ports: unique sorted `host:port` lines.
- Parameters: unique `host + path + parameter-name` records; different endpoints do not collapse into one another.
- HTTPx JSONL: duplicate URL records are collapsed before downstream URL processing.

Tool output files are stored under numbered stage directories. The cleaned stage files are the inputs to later stages.

## Requirements

- Python 3.10+
- Linux (Kali recommended)
- External binaries: `subfinder`, `assetfinder`, `alterx`, `dnsx`, `naabu`, `httpx`, `katana`, `gau`
- Optional: `subzy`, `nuclei`
- `curl` for JavaScript retrieval

No third-party Python packages are required. Install and update the external tools separately.

## Usage

```bash
python3 reconix.py -d example.com
```

Options:

```bash
python3 reconix.py -d example.com -n project_name --output ./results
python3 reconix.py -d example.com --top-ports 100
python3 reconix.py -d example.com --top-ports full
python3 reconix.py -d example.com --skip-nuclei
python3 reconix.py -d example.com --skip-takeover
python3 reconix.py -d example.com --resume
python3 reconix.py -d example.com --dry-run
```

`--dry-run` performs preflight/tool checks only. It does not execute scans or create fake empty reports. `--resume` reuses existing stage output files after cleaning them; delete the target output directory for a completely fresh run.

## Output layout

```text
reconix/
└── example_com/
    ├── 01_subdomains/
    ├── 02_takeover/
    ├── 03_dns/
    ├── 04_ports/
    ├── 05_http/
    ├── 06_crawling/
    ├── 07_javascript/
    ├── 08_analysis/
    ├── 09_vulnerabilities/
    ├── 10_report/
    └── logs/
```

## Safety and limitations

- Run only against assets explicitly authorized by the owner or the applicable bug bounty program. Supplying a domain does not prove authorization or validate program scope.
- Subzy and Nuclei outputs are candidates, not confirmed vulnerabilities; manually validate them and follow program policy/rate limits.
- Historical URLs may be stale. RECONIX filters URL hostnames to the supplied root domain and its subdomains, but this does not replace program-scope review.
- DNS wildcard behavior is not automatically excluded and should be reviewed.
- JavaScript keyword matches are indicators only; secret values are not printed in the terminal.
- Resume mode cannot determine whether a target's attack surface has changed since the saved results were produced.

## Version

`1.1.0`
