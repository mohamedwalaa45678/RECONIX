# RECONIX

### Automated Reconnaissance Framework

**RECONIX** is a modular, scope-aware reconnaissance framework designed to automate the initial stages of authorized web application security testing and bug bounty reconnaissance.

It combines multiple industry-standard reconnaissance tools into a structured pipeline, covering asset discovery, DNS resolution, port scanning, HTTP probing, URL collection, JavaScript intelligence, endpoint analysis, and vulnerability scanning.

RECONIX focuses on organized output, normalization, deduplication, and structured reporting.

---

## Features

- **Subdomain Discovery:** Collect subdomains using Subfinder and Assetfinder.
- **Permutation & DNS:** Generate additional candidates using Alterx and resolve them with DNSx.
- **Subdomain Takeover Checks:** Identify potential takeover candidates using Subzy.
- **Port Discovery:** Discover open ports using Naabu.
- **HTTP Probing:** Identify live web services and collect HTTP metadata using HTTPx.
- **URL Discovery:** Collect URLs using Katana and GAU.
- **JavaScript Intelligence:** Extract JavaScript URLs and identify interesting routes and review indicators.
- **Endpoint Analysis:** Extract URL parameters and classify endpoints.
- **Vulnerability Scanning:** Run Nuclei against discovered live HTTP URLs.
- **Final Reporting:** Generate JSON and text-based summaries.

## Reconnaissance Pipeline

| Stage | Description | Tools |
|---|---|---|
| 01 | Subdomain Discovery | Subfinder, Assetfinder |
| 02 | Permutation & DNS | Alterx, DNSx |
| 03 | Takeover Check | Subzy |
| 04 | Port Discovery | Naabu |
| 05 | HTTP Probing | HTTPx |
| 06 | URL Discovery | Katana, GAU |
| 07 | JavaScript Intelligence | Python, Curl |
| 08 | Endpoint Analysis | Python |
| 09 | Vulnerability Scanning | Nuclei |
| 10 | Final Reporting | Python |

## Requirements

- Linux (Kali Linux recommended)
- Python 3.10+
- Git
- The following external tools:

`subfinder`, `assetfinder`, `alterx`, `dnsx`, `subzy`, `naabu`, `httpx`, `katana`, `gau`, `nuclei`, `curl`

Subzy and Nuclei are optional. Other listed tools are required for a full run.

## Installation

### 1. Clone the repository

```bash
git clone https://github.com/YOUR_USERNAME/RECONIX.git
cd RECONIX
```

### 2. Check Python

```bash
python3 --version
```

### 3. Install external dependencies

Install the required reconnaissance tools and make sure their binaries are available in your system PATH.

You can verify their availability with:

```bash
for tool in subfinder assetfinder alterx dnsx naabu httpx katana gau curl; do
    command -v "$tool" || echo "Missing: $tool"
done
```

Optional tools:

```bash
command -v subzy
command -v nuclei
```

## Usage

### Basic scan

```bash
python3 reconix.py -d example.com
```

### Specify an output project name

```bash
python3 reconix.py -d example.com -n my_project
```

### Specify an output directory

```bash
python3 reconix.py -d example.com -o ~/Desktop/ReconResults
```

### Skip Nuclei scanning

```bash
python3 reconix.py -d example.com --skip-nuclei
```

### Skip Subdomain Takeover checks

```bash
python3 reconix.py -d example.com --skip-takeover
```

### Resume using existing stage outputs

```bash
python3 reconix.py -d example.com --resume
```

### Dry-run mode

Print the planned commands without executing scans:

```bash
python3 reconix.py -d example.com --dry-run
```

### Configure port selection

Top 100 ports:

```bash
python3 reconix.py -d example.com --top-ports 100
```

Top 1000 ports (default):

```bash
python3 reconix.py -d example.com --top-ports 1000
```

Full port range:

```bash
python3 reconix.py -d example.com --top-ports full
```

## Output Structure

RECONIX automatically creates the output directories when they do not exist.

By default, results are stored under:

```text
~/bugbounty/reconix/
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

### Important output files

| File | Description |
|---|---|
| `all_subdomains.txt` | Unique discovered in-scope subdomains |
| `all_subdomains_expanded.txt` | Original and permutation candidates |
| `resolved_hosts.txt` | Resolved in-scope hosts |
| `open_ports.txt` | Discovered open ports |
| `httpx.jsonl` | HTTP probing metadata |
| `live_urls.txt` | Normalized live URLs |
| `all_urls.txt` | Combined discovered URLs |
| `javascript_urls.txt` | Discovered JavaScript files |
| `js_indicators.txt` | JavaScript review indicators |
| `parameters.tsv` | Extracted URL parameters |
| `endpoint_classification.json` | Classified endpoints |
| `nuclei_findings.txt` | Nuclei candidate findings |
| `report.json` | Detailed machine-readable report |
| `summary.txt` | Human-readable scan summary |
| `execution.log` | Execution history |
| `errors.log` | Tool errors and diagnostic output |

## Data Normalization

RECONIX applies normalization and deduplication to collected data before passing it through subsequent stages.

- Lowercase and deduplicate hostnames.
- Remove trailing dots from hostnames.
- Filter discovered hosts to the supplied root domain and its subdomains.
- Normalize URL schemes and hostnames.
- Remove default HTTP/HTTPS ports.
- Retain URL paths and query values.
- Deduplicate discovered URLs.
- Remove duplicate entries from tool outputs.

## Reporting

At the end of execution, RECONIX generates:

- `report.json` — detailed scan metadata, execution status, timing, and counts.
- `summary.txt` — a readable overview of collected results.

Findings from automated tools are candidates and must be manually validated.

## Legal Disclaimer

RECONIX is intended strictly for authorized security testing, educational purposes, and legitimate bug bounty programs.

- Only scan domains and assets you own or have explicit permission to test.
- Respect the scope and restrictions of each bug bounty program.
- Do not use this tool against unauthorized targets.
- Automated scanner results are not confirmed vulnerabilities.

The author is not responsible for misuse or damage caused by this tool.

## Contributing

Contributions, bug reports, and feature suggestions are welcome.

Feel free to open an issue or submit a pull request.

## License

Choose and add an appropriate open-source license before distributing RECONIX.

---

**RECONIX — Discover. Analyze. Understand.**
