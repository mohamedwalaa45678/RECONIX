#!/usr/bin/env python3
"""
RECONIX - Automated Reconnaissance Tool
A modular, scope-aware reconnaissance pipeline for authorized security testing.

Requires external tools:
subfinder, assetfinder, alterx, subzy, dnsx, naabu, httpx, katana, gau, nuclei
"""

from __future__ import annotations

import argparse
import json
import re
import shutil
import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse, parse_qs, urlunparse, parse_qsl, urlencode
from typing import Iterable

# ---------- Terminal theme ----------
class Color:
    RESET = "\033[0m"
    BOLD = "\033[1m"
    DIM = "\033[2m"
    GREEN = "\033[38;5;82m"
    RED = "\033[38;5;203m"
    CYAN = "\033[38;5;81m"
    BLUE = "\033[38;5;75m"
    YELLOW = "\033[38;5;220m"
    WHITE = "\033[38;5;255m"
    GRAY = "\033[38;5;245m"
    MAGENTA = "\033[38;5;177m"

def banner() -> None:
    # Large terminal wordmark, matching the requested RECONIX visual identity.
    logo = r"""
 ____   _____   ____    ___    _   _   ___  __  __
|  _ \ | ____| / ___|  / _ \  | \ | | |_ _| \ \/ /
| |_) ||  _|  | |     | | | | |  \| |  | |   \  /
|  _ < | |___ | |___  | |_| | | |\  |  | |   /  \
|_| \_\|_____| \____|  \___/  |_| \_| |___| /_/\_\
"""
    print(f"\n{Color.GREEN}{Color.BOLD}{logo}{Color.RESET}")
    print(f"{Color.RED}{Color.BOLD}                 RECON TOOL{Color.RESET}")
    print(f"{Color.CYAN} Asset Discovery  •  DNS  •  Takeover  •  Ports  •  HTTP  •  Crawling")
    print(f" JavaScript Intel  •  Parameters  •  Nuclei  •  Reports{Color.RESET}")
    print(f"{Color.GRAY} Tools: subfinder | assetfinder | alterx | dnsx | subzy | naabu")
    print(f"        httpx | katana | gau | nuclei{Color.RESET}\n")

def say(kind: str, message: str) -> None:
    palette = {"info": Color.CYAN, "ok": Color.GREEN, "warn": Color.YELLOW, "error": Color.RED}
    symbol = {"info": "[*]", "ok": "[+]", "warn": "[!]", "error": "[-]"}
    print(f"{palette.get(kind, Color.WHITE)}{symbol.get(kind, '[*]')} {message}{Color.RESET}")

def section(name: str) -> None:
    print(f"\n{Color.BLUE}{Color.BOLD}{'─' * 68}\n  {name}\n{'─' * 68}{Color.RESET}")

def clean_domain(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if "://" in value or "/" in value or ":" in value:
        raise argparse.ArgumentTypeError("Enter a root domain only, e.g. example.com")
    if not re.fullmatch(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}", value):
        raise argparse.ArgumentTypeError("Invalid domain format.")
    return value

def normalize_host(value: str) -> str:
    value = value.strip().lower().rstrip(".")
    if value.startswith("*."):
        value = value[2:]
    return value

def normalize_url(value: str) -> str:
    """Canonicalize URL identity while retaining path and query values."""
    value = value.strip()
    parsed = urlparse(value)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        return value
    scheme = parsed.scheme.lower()
    host = parsed.hostname.lower().rstrip(".")
    try:
        port = parsed.port
    except ValueError:
        return value
    netloc = host
    if port and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        netloc = f"{host}:{port}"
    path = parsed.path or "/"
    # Query parameter order does not change URL identity; duplicate keys are retained.
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)), doseq=True)
    return urlunparse((scheme, netloc, path, "", query, ""))

def normalize_port_line(value: str) -> str:
    return value.strip().lower()

def unique_sorted(values: Iterable[str], normalizer=None) -> list[str]:
    normalizer = normalizer or (lambda x: str(x).strip())
    found = {normalizer(str(v)) for v in values if str(v).strip()}
    return sorted(x for x in found if x)

def write_lines(path: Path, values: Iterable[str], normalizer=None) -> list[str]:
    cleaned = unique_sorted(values, normalizer)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("".join(v + "\n" for v in cleaned), encoding="utf-8")
    return cleaned

def read_lines(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [x.strip() for x in path.read_text(encoding="utf-8", errors="ignore").splitlines() if x.strip()]

def in_scope(host: str, domain: str) -> bool:
    host = host.lower().strip().rstrip(".")
    return host == domain or host.endswith("." + domain)

class Runner:
    def __init__(self, log_file: Path, error_file: Path, dry_run: bool = False):
        self.log_file = log_file
        self.error_file = error_file
        self.dry_run = dry_run
        self.results: dict[str, dict] = {}

    def run(self, stage: str, cmd: list[str], output: Path | None = None,
            timeout: int = 1800, stdin_file: Path | None = None) -> bool:
        start = time.time()
        rendered = " ".join(cmd)
        say("info", f"{stage}: {rendered}")
        if self.dry_run:
            self.results[stage] = {"status": "dry-run", "seconds": 0}
            return True
        try:
            with self.log_file.open("a", encoding="utf-8") as log:
                log.write(f"\n[{datetime.now(timezone.utc).isoformat()}] {stage}: {rendered}\n")
            out_handle = output.open("w", encoding="utf-8") if output else subprocess.DEVNULL
            in_handle = stdin_file.open("r", encoding="utf-8") if stdin_file else None
            try:
                proc = subprocess.run(
                    cmd, stdin=in_handle, stdout=out_handle,
                    stderr=subprocess.PIPE, text=True, timeout=timeout
                )
            finally:
                if output and not out_handle.closed:
                    out_handle.close()
                if in_handle:
                    in_handle.close()
            if proc.stderr:
                with self.error_file.open("a", encoding="utf-8") as err:
                    err.write(f"\n--- {stage} ---\n{proc.stderr}\n")
            elapsed = round(time.time() - start, 2)
            self.results[stage] = {"status": "success" if proc.returncode == 0 else "failed",
                                   "return_code": proc.returncode, "seconds": elapsed}
            if proc.returncode == 0:
                say("ok", f"{stage} completed ({elapsed}s)")
                return True
            say("warn", f"{stage} exited with code {proc.returncode}; see errors.log")
            return False
        except FileNotFoundError:
            self.results[stage] = {"status": "missing-tool", "tool": cmd[0]}
            say("error", f"Tool not found: {cmd[0]}")
            return False
        except subprocess.TimeoutExpired:
            self.results[stage] = {"status": "timeout", "seconds": round(time.time() - start, 2)}
            say("warn", f"{stage} timed out; see errors.log")
            with self.error_file.open("a", encoding="utf-8") as err:
                err.write(f"\n--- {stage} ---\nTimed out after {timeout}s\n")
            return False

def parse_httpx_json(path: Path) -> tuple[list[str], list[dict]]:
    records_by_url: dict[str, dict] = {}
    urls: set[str] = set()
    for line in read_lines(path):
        try:
            obj = json.loads(line)
            raw_url = obj.get("url") or obj.get("input")
            if raw_url and str(raw_url).startswith(("http://", "https://")):
                normalized = normalize_url(str(raw_url))
                urls.add(normalized)
                records_by_url.setdefault(normalized, obj)
        except json.JSONDecodeError:
            first = line.split()[0] if line.split() else ""
            if first.startswith(("http://", "https://")):
                urls.add(normalize_url(first))
    return sorted(urls), [records_by_url[k] for k in sorted(records_by_url)]

def extract_parameters(urls: list[str]) -> list[str]:
    found = set()
    for url in urls:
        try:
            parsed = urlparse(url)
            for key in parse_qs(parsed.query, keep_blank_values=True):
                found.add(f"{parsed.netloc}\t{parsed.path}\t{key}")
        except Exception:
            continue
    return sorted(found)

def classify_endpoint(url: str) -> str:
    path = urlparse(url).path.lower()
    patterns = [
        ("Authentication", r"(login|logout|signin|signup|register|oauth|sso|token|reset|password|auth)"),
        ("Account / User Data", r"(user|account|profile|member|customer)"),
        ("Administration", r"(admin|manage|dashboard|moderator|permission|role)"),
        ("Files / Export", r"(upload|download|file|export|import|attachment|document)"),
        ("Payments / Orders", r"(payment|billing|invoice|checkout|order|subscription|refund)"),
        ("API", r"(^/api/|/api/|/graphql)"),
    ]
    for label, pattern in patterns:
        if re.search(pattern, path):
            return label
    return "General"

def main() -> int:
    parser = argparse.ArgumentParser(
        description="RECONIX - scope-aware automated reconnaissance for authorized targets."
    )
    parser.add_argument("-d", "--domain", required=True, type=clean_domain, help="Root domain in scope")
    parser.add_argument("-n", "--name", help="Output project name (default: domain)")
    parser.add_argument("-o", "--output", default=str(Path.home() / "bugbounty" / "reconix"),
                        help="Output directory")
    parser.add_argument("--skip-nuclei", action="store_true", help="Skip Nuclei scanning")
    parser.add_argument("--skip-takeover", action="store_true", help="Skip Subzy check")
    parser.add_argument("--resume", action="store_true", help="Reuse existing stage outputs when present")
    parser.add_argument("--dry-run", action="store_true", help="Print commands without executing them")
    parser.add_argument("--top-ports", default="1000", choices=["100", "1000", "full"],
                        help="Naabu port selection")
    args = parser.parse_args()

    domain = args.domain
    project = args.name or domain.replace(".", "_")
    root = Path(args.output).expanduser().resolve() / project
    dirs = {
        "subs": root / "01_subdomains",
        "takeover": root / "02_takeover",
        "dns": root / "03_dns",
        "ports": root / "04_ports",
        "http": root / "05_http",
        "crawl": root / "06_crawling",
        "js": root / "07_javascript",
        "analysis": root / "08_analysis",
        "vulns": root / "09_vulnerabilities",
        "final": root / "10_report",
        "logs": root / "logs",
    }
    for folder in dirs.values():
        folder.mkdir(parents=True, exist_ok=True)

    banner()
    print(f"{Color.WHITE}Target: {domain}{Color.RESET}")
    print(f"{Color.GRAY}Output: {root}{Color.RESET}")
    print(f"{Color.YELLOW}Use only on assets explicitly authorized for testing.{Color.RESET}")

    log_file, error_file = dirs["logs"] / "execution.log", dirs["logs"] / "errors.log"
    runner = Runner(log_file, error_file, args.dry_run)
    required = ["subfinder", "assetfinder", "alterx", "dnsx", "naabu", "httpx", "katana", "gau"]
    optional = ["subzy", "nuclei"]
    missing = [tool for tool in required if shutil.which(tool) is None]
    for tool in required + optional:
        (say("ok", f"{tool} found") if shutil.which(tool) else
         say("warn" if tool in optional else "error", f"{tool} missing"))
    if missing and not args.dry_run:
        say("error", "Install required tools first: " + ", ".join(missing))
        return 2
    if args.dry_run:
        say("ok", "Preflight complete. Dry-run is plan-only: no scans or empty result files were created.")
        say("info", "Remove --dry-run only when the target is explicitly authorized and in scope.")
        return 0

    started = datetime.now(timezone.utc)
    counts: dict[str, int] = {}

    # 01 - Passive discovery
    section("[01] SUBDOMAIN DISCOVERY")
    subfinder = dirs["subs"] / "subfinder.txt"
    assetfinder = dirs["subs"] / "assetfinder.txt"
    all_subs = dirs["subs"] / "all_subdomains.txt"
    if not (args.resume and subfinder.exists()):
        runner.run("Subfinder", ["subfinder", "-d", domain, "-all", "-silent"], subfinder)
    if not (args.resume and assetfinder.exists()):
        runner.run("Assetfinder", ["assetfinder", "--subs-only", domain], assetfinder)
    # Normalize and deduplicate each discovery source before merging them.
    subfinder_hosts = write_lines(subfinder, read_lines(subfinder), normalize_host)
    assetfinder_hosts = write_lines(assetfinder, read_lines(assetfinder), normalize_host)
    candidates = {h for h in subfinder_hosts + assetfinder_hosts if in_scope(h, domain)}
    candidates.add(domain)
    candidates = set(write_lines(all_subs, candidates, normalize_host))
    counts["subdomains"] = len(candidates)
    say("ok", f"In-scope unique names: {len(candidates)}")

    # 02 - Permutation and resolution
    section("[02] PERMUTATION & DNS")
    perms_raw, perms_resolved = dirs["subs"] / "permutations.txt", dirs["subs"] / "permutations_resolved.txt"
    if not (args.resume and perms_raw.exists()):
        runner.run("Alterx", ["alterx", "-silent"], perms_raw, timeout=900, stdin_file=all_subs)
    # Clean Alterx output BEFORE passing it to the next tool.
    permutations = write_lines(perms_raw, read_lines(perms_raw), normalize_host)
    permutations = [h for h in permutations if in_scope(h, domain)]
    permutations = write_lines(perms_raw, permutations, normalize_host)
    if not (args.resume and perms_resolved.exists()):
        if permutations:
            runner.run("Resolve permutations", ["dnsx", "-silent", "-l", str(perms_raw)], perms_resolved)
        else:
            write_lines(perms_resolved, [])
    permutation_hosts = write_lines(perms_resolved, read_lines(perms_resolved), normalize_host)
    expanded = set(candidates) | {h for h in permutation_hosts if in_scope(h, domain)}
    expanded_file = dirs["subs"] / "all_subdomains_expanded.txt"
    expanded = set(write_lines(expanded_file, expanded, normalize_host))
    counts["expanded_subdomains"] = len(expanded)

    resolved = dirs["dns"] / "resolved_hosts.txt"
    if not (args.resume and resolved.exists()):
        runner.run("DNS resolution", ["dnsx", "-l", str(expanded_file), "-silent"], resolved)
    resolved_hosts = [normalize_host(h) for h in read_lines(resolved) if in_scope(normalize_host(h), domain)]
    resolved_hosts = write_lines(resolved, resolved_hosts, normalize_host)
    counts["resolved_hosts"] = len(resolved_hosts)
    runner.run("A records", ["dnsx", "-l", str(resolved), "-silent", "-a", "-resp"],
               dirs["dns"] / "a_records.txt")
    runner.run("CNAME records", ["dnsx", "-l", str(resolved), "-silent", "-cname", "-resp"],
               dirs["dns"] / "cname_records.txt")
    write_lines(dirs["dns"] / "a_records.txt", read_lines(dirs["dns"] / "a_records.txt"))
    write_lines(dirs["dns"] / "cname_records.txt", read_lines(dirs["dns"] / "cname_records.txt"))

    # 03 - Takeover checks (candidate findings only)
    section("[03] TAKEOVER CHECK")
    if not args.skip_takeover and shutil.which("subzy"):
        takeover_out = dirs["takeover"] / "subzy_candidates.txt"
        if not (args.resume and takeover_out.exists()):
            runner.run("Subzy", ["subzy", "run", "--targets", str(resolved),
                                 "--hide_fails", "--concurrency", "20", "--timeout", "10",
                                 "--output", str(takeover_out)], timeout=1800)
        takeover_results = write_lines(takeover_out, read_lines(takeover_out))
        counts["takeover_candidates"] = len(takeover_results)
    else:
        say("warn", "Subzy skipped (disabled or not installed).")

    # 04 - Ports
    section("[04] PORT DISCOVERY")
    ports_file = dirs["ports"] / "open_ports.txt"
    if not (args.resume and ports_file.exists()):
        port_args = ["naabu", "-list", str(resolved), "-silent"]
        port_args += ["-top-ports", args.top_ports] if args.top_ports != "full" else ["-p", "-"]
        runner.run("Naabu", port_args, ports_file, timeout=3600)
    open_ports = write_lines(ports_file, read_lines(ports_file), normalize_port_line)
    counts["open_ports"] = len(open_ports)

    # 05 - HTTP probing
    section("[05] HTTP PROBING")
    http_input = ports_file if read_lines(ports_file) else resolved
    http_json = dirs["http"] / "httpx.jsonl"
    if not (args.resume and http_json.exists()):
        runner.run("HTTPx", ["httpx", "-l", str(http_input), "-silent", "-json",
                             "-status-code", "-title", "-tech-detect", "-cdn", "-cname",
                             "-web-server", "-content-length", "-follow-redirects",
                             "-threads", "50", "-timeout", "10"], http_json, timeout=3600)
    live_urls, http_records = parse_httpx_json(http_json)
    # Keep the machine-readable HTTPx file unique too, not just the URL list.
    if http_records:
        http_json.write_text("".join(json.dumps(row, sort_keys=True) + "\n" for row in http_records), encoding="utf-8")
    live_urls = write_lines(dirs["http"] / "live_urls.txt", live_urls, normalize_url)
    counts["live_http"] = len(live_urls)
    status_counts: dict[str, int] = {}
    for record in http_records:
        code = str(record.get("status_code", "unknown"))
        status_counts[code] = status_counts.get(code, 0) + 1
    (dirs["http"] / "status_summary.json").write_text(json.dumps(status_counts, indent=2), encoding="utf-8")

    # 06 - Crawling and historical URLs
    section("[06] URL DISCOVERY")
    katana_out, gau_out = dirs["crawl"] / "katana_urls.txt", dirs["crawl"] / "gau_urls.txt"
    if not (args.resume and katana_out.exists()):
        if live_urls:
            runner.run("Katana", ["katana", "-list", str(dirs["http"] / "live_urls.txt"),
                                  "-silent", "-jc", "-kf", "all", "-d", "3", "-fsu",
                                  "-c", "30", "-timeout", "15"], katana_out, timeout=3600)
        else:
            write_lines(katana_out, [])
    if not (args.resume and gau_out.exists()):
        runner.run("GAU", ["gau", "--threads", "5", "--subs", domain], gau_out, timeout=3600)
    katana_urls = write_lines(katana_out, read_lines(katana_out), normalize_url)
    gau_urls = write_lines(gau_out, read_lines(gau_out), normalize_url)
    all_urls = {normalize_url(u) for u in katana_urls + gau_urls
                if u.startswith(("http://", "https://")) and in_scope(urlparse(u).hostname or "", domain)}
    urls_file = dirs["crawl"] / "all_urls.txt"
    all_urls = set(write_lines(urls_file, all_urls, normalize_url))
    counts["urls"] = len(all_urls)

    # 07 - JavaScript URL extraction
    section("[07] JAVASCRIPT INTELLIGENCE")
    js_urls = {u for u in all_urls if re.search(r"\.js(?:[?#]|$)", u, re.I)}
    js_file = dirs["js"] / "javascript_urls.txt"
    js_urls = set(write_lines(js_file, js_urls, normalize_url))
    counts["javascript_files"] = len(js_urls)
    # Store bounded keyword/route matches; do not print or expose secret values.
    indicators = set()
    js_body_dir = dirs["js"] / "downloaded"
    js_body_dir.mkdir(exist_ok=True)
    for index, url in enumerate(sorted(js_urls)[:300], start=1):
        try:
            result = subprocess.run(["curl", "-fsSL", "--max-time", "12", url],
                                    capture_output=True, text=True, timeout=15)
            if result.returncode != 0:
                continue
            body = result.stdout
            for match in re.finditer(r"""(?:"|')(/(?:api|graphql|v[0-9]+)/[^"'\\s<>]+)(?:"|')""", body, re.I):
                indicators.add(match.group(1))
            for match in re.finditer(r"""(?i)(api[_-]?key|client[_-]?secret|private[_-]?key|password)\s*[:=]\s*["'][^"']{4,}["']""", body):
                indicators.add(f"REVIEW_REQUIRED:{match.group(1)}")
        except (subprocess.TimeoutExpired, OSError):
            continue
    write_lines(dirs["js"] / "js_indicators.txt", indicators)
    counts["js_indicators"] = len(indicators)

    # 08 - Parameters and endpoint classification
    section("[08] ENDPOINT ANALYSIS")
    params = extract_parameters(sorted(all_urls))
    params = write_lines(dirs["analysis"] / "parameters.tsv", params)
    classified = {}
    for url in sorted(all_urls):
        category = classify_endpoint(url)
        classified.setdefault(category, []).append(url)
    (dirs["analysis"] / "endpoint_classification.json").write_text(
        json.dumps(classified, indent=2), encoding="utf-8")
    counts["parameterized_urls"] = len(params)
    counts["endpoint_categories"] = len(classified)

    # 09 - Nuclei against live HTTP URLs only
    section("[09] VULNERABILITY SCANNING")
    nuclei_out = dirs["vulns"] / "nuclei_findings.txt"
    if not args.skip_nuclei and shutil.which("nuclei") and live_urls:
        if not (args.resume and nuclei_out.exists()):
            runner.run("Nuclei", ["nuclei", "-list", str(dirs["http"] / "live_urls.txt"),
                                  "-silent", "-severity", "critical,high,medium",
                                  "-o", str(nuclei_out)], timeout=3600)
        nuclei_results = write_lines(nuclei_out, read_lines(nuclei_out))
        counts["nuclei_findings"] = len(nuclei_results)
    else:
        say("warn", "Nuclei skipped (disabled, unavailable, or no live HTTP URLs).")

    # 10 - Report
    section("[10] FINAL REPORT")
    finished = datetime.now(timezone.utc)
    report = {
        "tool": "RECONIX",
        "version": "1.1.0",
        "target": domain,
        "started_utc": started.isoformat(),
        "finished_utc": finished.isoformat(),
        "duration_seconds": round((finished - started).total_seconds(), 2),
        "counts": counts,
        "stage_results": runner.results,
        "notes": [
            "All discovered assets were filtered to the supplied root domain and its subdomains.",
            "Subzy and Nuclei outputs are candidates requiring manual validation.",
            "Historical URLs may be stale; validate before testing.",
            "JavaScript keyword matches are indicators only, not confirmed secrets.",
            "Wildcard DNS behavior is not automatically excluded; review DNS records where relevant."
        ]
    }
    report_file = dirs["final"] / "report.json"
    report_file.write_text(json.dumps(report, indent=2), encoding="utf-8")
    summary = [
        "RECONIX - RECON SUMMARY",
        f"Target: {domain}",
        f"Duration: {report['duration_seconds']} seconds",
        "",
    ] + [f"{key.replace('_', ' ').title()}: {value}" for key, value in counts.items()]
    summary += ["", f"Detailed report: {report_file}", f"Logs: {dirs['logs']}"]
    (dirs["final"] / "summary.txt").write_text("\n".join(summary) + "\n", encoding="utf-8")
    for line in summary:
        print(f"{Color.WHITE}{line}{Color.RESET}")
    say("ok", f"Finished. Results saved to {root}")
    return 0

if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except KeyboardInterrupt:
        say("warn", "Interrupted by user.")
        raise SystemExit(130)
