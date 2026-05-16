import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, FileSystemLoader

from vulnpilot import __version__, ReportError

_TEMPLATE_DIR = Path(__file__).parent.parent / "templates"
_SEVERITY_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "NONE", "UNKNOWN"]


def build_report_payload(
    target: str,
    recon_data: dict,
    scan_data: dict,
    scan_type: str,
    ports: str,
) -> dict:
    services = scan_data.get("services", [])
    all_cves = [cve for svc in services for cve in svc.get("cves", [])]

    scores = [c["cvss_score"] for c in all_cves if c.get("cvss_score") is not None]

    def count_severity(sev: str) -> int:
        return sum(1 for c in all_cves if c.get("severity") == sev)

    return {
        "meta": {
            "tool": "VulnPilot",
            "version": __version__,
            "target": target,
            "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC"),
            "scan_type": scan_type,
            "ports_scanned": ports,
        },
        "recon": recon_data,
        "scan": scan_data,
        "summary": {
            "total_open_ports": len(services),
            "total_cves_found": len(all_cves),
            "critical_count": count_severity("CRITICAL"),
            "high_count": count_severity("HIGH"),
            "medium_count": count_severity("MEDIUM"),
            "low_count": count_severity("LOW"),
            "highest_cvss": max(scores) if scores else None,
        },
    }


def save_json(payload: dict, output_dir: Path) -> Path:
    path = _report_path(payload, output_dir, "json")
    path.write_text(json.dumps(payload, indent=2, default=str), encoding="utf-8")
    return path


def save_txt(payload: dict, output_dir: Path) -> Path:
    path = _report_path(payload, output_dir, "txt")
    lines = _build_txt(payload)
    path.write_text("\n".join(lines), encoding="utf-8")
    return path


def save_html(payload: dict, output_dir: Path) -> Path:
    if not _TEMPLATE_DIR.is_dir():
        raise ReportError(f"Template directory not found: {_TEMPLATE_DIR}")

    env = Environment(loader=FileSystemLoader(str(_TEMPLATE_DIR)), autoescape=True)
    try:
        template = env.get_template("report.html.j2")
    except Exception as e:
        raise ReportError(f"Could not load HTML template: {e}") from e

    html = template.render(payload=payload)
    path = _report_path(payload, output_dir, "html")
    path.write_text(html, encoding="utf-8")
    return path


def write(payload: dict, output_dir: Path, fmt: str) -> list:
    output_dir.mkdir(parents=True, exist_ok=True)
    fmt = fmt.lower()
    writers = {"json": save_json, "txt": save_txt, "html": save_html}
    targets = list(writers.keys()) if fmt == "all" else [fmt]

    if fmt not in ("all",) and fmt not in writers:
        raise ReportError(f"Unknown format '{fmt}'. Choose: json, txt, html, all")

    written = []
    for name in targets:
        written.append(writers[name](payload, output_dir))
    return written


def _report_path(payload: dict, output_dir: Path, ext: str) -> Path:
    target = payload["meta"]["target"].replace("/", "_").replace(":", "_")
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return output_dir / f"{target}_{ts}.{ext}"


def _build_txt(payload: dict) -> list:
    meta = payload["meta"]
    recon = payload["recon"]
    scan = payload["scan"]
    summary = payload["summary"]

    lines = [
        "=" * 60,
        f"  VulnPilot Security Report",
        f"  Generated : {meta['generated_at']}",
        f"  Target    : {meta['target']}",
        f"  Scan type : {meta['scan_type']}  Ports: {meta['ports_scanned']}",
        "=" * 60,
        "",
        "[ RECONNAISSANCE ]",
        "-" * 40,
    ]

    dns_info = recon.get("dns", {})
    for rtype, key in (("A", "a_records"), ("AAAA", "aaaa_records"), ("NS", "ns_records"), ("TXT", "txt_records")):
        records = dns_info.get(key, [])
        if records:
            lines.append(f"  {rtype:<6}: {', '.join(str(r) for r in records)}")

    mx = dns_info.get("mx_records", [])
    if mx:
        lines.append(f"  MX    : " + ", ".join(f"{r['exchange']}({r['preference']})" for r in mx))

    whois_info = recon.get("whois", {})
    if whois_info.get("registrar"):
        lines.append(f"  Registrar : {whois_info['registrar']}")
    if whois_info.get("creation_date"):
        lines.append(f"  Created   : {whois_info['creation_date'][:10]}")
    if whois_info.get("expiration_date"):
        lines.append(f"  Expires   : {whois_info['expiration_date'][:10]}")

    lines += ["", "[ OPEN SERVICES ]", "-" * 40]
    services = scan.get("services", [])
    if not services:
        lines.append("  No open ports found.")
    else:
        lines.append(f"  {'PORT':<8} {'PROTO':<7} {'SERVICE':<14} {'PRODUCT':<20} VERSION")
        lines.append(f"  {'-'*8} {'-'*7} {'-'*14} {'-'*20} {'─'*10}")
        for svc in services:
            lines.append(
                f"  {svc['port']:<8} {svc['protocol']:<7} {svc['service']:<14} {svc['product']:<20} {svc['version']}"
            )

    lines += ["", "[ CVE FINDINGS ]", "-" * 40]
    for svc in services:
        cves = svc.get("cves", [])
        label = f"{svc['product']} {svc['version']}".strip() or svc["service"]
        lines.append(f"  Port {svc['port']}/{svc['protocol']} | {label}")
        if not cves:
            lines.append("    No CVEs found.")
        else:
            for cve in sorted(cves, key=lambda c: _SEVERITY_ORDER.index(c.get("severity", "UNKNOWN"))):
                lines.append(f"    {cve['cve_id']} | {cve['severity']} ({cve['cvss_score']}) | {cve['description'][:80]}")
                for ref in cve.get("references", [])[:1]:
                    lines.append(f"      Ref: {ref}")
        lines.append("")

    lines += [
        "[ SUMMARY ]",
        "-" * 40,
        f"  Open ports  : {summary['total_open_ports']}",
        f"  Total CVEs  : {summary['total_cves_found']}",
        f"  Critical    : {summary['critical_count']}",
        f"  High        : {summary['high_count']}",
        f"  Medium      : {summary['medium_count']}",
        f"  Low         : {summary['low_count']}",
        f"  Highest CVSS: {summary['highest_cvss']}",
        "",
        "=" * 60,
        "  DISCLAIMER: This report was generated for authorized",
        "  security assessment only. Unauthorized scanning is",
        "  illegal. Use VulnPilot responsibly.",
        "=" * 60,
    ]

    return lines
