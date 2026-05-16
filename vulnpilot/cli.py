import os
import sys
import shutil
from pathlib import Path
from typing import Optional

import typer

from vulnpilot import __version__, NmapNotFoundError, ScanError, NVDAPIError, ReportError
from vulnpilot.recon import dns_lookup, whois_lookup
from vulnpilot.scanner import run_scan
from vulnpilot.cve_mapper import lookup_all_services
from vulnpilot.reporter import build_report_payload, write

app = typer.Typer(
    name="vulnpilot",
    help="A CLI security reconnaissance and CVE mapping tool.",
    no_args_is_help=True,
    add_completion=False,
)


def _check_nmap() -> None:
    if shutil.which("nmap") is None:
        typer.secho("[ERROR] Nmap not found on this system.", fg=typer.colors.RED, bold=True)
        typer.secho("  Ubuntu/Debian : sudo apt install nmap", fg=typer.colors.YELLOW)
        typer.secho("  Kali Linux    : nmap is pre-installed", fg=typer.colors.YELLOW)
        typer.secho("  macOS         : brew install nmap", fg=typer.colors.YELLOW)
        typer.secho("  Windows       : https://nmap.org/download.html", fg=typer.colors.YELLOW)
        raise typer.Exit(1)


def _check_confirm(confirm: bool) -> None:
    if not confirm:
        typer.secho(
            "\n[!] IMPORTANT: Only scan systems you own or have explicit written authorization to scan.",
            fg=typer.colors.YELLOW,
            bold=True,
        )
        typer.secho("    Unauthorized scanning is illegal in most jurisdictions.\n", fg=typer.colors.YELLOW)
        typer.confirm("Do you have explicit authorization to scan this target?", abort=True)


def _check_privileges(scan_type: str) -> str:
    if scan_type not in ("connect", "syn", "udp"):
        typer.secho(f"[ERROR] Invalid scan type '{scan_type}'. Choose: connect, syn, udp", fg=typer.colors.RED)
        raise typer.Exit(1)

    needs_root = scan_type in ("syn", "udp")
    if not needs_root:
        return scan_type

    if sys.platform == "win32":
        import ctypes
        is_admin = ctypes.windll.shell32.IsUserAnAdmin() != 0
    else:
        is_admin = os.getuid() == 0

    if not is_admin:
        typer.secho(
            f"[!] Scan type '{scan_type}' requires root/administrator privileges.",
            fg=typer.colors.YELLOW,
        )
        typer.secho("    Falling back to 'connect' scan.", fg=typer.colors.YELLOW)
        return "connect"

    return scan_type


@app.command()
def scan(
    target: str = typer.Argument(..., help="IP address or domain name to scan"),
    confirm: bool = typer.Option(False, "--confirm", help="Confirm you have authorization to scan this target"),
    scan_type: str = typer.Option("connect", "--scan-type", help="Scan type: connect | syn | udp"),
    ports: str = typer.Option("1-1024", "--ports", help="Port range, e.g. '22,80,443' or '1-65535'"),
    output_dir: Path = typer.Option(Path("./vulnpilot_reports"), "--output-dir", help="Directory to save reports"),
    fmt: str = typer.Option("all", "--format", help="Output format: json | html | txt | all"),
    min_severity: str = typer.Option("NONE", "--min-severity", help="Minimum CVE severity: NONE | LOW | MEDIUM | HIGH | CRITICAL"),
    verbose: bool = typer.Option(False, "--verbose", "-v", help="Show detailed output"),
    api_key: Optional[str] = typer.Option(None, "--api-key", envvar="NVD_API_KEY", help="NVD API key (or set NVD_API_KEY env var)"),
) -> None:
    """Scan a target for open services and map them to known CVEs."""
    typer.secho(f"\n  VulnPilot v{__version__}", fg=typer.colors.BRIGHT_CYAN, bold=True)
    typer.secho("  " + "─" * 40, fg=typer.colors.BRIGHT_CYAN)

    _check_nmap()
    _check_confirm(confirm)
    scan_type = _check_privileges(scan_type)

    min_severity = min_severity.upper()
    valid_severities = ("NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL")
    if min_severity not in valid_severities:
        typer.secho(f"[ERROR] Invalid --min-severity. Choose from: {', '.join(valid_severities)}", fg=typer.colors.RED)
        raise typer.Exit(1)

    try:
        typer.secho(f"\n[*] Target : {target}", fg=typer.colors.WHITE)
        typer.secho(f"[*] Ports  : {ports}", fg=typer.colors.WHITE)
        typer.secho(f"[*] Scan   : {scan_type}\n", fg=typer.colors.WHITE)

        typer.secho("[1/4] Running reconnaissance...", fg=typer.colors.CYAN)
        recon_data = {
            "dns": dns_lookup(target),
            "whois": whois_lookup(target),
        }
        a_records = recon_data["dns"].get("a_records", [])
        if a_records:
            typer.secho(f"      Resolved: {', '.join(a_records)}", fg=typer.colors.GREEN)

        typer.secho("[2/4] Running Nmap scan...", fg=typer.colors.CYAN)
        scan_data = run_scan(target, scan_type, ports, verbose)

        services = scan_data["services"]
        if not services:
            typer.secho("      No open ports found (host may be down or filtered).", fg=typer.colors.YELLOW)
        else:
            typer.secho(f"      Found {len(services)} open port(s):", fg=typer.colors.GREEN)
            for svc in services:
                typer.secho(
                    f"        {svc['port']}/{svc['protocol']}  {svc['service']:<12} {svc['product']} {svc['version']}",
                    fg=typer.colors.WHITE,
                )

        typer.secho("[3/4] Querying CVEs from NVD...", fg=typer.colors.CYAN)
        if not services:
            typer.secho("      Skipped (no services to query).", fg=typer.colors.YELLOW)
        else:
            lookup_all_services(services, api_key, min_severity, verbose)
            total_cves = sum(len(s["cves"]) for s in services)
            typer.secho(f"      Found {total_cves} CVE(s) across {len(services)} service(s).", fg=typer.colors.GREEN)

        typer.secho("[4/4] Generating reports...", fg=typer.colors.CYAN)
        payload = build_report_payload(target, recon_data, scan_data, scan_type, ports)
        written = write(payload, output_dir, fmt)
        for path in written:
            typer.secho(f"      Saved: {path}", fg=typer.colors.GREEN)

        _print_summary(payload)

    except NmapNotFoundError as e:
        typer.secho(f"\n[ERROR] {e}", fg=typer.colors.RED)
        raise typer.Exit(1)
    except ScanError as e:
        typer.secho(f"\n[SCAN ERROR] {e}", fg=typer.colors.RED)
        raise typer.Exit(1)
    except NVDAPIError as e:
        typer.secho(f"\n[CVE WARNING] {e}", fg=typer.colors.YELLOW)
        typer.secho("  Continuing with scan results only (no CVE data).", fg=typer.colors.YELLOW)
    except ReportError as e:
        typer.secho(f"\n[REPORT ERROR] {e}", fg=typer.colors.RED)
        raise typer.Exit(1)
    except KeyboardInterrupt:
        typer.secho("\n\n[!] Scan cancelled by user.", fg=typer.colors.YELLOW)
        raise typer.Exit(130)


def _print_summary(payload: dict) -> None:
    s = payload["summary"]
    typer.secho("\n  " + "─" * 40, fg=typer.colors.BRIGHT_CYAN)
    typer.secho("  SUMMARY", fg=typer.colors.BRIGHT_CYAN, bold=True)
    typer.secho(f"  Open ports  : {s['total_open_ports']}", fg=typer.colors.WHITE)
    typer.secho(f"  Total CVEs  : {s['total_cves_found']}", fg=typer.colors.WHITE)

    severity_colors = {
        "CRITICAL": typer.colors.RED,
        "HIGH": typer.colors.YELLOW,
        "MEDIUM": typer.colors.BLUE,
        "LOW": typer.colors.GREEN,
    }
    for sev, color in severity_colors.items():
        count = s.get(f"{sev.lower()}_count", 0)
        if count:
            typer.secho(f"  {sev:<10} : {count}", fg=color, bold=(sev == "CRITICAL"))

    if s["highest_cvss"] is not None:
        typer.secho(f"  Highest CVSS: {s['highest_cvss']}", fg=typer.colors.WHITE)
    typer.secho("  " + "─" * 40 + "\n", fg=typer.colors.BRIGHT_CYAN)


@app.command()
def version() -> None:
    """Show VulnPilot version."""
    typer.echo(f"VulnPilot v{__version__}")
