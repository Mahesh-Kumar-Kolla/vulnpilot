import time
from typing import Optional

import requests

from vulnpilot import NVDAPIError

_NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
_SLEEP_UNAUTH = 6.1
_SLEEP_AUTH = 0.7
_TIMEOUT = 15
_SEVERITY_ORDER = ["NONE", "LOW", "MEDIUM", "HIGH", "CRITICAL"]

# Map nmap product strings (lowercase) → (CPE vendor, CPE product)
# Nmap uses display names; NVD CPEs use canonical vendor/product identifiers.
_CPE_MAP = {
    "openssh":           ("openbsd", "openssh"),
    "apache httpd":      ("apache", "http_server"),
    "apache":            ("apache", "http_server"),
    "nginx":             ("nginx", "nginx"),
    "mysql":             ("oracle", "mysql"),
    "mariadb":           ("mariadb", "mariadb"),
    "postgresql":        ("postgresql", "postgresql"),
    "vsftpd":            ("vsftpd_project", "vsftpd"),
    "proftpd":           ("proftpd", "proftpd"),
    "pure-ftpd":         ("pureftpd", "pure-ftpd"),
    "samba":             ("samba", "samba"),
    "openssl":           ("openssl", "openssl"),
    "microsoft iis httpd": ("microsoft", "internet_information_services"),
    "microsoft iis":     ("microsoft", "internet_information_services"),
    "exim":              ("exim", "exim"),
    "exim smtpd":        ("exim", "exim"),
    "postfix":           ("postfix", "postfix"),
    "postfix smtpd":     ("postfix", "postfix"),
    "sendmail":          ("proofpoint", "sendmail"),
    "dovecot":           ("dovecot", "dovecot"),
    "bind":              ("isc", "bind"),
    "isc bind":          ("isc", "bind"),
    "lighttpd":          ("lighttpd", "lighttpd"),
    "tomcat":            ("apache", "tomcat"),
    "apache tomcat":     ("apache", "tomcat"),
    "node.js":           ("nodejs", "node.js"),
    "redis":             ("redis", "redis"),
    "mongodb":           ("mongodb", "mongodb"),
    "memcached":         ("memcached", "memcached"),
    "smbd":              ("samba", "samba"),
}

_last_request_time: float = 0.0


def _rate_limit(api_key: Optional[str]) -> None:
    global _last_request_time
    delay = _SLEEP_AUTH if api_key else _SLEEP_UNAUTH
    elapsed = time.monotonic() - _last_request_time
    if elapsed < delay:
        time.sleep(delay - elapsed)
    _last_request_time = time.monotonic()


def _severity_from_score(score: float) -> str:
    if score >= 9.0:
        return "CRITICAL"
    if score >= 7.0:
        return "HIGH"
    if score >= 4.0:
        return "MEDIUM"
    if score > 0.0:
        return "LOW"
    return "NONE"


def _uri_cpe_to_23(uri_cpe: str) -> str:
    """Convert 'cpe:/a:apache:http_server:2.4.7' → CPE 2.3 formatted string."""
    if not uri_cpe.startswith("cpe:/"):
        return uri_cpe
    parts = uri_cpe[5:].split(":")
    # Pad to 11 components after the type prefix
    while len(parts) < 11:
        parts.append("*")
    return "cpe:2.3:" + ":".join(parts[:11])


def _clean_version(version: str) -> str:
    """Strip distro suffixes like '6.6.1p1 Ubuntu 2ubuntu2.13' → '6.6.1p1'."""
    import re
    # Cut at first space followed by a capital letter (distro name like 'Ubuntu')
    version = re.split(r"\s+[A-Z]", version)[0]
    return version.strip()


def _to_cpe23(product: str, version: str) -> str:
    """Build a CPE 2.3 application string from product + version using the mapping table."""
    if not product or not version:
        return ""
    key = product.lower().strip()
    mapping = _CPE_MAP.get(key)
    if not mapping:
        return ""
    vendor, prod = mapping
    return f"cpe:2.3:a:{vendor}:{prod}:{version}:*:*:*:*:*:*:*"


def _build_params(service: dict) -> dict:
    nmap_cpe = service.get("cpe", "")
    product = service.get("product", "").strip()
    version = _clean_version(service.get("version", "").strip())

    # Prefer nmap's CPE only if it's an application CPE (cpe:/a:...)
    # Convert URI-binding format to CPE 2.3 for NVD compatibility
    if nmap_cpe.startswith("cpe:/a:"):
        return {"cpeName": _uri_cpe_to_23(nmap_cpe), "resultsPerPage": 20}

    # Build a CPE 2.3 string from product+version using our mapping table
    cpe23 = _to_cpe23(product, version)
    if cpe23:
        return {"cpeName": cpe23, "resultsPerPage": 20}

    # Fall back to keyword search (use cleaner short version for better hits)
    short_version = ".".join(version.split(".")[:2]) if version else ""
    keyword = f"{product} {short_version}".strip() if short_version else product
    if not keyword:
        return {}
    return {"keywordSearch": keyword, "resultsPerPage": 20}


def _parse_nvd_response(data: dict, min_severity: str) -> list:
    min_idx = _SEVERITY_ORDER.index(min_severity)
    cves = []

    for vuln in data.get("vulnerabilities", []):
        cve = vuln.get("cve", {})

        score, severity, vector = None, "UNKNOWN", ""
        metrics = cve.get("metrics", {})
        for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
            if key in metrics and metrics[key]:
                metric = metrics[key][0]
                m = metric["cvssData"]
                score = m.get("baseScore")
                # CVSS v3.x stores baseSeverity inside cvssData; v2 stores it outside.
                severity = (m.get("baseSeverity") or metric.get("baseSeverity") or "").upper()
                vector = m.get("vectorString", "")
                # Derive severity from score if still missing
                if not severity and score is not None:
                    severity = _severity_from_score(score)
                break

        if severity in _SEVERITY_ORDER and _SEVERITY_ORDER.index(severity) < min_idx:
            continue

        desc = next(
            (d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"),
            "No description available.",
        )

        refs = [r["url"] for r in cve.get("references", [])[:3] if "url" in r]

        cves.append({
            "cve_id": cve.get("id", ""),
            "description": desc[:300],
            "cvss_score": score,
            "severity": severity,
            "vector": vector,
            "published": cve.get("published", "")[:10],
            "references": refs,
        })

    return cves


def lookup_cves_for_service(service: dict, api_key: Optional[str], min_severity: str) -> list:
    params = _build_params(service)
    if not params:
        return []

    source = "cpeName" if "cpeName" in params else "keywordSearch"
    headers = {"apiKey": api_key} if api_key else {}

    for attempt in range(3):
        _rate_limit(api_key)
        try:
            resp = requests.get(_NVD_URL, params=params, headers=headers, timeout=_TIMEOUT)
        except requests.exceptions.Timeout:
            if attempt < 2:
                time.sleep(10)
                continue
            return []
        except requests.exceptions.RequestException as e:
            raise NVDAPIError(f"Network error querying NVD: {e}") from e

        if resp.status_code == 200:
            cves = _parse_nvd_response(resp.json(), min_severity)
            for c in cves:
                c["source"] = source
            return cves

        if resp.status_code == 403:
            raise NVDAPIError("NVD API key invalid (HTTP 403). Check your --api-key value.")

        if resp.status_code == 429:
            wait = 30 * (attempt + 1)
            time.sleep(wait)
            continue

        if resp.status_code == 503:
            return []

    return []


def lookup_all_services(
    services: list,
    api_key: Optional[str],
    min_severity: str,
    verbose: bool = False,
) -> None:
    import typer

    total = len(services)
    for i, svc in enumerate(services, start=1):
        label = f"{svc['product']} {svc['version']}".strip() or svc["service"] or f"port {svc['port']}"
        typer.secho(f"      [{i}/{total}] {label}...", fg=typer.colors.BRIGHT_BLACK)
        try:
            svc["cves"] = lookup_cves_for_service(svc, api_key, min_severity)
        except NVDAPIError as e:
            typer.secho(f"        Warning: {e}", fg=typer.colors.YELLOW)
            svc["cves"] = []

        if verbose and svc["cves"]:
            for cve in svc["cves"]:
                typer.secho(
                    f"        {cve['cve_id']} [{cve['severity']}] {cve['cvss_score']}",
                    fg=typer.colors.BRIGHT_BLACK,
                )
