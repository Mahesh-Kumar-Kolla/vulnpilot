import time

import nmap

from vulnpilot import ScanError

_SCAN_ARGS = {
    "connect": "-sT -sV --version-intensity 5",
    "syn":     "-sS -sV --version-intensity 5",
    "udp":     "-sU -sV --top-ports 100",
}


def run_scan(target: str, scan_type: str, ports: str, verbose: bool = False) -> dict:
    nm = nmap.PortScanner()
    args = f"{_SCAN_ARGS[scan_type]} -p {ports} --open"

    try:
        t0 = time.monotonic()
        nm.scan(hosts=target, arguments=args)
        elapsed = round(time.monotonic() - t0, 1)
    except nmap.PortScannerError as e:
        raise ScanError(f"Nmap failed: {e}") from e

    hosts = nm.all_hosts()
    if not hosts:
        return {
            "target": target,
            "host_status": "down",
            "hostname": "",
            "scan_time_seconds": 0,
            "nmap_command": nm.command_line(),
            "services": [],
        }

    host = hosts[0]
    host_info = nm[host]
    hostname = ""
    hostnames = host_info.get("hostnames", [])
    if hostnames:
        hostname = hostnames[0].get("name", "")

    services = _parse_host(host_info, verbose)

    return {
        "target": target,
        "host_status": host_info.state(),
        "hostname": hostname,
        "scan_time_seconds": elapsed,
        "nmap_command": nm.command_line(),
        "services": services,
    }


def _parse_host(host_info: dict, verbose: bool) -> list:
    services = []

    for proto in ("tcp", "udp"):
        if proto not in host_info:
            continue
        for port, data in host_info[proto].items():
            if data.get("state") != "open":
                continue

            svc = {
                "port": port,
                "protocol": proto,
                "state": data.get("state", ""),
                "service": data.get("name", ""),
                "product": data.get("product", ""),
                "version": data.get("version", ""),
                "extra_info": data.get("extrainfo", ""),
                "cpe": _extract_cpe(data),
                "cves": [],
            }

            if verbose:
                import typer
                typer.secho(
                    f"        [{proto.upper()}] {port}: {svc['product']} {svc['version']} cpe={svc['cpe']}",
                    fg=typer.colors.BRIGHT_BLACK,
                )

            services.append(svc)

    services.sort(key=lambda s: s["port"])
    return services


def _extract_cpe(data: dict) -> str:
    cpe_list = data.get("cpe", "")
    if isinstance(cpe_list, str):
        return cpe_list
    if isinstance(cpe_list, list) and cpe_list:
        return cpe_list[0]
    return ""
