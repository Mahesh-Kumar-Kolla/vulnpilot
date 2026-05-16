import socket
from datetime import datetime
from typing import Any

import dns.resolver
import dns.reversename
import dns.exception
import whois


def _is_ip(target: str) -> bool:
    try:
        socket.inet_aton(target)
        return True
    except OSError:
        return False


def _normalise_datetime(value: Any) -> str:
    if isinstance(value, list):
        value = value[0]
    if isinstance(value, datetime):
        return value.isoformat()
    return str(value) if value else ""


def dns_lookup(target: str) -> dict:
    result: dict = {
        "target": target,
        "a_records": [],
        "aaaa_records": [],
        "mx_records": [],
        "ns_records": [],
        "txt_records": [],
        "ptr_record": None,
        "errors": {},
    }

    if _is_ip(target):
        try:
            rev = dns.reversename.from_address(target)
            answers = dns.resolver.resolve(rev, "PTR")
            result["ptr_record"] = str(answers[0])
        except Exception as e:
            result["errors"]["ptr"] = str(e)
        return result

    for rtype in ("A", "AAAA", "MX", "NS", "TXT"):
        try:
            answers = dns.resolver.resolve(target, rtype)
            if rtype == "A":
                result["a_records"] = [str(r) for r in answers]
            elif rtype == "AAAA":
                result["aaaa_records"] = [str(r) for r in answers]
            elif rtype == "MX":
                result["mx_records"] = [
                    {"preference": r.preference, "exchange": str(r.exchange)} for r in answers
                ]
            elif rtype == "NS":
                result["ns_records"] = [str(r) for r in answers]
            elif rtype == "TXT":
                result["txt_records"] = [b"".join(r.strings).decode("utf-8", errors="replace") for r in answers]
        except dns.resolver.NoAnswer:
            result["errors"][rtype.lower()] = "No answer"
        except dns.resolver.NXDOMAIN:
            result["errors"][rtype.lower()] = "NXDOMAIN"
        except dns.exception.DNSException as e:
            result["errors"][rtype.lower()] = str(e)

    return result


def whois_lookup(target: str) -> dict:
    result: dict = {
        "domain_name": None,
        "registrar": None,
        "creation_date": None,
        "expiration_date": None,
        "updated_date": None,
        "name_servers": [],
        "status": [],
        "emails": [],
        "error": None,
    }

    try:
        w = whois.whois(target)

        result["domain_name"] = w.domain_name if isinstance(w.domain_name, str) else (
            w.domain_name[0] if isinstance(w.domain_name, list) and w.domain_name else None
        )
        result["registrar"] = w.registrar

        result["creation_date"] = _normalise_datetime(w.creation_date) if w.creation_date else None
        result["expiration_date"] = _normalise_datetime(w.expiration_date) if w.expiration_date else None
        result["updated_date"] = _normalise_datetime(w.updated_date) if w.updated_date else None

        ns = w.name_servers
        if isinstance(ns, list):
            result["name_servers"] = [str(n).lower() for n in ns]
        elif isinstance(ns, str):
            result["name_servers"] = [ns.lower()]

        status = w.status
        if isinstance(status, list):
            result["status"] = status
        elif isinstance(status, str):
            result["status"] = [status]

        emails = w.emails
        if isinstance(emails, list):
            result["emails"] = emails
        elif isinstance(emails, str):
            result["emails"] = [emails]

    except Exception as e:
        result["error"] = str(e)

    return result
