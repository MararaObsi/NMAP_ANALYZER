"""Allowlisted DNS lookups and passive certificate-transparency discovery."""
import ipaddress
import json
import os
import socket
from urllib.error import URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


def normalize_domain(value: str) -> str:
    value = value.strip().rstrip(".")
    if not value or "://" in value or "/" in value or "@" in value:
        raise ValueError("Enter a domain name only, without a URL, path, or port.")
    try:
        normalized = value.encode("idna").decode("ascii").lower()
    except UnicodeError as error:
        raise ValueError("Enter a valid domain name.") from error
    if len(normalized) > 253 or "." not in normalized:
        raise ValueError("Enter a fully qualified domain name, such as host.example.com.")
    labels = normalized.split(".")
    if any(not label or len(label) > 63 or label.startswith("-") or label.endswith("-") or not all(ch.isalnum() or ch == "-" for ch in label) for label in labels):
        raise ValueError("Enter a valid domain name.")
    try:
        ipaddress.ip_address(normalized)
    except ValueError:
        return normalized
    raise ValueError("DNS tools require a hostname, not an IP address.")


def _allowed_domains():
    domains = set()
    for item in os.getenv("NMAP_ALLOWED_DOMAINS", "").split(","):
        item = item.strip()
        if item:
            try:
                domains.add(normalize_domain(item))
            except ValueError:
                continue
    return domains


def validate_allowed_hostname(value: str, exact_root: bool = False) -> str:
    hostname = normalize_domain(value)
    roots = _allowed_domains()
    allowed = hostname in roots if exact_root else any(hostname == root or hostname.endswith("." + root) for root in roots)
    if not allowed:
        raise PermissionError("This domain is not in the authorized NMAP_ALLOWED_DOMAINS list.")
    return hostname


def resolve_hostname(value: str) -> dict:
    # DNS lookup is passive and may be used for any valid hostname. Subdomain
    # discovery and live scans keep their separate explicit allowlists.
    hostname = normalize_domain(value)
    try:
        results = socket.getaddrinfo(hostname, None, family=socket.AF_UNSPEC, type=socket.SOCK_STREAM)
    except socket.gaierror as error:
        if error.errno == getattr(socket, "EAI_AGAIN", -3):
            raise RuntimeError("DNS resolver returned a temporary failure. Try again shortly.") from error
        return {"hostname": hostname, "addresses": [], "message": "No A or AAAA address records were returned by the configured DNS resolver."}
    addresses = sorted({item[4][0] for item in results})
    return {"hostname": hostname, "addresses": addresses, "message": "DNS lookup completed." if addresses else "No address records were returned."}


def find_subdomains(value: str) -> dict:
    domain = validate_allowed_hostname(value, exact_root=True)
    query = urlencode({"q": f"%.{domain}", "output": "json"})
    request = Request(f"https://crt.sh/?{query}", headers={"User-Agent": "NMAP-ANALYZER/1.0 (passive authorized domain inventory)"})
    try:
        with urlopen(request, timeout=20) as response:
            body = response.read(5 * 1024 * 1024 + 1)
        if len(body) > 5 * 1024 * 1024:
            raise RuntimeError("Certificate search returned too much data. Try again later.")
        records = json.loads(body)
        if not isinstance(records, list):
            raise RuntimeError("Certificate search returned an unexpected response.")
    except (URLError, TimeoutError, ValueError) as error:
        raise RuntimeError("Passive subdomain source is unavailable. Try again later.") from error

    names = set()
    for record in records:
        for name in (record.get("name_value") or "").splitlines():
            name = name.strip().lower().removeprefix("*.").rstrip(".")
            try:
                normalized = normalize_domain(name)
            except ValueError:
                continue
            if normalized != domain and normalized.endswith("." + domain):
                names.add(normalized)
    return {
        "domain": domain,
        "source": "crt.sh Certificate Transparency logs",
        "subdomains": sorted(names),
        "count": len(names),
        "notice": "Passive historical certificate names only. Results can be stale or incomplete; no subdomain was scanned or DNS-resolved automatically.",
    }
