"""Deterministic, evidence-backed observations from Nmap service data."""

RISKY = {
    "ftp": ("Medium", "FTP may transmit credentials and data without encryption.", "Prefer SFTP or FTPS; disable anonymous access and restrict network exposure."),
    "telnet": ("High", "Telnet is an unencrypted remote access protocol.", "Disable Telnet and use SSH with key based authentication."),
    "smb": ("Medium", "SMB is exposed and should be limited to trusted network segments.", "Restrict SMB at the firewall, disable SMBv1, and apply current patches."),
    "microsoft-ds": ("Medium", "SMB file sharing is exposed on this host.", "Restrict access to trusted clients and review SMB configuration."),
    "ms-wbt-server": ("Medium", "Remote Desktop is exposed and may attract credential attacks.", "Limit RDP through VPN or allowlisted networks and require MFA."),
    "rdp": ("Medium", "Remote Desktop is exposed and may attract credential attacks.", "Limit RDP through VPN or allowlisted networks and require MFA."),
    "mysql": ("High", "A database service is reachable over the network.", "Restrict database access to application hosts and require strong authentication."),
    "postgresql": ("High", "A database service is reachable over the network.", "Restrict database access to application hosts and require strong authentication."),
    "mongodb": ("High", "A database service is reachable over the network.", "Bind to trusted interfaces, require authentication, and restrict firewall access."),
    "redis": ("High", "A data store service is reachable over the network.", "Bind to trusted interfaces, enable authentication, and restrict firewall access."),
    "vnc": ("Medium", "A remote desktop service is exposed.", "Restrict access to trusted networks and require strong authentication."),
}

SEVERITY_ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3, "Informational": 4}


def analyze_scan(scan: dict) -> dict:
    findings = []
    for host in scan.get("hosts", []):
        for port in host.get("ports", []):
            if port.get("state") != "open":
                continue
            service = (port.get("service") or "").lower()
            product = (port.get("product") or "").strip()
            version = (port.get("version") or "").strip()
            evidence = {"host": host.get("ip_address"), "port": port.get("port"),
                        "protocol": port.get("protocol"), "service": service,
                        "product": product or None, "version": version or None,
                        "state": "open"}
            if service in RISKY:
                severity, title, recommendation = RISKY[service]
                findings.append({"severity": severity, "title": f"Exposed {service.upper()} service",
                    "description": title, "recommendation": recommendation, "evidence": evidence,
                    "confidence": "High", "verification_status": "Observed service exposure; configuration and exploitability not verified.",
                    "category": "exposure", "cves": []})
            elif service in {"ssh", "http", "https", "http-proxy"}:
                findings.append({"severity": "Informational", "title": f"Open {service.upper()} service",
                    "description": f"{service.upper()} is reachable on this host. Exposure alone does not establish a vulnerability.",
                    "recommendation": "Confirm this service is required, keep it patched, and restrict access to intended clients.",
                    "evidence": evidence, "confidence": "High", "verification_status": "Observed; review required service context.", "category": "inventory", "cves": []})
            if product and version:
                findings.append({"severity": "Informational", "title": "Version reported; vulnerability verification needed",
                    "description": f"Nmap identified {product} {version}. A version string alone cannot confirm an affected build or vulnerability.",
                    "recommendation": "Verify the installed package and vendor advisories, then apply supported security updates.",
                    "evidence": evidence, "confidence": "Medium", "verification_status": "Requires vendor and version-range verification.", "category": "version_review", "cves": []})
    findings.sort(key=lambda item: SEVERITY_ORDER[item["severity"]])
    counts = {severity: sum(1 for f in findings if f["severity"] == severity) for severity in SEVERITY_ORDER}
    return {"engine": "deterministic-v1", "summary": f"Generated {len(findings)} observations from {len(scan.get('hosts', []))} hosts. No observation confirms exploitability.", "findings": findings, "severity_counts": counts}
