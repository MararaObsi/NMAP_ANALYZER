
import ipaddress
import os
import shutil
import subprocess

from dotenv import load_dotenv

load_dotenv()

MAX_SCAN_SECONDS = 180


def validate_target(target: str):
    """
    Check whether the target is a valid and authorized IP address.
    """

    try:
        ip = ipaddress.ip_address(target.strip())
    except ValueError:
        raise ValueError("Please provide a valid IP address.")

    if not (ip.is_private or ip.is_loopback):
        raise ValueError("Only private or local IP addresses are allowed.")

    if ip.is_multicast or ip.is_unspecified or ip.is_reserved:
        raise ValueError("This IP address cannot be scanned.")

    allowed_targets = {
        item.strip()
        for item in os.getenv("NMAP_ALLOWED_TARGETS", "").split(",")
        if item.strip()
    }

    if str(ip) not in allowed_targets:
        raise ValueError(
            "This target is not in the authorized scan allowlist."
        )

    return str(ip)


def run_nmap_scan(target: str):
    """
    Run a predefined Nmap scan and return its XML output.
    """

    target = validate_target(target)

    nmap_path = os.getenv("NMAP_PATH") or shutil.which("nmap")

    if not nmap_path or not os.path.isfile(nmap_path):
        raise RuntimeError(
            "Nmap executable was not found. Check NMAP_PATH in .env."
        )

    command = [
        nmap_path,
        "-sT",
        "-sV",
        "-T3",
        "-Pn",
        "--top-ports",
        "100",
        "--host-timeout",
        "120s",
        "-oX",
        "-",
        "--",
        target
    ]

    try:
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=MAX_SCAN_SECONDS,
            shell=False
        )

    except subprocess.TimeoutExpired:
        raise RuntimeError("Nmap scan timed out.")

    except OSError:
        raise RuntimeError("Could not start Nmap.")

    if result.returncode != 0:
        raise RuntimeError(
            "Nmap scan failed: " + result.stderr[-1000:]
        )

    if not result.stdout.strip():
        raise RuntimeError("Nmap did not return an XML report.")

    return result.stdout
