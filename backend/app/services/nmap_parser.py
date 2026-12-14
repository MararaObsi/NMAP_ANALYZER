
from defusedxml import ElementTree as ET


def parse_nmap_xml(xml_content: str):
    """
    Parse an Nmap XML report and extract hosts, ports, and services.
    """

    try:
        root = ET.fromstring(xml_content)
    except ET.ParseError:
        raise ValueError("Invalid Nmap XML file.")

    if root.tag != "nmaprun":
        raise ValueError("This is not a valid Nmap report.")

    results = []

    # Find all hosts in the report
    for host in root.findall("host"):

        # Extract IP address
        address = None

        for addr in host.findall("address"):
            if addr.get("addrtype") in ("ipv4", "ipv6"):
                address = addr.get("addr")
                break

        # Skip hosts without an IP address
        if not address:
            continue

        # Extract hostname, if available
        hostname_element = host.find("hostnames/hostname")
        hostname = (
            hostname_element.get("name")
            if hostname_element is not None
            else None
        )

        # Extract host status
        status_element = host.find("status")
        host_status = (
            status_element.get("state")
            if status_element is not None
            else "unknown"
        )

        ports = []

        # Find all scanned ports
        ports_element = host.find("ports")

        if ports_element is not None:
            for port in ports_element.findall("port"):

                # Port information
                port_number = port.get("portid")
                protocol = port.get("protocol")

                # Port state
                state_element = port.find("state")
                state = (
                    state_element.get("state")
                    if state_element is not None
                    else "unknown"
                )

                # Service information
                service_element = port.find("service")

                if service_element is not None:
                    service = service_element.get("name")
                    product = service_element.get("product")
                    version = service_element.get("version")
                    extra_info = service_element.get("extrainfo")
                else:
                    service = None
                    product = None
                    version = None
                    extra_info = None

                ports.append({
                    "port": int(port_number) if port_number else None,
                    "protocol": protocol,
                    "state": state,
                    "service": service,
                    "product": product,
                    "version": version,
                    "extra_info": extra_info
                })

        results.append({
            "ip_address": address,
            "hostname": hostname,
            "status": host_status,
            "ports": ports
        })

    return {
        "scan_type": "nmap",
        "total_hosts": len(results),
        "hosts": results
    }
