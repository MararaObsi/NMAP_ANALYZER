
import json

from app.services.nmap_parser import parse_nmap_xml


# Sample Nmap XML report
sample_xml = """
<?xml version="1.0"?>
<nmaprun scanner="nmap" version="7.94">

    <host>
        <status state="up" reason="syn-ack"/>

        <address addr="192.168.1.10" addrtype="ipv4"/>

        <hostnames>
            <hostname name="test-server" type="PTR"/>
        </hostnames>

        <ports>
            <port protocol="tcp" portid="22">
                <state state="open" reason="syn-ack"/>
                <service
                    name="ssh"
                    product="OpenSSH"
                    version="8.2"
                />
            </port>

            <port protocol="tcp" portid="80">
                <state state="open" reason="syn-ack"/>
                <service
                    name="http"
                    product="Apache httpd"
                    version="2.4.41"
                />
            </port>

            <port protocol="tcp" portid="443">
                <state state="closed" reason="reset"/>
                <service name="https"/>
            </port>
        </ports>
    </host>

</nmaprun>
"""


# Run the parser
result = parse_nmap_xml(sample_xml)


# Display the results
print("\n========== NMAP PARSER RESULTS ==========\n")

print(json.dumps(result, indent=4))

print("\n========== TEST COMPLETED ==========\n")
