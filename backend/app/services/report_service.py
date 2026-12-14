from io import BytesIO
from xml.sax.saxutils import escape


def build_pdf(scan: dict) -> bytes:
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import letter
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle

    safe = lambda value: escape(str(value or ""))
    output = BytesIO()
    doc = SimpleDocTemplate(output, pagesize=letter, title="NMAP Analyzer Security Report")
    styles = getSampleStyleSheet()
    story = [Paragraph("NMAP ANALYZER", styles["Title"]), Paragraph("Network Security Assessment", styles["Heading2"]),
             Paragraph(f"Report: {safe(scan.get('filename', 'Nmap scan'))} | Scan ID: {safe(scan.get('_id', ''))}", styles["BodyText"]),
             Paragraph(f"Scan type: {safe(scan.get('scan_type', 'Nmap'))} | Created: {safe(scan.get('created_at', 'Unknown'))}", styles["BodyText"]),
             Paragraph(f"Hosts: {scan.get('total_hosts', 0)} | Open ports: {scan.get('total_open_ports', 0)}", styles["BodyText"]), Spacer(1, 14)]
    analysis = scan.get("analysis") or {}
    story.extend([Paragraph("Executive summary", styles["Heading1"]), Paragraph(safe(analysis.get("summary", "No security analysis has been run.")), styles["BodyText"]), Spacer(1, 10)])
    severity_counts = analysis.get("severity_counts", {})
    if severity_counts:
        story.append(Paragraph("Severity distribution", styles["Heading2"]))
        rows = [["Critical", "High", "Medium", "Low", "Informational"], [str(severity_counts.get(key, 0)) for key in ("Critical", "High", "Medium", "Low", "Informational")]]
        distribution = Table(rows, colWidths=[90] * 5)
        distribution.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365d")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), .4, colors.lightgrey), ("ALIGN", (0, 0), (-1, -1), "CENTER")]))
        story.extend([distribution, Spacer(1, 10)])
    story.append(Paragraph("Hosts and services", styles["Heading1"]))
    rows = [["Host", "Port", "Service", "Product / version"]]
    for host in scan.get("hosts", []):
        for port in host.get("ports", []):
            if port.get("state") == "open":
                rows.append([host.get("ip_address", ""), str(port.get("port", "")), port.get("service") or "Unknown", " ".join(filter(None, [port.get("product"), port.get("version")]))])
    table = Table(rows, repeatRows=1, colWidths=[100, 45, 100, 245])
    table.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#17365d")), ("TEXTCOLOR", (0, 0), (-1, 0), colors.white), ("GRID", (0, 0), (-1, -1), .4, colors.lightgrey), ("FONTSIZE", (0, 0), (-1, -1), 8), ("VALIGN", (0, 0), (-1, -1), "TOP")]))
    story.extend([table, Spacer(1, 14), Paragraph("Security findings", styles["Heading1"])])
    for finding in scan.get("findings", []):
        ev = finding.get("evidence", {})
        story.append(Paragraph(f"{safe(finding.get('severity'))} — {safe(finding.get('title'))}", styles["Heading3"]))
        story.append(Paragraph(f"{safe(finding.get('description'))} Evidence: {safe(ev.get('host'))}:{safe(ev.get('port'))}/{safe(ev.get('protocol'))} ({safe(ev.get('product') or ev.get('service') or 'service')}). Verification: {safe(finding.get('verification_status'))}", styles["BodyText"]))
        story.append(Paragraph(f"Recommendation: {safe(finding.get('recommendation'))}", styles["BodyText"]))
        for cve in finding.get("cves", []):
            story.append(Paragraph(f"Possible CVE match (unverified): {safe(cve.get('id'))} | CVSS {safe(cve.get('cvss'))} {safe(cve.get('severity'))} | {safe(cve.get('url'))}", styles["BodyText"]))
            story.append(Paragraph(safe(cve.get("description", "")), styles["BodyText"]))
        story.append(Spacer(1, 8))
    if scan.get("ai_explanation"):
        story.extend([Paragraph("AI explanation", styles["Heading1"]), Paragraph(safe(scan["ai_explanation"].get("summary") or scan["ai_explanation"].get("answer", "")), styles["BodyText"])])
    story.append(Spacer(1, 14)); story.append(Paragraph("Assessment is based on Nmap observations. Open ports and keyword CVE matches do not by themselves confirm vulnerabilities.", styles["Italic"]))
    doc.build(story)
    return output.getvalue()
