"""Report generation for ReconPulse."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from reconpulse.utils import get_timestamp, sanitize_target_for_filename


def generate_markdown_report(data: Dict[str, Any]) -> Path:
    """Generate and save a Markdown reconnaissance report."""
    reports_dir = Path(__file__).resolve().parent.parent / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    target = str(data.get("target", "unknown-target"))
    timestamp = str(data.get("timestamp") or get_timestamp())
    safe_target = sanitize_target_for_filename(target)
    report_path = reports_dir / f"{safe_target}_recon_{timestamp}.md"

    server_tech = data.get("server_tech", {})
    headers = data.get("headers", {})
    ssl_certificate = data.get("ssl_certificate", {})
    subdomains = data.get("subdomains", [])
    ct_analysis = data.get("ct_analysis", {})
    whois_info = data.get("whois_info", {})
    dns_records = data.get("dns_records", {})

    lines = [
        "# ReconPulse Recon Report",
        "",
        f"**Target:** {target}",
        f"**Resolved IP:** {data.get('resolved_ip', 'N/A')}",
        f"**Host Status:** {data.get('host_status', 'Unknown')}",
        "",
        "## Server Technology",
        f"- **Server:** {server_tech.get('Server', 'Not disclosed')}",
        f"- **X-Powered-By:** {server_tech.get('X-Powered-By', 'Not disclosed')}",
        f"- **Content-Type:** {server_tech.get('Content-Type', 'Unknown')}",
        "",
        "## SSL Certificate",
        f"- **Issuer:** {ssl_certificate.get('Issuer', 'Unavailable')}",
        f"- **Subject:** {ssl_certificate.get('Subject', 'Unavailable')}",
        f"- **Expiry Date:** {ssl_certificate.get('Expiry Date', 'Unavailable')}",
        f"- **Days Until Expiration:** {ssl_certificate.get('Days Until Expiration', 'Unavailable')}",
        "",
        "## Subdomain Intelligence",
        f"- **Total Count:** {len(subdomains)}",
    ]

    if subdomains:
        lines.append("- **Discovered Subdomains:**")
        for subdomain in subdomains:
            lines.append(f"  - {subdomain}")
    else:
        lines.append("- No passive subdomains collected")

    lines.extend(
        [
            "",
            "## Certificate Transparency",
            f"- **Certificate Count:** {ct_analysis.get('total_certificate_count', 0)}",
            f"- **First Seen:** {ct_analysis.get('first_seen', 'Unavailable')}",
            f"- **Last Seen:** {ct_analysis.get('last_seen', 'Unavailable')}",
            "",
            "## WHOIS Information",
            f"- **Domain Name:** {whois_info.get('domain_name', 'Unavailable')}",
            f"- **Registrar:** {whois_info.get('registrar', 'Unavailable')}",
            f"- **Creation Date:** {whois_info.get('creation_date', 'Unavailable')}",
            f"- **Expiration Date:** {whois_info.get('expiration_date', 'Unavailable')}",
            f"- **Updated Date:** {whois_info.get('updated_date', 'Unavailable')}",
            f"- **Name Servers:** {', '.join(whois_info.get('name_servers', [])) or 'Unavailable'}",
            "",
            "## DNS Records",
            f"- **A Records:** {', '.join(dns_records.get('A', [])) or 'None'}",
            f"- **AAAA Records:** {', '.join(dns_records.get('AAAA', [])) or 'None'}",
            f"- **MX Records:** {', '.join(dns_records.get('MX', [])) or 'None'}",
            f"- **NS Records:** {', '.join(dns_records.get('NS', [])) or 'None'}",
            f"- **TXT Records:** {', '.join(dns_records.get('TXT', [])) or 'None'}",
            f"- **CNAME Records:** {', '.join(dns_records.get('CNAME', [])) or 'None'}",
            "",
            "## HTTP Headers",
        ]
    )

    if headers:
        for key, value in headers.items():
            lines.append(f"- **{key}:** {value}")
    else:
        lines.append("- No headers collected")

    lines.extend(
        [
            "",
            f"**Timestamp:** {timestamp} UTC",
        ]
    )

    report_path.write_text("\n".join(lines), encoding="utf-8")
    return report_path


def generate_json_report(data: Dict[str, Any]) -> Path:
    """Generate and save a JSON reconnaissance report."""
    reports_dir = Path(__file__).resolve().parent.parent / "reports"
    reports_dir.mkdir(parents=True, exist_ok=True)

    target = str(data.get("target", "unknown-target"))
    timestamp = str(data.get("timestamp") or get_timestamp())
    safe_target = sanitize_target_for_filename(target)
    report_path = reports_dir / f"{safe_target}_recon_{timestamp}.json"

    report_path.write_text(json.dumps(data, indent=2, sort_keys=True), encoding="utf-8")
    return report_path
