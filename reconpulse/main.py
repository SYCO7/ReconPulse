"""CLI entry point for ReconPulse."""

from __future__ import annotations

import argparse
import asyncio
import logging
from pathlib import Path
from typing import Any

from rich.console import Console

from reconpulse.reporter import generate_json_report, generate_markdown_report
from reconpulse.scanner import (
    analyze_certificate_transparency,
    check_host_alive,
    detect_server_tech,
    fetch_dns_records,
    fetch_http_headers,
    fetch_whois_info,
    fetch_ssl_certificate,
    fetch_subdomains,
    resolve_domain,
)
from reconpulse.utils import get_timestamp, is_valid_target


console = Console()


def setup_logger() -> logging.Logger:
    """Configure and return the ReconPulse file logger."""
    logs_dir = Path(__file__).resolve().parent.parent / "logs"
    logs_dir.mkdir(parents=True, exist_ok=True)
    log_file = logs_dir / "reconpulse.log"

    logger = logging.getLogger("reconpulse")
    logger.setLevel(logging.INFO)

    if not logger.handlers:
        handler = logging.FileHandler(log_file, encoding="utf-8")
        formatter = logging.Formatter(
            "%(asctime)s | %(levelname)s | target=%(target)s | %(message)s"
        )
        handler.setFormatter(formatter)
        logger.addHandler(handler)

    return logger


def build_parser() -> argparse.ArgumentParser:
    """Create and return the command-line argument parser."""
    parser = argparse.ArgumentParser(
        prog="ReconPulse",
        description="Ethical reconnaissance CLI for basic target intelligence.",
    )
    parser.add_argument(
        "--target",
        required=True,
        help="Target domain (e.g., example.com)",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Also export reconnaissance report as JSON.",
    )
    parser.add_argument(
        "--subs",
        action="store_true",
        help="Enable passive subdomain intelligence via crt.sh.",
    )
    parser.add_argument(
        "--ct",
        action="store_true",
        help="Enable certificate transparency analysis via crt.sh.",
    )
    parser.add_argument(
        "--whois",
        action="store_true",
        help="Enable passive WHOIS metadata lookup.",
    )
    parser.add_argument(
        "--dns",
        action="store_true",
        help="Enable passive DNS record enumeration.",
    )
    return parser


async def _empty_subdomains() -> list[str]:
    """Return an empty subdomain list for optional task slot."""
    return []


async def _empty_dict() -> dict[str, Any]:
    """Return an empty dict for optional task slot."""
    return {}


async def run(
    target: str,
    export_json: bool = False,
    enable_subdomains: bool = False,
    enable_ct: bool = False,
    enable_whois: bool = False,
    enable_dns: bool = False,
) -> int:
    """Execute the recon workflow and return process exit code."""
    logger = setup_logger()
    clean_target = target.strip().lower().rstrip(".")
    if not is_valid_target(clean_target):
        console.print("[red][-] Invalid target. Please provide a valid domain.[/red]")
        logger.error("failure=invalid_target", extra={"target": clean_target or "unknown"})
        return 1

    console.print("[bold cyan]ReconPulse v4 — Ethical Recon Toolkit[/bold cyan]")
    console.print(f"[green][+] Target: {clean_target}[/green]")

    try:
        resolved_ip = resolve_domain(clean_target)
        console.print(f"[green][+] Resolved IP: {resolved_ip}[/green]")
    except ValueError as exc:
        console.print(f"[red][-] {exc}[/red]")
        logger.error("failure=domain_resolution", extra={"target": clean_target})
        return 1

    host_status = check_host_alive(resolved_ip)
    console.print(f"[green][+] Host status: {host_status}[/green]")

    fetch_subs_task = (
        fetch_subdomains(clean_target) if (enable_subdomains or enable_ct) else _empty_subdomains()
    )
    fetch_whois_task = fetch_whois_info(clean_target) if enable_whois else _empty_dict()
    fetch_dns_task = fetch_dns_records(clean_target) if enable_dns else _empty_dict()

    headers, ssl_certificate, subdomains, whois_info, dns_records = await asyncio.gather(
        fetch_http_headers(clean_target),
        fetch_ssl_certificate(clean_target),
        fetch_subs_task,
        fetch_whois_task,
        fetch_dns_task,
    )

    if "Error" in headers:
        console.print(f"[yellow][!] Header fetch issue: {headers['Error']}[/yellow]")
    else:
        console.print(f"[green][+] Collected {len(headers)} HTTP headers[/green]")

    server_tech = detect_server_tech(headers)
    console.print("[green][+] Server technology extracted[/green]")

    ssl_days_left = ssl_certificate.get("Days Until Expiration", "Unavailable")
    if "Error" in ssl_certificate:
        console.print(f"[yellow][!] SSL issue: {ssl_certificate['Error']}[/yellow]")
    else:
        console.print(
            f"[green][+] SSL certificate expires in {ssl_days_left} day(s)[/green]"
        )

    ct_summary: dict[str, Any] = {}
    if enable_subdomains:
        console.print(f"[green][+] Subdomains discovered: {len(subdomains)}[/green]")

    if enable_ct:
        ct_summary = await analyze_certificate_transparency(clean_target)
        ct_total = ct_summary.get("total_certificate_count", 0)
        if "error" in ct_summary:
            console.print(f"[yellow][!] CT analysis issue: {ct_summary['error']}[/yellow]")
        else:
            console.print(f"[green][+] CT certificates observed: {ct_total}[/green]")

    if enable_whois:
        if "error" in whois_info:
            console.print(f"[yellow][!] WHOIS issue: {whois_info['error']}[/yellow]")
        else:
            console.print("[green][+] WHOIS metadata collected[/green]")

    if enable_dns:
        total_dns_records = sum(len(records) for records in dns_records.values())
        console.print(f"[green][+] DNS records collected: {total_dns_records}[/green]")

    report_data = {
        "target": clean_target,
        "resolved_ip": resolved_ip,
        "host_status": host_status,
        "headers": headers,
        "server_tech": server_tech,
        "ssl_certificate": ssl_certificate,
        "subdomains": subdomains if enable_subdomains else [],
        "ct_analysis": ct_summary if enable_ct else {},
        "whois_info": whois_info if enable_whois else {},
        "dns_records": dns_records if enable_dns else {},
        "timestamp": get_timestamp(),
    }

    report_path = generate_markdown_report(report_data)
    console.print(f"[green][+] Markdown report saved: {report_path}[/green]")

    if export_json:
        json_report_path = generate_json_report(report_data)
        console.print(f"[green][+] JSON report saved: {json_report_path}[/green]")

    logger.info(
        "success=true host_status=%s ssl_days_until_expiration=%s subdomains=%s ct_total=%s whois=%s dns_record_count=%s",
        host_status,
        ssl_days_left,
        len(subdomains) if enable_subdomains else 0,
        ct_summary.get("total_certificate_count", 0) if enable_ct else 0,
        "ok" if (enable_whois and "error" not in whois_info) else ("disabled" if not enable_whois else "error"),
        sum(len(records) for records in dns_records.values()) if enable_dns else 0,
        extra={"target": clean_target},
    )
    return 0


def main() -> None:
    """CLI wrapper for ReconPulse."""
    parser = build_parser()
    args = parser.parse_args()
    exit_code = asyncio.run(
        run(
            args.target,
            export_json=args.json,
            enable_subdomains=args.subs,
            enable_ct=args.ct,
            enable_whois=args.whois,
            enable_dns=args.dns,
        )
    )
    raise SystemExit(exit_code)


if __name__ == "__main__":
    main()
