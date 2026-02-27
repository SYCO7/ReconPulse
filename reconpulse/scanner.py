"""Reconnaissance scanner functions for ReconPulse."""

from __future__ import annotations

import asyncio
from datetime import datetime, timezone
import json
import socket
import ssl
from typing import Any, Dict, List

import aiohttp
import dns.resolver
import requests
import whois


def resolve_domain(target: str) -> str:
    """Resolve a domain name to an IPv4 address."""
    try:
        return socket.gethostbyname(target)
    except socket.gaierror as exc:
        raise ValueError(f"Could not resolve domain '{target}'.") from exc


def check_host_alive(ip: str, timeout: float = 3.0) -> str:
    """Check host reachability via TCP connection on port 443 or 80."""
    for port in (443, 80):
        try:
            with socket.create_connection((ip, port), timeout=timeout):
                return f"Reachable (TCP {port} open)"
        except (socket.timeout, ConnectionRefusedError, OSError):
            continue
    return "Unreachable (no response on TCP 443/80)"


async def fetch_http_headers(target: str, timeout: float = 8.0) -> Dict[str, str]:
    """Fetch HTTP response headers from target safely using aiohttp."""
    urls = [f"https://{target}", f"http://{target}"]
    client_timeout = aiohttp.ClientTimeout(total=timeout)

    last_error: Exception | None = None
    async with aiohttp.ClientSession(timeout=client_timeout) as session:
        for url in urls:
            try:
                async with session.get(url, allow_redirects=True) as response:
                    return dict(response.headers)
            except (aiohttp.ClientError, asyncio.TimeoutError) as exc:
                last_error = exc
                continue

    error_message = str(last_error) if last_error else "Unknown request error"
    return {"Error": f"Failed to fetch headers: {error_message}"}


def detect_server_tech(headers: Dict[str, str]) -> Dict[str, str]:
    """Extract basic server technology indicators from HTTP headers."""
    return {
        "Server": headers.get("Server", "Not disclosed"),
        "X-Powered-By": headers.get("X-Powered-By", "Not disclosed"),
        "Content-Type": headers.get("Content-Type", "Unknown"),
    }


def _flatten_x509_name(name_entries: tuple[tuple[tuple[str, str], ...], ...]) -> str:
    """Convert certificate subject/issuer entries to readable key=value pairs."""
    flattened: list[str] = []
    for rdn in name_entries:
        for key, value in rdn:
            flattened.append(f"{key}={value}")
    return ", ".join(flattened) if flattened else "Unknown"


def _fetch_ssl_certificate_blocking(target: str, timeout: float = 5.0) -> Dict[str, str]:
    """Fetch SSL certificate details from target on port 443 (blocking helper)."""
    context = ssl.create_default_context()

    try:
        with socket.create_connection((target, 443), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=target) as secure_sock:
                cert = secure_sock.getpeercert()
    except (socket.timeout, socket.gaierror, OSError, ssl.SSLError) as exc:
        return {
            "Issuer": "Unavailable",
            "Subject": "Unavailable",
            "Expiry Date": "Unavailable",
            "Days Until Expiration": "Unavailable",
            "Error": f"SSL certificate retrieval failed: {exc}",
        }

    issuer = _flatten_x509_name(cert.get("issuer", ()))
    subject = _flatten_x509_name(cert.get("subject", ()))
    not_after = cert.get("notAfter")

    expiry_date = "Unknown"
    days_left = "Unknown"
    if not_after:
        try:
            expiry_dt = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            now_utc = datetime.now(timezone.utc)
            delta_days = (expiry_dt - now_utc).days
            expiry_date = expiry_dt.strftime("%Y-%m-%d %H:%M:%S UTC")
            days_left = str(delta_days)
        except ValueError:
            expiry_date = not_after
            days_left = "Unknown"

    return {
        "Issuer": issuer,
        "Subject": subject,
        "Expiry Date": expiry_date,
        "Days Until Expiration": days_left,
    }


async def fetch_ssl_certificate(target: str, timeout: float = 5.0) -> Dict[str, str]:
    """Fetch SSL certificate details from target on port 443 asynchronously."""
    return await asyncio.to_thread(_fetch_ssl_certificate_blocking, target, timeout)


def _parse_ct_timestamp(raw_value: str | None) -> datetime | None:
    """Parse crt.sh timestamp strings into timezone-aware datetimes."""
    if not raw_value:
        return None

    normalized = raw_value.replace(" UTC", "").strip()
    formats = [
        "%Y-%m-%dT%H:%M:%S.%f",
        "%Y-%m-%dT%H:%M:%S",
        "%Y-%m-%d %H:%M:%S",
        "%Y-%m-%d",
    ]
    for fmt in formats:
        try:
            return datetime.strptime(normalized, fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return None


def _extract_subdomains_from_entries(entries: List[Dict[str, Any]], target: str) -> List[str]:
    """Extract unique subdomains from crt.sh JSON entries."""
    root = target.lower().strip().rstrip(".")
    discovered: set[str] = set()

    for entry in entries:
        name_value = str(entry.get("name_value", ""))
        if not name_value:
            continue

        for candidate in name_value.splitlines():
            cleaned = candidate.strip().lower().lstrip("*.").rstrip(".")
            if cleaned and (cleaned == root or cleaned.endswith(f".{root}")):
                discovered.add(cleaned)

    return sorted(discovered)


def _analyze_ct_entries(entries: List[Dict[str, Any]]) -> Dict[str, str | int]:
    """Compute certificate transparency summary from crt.sh entries."""
    timestamps: list[datetime] = []

    for entry in entries:
        for key in ("entry_timestamp", "not_before"):
            parsed = _parse_ct_timestamp(str(entry.get(key)) if entry.get(key) else None)
            if parsed:
                timestamps.append(parsed)

    if timestamps:
        first_seen = min(timestamps).strftime("%Y-%m-%d %H:%M:%S UTC")
        last_seen = max(timestamps).strftime("%Y-%m-%d %H:%M:%S UTC")
    else:
        first_seen = "Unknown"
        last_seen = "Unknown"

    return {
        "total_certificate_count": len(entries),
        "first_seen": first_seen,
        "last_seen": last_seen,
    }


def _fetch_crt_sh_blocking(target: str, timeout: float = 12.0) -> List[Dict[str, Any]]:
    """Fetch passive certificate transparency data from crt.sh using requests."""
    url = f"https://crt.sh/?q=%25.{target}&output=json"
    response = requests.get(url, timeout=timeout)
    response.raise_for_status()

    text_payload = response.text.strip()
    if not text_payload:
        return []

    try:
        data = response.json()
    except ValueError:
        data = json.loads(text_payload)

    if isinstance(data, list):
        return [entry for entry in data if isinstance(entry, dict)]
    return []


async def fetch_subdomains(target: str) -> List[str]:
    """Fetch unique passive subdomains for target using crt.sh JSON API."""
    try:
        entries = await asyncio.to_thread(_fetch_crt_sh_blocking, target)
        return _extract_subdomains_from_entries(entries, target)
    except (requests.RequestException, json.JSONDecodeError, OSError):
        return []


async def analyze_certificate_transparency(target: str) -> Dict[str, str | int]:
    """Analyze crt.sh passive certificate transparency data for target."""
    try:
        entries = await asyncio.to_thread(_fetch_crt_sh_blocking, target)
        return _analyze_ct_entries(entries)
    except (requests.RequestException, json.JSONDecodeError, OSError) as exc:
        return {
            "total_certificate_count": 0,
            "first_seen": "Unavailable",
            "last_seen": "Unavailable",
            "error": f"CT analysis failed: {exc}",
        }


def _normalize_whois_datetime(value: Any) -> str:
    """Normalize WHOIS date fields to readable UTC strings."""
    if isinstance(value, list):
        if not value:
            return "Unavailable"
        value = value[0]

    if isinstance(value, datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")

    if value:
        return str(value)
    return "Unavailable"


def _normalize_whois_strings(value: Any) -> List[str]:
    """Normalize WHOIS string-or-list fields to list[str]."""
    if value is None:
        return []
    if isinstance(value, list):
        return sorted({str(item).strip() for item in value if str(item).strip()})
    cleaned = str(value).strip()
    return [cleaned] if cleaned else []


def _fetch_whois_info_blocking(target: str) -> Dict[str, Any]:
    """Fetch WHOIS metadata using python-whois (blocking helper)."""
    try:
        result = whois.whois(target)
    except Exception as exc:
        return {
            "domain_name": target,
            "registrar": "Unavailable",
            "creation_date": "Unavailable",
            "expiration_date": "Unavailable",
            "updated_date": "Unavailable",
            "name_servers": [],
            "error": f"WHOIS lookup failed: {exc}",
        }

    domain_name = result.get("domain_name")
    if isinstance(domain_name, list):
        domain_name = domain_name[0] if domain_name else target

    return {
        "domain_name": str(domain_name or target),
        "registrar": str(result.get("registrar") or "Unavailable"),
        "creation_date": _normalize_whois_datetime(result.get("creation_date")),
        "expiration_date": _normalize_whois_datetime(result.get("expiration_date")),
        "updated_date": _normalize_whois_datetime(result.get("updated_date")),
        "name_servers": _normalize_whois_strings(result.get("name_servers")),
    }


async def fetch_whois_info(target: str) -> Dict[str, Any]:
    """Fetch WHOIS metadata asynchronously via thread offloading."""
    return await asyncio.to_thread(_fetch_whois_info_blocking, target)


def _query_dns_record(target: str, record_type: str) -> List[str]:
    """Resolve a specific DNS record type safely."""
    resolver = dns.resolver.Resolver()
    resolver.lifetime = 4.0
    resolver.timeout = 4.0

    try:
        answers = resolver.resolve(target, record_type)
    except (
        dns.resolver.NoAnswer,
        dns.resolver.NXDOMAIN,
        dns.resolver.NoNameservers,
        dns.exception.Timeout,
        dns.resolver.YXDOMAIN,
        dns.name.EmptyLabel,
    ):
        return []
    except Exception:
        return []

    records: list[str] = []
    for answer in answers:
        text_value = answer.to_text().strip()
        if text_value:
            records.append(text_value)
    return records


def _fetch_dns_records_blocking(target: str) -> Dict[str, List[str]]:
    """Fetch passive DNS records for common record types."""
    record_types = ["A", "AAAA", "MX", "NS", "TXT", "CNAME"]
    dns_data: Dict[str, List[str]] = {}
    for record_type in record_types:
        dns_data[record_type] = _query_dns_record(target, record_type)
    return dns_data


async def fetch_dns_records(target: str) -> Dict[str, List[str]]:
    """Fetch passive DNS records asynchronously via thread offloading."""
    return await asyncio.to_thread(_fetch_dns_records_blocking, target)
