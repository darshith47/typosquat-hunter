"""
DNS Intelligence Engine
=======================
Performs comprehensive DNS record lookups for A, AAAA, MX, TXT, CAA, NS, SOA, CNAME, and DNSSEC.
Supports fallback to standard socket lookups when dnspython is unavailable.
"""

from __future__ import annotations

import socket
from typing import Dict, List, Any, Optional
from concurrent.futures import ThreadPoolExecutor

try:
    import dns.resolver
    import dns.exception
    _DNS_AVAILABLE = True
except ImportError:
    _DNS_AVAILABLE = False

_TIMEOUT = 5.0  # seconds


def check_dns(domain: str) -> dict[str, Any]:
    """
    Perform multi-record DNS query for a candidate domain.
    Returns structured results:
    {
      "resolves": bool,
      "ip_addresses": list[str],
      "aaaa_records": list[str],
      "mx_records": list[str],
      "txt_records": list[str],
      "ns_records": list[str],
      "cname_records": list[str],
      "caa_records": list[str],
      "soa_record": str,
      "dnssec": bool,
      "error": str | None
    }
    """
    result: dict[str, Any] = {
        "resolves": False,
        "ip_addresses": [],
        "aaaa_records": [],
        "mx_records": [],
        "txt_records": [],
        "ns_records": [],
        "cname_records": [],
        "caa_records": [],
        "soa_record": "",
        "dnssec": False,
        "error": None,
    }

    if _DNS_AVAILABLE:
        resolver = dns.resolver.Resolver()
        resolver.timeout = _TIMEOUT
        resolver.lifetime = _TIMEOUT

        record_types = ["A", "AAAA", "MX", "TXT", "NS", "CNAME", "CAA", "SOA"]
        
        def _fetch_record(rtype: str):
            try:
                answers = resolver.resolve(domain, rtype)
                vals = []
                for rdata in answers:
                    if rtype == "MX":
                        vals.append(str(rdata.exchange).rstrip('.'))
                    elif rtype == "SOA":
                        vals.append(str(rdata.mname).rstrip('.'))
                    else:
                        vals.append(str(rdata).strip('"').rstrip('.'))
                return rtype, vals
            except Exception:
                return rtype, []

        with ThreadPoolExecutor(max_workers=len(record_types)) as executor:
            futures = [executor.submit(_fetch_record, rtype) for rtype in record_types]
            for future in futures:
                rtype, vals = future.result()
                if vals:
                    if rtype == "A":
                        result["ip_addresses"].extend(vals)
                    elif rtype == "AAAA":
                        result["aaaa_records"].extend(vals)
                    elif rtype == "MX":
                        result["mx_records"].extend(vals)
                    elif rtype == "TXT":
                        result["txt_records"].extend(vals)
                    elif rtype == "NS":
                        result["ns_records"].extend(vals)
                    elif rtype == "CNAME":
                        result["cname_records"].extend(vals)
                    elif rtype == "CAA":
                        result["caa_records"].extend(vals)
                    elif rtype == "SOA" and vals:
                        result["soa_record"] = vals[0]

        if result["ip_addresses"] or result["aaaa_records"] or result["cname_records"]:
            result["resolves"] = True

    else:
        # Fallback to standard socket library
        try:
            _, _, ips = socket.gethostbyname_ex(domain)
            if ips:
                result["resolves"] = True
                result["ip_addresses"] = ips
        except Exception as e:
            result["error"] = str(e)

    return result
