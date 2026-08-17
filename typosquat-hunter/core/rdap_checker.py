"""
RDAP & WHOIS Intelligence Engine
=================================
Queries RDAP endpoints to extract domain registration metadata, registrar info,
creation/expiry dates, domain age, status flags, and abuse contact info.
"""

from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Dict, Any, Optional
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

_TIMEOUT = 5.0  # seconds


def _parse_date(date_str: str) -> Optional[datetime]:
    if not date_str:
        return None
    for fmt in ("%Y-%m-%dT%H:%M:%SZ", "%Y-%m-%dT%H:%M:%S%z", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(date_str.strip(), fmt)
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=timezone.utc)
            return dt
        except ValueError:
            continue
    return None


def check_rdap(domain: str) -> dict[str, Any]:
    """
    Perform RDAP lookup for domain.
    Returns:
    {
      "rdap_available": bool,
      "registrar": str,
      "registration_date": str,
      "expiry_date": str,
      "domain_age_days": int | None,
      "registrant_org": str,
      "nameservers": list[str],
      "status_flags": list[str],
      "abuse_email": str,
      "dnssec": bool,
      "error": str | None
    }
    """
    result: dict[str, Any] = {
        "rdap_available": False,
        "registrar": "Unknown",
        "registration_date": "",
        "expiry_date": "",
        "domain_age_days": None,
        "registrant_org": "Redacted / Unknown",
        "nameservers": [],
        "status_flags": [],
        "abuse_email": "Not Specified",
        "dnssec": False,
        "error": None,
    }

    # Query public RDAP bootstrap endpoint
    url = f"https://rdap.org/domain/{domain}"
    req = Request(url, headers={"User-Agent": "TyposquatHunter-ThreatIntel/2.0"})

    try:
        with urlopen(req, timeout=_TIMEOUT) as resp:
            if resp.status == 200:
                data = json.loads(resp.read().decode("utf-8"))
                result["rdap_available"] = True

                # Extract events (creation, expiry)
                for event in data.get("events", []):
                    action = event.get("eventAction", "").lower()
                    date_val = event.get("eventDate", "")
                    if action == "registration":
                        result["registration_date"] = date_val
                        dt = _parse_date(date_val)
                        if dt:
                            result["domain_age_days"] = (datetime.now(timezone.utc) - dt).days
                    elif action in ["expiration", "expiry"]:
                        result["expiry_date"] = date_val

                # Extract Status Flags
                result["status_flags"] = data.get("status", [])

                # Extract Entities (Registrar, Registrant, Abuse Contact)
                for entity in data.get("entities", []):
                    roles = entity.get("roles", [])
                    vcard = entity.get("vcardArray", [])
                    fn = ""
                    email = ""
                    if len(vcard) > 1:
                        for entry in vcard[1]:
                            if entry[0] == "fn":
                                fn = entry[3]
                            elif entry[0] == "email":
                                email = entry[3]

                    if "registrar" in roles:
                        result["registrar"] = fn or entity.get("handle", "Unknown")
                    if "registrant" in roles:
                        result["registrant_org"] = fn or "Redacted"
                    if "abuse" in roles and email:
                        result["abuse_email"] = email

                # Extract Nameservers
                for ns in data.get("nameservers", []):
                    ns_name = ns.get("ldhName", "")
                    if ns_name:
                        result["nameservers"].append(ns_name.lower())

                # Secure DNSSEC check
                if "secureDNS" in data:
                    result["dnssec"] = data["secureDNS"].get("delegationSigned", False)

    except HTTPError as e:
        if e.code == 404:
            result["error"] = "Domain not found in RDAP"
        else:
            result["error"] = f"HTTP Error {e.code}"
    except Exception as e:
        result["error"] = str(e)

    return result
