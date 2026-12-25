"""Domain intelligence collection module.

Sources supported:
1. Bundled Sample Domain Dataset (data/sample_domains.json) for reliable offline demos.
2. Certificate Transparency logs (crt.sh public JSON API).
3. RDAP lookup (rdap.org) for single-domain registration metadata.

IMPORTANT LIMITATION:
Certificate Transparency logs and RDAP do NOT provide a complete list of every
newly registered domain worldwide. They are supplemental intelligence sources only.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

import requests

from backend.database import SAMPLE_DOMAINS_PATH, get_active_banks_map, utc_now_iso
from backend.detection import analyze_domain, normalize_hostname

SOURCE_DISCLAIMER = (
    "Certificate Transparency (crt.sh) and RDAP are supplemental public sources and do NOT "
    "provide a complete list of every newly registered domain."
)

REQUEST_TIMEOUT = 10


def collect_from_sample_dataset(conn) -> dict[str, Any]:
    """Load safe demonstration domains from data/sample_domains.json and analyze them."""
    if not Path(SAMPLE_DOMAINS_PATH).exists():
        return {"ok": False, "error": "Sample domain dataset file not found.", "items": []}

    raw_items = json.loads(Path(SAMPLE_DOMAINS_PATH).read_text(encoding="utf-8"))
    banks = get_active_banks_map(conn)
    now = utc_now_iso()
    saved = []

    for entry in raw_items:
        host = normalize_hostname(entry.get("domain", ""))
        if not host:
            continue
        analysis = analyze_domain(host, banks)
        source = entry.get("source", "Sample Dataset")
        conn.execute(
            """
            INSERT INTO collected_domains
                (domain, source, observed_at, risk_score, risk_level, suspected_bank, is_suspicious, evidence_json)
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(domain) DO UPDATE SET
                source = excluded.source,
                observed_at = excluded.observed_at,
                risk_score = excluded.risk_score,
                risk_level = excluded.risk_level,
                suspected_bank = excluded.suspected_bank,
                is_suspicious = excluded.is_suspicious,
                evidence_json = excluded.evidence_json
            """,
            (
                host,
                source,
                now,
                analysis["risk_score"],
                analysis["risk_level"],
                analysis["bank"],
                1 if analysis["suspicious"] else 0,
                json.dumps(analysis["evidence"]),
            ),
        )
        saved.append(
            {
                "domain": host,
                "source": source,
                "risk_score": analysis["risk_score"],
                "risk_level": analysis["risk_level"],
                "bank": analysis["bank"],
                "suspicious": analysis["suspicious"],
                "note": entry.get("note", ""),
            }
        )

    conn.commit()
    return {
        "ok": True,
        "source": "Sample Dataset",
        "count": len(saved),
        "suspicious_count": sum(1 for s in saved if s["suspicious"]),
        "items": saved,
        "disclaimer": SOURCE_DISCLAIMER,
    }


def collect_from_certificate_transparency(conn, keyword: str, limit: int = 25) -> dict[str, Any]:
    """Query crt.sh Certificate Transparency logs for hostnames containing a keyword."""
    cleaned = "".join(ch for ch in (keyword or "").lower().strip() if ch.isalnum() or ch == "-")
    if len(cleaned) < 3:
        return {
            "ok": False,
            "error": "Keyword must be at least 3 alphanumeric characters (e.g., sbi, hdfc, icici, axis).",
            "items": [],
        }

    if os.environ.get("ENABLE_LIVE_CT_LOOKUP", "true").lower() == "false":
        return {
            "ok": False,
            "error": "Live Certificate Transparency lookups are disabled by configuration (ENABLE_LIVE_CT_LOOKUP=false).",
            "items": [],
            "disclaimer": SOURCE_DISCLAIMER,
        }

    url = "https://crt.sh/"
    params = {"q": f"%{cleaned}%", "output": "json"}
    try:
        resp = requests.get(
            url,
            params=params,
            timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": "LookalikeBankEarlyWarning-AcademicPrototype/1.0"},
        )
        resp.raise_for_status()
        payload = resp.json()
    except requests.RequestException as exc:
        return {
            "ok": False,
            "error": f"Unable to reach crt.sh right now ({exc.__class__.__name__}). Use the Sample Dataset for offline demos.",
            "items": [],
            "disclaimer": SOURCE_DISCLAIMER,
        }
    except ValueError:
        return {
            "ok": False,
            "error": "crt.sh returned a non-JSON response (temporary rate limit or outage).",
            "items": [],
            "disclaimer": SOURCE_DISCLAIMER,
        }

    seen_domains: set[str] = set()
    banks = get_active_banks_map(conn)
    now = utc_now_iso()
    saved = []

    for row in payload:
        names = str(row.get("name_value", "")).splitlines()
        for raw_name in names:
            raw_name = raw_name.strip().lstrip("*.")
            host = normalize_hostname(raw_name)
            if not host or host in seen_domains:
                continue
            seen_domains.add(host)
            analysis = analyze_domain(host, banks)
            if analysis["is_official"]:
                continue

            conn.execute(
                """
                INSERT INTO collected_domains
                    (domain, source, observed_at, risk_score, risk_level, suspected_bank, is_suspicious, evidence_json)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                ON CONFLICT(domain) DO UPDATE SET
                    observed_at = excluded.observed_at,
                    risk_score = excluded.risk_score,
                    risk_level = excluded.risk_level,
                    suspected_bank = excluded.suspected_bank,
                    is_suspicious = excluded.is_suspicious,
                    evidence_json = excluded.evidence_json
                """,
                (
                    host,
                    "Certificate Transparency (crt.sh)",
                    now,
                    analysis["risk_score"],
                    analysis["risk_level"],
                    analysis["bank"],
                    1 if analysis["suspicious"] else 0,
                    json.dumps(analysis["evidence"]),
                ),
            )
            saved.append(
                {
                    "domain": host,
                    "source": "Certificate Transparency (crt.sh)",
                    "risk_score": analysis["risk_score"],
                    "risk_level": analysis["risk_level"],
                    "bank": analysis["bank"],
                    "suspicious": analysis["suspicious"],
                }
            )
            if len(saved) >= max(1, min(limit, 100)):
                break
        if len(saved) >= max(1, min(limit, 100)):
            break

    conn.commit()
    return {
        "ok": True,
        "source": "Certificate Transparency (crt.sh)",
        "keyword": cleaned,
        "count": len(saved),
        "suspicious_count": sum(1 for s in saved if s["suspicious"]),
        "items": saved,
        "disclaimer": SOURCE_DISCLAIMER,
    }


def lookup_rdap(raw_domain: str) -> dict[str, Any]:
    """Fetch public RDAP registration metadata for a domain (never claims completeness)."""
    host = normalize_hostname(raw_domain)
    if not host or "." not in host:
        return {"ok": False, "domain": host, "error": "Invalid domain name."}

    if host.endswith(".test") or host.endswith(".example") or host.endswith(".invalid"):
        return {
            "ok": True,
            "domain": host,
            "source": "RDAP (Reserved Demo TLD)",
            "registered": False,
            "note": (
                f"'{host}' uses a reserved RFC 2606 demonstration TLD (.test/.example), so no "
                "public RDAP registrar record exists. This is safe for academic testing."
            ),
            "events": {},
            "status": ["reserved-demo-domain"],
            "nameservers": [],
            "disclaimer": SOURCE_DISCLAIMER,
        }

    if os.environ.get("ENABLE_LIVE_RDAP_LOOKUP", "true").lower() == "false":
        return {
            "ok": False,
            "domain": host,
            "error": "Live RDAP lookups are disabled by configuration (ENABLE_LIVE_RDAP_LOOKUP=false).",
            "disclaimer": SOURCE_DISCLAIMER,
        }

    url = f"https://rdap.org/domain/{host}"
    try:
        resp = requests.get(
            url,
            timeout=REQUEST_TIMEOUT,
            headers={"User-Agent": "LookalikeBankEarlyWarning-AcademicPrototype/1.0"},
        )
        if resp.status_code == 404:
            return {
                "ok": True,
                "domain": host,
                "source": "RDAP (rdap.org)",
                "registered": False,
                "note": "No RDAP record returned for this hostname (may be a subdomain or unregistered domain).",
                "events": {},
                "status": [],
                "nameservers": [],
                "disclaimer": SOURCE_DISCLAIMER,
            }
        resp.raise_for_status()
        data = resp.json()
    except requests.RequestException as exc:
        return {
            "ok": False,
            "domain": host,
            "error": f"Unable to reach RDAP service ({exc.__class__.__name__}).",
            "disclaimer": SOURCE_DISCLAIMER,
        }
    except ValueError:
        return {
            "ok": False,
            "domain": host,
            "error": "RDAP service returned unexpected non-JSON data.",
            "disclaimer": SOURCE_DISCLAIMER,
        }

    events = {}
    for ev in data.get("events", []):
        action = ev.get("eventAction")
        date = ev.get("eventDate")
        if action and date:
            events[action] = date

    nameservers = [ns.get("ldhName") for ns in data.get("nameservers", []) if ns.get("ldhName")]

    return {
        "ok": True,
        "domain": host,
        "source": "RDAP (rdap.org)",
        "registered": True,
        "ldh_name": data.get("ldhName", host),
        "handle": data.get("handle", ""),
        "status": data.get("status", []),
        "events": events,
        "nameservers": nameservers[:10],
        "disclaimer": SOURCE_DISCLAIMER,
    }
