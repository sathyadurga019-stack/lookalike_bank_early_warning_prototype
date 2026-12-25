"""Lookalike bank domain detection engine using RapidFuzz and structural heuristics.

NOTE: Heuristic similarity scores are early-warning indicators only. A high score
is NOT proof of phishing or malicious intent and requires human verification.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any
from urllib.parse import urlparse

from rapidfuzz import fuzz
from rapidfuzz.distance import DamerauLevenshtein

# Common multi-part public suffixes relevant to banking domains
MULTI_PART_TLDS = {
    "co.in", "net.in", "org.in", "gov.in", "ac.in", "edu.in", "gen.in", "firm.in",
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.nz",
    "com.sg", "com.br", "co.jp", "com.hk",
}

HIGH_RISK_KEYWORDS = {
    "login", "signin", "log-in", "verify", "verification", "kyc", "otp",
    "password", "passwd", "pin", "unlock", "suspend", "suspended", "blocked",
    "reactivate", "update", "secure", "security", "netbanking", "authenticate",
    "auth", "refund", "claim", "alert", "confirm", "validation", "recover",
}

MEDIUM_RISK_KEYWORDS = {
    "online", "banking", "bank", "account", "support", "helpdesk", "care",
    "portal", "service", "services", "customer", "reward", "rewards", "bonus",
    "card", "credit", "debit", "upi", "wallet", "pay", "payment", "info",
    "center", "centre", "mobile", "app", "web", "access", "official",
}

SUSPICIOUS_TLDS = {
    "xyz", "top", "click", "link", "info", "live", "online", "site", "shop",
    "club", "buzz", "vip", "rest", "icu", "tk", "ml", "ga", "cf", "gq", "zip",
    "support", "security", "cam", "work",
}

DEMO_TLDS = {"test", "example", "invalid", "localhost"}

# Visual / typo confusable character map (ASCII homoglyphs)
HOMOGLYPH_SINGLE = str.maketrans({
    "0": "o",
    "1": "i",
    "l": "i",
    "3": "e",
    "4": "a",
    "5": "s",
    "6": "g",
    "7": "t",
    "8": "b",
    "9": "g",
    "@": "a",
    "$": "s",
})

# Multi-character visual substitutions
HOMOGLYPH_MULTI = [
    ("rn", "m"),
    ("vv", "w"),
    ("cl", "d"),
    ("ii", "u"),
]

# Risk classification thresholds (0 - 100)
MEDIUM_THRESHOLD = 35
HIGH_THRESHOLD = 65


def normalize_hostname(raw_value: str) -> str:
    """Extract and normalize ONLY the hostname. Discards paths, queries, and credentials."""
    value = (raw_value or "").strip().lower()
    if not value:
        return ""
    if len(value) > 512:
        value = value[:512]

    # Parse safely as URL to guarantee paths/queries/passwords are never stored
    candidate = value if "://" in value else f"//{value}"
    try:
        parsed = urlparse(candidate)
        host = (parsed.hostname or "").strip().strip(".")
    except ValueError:
        return ""

    if not host:
        return ""

    try:
        host_ascii = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return ""

    # Allow only valid hostname characters (letters, digits, hyphens, dots)
    if not re.fullmatch(r"[a-z0-9.-]{1,253}", host_ascii):
        return ""
    if ".." in host_ascii or host_ascii.startswith("-") or host_ascii.endswith("-"):
        return ""
    return host_ascii


def is_ip_address(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def split_domain_parts(host: str) -> tuple[str, str, str]:
    """Split hostname into (subdomains, registrable_label, public_suffix)."""
    labels = host.split(".")
    if len(labels) < 2:
        return "", host, ""

    last_two = ".".join(labels[-2:])
    if len(labels) >= 3 and last_two in MULTI_PART_TLDS:
        suffix = last_two
        reg_label = labels[-3]
        subdomains = ".".join(labels[:-3])
    else:
        suffix = labels[-1]
        reg_label = labels[-2]
        subdomains = ".".join(labels[:-2])

    return subdomains, reg_label, suffix


def normalize_homoglyphs(text: str) -> str:
    """Convert common lookalike digits/letters to canonical equivalents."""
    normalized = text.lower().translate(HOMOGLYPH_SINGLE)
    for src, dst in HOMOGLYPH_MULTI:
        normalized = normalized.replace(src, dst)
    return normalized


def is_same_or_subdomain(host: str, official_domain: str) -> bool:
    official = normalize_hostname(official_domain)
    if not official:
        return False
    return host == official or host.endswith("." + official)


def _tokenize(text: str) -> list[str]:
    return [tok for tok in re.split(r"[^a-z0-9]+", text.lower()) if tok]


def _extract_brand_targets(banks: list[dict[str, Any]]) -> list[dict[str, str]]:
    """Build brand labels & short tokens from the genuine bank database."""
    targets: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()

    for bank in banks:
        bank_name = bank["name"]
        short_code = (bank.get("short_code") or "").strip().lower()
        official_domains = bank.get("official_domains") or []

        for official in official_domains:
            norm_off = normalize_hostname(official)
            if not norm_off:
                continue
            _, reg_label, _ = split_domain_parts(norm_off)
            if reg_label and (bank_name, norm_off, reg_label) not in seen:
                targets.append(
                    {"bank": bank_name, "official": norm_off, "label": reg_label, "kind": "domain_label"}
                )
                seen.add((bank_name, norm_off, reg_label))

        if short_code and official_domains:
            primary_off = normalize_hostname(official_domains[0])
            if (bank_name, primary_off, short_code) not in seen:
                targets.append(
                    {"bank": bank_name, "official": primary_off, "label": short_code, "kind": "short_code"}
                )
                seen.add((bank_name, primary_off, short_code))

    return targets


def _similarity_metrics(candidate: str, reference: str) -> dict[str, float]:
    cand_clean = re.sub(r"[^a-z0-9]", "", candidate.lower())
    ref_clean = re.sub(r"[^a-z0-9]", "", reference.lower())
    if not cand_clean or not ref_clean:
        return {"raw": 0.0, "homoglyph": 0.0, "best": 0.0, "damerau": 0.0}

    raw_ratio = float(fuzz.ratio(cand_clean, ref_clean))
    damerau_sim = float(DamerauLevenshtein.normalized_similarity(cand_clean, ref_clean) * 100.0)
    raw_best = max(raw_ratio, damerau_sim)

    cand_norm = normalize_homoglyphs(cand_clean)
    ref_norm = normalize_homoglyphs(ref_clean)
    homo_ratio = float(fuzz.ratio(cand_norm, ref_norm))
    homo_damerau = float(DamerauLevenshtein.normalized_similarity(cand_norm, ref_norm) * 100.0)
    homo_best = max(homo_ratio, homo_damerau)

    return {
        "raw": round(raw_best, 1),
        "homoglyph": round(homo_best, 1),
        "best": round(max(raw_best, homo_best), 1),
        "damerau": round(max(damerau_sim, homo_damerau), 1),
    }


def _find_brand_match_in_tokens(tokens: list[str], targets: list[dict[str, str]]) -> dict[str, Any]:
    """Compare individual hyphen/dot tokens against brand labels and short codes."""
    best: dict[str, Any] = {
        "score": 0.0,
        "raw_score": 0.0,
        "homoglyph_used": False,
        "bank": "Unknown",
        "official": "",
        "matched_token": "",
        "target_label": "",
        "match_type": "none",
    }

    for token in tokens:
        if len(token) < 2:
            continue
        token_norm = normalize_homoglyphs(token)

        for target in targets:
            label = target["label"]
            label_norm = normalize_homoglyphs(label)

            # Avoid matching tiny tokens as fuzzy substrings inside unrelated words
            if len(label) <= 4:
                if token == label:
                    score, raw_score, homo_used, match_type = 100.0, 100.0, False, "exact_token"
                elif token_norm == label_norm:
                    score, raw_score, homo_used, match_type = 96.0, 65.0, True, "homoglyph_token"
                elif len(token) == len(label) and DamerauLevenshtein.distance(token, label) == 1:
                    score, raw_score, homo_used, match_type = 88.0, 88.0, False, "typo_token"
                else:
                    continue
            else:
                metrics = _similarity_metrics(token, label)
                raw_score = metrics["raw"]
                score = metrics["best"]
                homo_used = metrics["homoglyph"] > metrics["raw"] + 4.0

                if token == label:
                    match_type = "exact_token"
                elif token_norm == label_norm:
                    match_type = "homoglyph_token"
                    homo_used = True
                elif score >= 82:
                    match_type = "typo_similarity"
                elif label in token and len(label) >= 5:
                    score = max(score, 90.0)
                    match_type = "embedded_brand"
                elif label_norm in token_norm and len(label_norm) >= 5:
                    score = max(score, 88.0)
                    homo_used = True
                    match_type = "homoglyph_embedded"
                else:
                    continue

            if score > best["score"] or (score == best["score"] and len(label) > len(best["target_label"])):
                best = {
                    "score": round(score, 1),
                    "raw_score": round(raw_score, 1),
                    "homoglyph_used": homo_used,
                    "bank": target["bank"],
                    "official": target["official"],
                    "matched_token": token,
                    "target_label": label,
                    "match_type": match_type,
                }

    return best


def analyze_domain(raw_domain: str, banks: list[dict[str, Any]]) -> dict[str, Any]:
    """Analyze a hostname against verified bank domains and heuristic phishing indicators."""
    host = normalize_hostname(raw_domain)
    disclaimer = (
        "Similarity scores are heuristic early-warning indicators only and do not prove phishing."
    )

    if not host:
        return {
            "domain": "",
            "valid": False,
            "is_official": False,
            "suspicious": False,
            "risk_score": 0,
            "risk_level": "Low",
            "bank": "Unknown",
            "matched_official_domain": "",
            "similarity_score": 0.0,
            "reason": "Invalid or empty hostname.",
            "evidence": [],
            "disclaimer": disclaimer,
        }

    # Skip localhost/loopback cleanly (never flag developer machine)
    if host in {"localhost", "127.0.0.1", "0.0.0.0"} or host.endswith(".local"):
        return {
            "domain": host,
            "valid": True,
            "is_official": False,
            "suspicious": False,
            "risk_score": 0,
            "risk_level": "Low",
            "bank": "Unknown",
            "matched_official_domain": "",
            "similarity_score": 0.0,
            "reason": "Local/internal hostname skipped.",
            "evidence": [{"category": "Allowlist", "detail": "Local hostname excluded from phishing checks.", "points": 0}],
            "disclaimer": disclaimer,
        }

    if is_ip_address(host):
        return {
            "domain": host,
            "valid": True,
            "is_official": False,
            "suspicious": False,
            "risk_score": 25,
            "risk_level": "Low",
            "bank": "Unknown",
            "matched_official_domain": "",
            "similarity_score": 0.0,
            "reason": "Direct IP address used instead of domain name (informational only).",
            "evidence": [
                {"category": "Structure", "detail": "Direct IPv4/IPv6 host detected; banks rarely ask users to log in via raw IP.", "points": 25}
            ],
            "disclaimer": disclaimer,
        }

    if "." not in host:
        return {
            "domain": host,
            "valid": False,
            "is_official": False,
            "suspicious": False,
            "risk_score": 0,
            "risk_level": "Low",
            "bank": "Unknown",
            "matched_official_domain": "",
            "similarity_score": 0.0,
            "reason": "Incomplete domain name (no TLD).",
            "evidence": [],
            "disclaimer": disclaimer,
        }

    # 1. Exact official bank domain or verified subdomain -> trusted
    for bank in banks:
        for official in bank.get("official_domains", []):
            if is_same_or_subdomain(host, official):
                return {
                    "domain": host,
                    "valid": True,
                    "is_official": True,
                    "suspicious": False,
                    "risk_score": 0,
                    "risk_level": "Low",
                    "bank": bank["name"],
                    "matched_official_domain": normalize_hostname(official),
                    "similarity_score": 100.0,
                    "reason": f"Matches verified official {bank['name']} domain ({official}).",
                    "evidence": [
                        {
                            "category": "Verified Domain",
                            "detail": f"Exact match or legitimate subdomain of {official} ({bank['name']}).",
                            "points": 0,
                        }
                    ],
                    "disclaimer": disclaimer,
                }

    # 2. Structural decomposition
    subdomains, reg_label, suffix = split_domain_parts(host)
    tld_top = suffix.split(".")[-1]
    reg_tokens = _tokenize(reg_label)
    sub_tokens = _tokenize(subdomains)
    all_tokens = reg_tokens + sub_tokens

    targets = _extract_brand_targets(banks)

    # 3. Brand similarity across registrable label, full registrable tokens, and subdomain tokens
    reg_full_match = _find_brand_match_in_tokens([reg_label.replace("-", "")], targets)
    reg_token_match = _find_brand_match_in_tokens(reg_tokens, targets)
    sub_match = _find_brand_match_in_tokens(sub_tokens, targets)

    # Also run direct RapidFuzz WRatio on registrable label against domain labels
    best_fuzzy = {"score": 0.0, "bank": "Unknown", "official": "", "label": ""}
    for target in targets:
        if len(target["label"]) < 4:
            continue
        metrics = _similarity_metrics(reg_label, target["label"])
        if metrics["best"] > best_fuzzy["score"]:
            best_fuzzy = {
                "score": metrics["best"],
                "bank": target["bank"],
                "official": target["official"],
                "label": target["label"],
            }

    # Pick strongest brand match
    candidates = [
        (reg_token_match["score"], "registrable", reg_token_match),
        (reg_full_match["score"], "registrable_joined", reg_full_match),
        (sub_match["score"] * 0.96, "subdomain", sub_match),
    ]
    candidates.sort(key=lambda item: item[0], reverse=True)
    _, match_location, best_brand = candidates[0]

    # Incorporate raw RapidFuzz fallback if token match missed a heavily edited label
    if best_brand["score"] < 70 and best_fuzzy["score"] >= 75:
        best_brand = {
            "score": best_fuzzy["score"],
            "raw_score": best_fuzzy["score"],
            "homoglyph_used": False,
            "bank": best_fuzzy["bank"],
            "official": best_fuzzy["official"],
            "matched_token": reg_label,
            "target_label": best_fuzzy["label"],
            "match_type": "fuzzy_label",
        }
        match_location = "registrable"

    score = 0
    evidence: list[dict[str, Any]] = []
    reasons: list[str] = []

    has_brand_signal = best_brand["score"] >= 75 and best_brand["bank"] != "Unknown"

    if has_brand_signal:
        if match_location == "subdomain":
            pts = 44
            desc = (
                f"Official bank token '{best_brand['matched_token']}' appears in subdomain "
                f"under unrelated domain '{reg_label}.{suffix}' (resembles {best_brand['bank']})."
            )
            evidence.append({"category": "Subdomain Impersonation", "detail": desc, "points": pts})
            reasons.append(f"Brand token in subdomain resembling {best_brand['bank']} ({best_brand['official']})")
        elif best_brand["match_type"] in {"homoglyph_token", "homoglyph_embedded"} or best_brand["homoglyph_used"]:
            pts = 46
            desc = (
                f"Homoglyph/confusable characters detected: '{best_brand['matched_token']}' "
                f"resembles '{best_brand['target_label']}' ({best_brand['bank']}, {best_brand['score']}% similarity)."
            )
            evidence.append({"category": "Homoglyph / Typo Similarity", "detail": desc, "points": pts})
            reasons.append(f"Homoglyph similarity to {best_brand['bank']} ({best_brand['official']})")
        elif best_brand["match_type"] in {"exact_token", "embedded_brand"}:
            pts = 42 if len(best_brand["target_label"]) >= 5 else 38
            desc = (
                f"Contains bank identifier '{best_brand['matched_token']}' closely matching "
                f"{best_brand['bank']} ({best_brand['official']}, {best_brand['score']}% similarity)."
            )
            evidence.append({"category": "String Similarity", "detail": desc, "points": pts})
            reasons.append(f"Domain resembles {best_brand['bank']} ({best_brand['official']})")
        else:
            pts = min(50, max(32, int(best_brand["score"] * 0.50)))
            desc = (
                f"Typographical similarity ({best_brand['score']}%) between '{best_brand['matched_token']}' "
                f"and official label '{best_brand['target_label']}' ({best_brand['bank']})."
            )
            evidence.append({"category": "Typographical Similarity", "detail": desc, "points": pts})
            reasons.append(f"Typographical similarity to {best_brand['bank']} ({best_brand['official']})")
        score += pts

    # 4. Suspicious banking & security keywords (matched on tokens to reduce false positives)
    token_set = set(all_tokens)
    high_hits = sorted(kw for kw in HIGH_RISK_KEYWORDS if kw in token_set)
    med_hits = sorted(kw for kw in MEDIUM_RISK_KEYWORDS if kw in token_set and kw not in high_hits)

    # Also detect concatenated high-risk words inside longer alphanumeric tokens
    joined_host = re.sub(r"[^a-z]", "", (reg_label + subdomains).lower())
    for kw in ("netbanking", "login", "verify", "update", "secure", "kyc", "otp", "password", "refund"):
        if kw not in high_hits and kw in joined_host and len(kw) >= 4:
            high_hits.append(kw)
    high_hits = sorted(set(high_hits))

    if high_hits:
        pts = min(22, 10 + 6 * (len(high_hits) - 1))
        score += pts
        evidence.append(
            {
                "category": "Suspicious Keywords",
                "detail": "High-risk authentication/account keywords detected: " + ", ".join(high_hits),
                "points": pts,
            }
        )
        reasons.append("Security keywords: " + ", ".join(high_hits))

    if med_hits:
        pts = min(12, 5 * len(med_hits))
        score += pts
        evidence.append(
            {
                "category": "Banking Keywords",
                "detail": "Banking/portal keywords detected: " + ", ".join(med_hits),
                "points": pts,
            }
        )
        if not high_hits:
            reasons.append("Banking keywords: " + ", ".join(med_hits))

    # 5. Hyphenated domain detection
    hyphen_count = host.count("-")
    if hyphen_count >= 1:
        pts = 6 if hyphen_count == 1 else min(12, 6 + (hyphen_count - 1) * 3)
        score += pts
        evidence.append(
            {
                "category": "Hyphenated Structure",
                "detail": f"Domain contains {hyphen_count} hyphen(s), a common pattern in lookalike registrations.",
                "points": pts,
            }
        )
        reasons.append(f"Hyphenated domain ({hyphen_count})")

    # 6. Domain structure analysis
    label_count = len(host.split("."))
    if label_count >= 4:
        pts = 6
        score += pts
        evidence.append(
            {
                "category": "Subdomain Depth",
                "detail": f"Deep subdomain nesting detected ({label_count} DNS labels).",
                "points": pts,
            }
        )
        reasons.append("Unusual subdomain depth")

    if "xn--" in host:
        pts = 20
        score += pts
        evidence.append(
            {
                "category": "IDN / Punycode",
                "detail": "Internationalized domain name (punycode xn--) detected; verify for visual spoofing.",
                "points": pts,
            }
        )
        reasons.append("Punycode (IDN) domain")

    if tld_top in SUSPICIOUS_TLDS:
        pts = 10
        score += pts
        evidence.append(
            {
                "category": "TLD Analysis",
                "detail": f"Uses TLD '.{tld_top}' frequently abused for low-cost temporary phishing domains.",
                "points": pts,
            }
        )
        reasons.append(f"Elevated-risk TLD (.{tld_top})")
    elif tld_top in DEMO_TLDS:
        evidence.append(
            {
                "category": "TLD Note",
                "detail": f"Uses reserved documentation/testing TLD '.{tld_top}' (safe for academic demo).",
                "points": 0,
            }
        )

    # Digit-letter mixing inside registrable label (e.g., sb1, ic1c1, hdfc0)
    if re.search(r"[a-z]\d|\d[a-z]", reg_label) and has_brand_signal:
        pts = 6
        score += pts
        evidence.append(
            {
                "category": "Character Mixing",
                "detail": f"Registrable label '{reg_label}' mixes letters and digits alongside a bank-like name.",
                "points": pts,
            }
        )

    # 7. Combined impersonation bonus (brand + high-risk keyword OR brand-in-subdomain + keyword)
    if has_brand_signal and high_hits:
        pts = 12
        score += pts
        evidence.append(
            {
                "category": "Combined Risk Pattern",
                "detail": f"Combines {best_brand['bank']}-like naming with sensitive credential/security keywords.",
                "points": pts,
            }
        )
    elif has_brand_signal and best_brand["homoglyph_used"] and med_hits:
        pts = 10
        score += pts
        evidence.append(
            {
                "category": "Combined Risk Pattern",
                "detail": f"Combines homoglyph impersonation of {best_brand['bank']} with banking/support keywords.",
                "points": pts,
            }
        )

    if has_brand_signal and match_location == "subdomain" and (high_hits or med_hits):
        pts = 8
        score += pts
        evidence.append(
            {
                "category": "Combined Risk Pattern",
                "detail": "Places bank name inside a subdomain paired with lure keywords.",
                "points": pts,
            }
        )

    # Cap score at 100
    score = min(100, max(0, int(score)))

    # If NO brand signal exists at all, cap purely generic keyword+hyphen domains below High
    if not has_brand_signal and "xn--" not in host:
        score = min(score, 52)

    if score >= HIGH_THRESHOLD:
        risk_level = "High"
    elif score >= MEDIUM_THRESHOLD:
        risk_level = "Medium"
    else:
        risk_level = "Low"

    suspicious = score >= MEDIUM_THRESHOLD
    summary_reason = "; ".join(reasons) if reasons else "No strong lookalike indicators detected."

    return {
        "domain": host,
        "valid": True,
        "is_official": False,
        "suspicious": suspicious,
        "risk_score": score,
        "risk_level": risk_level,
        "bank": best_brand["bank"] if has_brand_signal else "Unknown",
        "matched_official_domain": best_brand["official"] if has_brand_signal else "",
        "similarity_score": round(float(best_brand["score"]), 1) if has_brand_signal else 0.0,
        "reason": summary_reason,
        "evidence": evidence,
        "disclaimer": disclaimer,
    }
