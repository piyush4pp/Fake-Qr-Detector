import re
import ssl
import socket
import ipaddress
from datetime import datetime, timezone
from difflib import SequenceMatcher
from urllib.parse import urlparse
from typing import Dict, Any, List, Optional, Tuple

import requests
import tldextract
import whois


# Common URL shortener domains
URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "rb.gy", "cutt.ly", "shorturl.at", "rebrand.ly",
    "tiny.cc", "bl.ink", "lnkd.in", "soo.gd", "v.gd",
}

# High-abuse / commonly phished TLDs
SUSPICIOUS_TLDS = {
    "xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "loan",
    "buzz", "vip", "icu", "work", "support", "cam", "cfd", "sbs",
}

# Phishing-related keywords often seen in fake QR links
SUSPICIOUS_KEYWORDS = {
    "login", "signin", "verify", "verification", "update", "kyc",
    "secure", "security", "banking", "refund", "cashback", "reward",
    "prize", "claim", "suspend", "suspended", "wallet", "otp", "pan",
    "aadhaar", "account", "confirm", "unlock",
}

# Major global & Indian brands commonly impersonated in QR phishing
PROTECTED_BRANDS: Dict[str, List[str]] = {
    "google": ["google.com", "google.co.in", "gmail.com"],
    "sbi": ["sbi.co.in", "onlinesbi.sbi", "onlinesbi.com"],
    "onlinesbi": ["onlinesbi.sbi", "onlinesbi.com"],
    "hdfcbank": ["hdfcbank.com"],
    "hdfc": ["hdfcbank.com", "hdfc.com"],
    "icicibank": ["icicibank.com"],
    "icici": ["icicibank.com"],
    "axisbank": ["axisbank.com"],
    "kotak": ["kotak.com"],
    "paytm": ["paytm.com"],
    "phonepe": ["phonepe.com"],
    "gpay": ["pay.google.com"],
    "npci": ["npci.org.in"],
    "bhim": ["bhimupi.org.in"],
    "uidai": ["uidai.gov.in"],
    "irctc": ["irctc.co.in"],
    "amazon": ["amazon.in", "amazon.com"],
    "flipkart": ["flipkart.com"],
    "paypal": ["paypal.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com"],
    "apple": ["apple.com", "icloud.com"],
    "facebook": ["facebook.com", "fb.com"],
    "instagram": ["instagram.com"],
    "whatsapp": ["whatsapp.com"],
    "netflix": ["netflix.com"],
    "airtel": ["airtel.in"],
    "jio": ["jio.com"],
    "zomato": ["zomato.com"],
    "swiggy": ["swiggy.com"],
}

_REQUEST_HEADERS = {
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) QRSecurityScanner/1.0"
}


def _to_naive_utc(dt: datetime) -> datetime:
    """Normalizes timezone-aware or naive datetimes to naive UTC for safe subtraction."""
    if dt.tzinfo is not None:
        return dt.astimezone(timezone.utc).replace(tzinfo=None)
    return dt


def unshorten_url(url: str, timeout: int = 5) -> Dict[str, Any]:
    """
    Follows HTTP redirects safely without downloading page content
    to reveal the final destination URL behind shorteners.
    """
    parsed_initial = urlparse(url)
    initial_host = (parsed_initial.hostname or "").lower()
    is_shortened = initial_host in URL_SHORTENERS

    try:
        resp = requests.head(
            url, allow_redirects=True, timeout=timeout, headers=_REQUEST_HEADERS
        )
        # Some servers block HEAD; fall back to a streamed GET without reading body
        if resp.status_code in (403, 405):
            resp = requests.get(
                url, allow_redirects=True, timeout=timeout, stream=True, headers=_REQUEST_HEADERS
            )
            resp.close()

        final_url = resp.url
        redirect_count = len(resp.history)
        final_host = (urlparse(final_url).hostname or "").lower()
        changed_domain = initial_host != final_host

        return {
            "checked": True,
            "is_shortener": is_shortened,
            "redirect_count": redirect_count,
            "final_url": final_url,
            "changed_domain": changed_domain,
            "status_code": resp.status_code,
            "error": None,
        }
    except requests.RequestException as e:
        return {
            "checked": False,
            "is_shortener": is_shortened,
            "redirect_count": 0,
            "final_url": url,
            "changed_domain": False,
            "status_code": None,
            "error": str(e),
        }


def check_ip_address(hostname: str) -> bool:
    """Returns True if the URL uses a raw IPv4/IPv6 address instead of a domain name."""
    if not hostname:
        return False
    clean_host = hostname.strip("[]")
    try:
        ipaddress.ip_address(clean_host)
        return True
    except ValueError:
        return False


def check_ssl_certificate(hostname: str, port: int = 443, timeout: int = 4) -> Dict[str, Any]:
    """Verifies whether the target host has a valid, non-expired SSL certificate."""
    if not hostname or check_ip_address(hostname):
        return {"valid": False, "reason": "No domain hostname for SSL check", "days_left": None}

    context = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with context.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                not_after_str = cert.get("notAfter")
                days_left = None
                if not_after_str:
                    # SSL cert date format: 'Dec 31 23:59:59 2026 GMT'
                    expires_at = datetime.strptime(not_after_str, "%b %d %H:%M:%S %Y %Z")
                    days_left = (expires_at - datetime.now(timezone.utc).replace(tzinfo=None)).days
                return {"valid": True, "reason": "Valid SSL certificate", "days_left": days_left}
    except ssl.SSLCertVerificationError as e:
        return {"valid": False, "reason": f"Invalid/Untrusted SSL certificate: {e.reason}", "days_left": None}
    except (socket.timeout, socket.gaierror, ConnectionRefusedError, OSError) as e:
        return {"valid": False, "reason": f"SSL connection failed: {str(e)}", "days_left": None}


def check_domain_age(registered_domain: str) -> Dict[str, Any]:
    """Uses WHOIS to find how old the domain is (newly registered domains are high risk)."""
    if not registered_domain:
        return {"checked": False, "age_days": None, "creation_date": None, "error": "Empty domain"}

    try:
        w = whois.whois(registered_domain)
        creation = w.creation_date

        if isinstance(creation, list):
            creation = min([c for c in creation if isinstance(c, datetime)], default=None)

        if not isinstance(creation, datetime):
            return {"checked": False, "age_days": None, "creation_date": None, "error": "WHOIS date unavailable"}

        now_utc = datetime.now(timezone.utc).replace(tzinfo=None)
        age_days = (now_utc - _to_naive_utc(creation)).days

        return {
            "checked": True,
            "age_days": max(age_days, 0),
            "creation_date": creation.strftime("%Y-%m-%d"),
            "error": None,
        }
    except Exception as e:
        return {"checked": False, "age_days": None, "creation_date": None, "error": str(e)}


def check_typosquatting(hostname: str, domain_label: str, registered_domain: str) -> Dict[str, Any]:
    """
    Detects:
      1. Brand impersonation in subdomains/hyphenated domains (e.g., sbi-kyc.xyz)
      2. Lookalike typosquatting via string similarity (e.g., paypa1.com, arnazon.in)
    """
    # Tokenize hostname by dots and hyphens to avoid false matches inside unrelated words
    tokens = set(re.split(r"[.\-_]+", hostname.lower()))

    for brand, official_domains in PROTECTED_BRANDS.items():
        # Skip check if this actually IS an official domain or its subdomain
        if any(
            registered_domain == off or hostname.endswith("." + off)
            for off in official_domains
        ):
            continue

        # Check 1: Brand keyword embedded as a token in an unofficial domain
        if brand in tokens:
            return {
                "is_typosquatting": True,
                "matched_brand": brand,
                "reason": f"Impersonates '{brand}' on unofficial domain '{registered_domain}'.",
            }

        # Check 2: Visual/character similarity against the main domain label (e.g., 'paypa1' vs 'paypal')
        if len(domain_label) >= 4 and len(brand) >= 4:
            similarity = SequenceMatcher(None, domain_label.lower(), brand).ratio()
            if 0.78 <= similarity < 1.0:
                return {
                    "is_typosquatting": True,
                    "matched_brand": brand,
                    "reason": f"Domain '{domain_label}' closely mimics '{brand}' (similarity {similarity:.0%}).",
                }

    return {"is_typosquatting": False, "matched_brand": None, "reason": None}


def analyze_url_heuristics(url: str) -> Dict[str, Any]:
    """
    Master heuristic analyzer for URLs.
    Runs redirect unshortening, IP checks, SSL, WHOIS domain age,
    TLD/keyword checks, and typosquatting detection.
    """
    warnings: List[str] = []
    heuristic_score = 0

    # 1. Unshorten / follow redirects
    redirect_info = unshorten_url(url)
    target_url = redirect_info["final_url"]
    parsed = urlparse(target_url)
    hostname = (parsed.hostname or "").lower()
    scheme = parsed.scheme.lower()

    if redirect_info["is_shortener"]:
        heuristic_score += 15
        if redirect_info["changed_domain"]:
            warnings.append(f"URL shortener redirects to: {target_url}")
        else:
            warnings.append("Uses a URL shortener to mask the true destination.")
    elif redirect_info["changed_domain"]:
        heuristic_score += 10
        warnings.append(f"URL redirects to a different domain: {hostname}")

    # 2. Raw IP address check
    uses_ip = check_ip_address(hostname)
    if uses_ip:
        heuristic_score += 35
        warnings.append(f"Uses a raw IP address ({hostname}) instead of a registered domain name.")

    # Extract domain components using tldextract
    ext = tldextract.extract(target_url)
    domain_label = ext.domain.lower()
    suffix = ext.suffix.lower()
    registered_domain = ext.top_domain_under_public_suffix.lower() if hasattr(ext, "top_domain_under_public_suffix") else (
        f"{domain_label}.{suffix}" if domain_label and suffix else hostname
    )

    # 3. HTTPS & SSL check
    ssl_info = {"valid": False, "reason": "Skipped (HTTP)", "days_left": None}
    if scheme != "https":
        heuristic_score += 20
        warnings.append("Connection is not encrypted (uses HTTP instead of HTTPS).")
    elif not uses_ip:
        ssl_info = check_ssl_certificate(hostname)
        if not ssl_info["valid"]:
            heuristic_score += 25
            warnings.append(f"SSL issue: {ssl_info['reason']}")

    # 4. WHOIS Domain Age check
    whois_info = {"checked": False, "age_days": None, "creation_date": None, "error": "Skipped (IP)"}
    if not uses_ip and registered_domain:
        whois_info = check_domain_age(registered_domain)
        if whois_info["checked"] and whois_info["age_days"] is not None:
            if whois_info["age_days"] < 30:
                heuristic_score += 35
                warnings.append(f"Newly registered domain ({whois_info['age_days']} days old)—high phishing risk.")
            elif whois_info["age_days"] < 90:
                heuristic_score += 15
                warnings.append(f"Relatively young domain ({whois_info['age_days']} days old).")

    # 5. Typosquatting & Brand Impersonation check
    typo_info = {"is_typosquatting": False, "matched_brand": None, "reason": None}
    if not uses_ip and domain_label:
        typo_info = check_typosquatting(hostname, domain_label, registered_domain)
        if typo_info["is_typosquatting"]:
            heuristic_score += 40
            warnings.append(typo_info["reason"])

    # 6. Suspicious TLD check
    tld_parts = set(suffix.split("."))
    bad_tlds = tld_parts.intersection(SUSPICIOUS_TLDS)
    if bad_tlds:
        heuristic_score += 15
        warnings.append(f"Uses high-risk top-level domain ('.{', .'.join(bad_tlds)}').")

    # 7. Suspicious phishing keywords in URL
    url_tokens = set(re.split(r"[^a-zA-Z0-9]+", target_url.lower()))
    found_keywords = sorted(url_tokens.intersection(SUSPICIOUS_KEYWORDS))
    if found_keywords:
        # Only add score if combined with other signals or multiple keywords appear
        pts = 15 if len(found_keywords) >= 2 else 5
        heuristic_score += pts
        warnings.append(f"Contains suspicious keywords: {', '.join(found_keywords)}.")

    return {
        "initial_url": url,
        "final_url": target_url,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "uses_ip": uses_ip,
        "redirect_info": redirect_info,
        "ssl_info": ssl_info,
        "whois_info": whois_info,
        "typosquatting": typo_info,
        "found_keywords": found_keywords,
        "heuristic_score": min(heuristic_score, 100),
        "warnings": warnings,
    }


# Standalone test block
if __name__ == "__main__":
    test_urls = [
        "https://www.google.com",
        "http://sbi-kyc-update-alert.xyz/login/verify",
        "http://192.168.1.50/paytm/refund",
        "https://paypa1-secure.com/account",
    ]

    for test_url in test_urls:
        print(f"\nAnalyzing: {test_url}")
        result = analyze_url_heuristics(test_url)
        print(f"  Final URL      : {result['final_url']}")
        print(f"  Heuristic Score: {result['heuristic_score']}/100")
        print(f"  Domain Age     : {result['whois_info'].get('age_days')} days")
        print(f"  SSL Valid      : {result['ssl_info'].get('valid')}")
        print("  Warnings:")
        for w in result["warnings"] or ["None"]:
            print(f"    - {w}")
        print("-" * 65)