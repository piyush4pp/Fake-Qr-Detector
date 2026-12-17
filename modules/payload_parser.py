import re
from urllib.parse import urlparse, parse_qs
from typing import Dict, Any, Optional


# Common domain pattern for bare links without http/https (e.g., "bit.ly/abc" or "www.example.com")
_BARE_URL_PATTERN = re.compile(
    r"^(?:www\.)?[a-zA-Z0-9-]+(?:\.[a-zA-Z0-9-]+)+(?::\d+)?(?:/[^\s]*)?$",
    re.IGNORECASE,
)

# Dangerous or high-risk URI schemes that should immediately raise suspicion
_HIGH_RISK_SCHEMES = ("javascript:", "data:", "vbscript:", "file:", "intent:")


def _parse_wifi(payload: str) -> Dict[str, Optional[str]]:
    """Parses standard WIFI QR format: WIFI:T:WPA;S:MySSID;P:MyPass;H:false;;"""
    wifi_data: Dict[str, Optional[str]] = {
        "auth_type": None,
        "ssid": None,
        "password": None,
        "hidden": None,
    }
    body = payload[5:]  # Strip 'WIFI:'
    # Match key:value pairs separated by unescaped semicolons
    fields = re.findall(r"(T|S|P|H):((?:\\.|[^;])*)", body)
    key_map = {"T": "auth_type", "S": "ssid", "P": "password", "H": "hidden"}
    for key, val in fields:
        clean_val = val.replace("\\;", ";").replace("\\:", ":").replace("\\\\", "\\")
        wifi_data[key_map[key]] = clean_val
    return wifi_data


def _parse_url_details(url: str) -> Dict[str, Any]:
    """Extracts host, scheme, path, query, and basic structural flags from a URL."""
    parsed = urlparse(url)
    hostname = (parsed.hostname or "").lower()
    return {
        "normalized_url": url,
        "scheme": parsed.scheme.lower(),
        "hostname": hostname,
        "port": parsed.port,
        "path": parsed.path or "/",
        "query": parsed.query,
        "has_embedded_credentials": bool(parsed.username or parsed.password),
        "is_punycode": "xn--" in hostname,
    }


def parse_payload(raw_payload: Optional[str]) -> Dict[str, Any]:
    """
    Classifies a decoded QR string and extracts structured metadata.

    Payload Types returned:
      - URL              : Web links (http, https, or bare domains like bit.ly/xyz)
      - UPI              : Indian UPI payment URIs (upi://pay?..., upi://mandate?...)
      - WIFI             : Wi-Fi auto-connect payloads
      - DANGEROUS_SCHEME : High-risk schemes (javascript:, intent:, data:, file:)
      - ACTION           : Device triggers (tel:, smsto:, mailto:, geo:)
      - VCARD            : Contact card (BEGIN:VCARD)
      - TEXT             : Plain text or unrecognized format
      - INVALID          : Empty or None input
    """
    if not raw_payload or not isinstance(raw_payload, str) or not raw_payload.strip():
        return {
            "valid": False,
            "type": "INVALID",
            "raw_payload": raw_payload,
            "details": {},
            "initial_warnings": ["Decoded payload is empty."],
        }

    text = raw_payload.strip()
    lower_text = text.lower()
    warnings = []

    # 1. Dangerous / Executable URI Schemes
    if lower_text.startswith(_HIGH_RISK_SCHEMES):
        scheme = lower_text.split(":", 1)[0]
        warnings.append(f"High-risk URI scheme detected ('{scheme}:'). Can trigger scripts or app exploits.")
        return {
            "valid": True,
            "type": "DANGEROUS_SCHEME",
            "raw_payload": text,
            "details": {"scheme": scheme},
            "initial_warnings": warnings,
        }

    # 2. UPI Payment QR Codes
    if lower_text.startswith("upi://"):
        parsed = urlparse(text)
        params = {k: v[0] if len(v) == 1 else v for k, v in parse_qs(parsed.query).items()}
        return {
            "valid": True,
            "type": "UPI",
            "raw_payload": text,
            "details": {
                "action": parsed.netloc.lower(),  # e.g., 'pay' or 'mandate'
                "params": params,
            },
            "initial_warnings": warnings,
        }

    # 3. Standard HTTP / HTTPS URLs
    if lower_text.startswith(("http://", "https://")):
        details = _parse_url_details(text)
        if details["has_embedded_credentials"]:
            warnings.append("URL contains '@' credentials—common trick to disguise the real domain.")
        if details["is_punycode"]:
            warnings.append("Domain uses Punycode ('xn--')—possible lookalike homograph attack.")
        return {
            "valid": True,
            "type": "URL",
            "raw_payload": text,
            "details": details,
            "initial_warnings": warnings,
        }

    # 4. Bare URLs without protocol (e.g., "www.sbi.co.in" or "bit.ly/3xYz")
    if " " not in text and _BARE_URL_PATTERN.match(text):
        normalized = f"http://{text}"
        details = _parse_url_details(normalized)
        warnings.append("QR link omits 'https://'—protocol defaults to unencrypted HTTP.")
        if details["is_punycode"]:
            warnings.append("Domain uses Punycode ('xn--')—possible lookalike homograph attack.")
        return {
            "valid": True,
            "type": "URL",
            "raw_payload": text,
            "details": details,
            "initial_warnings": warnings,
        }

    # 5. Wi-Fi Configuration QR
    if text.upper().startswith("WIFI:"):
        wifi_info = _parse_wifi(text)
        if not wifi_info.get("auth_type") or wifi_info.get("auth_type", "").lower() == "nopass":
            warnings.append("QR connects to an open/unencrypted Wi-Fi network.")
        return {
            "valid": True,
            "type": "WIFI",
            "raw_payload": text,
            "details": wifi_info,
            "initial_warnings": warnings,
        }

    # 6. Contact Card (vCard)
    if text.upper().startswith("BEGIN:VCARD"):
        return {
            "valid": True,
            "type": "VCARD",
            "raw_payload": text,
            "details": {"length": len(text)},
            "initial_warnings": warnings,
        }

    # 7. Device Action Triggers (Phone, SMS, Email, Geo)
    if lower_text.startswith(("tel:", "sms:", "smsto:", "mailto:", "geo:")):
        action_type = lower_text.split(":", 1)[0]
        if action_type in ("sms", "smsto", "tel"):
            warnings.append(f"QR triggers a phone/SMS action ('{action_type}:')—verify before confirming.")
        return {
            "valid": True,
            "type": "ACTION",
            "raw_payload": text,
            "details": {"action": action_type, "target": text.split(":", 1)[1]},
            "initial_warnings": warnings,
        }

    # 8. Plain Text fallback
    return {
        "valid": True,
        "type": "TEXT",
        "raw_payload": text,
        "details": {"length": len(text)},
        "initial_warnings": warnings,
    }


# Standalone test block
if __name__ == "__main__":
    test_samples = [
        "https://google.com",
        "https://sbi.co.in@fake-kyc-portal.xyz/login",
        "bit.ly/3fakeLink",
        "upi://pay?pa=refunddesk@okaxis&pn=Customer%20Care&am=4999&cu=INR&tn=Cashback",
        "WIFI:T:WPA;S:FreeAirportWiFi;P:12345678;;",
        "javascript:alert('xss')",
        "smsto:+919876543210:Confirm OTP",
        "Just some plain text ticket ID #4821",
    ]

    for sample in test_samples:
        res = parse_payload(sample)
        print(f"[{res['type']}] -> {sample}")
        print(f"   Details : {res['details']}")
        if res["initial_warnings"]:
            print(f"   Warnings: {res['initial_warnings']}")
        print("-" * 60)