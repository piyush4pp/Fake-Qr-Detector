import sys
from pathlib import Path
from typing import Dict, Any, List, Optional

# Ensure root directory is importable when running this file standalone
_ROOT_DIR = Path(__file__).resolve().parent.parent
if str(_ROOT_DIR) not in sys.path:
    sys.path.insert(0, str(_ROOT_DIR))

from modules.qr_decoder import decode_qr
from modules.payload_parser import parse_payload
from modules.url_heuristics import analyze_url_heuristics
from modules.ml_predictor import predict_url_ml
from modules.upi_analyzer import analyze_upi_qr
from modules.threat_db import analyze_threat_intel, check_local_blacklist, log_scan


def _assign_verdict(score: int) -> str:
    if score >= 60:
        return "DANGEROUS"
    if score >= 26:
        return "SUSPICIOUS"
    return "SAFE"


def _dedupe(items: List[str]) -> List[str]:
    return list(dict.fromkeys([i for i in items if i]))


def evaluate_payload(
    raw_payload: str,
    vt_api_key: Optional[str] = None,
    save_history: bool = True,
) -> Dict[str, Any]:
    """
    Runs the full security evaluation pipeline on a decoded QR payload string.
    Combines Payload Parser, URL Heuristics, ML Predictor, UPI Analyzer,
    and Threat Intelligence DB into a unified risk report.
    """
    parsed = parse_payload(raw_payload)
    payload_type = parsed["type"]

    if not parsed["valid"]:
        return {
            "success": False,
            "payload": raw_payload,
            "payload_type": "INVALID",
            "risk_score": 0,
            "verdict": "INVALID",
            "warnings": parsed["initial_warnings"],
            "info": [],
            "details": {},
            "error": "Empty or invalid QR payload.",
        }

    warnings: List[str] = list(parsed.get("initial_warnings", []))
    info: List[str] = []
    risk_score = 0
    analysis_details: Dict[str, Any] = {"parsed": parsed["details"]}

    # ------------------------------------------------------------------
    # CASE 1: Dangerous Executable URI Scheme (javascript:, intent:, etc.)
    # ------------------------------------------------------------------
    if payload_type == "DANGEROUS_SCHEME":
        risk_score = 90
        info.append(f"Detected scheme: {parsed['details'].get('scheme')}:")

    # ------------------------------------------------------------------
    # CASE 2: Web URL (Heuristics + ML Model + Threat Intel)
    # ------------------------------------------------------------------
    elif payload_type == "URL":
        url_details = parsed["details"]
        norm_url = url_details["normalized_url"]

        # 2A. Structural penalties from parser (@ credentials, punycode)
        structural_bonus = 0
        if url_details.get("has_embedded_credentials"):
            structural_bonus += 30
        if url_details.get("is_punycode"):
            structural_bonus += 30

        # 2B. Live URL Heuristics (unshortening, SSL, WHOIS, typosquatting)
        heuristics = analyze_url_heuristics(norm_url)
        final_url = heuristics["final_url"]
        final_hostname = heuristics["hostname"]
        h_score = heuristics["heuristic_score"]
        warnings.extend(heuristics["warnings"])

        # 2C. Machine Learning Classifier
        ml_res = predict_url_ml(final_url)
        ml_score = ml_res["ml_score"] if ml_res["available"] else 0
        if ml_res["available"] and ml_score >= 70:
            warnings.append(
                f"ML Phishing Classifier flagged this URL ({ml_score}% malicious probability)."
            )
        elif not ml_res["available"]:
            info.append("ML model unavailable (run train_model.py to enable ML scoring).")

        # 2D. Threat Intelligence (Local SQLite Blacklist + optional VirusTotal)
        threat_res = analyze_threat_intel(
            raw_payload=final_url,
            payload_type="URL",
            hostname=final_hostname,
            vt_api_key=vt_api_key,
        )
        # Also check initial URL/hostname in local blacklist if a shortener redirected
        if final_url != norm_url:
            initial_bl = check_local_blacklist(
                raw_payload=norm_url,
                hostname=url_details.get("hostname"),
            )
            if initial_bl["matched"]:
                threat_res["threat_score"] = max(threat_res["threat_score"], 85)
                for m in initial_bl["matches"]:
                    threat_res["warnings"].append(
                        f"Blacklisted initial link ('{m['indicator']}'): {m['reason']}"
                    )

        warnings.extend(threat_res["warnings"])
        t_score = threat_res["threat_score"]

        # Combine scores cleanly
        if ml_res["available"]:
            combined_base = round(0.60 * h_score + 0.40 * ml_score) + structural_bonus
            # Prevent a high-confidence ML detection from being overly diluted
            if ml_score >= 80:
                combined_base = max(combined_base, 55)
        else:
            combined_base = h_score + structural_bonus

        risk_score = min(100, max(combined_base, t_score))

        # Useful context info for UI
        if heuristics["whois_info"].get("checked"):
            info.append(
                f"Domain age: {heuristics['whois_info']['age_days']} days "
                f"(Registered: {heuristics['whois_info']['creation_date']})"
            )
        if heuristics["ssl_info"].get("valid"):
            info.append("Valid HTTPS SSL certificate verified.")
        if ml_res["available"]:
            info.append(f"ML Model Score: {ml_score}% ({ml_res['prediction']})")

        analysis_details["heuristics"] = heuristics
        analysis_details["ml"] = ml_res
        analysis_details["threat_intel"] = threat_res

    # ------------------------------------------------------------------
    # CASE 3: UPI Payment QR (UPI Analyzer + Threat Intel)
    # ------------------------------------------------------------------
    elif payload_type == "UPI":
        upi_res = analyze_upi_qr(parsed["raw_payload"])
        warnings.extend(upi_res["warnings"])
        info.extend(upi_res["info"])

        threat_res = analyze_threat_intel(
            raw_payload=parsed["raw_payload"],
            payload_type="UPI",
            upi_vpa=upi_res.get("payee_vpa"),
            vt_api_key=vt_api_key,
        )
        warnings.extend(threat_res["warnings"])

        u_score = upi_res["upi_score"]
        t_score = threat_res["threat_score"]
        risk_score = min(100, max(u_score, t_score) + (10 if u_score > 0 and t_score > 0 else 0))

        analysis_details["upi"] = upi_res
        analysis_details["threat_intel"] = threat_res

    # ------------------------------------------------------------------
    # CASE 4: Wi-Fi Configuration QR
    # ------------------------------------------------------------------
    elif payload_type == "WIFI":
        wifi_info = parsed["details"]
        auth = (wifi_info.get("auth_type") or "").lower()
        info.append(f"Network SSID: {wifi_info.get('ssid') or 'Unknown'} (Security: {auth.upper() or 'OPEN'})")
        if not auth or auth == "nopass":
            risk_score = 35
        else:
            risk_score = 5

    # ------------------------------------------------------------------
    # CASE 5: Device Action Triggers (tel:, smsto:, mailto:, geo:)
    # ------------------------------------------------------------------
    elif payload_type == "ACTION":
        action = parsed["details"].get("action", "")
        info.append(f"Action: {action} -> {parsed['details'].get('target')}")
        risk_score = 30 if action in ("tel", "sms", "smsto") else 10

    # ------------------------------------------------------------------
    # CASE 6: Plain Text / vCard
    # ------------------------------------------------------------------
    else:
        threat_res = analyze_threat_intel(
            raw_payload=parsed["raw_payload"],
            payload_type=payload_type,
        )
        warnings.extend(threat_res["warnings"])
        risk_score = threat_res["threat_score"]
        info.append(f"Payload length: {len(parsed['raw_payload'])} characters.")

    risk_score = max(0, min(100, int(risk_score)))
    verdict = _assign_verdict(risk_score)
    clean_warnings = _dedupe(warnings)
    clean_info = _dedupe(info)

    if save_history:
        log_scan(
            payload=parsed["raw_payload"],
            payload_type=payload_type,
            risk_score=risk_score,
            verdict=verdict,
        )

    return {
        "success": True,
        "payload": parsed["raw_payload"],
        "payload_type": payload_type,
        "risk_score": risk_score,
        "verdict": verdict,
        "warnings": clean_warnings,
        "info": clean_info,
        "details": analysis_details,
        "error": None,
    }


def analyze_qr_image(
    image_input: Any,
    vt_api_key: Optional[str] = None,
    save_history: bool = True,
) -> Dict[str, Any]:
    """
    End-to-end pipeline: Decodes a QR image and runs full security evaluation.
    """
    decode_res = decode_qr(image_input)
    if not decode_res["success"]:
        return {
            "success": False,
            "decode_method": None,
            "payload": None,
            "payload_type": None,
            "risk_score": 0,
            "verdict": "DECODE_FAILED",
            "warnings": [],
            "info": [],
            "details": {},
            "error": decode_res["error"],
        }

    eval_res = evaluate_payload(
        raw_payload=decode_res["payload"],
        vt_api_key=vt_api_key,
        save_history=save_history,
    )
    eval_res["decode_method"] = decode_res["method"]
    return eval_res


# Standalone end-to-end test block
if __name__ == "__main__":
    import qrcode

    print("=== TEST 1: Safe QR Image (google.com) ===")
    safe_img = qrcode.make("https://www.google.com").get_image()
    r1 = analyze_qr_image(safe_img, save_history=False)
    print(f"Verdict: {r1['verdict']} ({r1['risk_score']}/100) | Type: {r1['payload_type']}")
    print("Info:", r1["info"])

    print("\n=== TEST 2: Phishing QR Image (fake SBI KYC) ===")
    phish_img = qrcode.make("http://sbi-kyc-update-2026.xyz/login/verify").get_image()
    r2 = analyze_qr_image(phish_img, save_history=False)
    print(f"Verdict: {r2['verdict']} ({r2['risk_score']}/100) | Type: {r2['payload_type']}")
    for w in r2["warnings"]:
        print("  -", w)

    print("\n=== TEST 3: Fake UPI Refund QR Payload ===")
    r3 = evaluate_payload(
        "upi://pay?pa=scammer99@okaxis&pn=Flipkart%20Refund&am=4999&cu=INR&tn=Claim%20Cashback",
        save_history=False,
    )
    print(f"Verdict: {r3['verdict']} ({r3['risk_score']}/100) | Type: {r3['payload_type']}")
    for w in r3["warnings"]:
        print("  -", w)

    print("\n=== TEST 4: Dangerous URI Scheme ===")
    r4 = evaluate_payload("javascript:alert('hacked')", save_history=False)
    print(f"Verdict: {r4['verdict']} ({r4['risk_score']}/100) | Type: {r4['payload_type']}")
    for w in r4["warnings"]:
        print("  -", w)