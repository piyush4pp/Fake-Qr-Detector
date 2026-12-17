import sys
sys.stdout.reconfigure(encoding="utf-8")
import re
from urllib.parse import urlparse, parse_qs, unquote_plus
from typing import Dict, Any, List, Optional


# Standard UPI VPA format: username@bankhandle
_VPA_REGEX = re.compile(r"^[a-zA-Z0-9.\-_]{2,256}@[a-zA-Z0-9]{2,64}$")

# Common legitimate NPCI-approved PSP handles in India
KNOWN_PSP_HANDLES = {
    "okaxis", "okhdfcbank", "okicici", "oksbi",
    "ybl", "ibl", "axl",
    "paytm", "ptyes", "ptaxis", "pthdfc", "ptsbi",
    "upi", "apl", "rapl", "yapl",
    "waaxis", "wahdfcbank", "waicici", "wasbi",
    "icici", "hdfcbank", "sbi", "axisbank", "kotak", "barodampay",
    "indus", "federal", "yesbank", "idbi", "aubank", "kbl",
    "jupiteraxis", "sliceaxis", "naviaxis", "superyes", "fam",
    "cred", "freecharge", "airtel", "jio", "postbank", "ikwik",
    "pingpay", "pnb", "boi", "cnrb", "unionbank", "indianbank",
}

# Social-engineering words scammers use in Payee Name (pn), Note (tn), or VPA
SCAM_KEYWORDS = {
    "refund", "cashback", "prize", "lottery", "winner", "reward",
    "claim", "kyc", "support", "customercare", "customer", "helpline",
    "verify", "verification", "blocked", "unblock", "bonus", "gift",
    "receive", "credit", "jackpot", "olx", "courier", "army", "otp",
}

# Major brands frequently impersonated in fake UPI QRs
IMPERSONATED_BRANDS = {
    "amazon", "flipkart", "paytm", "phonepe", "gpay", "google",
    "sbi", "hdfc", "icici", "axis", "kotak", "npci", "bhim",
    "zomato", "swiggy", "airtel", "jio", "irctc", "uidai", "rbi",
}


def _clean_param(params: Dict[str, List[str]], key: str) -> str:
    val = params.get(key, [""])[0]
    return unquote_plus(val).strip()


def analyze_upi_qr(raw_upi_payload: str) -> Dict[str, Any]:
    """
    Analyzes a UPI QR string (upi://pay?... or upi://mandate?...)
    for payment fraud patterns and deceptive fields.
    """
    warnings: List[str] = []
    info: List[str] = []
    upi_score = 0

    if not raw_upi_payload or not raw_upi_payload.strip().lower().startswith("upi://"):
        return {
            "valid_upi": False,
            "action": None,
            "payee_vpa": None,
            "vpa_handle": None,
            "payee_name": None,
            "amount": None,
            "currency": None,
            "note": None,
            "merchant_code": None,
            "is_signed": False,
            "upi_score": 0,
            "warnings": ["Not a valid UPI URI."],
            "info": [],
        }

    parsed = urlparse(raw_upi_payload.strip())
    action = parsed.netloc.lower()  # 'pay' or 'mandate'
    # Normalize query keys to lowercase for safe parsing
    raw_params = parse_qs(parsed.query, keep_blank_values=True)
    params = {k.lower(): v for k, v in raw_params.items()}

    payee_vpa = _clean_param(params, "pa")
    payee_name = _clean_param(params, "pn")
    amount_str = _clean_param(params, "am")
    currency = _clean_param(params, "cu") or "INR"
    note = _clean_param(params, "tn")
    merchant_code = _clean_param(params, "mc") or None
    signature = _clean_param(params, "sign")
    embedded_url = _clean_param(params, "url")

    is_signed = bool(signature)
    vpa_handle = ""

    # 1. Check UPI Action Type (AutoPay Mandate vs One-Time Pay)
    if action == "mandate":
        upi_score += 55
        warnings.append(
            "UPI AutoPay Mandate detected ('upi://mandate')! This authorizes recurring auto-debits from your bank."
        )
    elif action != "pay":
        upi_score += 25
        warnings.append(f"Unusual UPI action type ('upi://{action}'). Verify carefully.")

    # 2. Validate VPA / UPI ID ('pa')
    if not payee_vpa:
        upi_score += 50
        warnings.append("Missing Payee UPI ID ('pa')—malformed or tampered payment QR.")
    elif not _VPA_REGEX.match(payee_vpa):
        upi_score += 45
        warnings.append(f"Invalid UPI ID format ('{payee_vpa}').")
    else:
        vpa_user, vpa_handle = payee_vpa.lower().split("@", 1)
        if vpa_handle not in KNOWN_PSP_HANDLES:
            upi_score += 10
            warnings.append(f"Uncommon UPI bank handle '@{vpa_handle}'—confirm recipient identity.")

    # 3. Validate Pre-filled Amount ('am')
    parsed_amount: Optional[float] = None
    if amount_str:
        try:
            parsed_amount = float(amount_str)
            if parsed_amount <= 0:
                upi_score += 20
                warnings.append(f"Suspicious non-positive amount ('{amount_str}').")
            else:
                upi_score += 15
                info.append(
                    f"Pre-filled debit amount: ₹{parsed_amount:,.2f}. "
                    "Remember: Scanning a UPI QR ONLY sends money—it can NEVER receive refunds or prizes."
                )
        except ValueError:
            upi_score += 25
            warnings.append(f"Invalid amount value ('{amount_str}') in QR.")

    # 4. Currency check
    if currency.upper() != "INR":
        upi_score += 20
        warnings.append(f"Non-INR currency specified ('{currency}').")

    # 5. Scam / Social-Engineering Keywords in Payee Name, Note, or VPA
    combined_text = f"{payee_name} {note} {payee_vpa.split('@')[0] if '@' in payee_vpa else ''}".lower()
    tokens = set(re.split(r"[^a-zA-Z0-9]+", combined_text))
    matched_scam_words = sorted(tokens.intersection(SCAM_KEYWORDS))

    if matched_scam_words:
        pts = 50 if len(matched_scam_words) >= 2 else 35
        upi_score += pts
        warnings.append(
            f"High-risk scam keywords detected ({', '.join(matched_scam_words)}): "
            "Scammers often trick victims into scanning 'pay' QRs claiming refunds, KYC, or prizes."
        )

    # 6. Brand Impersonation on Unverified / Personal P2P Account
    matched_brands = sorted(tokens.intersection(IMPERSONATED_BRANDS))
    if matched_brands and not merchant_code and not is_signed:
        upi_score += 30
        warnings.append(
            f"Claims brand name ({', '.join(matched_brands)}) without a verified Merchant Code (mc) or NPCI signature."
        )

    # 7. Missing Payee Name
    if not payee_name:
        upi_score += 15
        warnings.append("Payee Name ('pn') is missing—recipient identity is hidden.")

    # 8. Embedded external URL inside UPI string
    if embedded_url:
        upi_score += 15
        warnings.append(f"Contains an embedded external URL parameter: {embedded_url}")

    # 9. Informational context about merchant verification
    if merchant_code:
        info.append(f"Merchant Category Code (MCC): {merchant_code}")
    else:
        info.append("No Merchant Code ('mc')—appears to be a personal/P2P UPI ID.")

    if is_signed:
        info.append("Includes NPCI digital signature ('sign').")

    return {
        "valid_upi": bool(payee_vpa and _VPA_REGEX.match(payee_vpa)),
        "action": action,
        "payee_vpa": payee_vpa or None,
        "vpa_handle": vpa_handle or None,
        "payee_name": payee_name or None,
        "amount": parsed_amount,
        "currency": currency.upper(),
        "note": note or None,
        "merchant_code": merchant_code,
        "is_signed": is_signed,
        "upi_score": min(upi_score, 100),
        "warnings": warnings,
        "info": info,
    }


# Standalone test block
if __name__ == "__main__":
    test_qrs = [
        # 1. Legitimate shopkeeper QR
        "upi://pay?pa=sharmakiranas@okicici&pn=Sharma%20Kirana%20Store&mc=5411&cu=INR",
        # 2. Friend payment QR with fixed split amount
        "upi://pay?pa=rohit.kumar@ybl&pn=Rohit%20Kumar&am=250&cu=INR&tn=Dinner%20Split",
        # 3. Classic fake refund/cashback scam QR
        "upi://pay?pa=helpline9981@okaxis&pn=Amazon%20Refund%20Desk&am=4999&cu=INR&tn=Scan%20to%20receive%20cashback",
        # 4. Deceptive AutoPay Mandate QR
        "upi://mandate?pa=fastloan88@axl&pn=Instant%20KYC%20Verify&am=15000&cu=INR&tn=Claim%20Reward",
    ]

    for qr in test_qrs:
        print(f"\nUPI QR: {qr}")
        res = analyze_upi_qr(qr)
        print(f"  Payee     : {res['payee_name']} ({res['payee_vpa']})")
        print(f"  Action    : upi://{res['action']} | Amount: {res['amount']} {res['currency']}")
        print(f"  UPI Score : {res['upi_score']}/100")
        print("  Warnings  :")
        for w in res["warnings"] or ["None"]:
            print(f"    - {w}")
        print("  Info      :")
        for i in res["info"]:
            print(f"    * {i}")
        print("-" * 65)