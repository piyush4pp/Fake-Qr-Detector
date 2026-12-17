from pathlib import Path
import qrcode


OUT_DIR = Path(__file__).resolve().parent / "test_qrs"

TEST_CASES = {
    "01_safe_google.png": "https://www.google.com",
    "02_safe_upi_merchant.png": (
        "upi://pay?pa=sharmakiranas@okicici&pn=Sharma%20Kirana%20Store&mc=5411&cu=INR"
    ),
    "03_suspicious_open_wifi.png": "WIFI:T:nopass;S:Free_Public_Airport_WiFi;;",
    "04_fake_phish_sbi_kyc.png": "http://sbi-kyc-update-2026.xyz/login/verify",
    "05_fake_upi_refund_scam.png": (
        "upi://pay?pa=helpline9981@okaxis&pn=Amazon%20Refund%20Desk&am=4999&cu=INR&tn=Scan%20to%20receive%20cashback"
    ),
    "06_dangerous_js_scheme.png": "javascript:alert('QR_Exploit_Test')",
}


def generate():
    OUT_DIR.mkdir(parents=True, exist_ok=True)
    print(f"Generating test QR codes in: {OUT_DIR}\n")

    for filename, payload in TEST_CASES.items():
        img = qrcode.make(payload)
        file_path = OUT_DIR / filename
        img.save(file_path)
        print(f"  [OK] {filename:<32} -> {payload}")

    print("\nDone! You can upload these PNGs in the Streamlit app.")


if __name__ == "__main__":
    generate()