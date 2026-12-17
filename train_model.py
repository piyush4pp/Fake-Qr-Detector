import sys
from pathlib import Path
import numpy as np
import pandas as pd
import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, classification_report

from modules.ml_predictor import extract_url_features


ROOT_DIR = Path(__file__).resolve().parent
DATA_PATH = ROOT_DIR / "data" / "urls_dataset.csv"
MODEL_DIR = ROOT_DIR / "models"
MODEL_PATH = MODEL_DIR / "phishing_model.pkl"


def _get_builtin_starter_dataset() -> pd.DataFrame:
    """
    Built-in starter dataset so the project runs immediately out of the box.
    Replace/augment by placing a Kaggle URL CSV at data/urls_dataset.csv.
    """
    safe_urls = [
        "https://www.google.com", "https://www.youtube.com", "https://github.com/login",
        "https://www.amazon.in", "https://www.flipkart.com", "https://www.wikipedia.org",
        "https://www.onlinesbi.sbi", "https://www.hdfcbank.com", "https://www.icicibank.com",
        "https://paytm.com", "https://www.phonepe.com", "https://www.npci.org.in",
        "https://www.irctc.co.in", "https://uidai.gov.in", "https://www.microsoft.com",
        "https://www.apple.com", "https://www.netflix.com", "https://www.linkedin.com",
        "https://stackoverflow.com/questions", "https://docs.python.org/3/",
        "https://streamlit.io", "https://www.kaggle.com/datasets", "https://www.zomato.com",
        "https://www.swiggy.com", "https://www.airtel.in", "https://www.jio.com",
        "https://mail.google.com", "https://drive.google.com", "https://www.bbc.com/news",
        "https://www.coursera.org", "https://www.udemy.com", "https://www.axisbank.com",
        "https://www.kotak.com", "https://www.paypal.com", "https://www.instagram.com",
        "https://www.whatsapp.com", "https://www.reddit.com", "https://www.medium.com",
        "https://www.spotify.com", "https://www.canva.com", "https://www.zoom.us",
        "https://www.adobe.com", "https://www.oracle.com", "https://www.ibm.com",
        "https://www.tcs.com", "https://www.infosys.com", "https://www.wipro.com",
        "https://nptel.ac.in", "https://www.iitb.ac.in", "https://www.nic.in",
    ]

    malicious_urls = [
        "http://sbi-kyc-update-2026.xyz/login",
        "http://onlinesbi-verify-pan.top/secure/login.php",
        "http://hdfc-account-unlock.tk/verify?user=8821",
        "http://paytm-cashback-reward-claim.xyz/otp",
        "http://192.168.1.55/banking/login.html",
        "http://103.45.22.19/verify-kyc/index.php",
        "https://paypa1-security-alert.com/signin",
        "http://arnazon-prize-winner-2026.click/claim",
        "http://google-drive-share-doc.ml/login?id=44129",
        "http://phonepe-refund-support.ga/upi-verify",
        "http://gpay-reward-claim-now.cf/confirm?amt=4999",
        "http://aadhaar-update-portal-online.xyz/kyc",
        "http://irctc-ticket-refund-alert.buzz/login",
        "https://www.google.com@evil-phish-site.xyz/steal",
        "http://bit.ly/3fake-kyc-verify-now",
        "http://tinyurl.com/claim-free-prize-991",
        "http://icici-netbanking-secure-login.work/auth",
        "http://axisbank-card-blocked-alert.icu/unlock",
        "http://netflix-payment-failed-update.top/billing",
        "http://whatsapp-web-verify-qr-code.xyz/session",
        "http://instagram-copyright-appeal-form.ml/signin",
        "http://apple-id-locked-verify-immediately.cfd/login",
        "http://microsoft-365-password-expire.sbs/reset",
        "http://flipkart-big-billion-free-gift.vip/claim",
        "http://zomato-partner-refund-desk.xyz/wallet",
        "http://185.220.101.4/admin/verify_otp.php",
        "http://45.133.1.99/secure/bank/update_pin",
        "http://free-jio-recharge-599-offer.top/activate",
        "http://airtel-5g-upgrade-sim-kyc.xyz/confirm",
        "http://npci-bhim-upi-cashback-2026.click/pay",
        "http://kotak-mahindra-kyc-suspend-alert.ga/verify",
        "http://amazon-in-order-cancelled-refund.loan/login",
        "http://secure-login-sbi-co-in-update.xyz/otp",
        "http://verify-account-paypal-support-desk.tk/confirm",
        "http://uidai-gov-in-aadhaar-update-2026.xyz/form",
        "http://paytm-wallet-kyc-expired-renew.buzz/auth",
        "http://hdfcbank-credit-card-points-redeem.icu/login",
        "http://login-facebook-security-check-alert.top/id",
        "http://swiggy-order-refund-instant-credit.cf/upi",
        "http://coursera-free-certificate-login.xyz/account",
        "http://172.16.254.1/portal/signin.php?next=bank",
        "http://10.0.0.88/verify_account_kyc/index.html",
        "http://update-pan-link-aadhaar-penalty.xyz/pay",
        "http://sbi-yono-account-block-warning.top/unlock",
        "http://gpay-scratch-card-winner-5000.work/claim",
        "http://phonepe-merchant-qr-reactivate.xyz/verify",
        "http://icicibank-kyc-pending-update-now.click/login",
        "http://onlinesbi-reward-points-convert-cash.vip/otp",
        "http://bit.ly/sbi-kyc-urgent-2026",
        "http://cutt.ly/free-iphone-claim-now",
    ]

    df_safe = pd.DataFrame({"url": safe_urls, "label": 0})
    df_bad = pd.DataFrame({"url": malicious_urls, "label": 1})
    return pd.concat([df_safe, df_bad], ignore_index=True)


def _load_kaggle_csv(csv_path: Path) -> pd.DataFrame:
    """Loads common Kaggle phishing URL CSV formats and standardizes to (url, label)."""
    df = pd.read_csv(csv_path)
    cols_lower = {c.lower(): c for c in df.columns}

    # Find URL column
    url_col = cols_lower.get("url") or cols_lower.get("urls") or df.columns[0]
    # Find label column
    label_col = (
        cols_lower.get("label")
        or cols_lower.get("type")
        or cols_lower.get("status")
        or cols_lower.get("class")
        or df.columns[1]
    )

    df = df[[url_col, label_col]].dropna().copy()
    df.columns = ["url", "raw_label"]

    def map_label(val) -> int:
        s = str(val).strip().lower()
        if s in ("0", "benign", "good", "safe", "legitimate"):
            return 0
        return 1  # phishing, malicious, bad, malware, defacement, 1

    df["label"] = df["raw_label"].apply(map_label)

    # Cap huge Kaggle datasets at 50,000 rows so training completes in seconds
    if len(df) > 50000:
        df = df.sample(n=50000, random_state=42)

    return df[["url", "label"]]


def train():
    if DATA_PATH.exists():
        print(f"Loading dataset from: {DATA_PATH}")
        df = _load_kaggle_csv(DATA_PATH)
    else:
        print("No CSV found at data/urls_dataset.csv — using built-in starter dataset.")
        print("(Tip: You can drop a Kaggle dataset at data/urls_dataset.csv anytime and re-run.)")
        df = _get_builtin_starter_dataset()

    print(f"Total samples: {len(df)} (Safe: {(df['label'] == 0).sum()}, Malicious: {(df['label'] == 1).sum()})")
    print("Extracting lexical URL features...")

    X = np.array([extract_url_features(u) for u in df["url"]], dtype=float)
    y = df["label"].to_numpy(dtype=int)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    print("Training RandomForestClassifier...")
    model = RandomForestClassifier(
        n_estimators=150,
        max_depth=18,
        random_state=42,
        n_jobs=-1,
    )
    model.fit(X_train, y_train)

    y_pred = model.predict(X_test)
    acc = accuracy_score(y_test, y_pred)
    print(f"\nModel Accuracy: {acc:.2%}")
    print("\nClassification Report:")
    print(classification_report(y_test, y_pred, target_names=["Safe (0)", "Malicious (1)"]))

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(model, MODEL_PATH)
    print(f"Saved trained model to: {MODEL_PATH}")


if __name__ == "__main__":
    # Ensure root directory is in sys.path when executed directly
    if str(ROOT_DIR) not in sys.path:
        sys.path.insert(0, str(ROOT_DIR))
    train()