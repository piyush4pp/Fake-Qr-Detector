import os
import base64
import sqlite3
from pathlib import Path
from datetime import datetime, timezone
from typing import Dict, Any, List, Optional

import requests


ROOT_DIR = Path(__file__).resolve().parent.parent
DB_PATH = ROOT_DIR / "data" / "qr_history.db"


def _utc_now_str() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")


def _get_connection() -> sqlite3.Connection:
    DB_PATH.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(DB_PATH, timeout=10)
    conn.row_factory = sqlite3.Row
    return conn


def init_db() -> None:
    """Initializes the SQLite database tables if they do not exist."""
    with _get_connection() as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS blacklist (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                indicator TEXT UNIQUE NOT NULL,
                indicator_type TEXT NOT NULL,
                reason TEXT NOT NULL,
                reported_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS scan_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                payload TEXT NOT NULL,
                payload_type TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                verdict TEXT NOT NULL,
                scanned_at TEXT NOT NULL
            )
            """
        )
        conn.commit()


def report_indicator(
    indicator: str,
    indicator_type: str = "URL",
    reason: str = "Reported by user as fake/malicious",
) -> bool:
    """
    Saves a malicious URL, domain, or UPI ID into the local blacklist.
    Returns True if newly added, False if already present or invalid.
    """
    if not indicator or not indicator.strip():
        return False

    init_db()
    clean_indicator = indicator.strip().lower()
    clean_type = indicator_type.strip().upper()

    try:
        with _get_connection() as conn:
            conn.execute(
                """
                INSERT INTO blacklist (indicator, indicator_type, reason, reported_at)
                VALUES (?, ?, ?, ?)
                """,
                (clean_indicator, clean_type, reason.strip(), _utc_now_str()),
            )
            conn.commit()
        return True
    except sqlite3.IntegrityError:
        # Already exists in blacklist
        return False


def check_local_blacklist(
    raw_payload: str,
    hostname: Optional[str] = None,
    upi_vpa: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Checks if the full payload, hostname/domain, or UPI VPA exists in the local blacklist.
    """
    init_db()
    candidates = []
    if raw_payload:
        candidates.append(raw_payload.strip().lower())
    if hostname:
        candidates.append(hostname.strip().lower())
    if upi_vpa:
        candidates.append(upi_vpa.strip().lower())

    candidates = list(dict.fromkeys(candidates))  # Deduplicate while preserving order
    if not candidates:
        return {"matched": False, "matches": []}

    placeholders = ",".join(["?"] * len(candidates))
    query = f"SELECT indicator, indicator_type, reason, reported_at FROM blacklist WHERE indicator IN ({placeholders})"

    with _get_connection() as conn:
        rows = conn.execute(query, candidates).fetchall()

    matches = [dict(row) for row in rows]
    return {
        "matched": len(matches) > 0,
        "matches": matches,
    }


def check_virustotal(
    url: str,
    api_key: Optional[str] = None,
    timeout: int = 5,
) -> Dict[str, Any]:
    """
    Optional VirusTotal API v3 lookup for URLs.
    Skips cleanly if no API key is provided (reads VT_API_KEY env var if api_key is None).
    """
    key = (api_key or os.getenv("VT_API_KEY", "")).strip()
    if not key:
        return {
            "checked": False,
            "malicious_count": 0,
            "suspicious_count": 0,
            "total_engines": 0,
            "error": "No VirusTotal API key configured (skipped).",
        }

    try:
        # VirusTotal v3 requires URL-safe base64 without trailing '='
        url_id = base64.urlsafe_b64encode(url.encode("utf-8")).decode("utf-8").rstrip("=")
        endpoint = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        headers = {"x-apikey": key}

        resp = requests.get(endpoint, headers=headers, timeout=timeout)
        if resp.status_code == 404:
            return {
                "checked": True,
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_engines": 0,
                "error": "URL not yet indexed in VirusTotal.",
            }
        if resp.status_code != 200:
            return {
                "checked": False,
                "malicious_count": 0,
                "suspicious_count": 0,
                "total_engines": 0,
                "error": f"VirusTotal HTTP {resp.status_code}",
            }

        stats = resp.json().get("data", {}).get("attributes", {}).get("last_analysis_stats", {})
        malicious = int(stats.get("malicious", 0))
        suspicious = int(stats.get("suspicious", 0))
        total = sum(int(v) for v in stats.values()) if stats else 0

        return {
            "checked": True,
            "malicious_count": malicious,
            "suspicious_count": suspicious,
            "total_engines": total,
            "error": None,
        }
    except requests.RequestException as e:
        return {
            "checked": False,
            "malicious_count": 0,
            "suspicious_count": 0,
            "total_engines": 0,
            "error": str(e),
        }


def analyze_threat_intel(
    raw_payload: str,
    payload_type: str,
    hostname: Optional[str] = None,
    upi_vpa: Optional[str] = None,
    vt_api_key: Optional[str] = None,
) -> Dict[str, Any]:
    """
    Unified threat intelligence check combining local SQLite blacklist
    and optional VirusTotal API lookup.
    """
    warnings: List[str] = []
    threat_score = 0

    local_res = check_local_blacklist(
        raw_payload=raw_payload,
        hostname=hostname,
        upi_vpa=upi_vpa,
    )

    if local_res["matched"]:
        threat_score += 85
        for m in local_res["matches"]:
            warnings.append(
                f"Blacklisted {m['indicator_type']} ('{m['indicator']}'): {m['reason']}"
            )

    vt_res = {
        "checked": False,
        "malicious_count": 0,
        "suspicious_count": 0,
        "total_engines": 0,
        "error": "Not a URL",
    }

    if payload_type == "URL":
        vt_res = check_virustotal(raw_payload, api_key=vt_api_key)
        if vt_res["checked"]:
            mal = vt_res["malicious_count"]
            susp = vt_res["suspicious_count"]
            if mal >= 2:
                threat_score += 85
                warnings.append(
                    f"VirusTotal flagged this URL as malicious ({mal}/{vt_res['total_engines']} security engines)."
                )
            elif mal == 1 or susp >= 2:
                threat_score += 45
                warnings.append(
                    f"VirusTotal reported suspicious activity ({mal} malicious, {susp} suspicious engines)."
                )

    return {
        "local_blacklist": local_res,
        "virustotal": vt_res,
        "threat_score": min(threat_score, 100),
        "warnings": warnings,
    }


def log_scan(payload: str, payload_type: str, risk_score: int, verdict: str) -> None:
    """Logs a completed QR scan into SQLite for history and analytics."""
    init_db()
    with _get_connection() as conn:
        conn.execute(
            """
            INSERT INTO scan_history (payload, payload_type, risk_score, verdict, scanned_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (payload, payload_type, int(risk_score), verdict, _utc_now_str()),
        )
        conn.commit()


def get_scan_history(limit: int = 50) -> List[Dict[str, Any]]:
    """Returns recent scan logs (newest first)."""
    init_db()
    with _get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, payload, payload_type, risk_score, verdict, scanned_at
            FROM scan_history
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_blacklist(limit: int = 50) -> List[Dict[str, Any]]:
    """Returns reported blacklist entries (newest first)."""
    init_db()
    with _get_connection() as conn:
        rows = conn.execute(
            """
            SELECT id, indicator, indicator_type, reason, reported_at
            FROM blacklist
            ORDER BY id DESC
            LIMIT ?
            """,
            (limit,),
        ).fetchall()
    return [dict(row) for row in rows]


def get_scan_stats() -> Dict[str, int]:
    """Returns summary counts for the Streamlit analytics dashboard."""
    init_db()
    with _get_connection() as conn:
        rows = conn.execute(
            "SELECT verdict, COUNT(*) as cnt FROM scan_history GROUP BY verdict"
        ).fetchall()

    stats = {"TOTAL": 0, "SAFE": 0, "SUSPICIOUS": 0, "DANGEROUS": 0}
    for row in rows:
        v = str(row["verdict"]).upper()
        c = int(row["cnt"])
        stats["TOTAL"] += c
        if v in stats:
            stats[v] += c
    return stats


# Standalone test block
if __name__ == "__main__":
    init_db()
    print(f"Database initialized at: {DB_PATH}")

    # 1. Add a sample scam UPI ID and fake domain to local blacklist
    report_indicator("refunddesk@okaxis", "UPI", "Known fake refund scam VPA")
    report_indicator("sbi-kyc-demo.xyz", "DOMAIN", "Reported phishing domain")

    # 2. Check threat intel against a blacklisted UPI
    res_upi = analyze_threat_intel(
        raw_payload="upi://pay?pa=refunddesk@okaxis&pn=Refund",
        payload_type="UPI",
        upi_vpa="refunddesk@okaxis",
    )
    print("\nUPI Threat Check:", res_upi)

    # 3. Check threat intel against a clean URL
    res_url = analyze_threat_intel(
        raw_payload="https://www.google.com",
        payload_type="URL",
        hostname="www.google.com",
    )
    print("\nClean URL Threat Check:", res_url)

    # 4. Log a sample scan & print stats
    log_scan("upi://pay?pa=refunddesk@okaxis", "UPI", 90, "DANGEROUS")
    print("\nScan Stats:", get_scan_stats())
    print("Recent History:", get_scan_history(limit=3))