from pathlib import Path
from typing import Optional

import uvicorn
from fastapi import FastAPI, File, Form, UploadFile, HTTPException
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from pydantic import BaseModel

from modules.risk_engine import analyze_qr_image, evaluate_payload
from modules.threat_db import (
    init_db,
    report_indicator,
    get_scan_history,
    get_blacklist,
    get_scan_stats,
)


BASE_DIR = Path(__file__).resolve().parent
STATIC_DIR = BASE_DIR / "static"

app = FastAPI(title="QR-SHIELD | Fake QR Detector", version="2.4")

# Ensure SQLite DB exists on startup
init_db()

# Serve static CSS/JS assets
app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")


class PayloadRequest(BaseModel):
    payload: str
    vt_api_key: Optional[str] = None


class BlacklistRequest(BaseModel):
    indicator: str
    indicator_type: str = "DOMAIN"
    reason: str = "Reported as fake/malicious"


@app.get("/")
def serve_home():
    return FileResponse(STATIC_DIR / "index.html")


@app.post("/api/scan-image")
def api_scan_image(
    file: UploadFile = File(...),
    vt_api_key: Optional[str] = Form(None),
):
    try:
        img_bytes = file.file.read()
        if not img_bytes:
            return {"success": False, "error": "Empty image uploaded."}

        return analyze_qr_image(
            image_input=img_bytes,
            vt_api_key=(vt_api_key or "").strip() or None,
            save_history=True,
        )
    except Exception as e:
        return {"success": False, "error": f"Server analysis error: {str(e)}"}


@app.post("/api/check-payload")
def api_check_payload(body: PayloadRequest):
    try:
        if not body.payload or not body.payload.strip():
            return {"success": False, "error": "Payload cannot be empty."}

        return evaluate_payload(
            raw_payload=body.payload.strip(),
            vt_api_key=(body.vt_api_key or "").strip() or None,
            save_history=True,
        )
    except Exception as e:
        return {"success": False, "error": f"Server analysis error: {str(e)}"}


@app.get("/api/dashboard-stats")
def api_dashboard_stats():
    stats = get_scan_stats()
    bl = get_blacklist(limit=500)
    total = stats["TOTAL"]
    safe_rate = round((stats["SAFE"] / total) * 100, 1) if total > 0 else 100.0
    return {
        "stats": stats,
        "safe_rate": safe_rate,
        "threats_detected": stats["DANGEROUS"],
        "blacklist_count": len(bl),
    }


@app.get("/api/history")
def api_history(limit: int = 100):
    return {"items": get_scan_history(limit=limit)}


@app.get("/api/blacklist")
def api_get_blacklist(limit: int = 100):
    return {"items": get_blacklist(limit=limit)}


@app.post("/api/blacklist")
def api_add_blacklist(body: BlacklistRequest):
    if not body.indicator.strip():
        raise HTTPException(status_code=400, detail="Indicator cannot be empty.")
    added = report_indicator(
        indicator=body.indicator.strip(),
        indicator_type=body.indicator_type.strip().upper(),
        reason=body.reason.strip(),
    )
    return {"added": added, "indicator": body.indicator.strip()}


if __name__ == "__main__":
    uvicorn.run("server:app", host="127.0.0.1", port=8000, reload=True)