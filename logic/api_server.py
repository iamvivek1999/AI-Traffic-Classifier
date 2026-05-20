"""
api_server.py — FastAPI backend for the AI Traffic Classifier dashboard.

Endpoints:
  GET  /api/status            — health check + log file info
  GET  /api/live              — last N rows of live_predictions.csv as JSON
  GET  /api/live/stream       — SSE stream; pushes new CSV rows every 2 s
  POST /api/batch             — upload PCAP/CSV, run predict_traffic(), return JSON
  GET  /api/performance       — base64-encoded graph images from results/graphs/

Run with:
    cd logic
    python -m uvicorn api_server:app --reload --port 8000
"""

import asyncio
import base64
import csv
import json
import os
import sys
import time
import tempfile
from pathlib import Path
from typing import AsyncGenerator

from fastapi import FastAPI, File, HTTPException, UploadFile
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import StreamingResponse

# ─────────────────────────────────────────────
# Path setup — keep logic/ importable
# ─────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, BASE_DIR)

from flow_logger import LOG_PATH, COLUMNS  # shared CSV path + schema

# ─────────────────────────────────────────────
# App
# ─────────────────────────────────────────────
app = FastAPI(title="AI Traffic Classifier API", version="1.0.0")

app.add_middleware(
    CORSMiddleware,
    allow_origins=["http://localhost:3000", "http://127.0.0.1:3000"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────
GRAPHS_DIR = os.path.join(BASE_DIR, "results", "graphs")

GRAPH_CATALOGUE = {
    "confusion_matrix":   "confusion_matrix.png",
    "feature_importance": "feature_importance.png",
    "model_comparison":   "model_comparison.png",
    "roc_curve":          "roc_curve.png",
    "correlation_matrix": "correlation_matrix.png",
}


def _read_csv_rows(max_rows: int = 500) -> list[dict]:
    """Read up to *max_rows* most-recent rows from live_predictions.csv."""
    if not os.path.exists(LOG_PATH):
        return []
    try:
        with open(LOG_PATH, newline="", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            rows = list(reader)
        return rows[-max_rows:]
    except Exception:
        return []


def _csv_row_count() -> int:
    """Return the number of data rows in the CSV (excluding header)."""
    if not os.path.exists(LOG_PATH):
        return 0
    try:
        with open(LOG_PATH, encoding="utf-8") as f:
            return max(0, sum(1 for _ in f) - 1)
    except Exception:
        return 0


# ─────────────────────────────────────────────
# Routes
# ─────────────────────────────────────────────

@app.get("/api/status")
def status():
    """Health check — tells the frontend whether the log file exists."""
    exists = os.path.exists(LOG_PATH)
    return {
        "status":     "ok",
        "log_exists": exists,
        "row_count":  _csv_row_count() if exists else 0,
        "log_path":   LOG_PATH,
    }


@app.get("/api/live")
def get_live(limit: int = 200):
    """Return the last *limit* rows of live_predictions.csv as a JSON array."""
    rows = _read_csv_rows(max_rows=limit)
    return {"rows": rows, "total": len(rows)}


# ── SSE stream ────────────────────────────────────────────────────────────────

async def _live_event_generator(poll_interval: float = 2.0) -> AsyncGenerator[str, None]:
    """
    Generator for Server-Sent Events.

    Tracks the number of rows already sent and only emits NEW rows added
    since the last poll, so the client can append them incrementally.
    """
    last_sent_count = _csv_row_count()

    # Send initial snapshot (up to 200 rows)
    initial = _read_csv_rows(200)
    if initial:
        payload = json.dumps({"type": "snapshot", "rows": initial})
        yield f"data: {payload}\n\n"
        last_sent_count = len(initial)  # track actual rows, not file count

    while True:
        await asyncio.sleep(poll_interval)
        try:
            all_rows = _read_csv_rows(1000)
            if len(all_rows) > last_sent_count:
                new_rows = all_rows[last_sent_count:]
                payload = json.dumps({"type": "append", "rows": new_rows})
                yield f"data: {payload}\n\n"
                last_sent_count = len(all_rows)
            elif len(all_rows) < last_sent_count:
                # Log file was truncated/cleared/replaced. Send a fresh snapshot.
                payload = json.dumps({"type": "snapshot", "rows": all_rows})
                yield f"data: {payload}\n\n"
                last_sent_count = len(all_rows)
        except Exception as exc:
            err = json.dumps({"type": "error", "message": str(exc)})
            yield f"data: {err}\n\n"


@app.get("/api/live/stream")
async def live_stream():
    """SSE endpoint — streams new CSV rows to the browser in real time."""
    return StreamingResponse(
        _live_event_generator(),
        media_type="text/event-stream",
        headers={
            "Cache-Control":               "no-cache",
            "X-Accel-Buffering":           "no",   # disable nginx buffering
            "Access-Control-Allow-Origin": "*",
        },
    )


# ── Batch prediction ──────────────────────────────────────────────────────────

@app.post("/api/batch")
async def batch_predict(file: UploadFile = File(...)):
    """
    Accept a PCAP or CSV upload, run predict_traffic(), return JSON results.
    """
    suffix = Path(file.filename or "upload").suffix.lower()
    if suffix not in {".csv", ".pcap", ".pcapng"}:
        raise HTTPException(
            status_code=400,
            detail=f"Unsupported file type '{suffix}'. Use .csv, .pcap, or .pcapng.",
        )

    # Save to a temp file
    with tempfile.NamedTemporaryFile(delete=False, suffix=suffix) as tmp:
        content = await file.read()
        tmp.write(content)
        tmp_path = tmp.name

    try:
        from src.predict import predict_traffic
        results_df = predict_traffic(tmp_path)
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Prediction failed: {exc}")
    finally:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass

    if results_df is None:
        raise HTTPException(status_code=500, detail="predict_traffic() returned None.")

    # Decode numeric labels if possible
    if "Predicted_Label" in results_df.columns:
        try:
            import joblib
            le = joblib.load(os.path.join(BASE_DIR, "models", "label_encoder.pkl"))
            def _safe_decode(val):
                if isinstance(val, str) and not str(val).isdigit():
                    return val
                try:
                    return str(le.inverse_transform([int(val)])[0])
                except Exception:
                    return "Unknown"
            results_df["Prediction"] = results_df["Predicted_Label"].apply(_safe_decode)
            results_df = results_df.drop(columns=["Predicted_Label"])
        except Exception:
            results_df["Prediction"] = "Unknown"

    records = results_df.head(200).fillna("").to_dict(orient="records")
    label_col = "Prediction" if "Prediction" in results_df.columns else results_df.columns[-1]
    distribution = results_df[label_col].value_counts().to_dict()

    return {
        "rows":         records,
        "total":        len(records),
        "distribution": distribution,
        "filename":     file.filename,
    }


# ── Model performance graphs ──────────────────────────────────────────────────

@app.get("/api/performance")
def get_performance():
    """
    Return available graph images as base64-encoded strings.
    Missing images are represented by `null` so the frontend can show
    a graceful empty state.
    """
    result: dict[str, str | None] = {}
    for key, filename in GRAPH_CATALOGUE.items():
        path = os.path.join(GRAPHS_DIR, filename)
        if os.path.exists(path):
            with open(path, "rb") as f:
                b64 = base64.b64encode(f.read()).decode("utf-8")
            result[key] = f"data:image/png;base64,{b64}"
        else:
            result[key] = None
    return result
