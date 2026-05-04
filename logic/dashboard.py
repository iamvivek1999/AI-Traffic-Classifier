"""
dashboard.py — AI Traffic Classifier Streamlit Dashboard

Pages:
  Live Monitoring   — reads logs/live_predictions.csv, auto-refreshes every 4s
  Batch Prediction  — upload PCAP/CSV and run offline inference
  Model Performance — confusion matrix + feature importance plots
"""

import os
import sys
import time

import pandas as pd
import streamlit as st

# ─────────────────────────────────────────────
# Path setup
# ─────────────────────────────────────────────
BASE_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.append(BASE_DIR)

from flow_logger import LOG_PATH           # shared CSV path constant
from src.predict import predict_traffic

# ─────────────────────────────────────────────
# Page config
# ─────────────────────────────────────────────
st.set_page_config(
    page_title="AI Traffic Classifier",
    page_icon="🛡️",
    layout="wide",
    initial_sidebar_state="expanded",
)

# ─────────────────────────────────────────────
# Custom CSS — dark premium look
# ─────────────────────────────────────────────
st.markdown("""
<style>
    /* Main background */
    .stApp { background: #f8f9fa; color: #212529; }

    /* Sidebar */
    section[data-testid="stSidebar"] {
        background: #ffffff;
        border-right: 1px solid #dee2e6;
    }

    /* Metric cards */
    div[data-testid="metric-container"] {
        background: #ffffff;
        border: 1px solid #dee2e6;
        border-radius: 10px;
        padding: 16px;
    }

    /* Malicious row highlight — applied via pandas Styler */
    .malicious-row { background-color: rgba(248, 81, 73, 0.15) !important; }

    /* Status badges */
    .badge-blocked   { background:#b91c1c; color:#fff; padding:2px 8px; border-radius:4px; font-size:0.78em; }
    .badge-dryrun    { background:#b45309; color:#fff; padding:2px 8px; border-radius:4px; font-size:0.78em; }
    .badge-allowed   { background:#15803d; color:#fff; padding:2px 8px; border-radius:4px; font-size:0.78em; }
    .badge-skipped   { background:#1d4ed8; color:#fff; padding:2px 8px; border-radius:4px; font-size:0.78em; }

    /* Headings */
    h1, h2, h3 { color: #212529; }

    /* Divider */
    hr { border-color: #dee2e6; }
</style>
""", unsafe_allow_html=True)

# ─────────────────────────────────────────────
# Sidebar navigation
# ─────────────────────────────────────────────
st.sidebar.image(
    "https://img.icons8.com/nolan/96/firewall.png", width=60
)
st.sidebar.title("🛡️ AI Traffic Classifier")
st.sidebar.markdown("---")

page = st.sidebar.radio(
    "Navigate",
    ["🔴 Live Monitoring", "📂 Batch Prediction", "📊 Model Performance"],
    label_visibility="collapsed",
)

st.sidebar.markdown("---")
st.sidebar.caption("Auto-refresh: every 4 s on Live page")
st.sidebar.caption(f"Log: `logs/live_predictions.csv`")


# ═══════════════════════════════════════════════════════════════════════════════
#  HELPERS
# ═══════════════════════════════════════════════════════════════════════════════

BENIGN_LABELS = {"benign", "normal", "unknown", "0"}

def _is_malicious(label: str) -> bool:
    return str(label).strip().lower() not in BENIGN_LABELS


def _load_log() -> pd.DataFrame | None:
    """Read the live predictions CSV. Returns None if the file doesn't exist yet."""
    if not os.path.exists(LOG_PATH):
        return None
    try:
        df = pd.read_csv(LOG_PATH, parse_dates=["timestamp"])
        return df
    except Exception:
        return None


def _color_action(val: str) -> str:
    """Pandas Styler function — background color by action_taken value."""
    v = str(val).lower()
    if "blocked" in v and "already" not in v and "dry" not in v:
        return "background-color: rgba(185,28,28,0.15); color: #991b1b"
    if "dry_run" in v:
        return "background-color: rgba(180,83,9,0.15); color: #92400e"
    if "skipped" in v:
        return "background-color: rgba(29,78,216,0.15); color: #1e3a8a"
    if "allowed" in v:
        return "background-color: rgba(21,128,61,0.15); color: #166534"
    return ""


def _color_prediction(val: str) -> str:
    if _is_malicious(str(val)):
        return "color: #dc2626; font-weight: 600"
    return "color: #16a34a"


# ═══════════════════════════════════════════════════════════════════════════════
#  PAGE: LIVE MONITORING
# ═══════════════════════════════════════════════════════════════════════════════

if page == "🔴 Live Monitoring":
    st.title("🔴 Live Network Monitoring")
    st.caption("Reads `logs/live_predictions.csv` written by `live_capture.py`.")

    # Auto-refresh placeholder
    refresh_placeholder = st.empty()

    df = _load_log()

    if df is None or df.empty:
        st.info(
            "📡 No live traffic predictions yet.\n\n"
            "Start the capture engine:\n"
            "```\n"
            "cd logic\n"
            "python live_capture.py\n"
            "```"
        )
        # Still schedule a rerun so the page polls for new data
        time.sleep(4)
        st.rerun()

    # ── Summary metrics ──────────────────────────────────────────────────────
    total   = len(df)
    mal_mask = df["prediction"].apply(_is_malicious)
    malicious = int(mal_mask.sum())
    benign    = total - malicious

    blocked_mask = df["action_taken"].isin(["blocked", "dry_run_block"])
    blocked_count = int(blocked_mask.sum())

    latest_ts = df["timestamp"].max() if "timestamp" in df.columns else "—"

    col1, col2, col3, col4, col5 = st.columns(5)
    col1.metric("📦 Total Flows",     total)
    col2.metric("🟢 Benign",          benign)
    col3.metric("🔴 Malicious",       malicious)
    col4.metric("🚫 Blocked / Dry-run", blocked_count)
    col5.metric("🕒 Last Seen",        str(latest_ts)[:19] if latest_ts != "—" else "—")

    st.markdown("---")

    # ── Malicious / Blocked Flows ────────────────────────────────────────────
    st.subheader("🚨 Malicious / Blocked Flows")
    
    def _is_alert_action(val: str) -> bool:
        v = str(val).lower()
        return any(x in v for x in ["blocked", "dry_run", "already_blocked", "skipped", "error"])
        
    alert_mask = df["prediction"].apply(_is_malicious) | df["action_taken"].apply(_is_alert_action)
    alert_df = df[alert_mask]
    
    if alert_df.empty:
        st.info("No malicious traffic detected yet.")
    else:
        alert_cols = [
            "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
            "protocol", "prediction", "confidence", "action_taken"
        ]
        alert_cols = [c for c in alert_cols if c in df.columns]
        
        latest20_alert = alert_df.tail(20)[alert_cols].iloc[::-1]
        
        styled_alert = (
            latest20_alert.style
            .map(_color_prediction, subset=["prediction"])
            .map(_color_action,     subset=["action_taken"])
            .format({"confidence": lambda v: f"{float(v):.1%}" if v != "" and pd.notna(v) else "—"})
            .set_properties(**{"font-size": "0.82em"})
        )
        st.dataframe(styled_alert, use_container_width=True, hide_index=True)

    st.markdown("---")

    # ── Charts row ───────────────────────────────────────────────────────────
    chart_col1, chart_col2 = st.columns(2)

    with chart_col1:
        st.subheader("Traffic Label Distribution")
        label_counts = df["prediction"].value_counts().reset_index()
        label_counts.columns = ["Label", "Count"]
        st.bar_chart(label_counts.set_index("Label"))

    with chart_col2:
        st.subheader("Top Malicious Source IPs")
        mal_df = df[mal_mask]
        if mal_df.empty:
            st.success("No malicious flows detected so far. ✅")
        else:
            top_mal = (
                mal_df.groupby("src_ip")
                .size()
                .reset_index(name="Attacks")
                .sort_values("Attacks", ascending=False)
                .head(10)
            )
            st.bar_chart(top_mal.set_index("src_ip"))

    st.markdown("---")

    # ── Latest 50 flows table ────────────────────────────────────────────────
    with st.expander("Show all live flows"):
        st.subheader("Latest 50 Flows")
        st.caption("🔴 Red rows = malicious prediction")

        display_cols = [
            "timestamp", "src_ip", "dst_ip", "src_port", "dst_port",
            "protocol", "packet_count", "total_bytes", "flow_duration_ms",
            "prediction", "confidence", "action_taken",
        ]
        # Only keep columns that actually exist (guard against partial CSVs)
        display_cols = [c for c in display_cols if c in df.columns]

        latest50 = df.tail(50)[display_cols].iloc[::-1]  # newest first

        styled = (
            latest50.style
            .map(_color_prediction, subset=["prediction"])
            .map(_color_action,     subset=["action_taken"])
            .format({"confidence": lambda v: f"{float(v):.1%}" if v != "" and pd.notna(v) else "—",
                     "flow_duration_ms": lambda v: f"{float(v):.0f} ms" if pd.notna(v) else "—",
                     "total_bytes": lambda v: f"{int(v):,}" if pd.notna(v) else "—"})
            .set_properties(**{"font-size": "0.82em"})
        )
        st.dataframe(styled, use_container_width=True, hide_index=True)

    # ── Auto-refresh ─────────────────────────────────────────────────────────
    st.markdown("---")
    refresh_msg = st.empty()
    for remaining in range(4, 0, -1):
        refresh_msg.caption(f"⟳ Refreshing in {remaining}s…")
        time.sleep(1)
    st.rerun()


# ═══════════════════════════════════════════════════════════════════════════════
#  PAGE: BATCH PREDICTION
# ═══════════════════════════════════════════════════════════════════════════════

elif page == "📂 Batch Prediction":
    st.title("📂 Batch Inference — Upload & Classify")
    st.markdown(
        "Upload a raw `.pcap`, `.pcapng`, or an extracted `.csv` flow dataset "
        "to run offline inference."
    )

    uploaded_file = st.file_uploader(
        "Choose a file", type=["csv", "pcap", "pcapng"],
        label_visibility="visible"
    )

    if uploaded_file is not None:
        file_ext  = uploaded_file.name.rsplit(".", 1)[-1]
        os.makedirs(os.path.join(BASE_DIR, "dataset"), exist_ok=True)
        temp_path = os.path.join(BASE_DIR, f"dataset/temp_upload.{file_ext}")

        with open(temp_path, "wb") as f:
            f.write(uploaded_file.getbuffer())

        st.success(f"Uploaded: **{uploaded_file.name}**")

        if st.button("▶ Run Prediction", type="primary"):
            with st.spinner("Running inference pipeline…"):
                results_df = predict_traffic(temp_path)

            if results_df is not None:
                st.success("Prediction complete!")
                
                # Apply label decoding
                if 'Predicted_Label' in results_df.columns:
                    import joblib
                    try:
                        le = joblib.load(os.path.join(BASE_DIR, 'models/label_encoder.pkl'))
                        def safe_decode(val):
                            if isinstance(val, str) and not str(val).isdigit():
                                return val
                            try:
                                return str(le.inverse_transform([int(val)])[0])
                            except Exception:
                                return "Unknown"
                        results_df['Prediction'] = results_df['Predicted_Label'].apply(safe_decode)
                    except Exception:
                        results_df['Prediction'] = "Unknown"
                    results_df = results_df.drop(columns=['Predicted_Label'])

                st.dataframe(results_df.head(100), use_container_width=True)

                st.subheader("Label Distribution")
                label_col = "Prediction" if "Prediction" in results_df.columns else results_df.columns[-1]
                st.bar_chart(results_df[label_col].value_counts())
            else:
                st.error(
                    "Prediction failed. Check that the feature columns match "
                    "the training contract and review the terminal logs."
                )


# ═══════════════════════════════════════════════════════════════════════════════
#  PAGE: MODEL PERFORMANCE
# ═══════════════════════════════════════════════════════════════════════════════

elif page == "📊 Model Performance":
    st.title("📊 Model Performance")
    st.markdown("Visual evaluation of the trained classifier.")

    graphs_dir = os.path.join(BASE_DIR, "results", "graphs")

    def _show_graph(col, title: str, filename: str) -> None:
        path = os.path.join(graphs_dir, filename)
        with col:
            st.subheader(title)
            if os.path.exists(path):
                st.image(path, use_container_width=True)
            else:
                st.warning(f"`{filename}` not found — run `python main.py --train ...` first.")

    row1 = st.columns(2)
    _show_graph(row1[0], "Confusion Matrix",    "confusion_matrix.png")
    _show_graph(row1[1], "Feature Importance",  "feature_importance.png")

    st.markdown("---")
    row2 = st.columns(2)
    _show_graph(row2[0], "Model Comparison",    "model_comparison.png")
    _show_graph(row2[1], "ROC Curve",           "roc_curve.png")

    st.markdown("---")
    row3 = st.columns(1)
    _show_graph(row3[0], "Correlation Matrix",  "correlation_matrix.png")
