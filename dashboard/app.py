"""SOC-style Streamlit dashboard for the AI-Powered Network IDS.

Run from the project root:
    streamlit run dashboard/app.py
The app degrades gracefully: without a model or data it shows setup steps.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pandas as pd
import plotly.express as px
import plotly.graph_objects as go
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from src import config  # noqa: E402
from src.alert_manager import AlertManager  # noqa: E402
from src.detection import IntrusionDetector, ModelNotFoundError  # noqa: E402

st.set_page_config(page_title="CyberSentinel IDS", page_icon="🛡️", layout="wide")

CYAN, BLUE, RED, AMBER = "#22d3ee", "#3b82f6", "#f43f5e", "#f59e0b"
SEV_COLORS = {"LOW": "#38bdf8", "MEDIUM": AMBER, "HIGH": "#fb7185", "CRITICAL": "#e11d48"}
PLOT = dict(template="plotly_dark", paper_bgcolor="rgba(0,0,0,0)", plot_bgcolor="rgba(0,0,0,0)",
            margin=dict(l=10, r=10, t=40, b=10), font=dict(color="#cbd5e1"))

st.markdown("""
<style>
.block-container {padding-top: 3.2rem;}
div[data-testid="stMetric"] {background: linear-gradient(135deg,#111a2e,#0f2440); border:1px solid #1e3a5f;
  border-radius:12px; padding:14px 16px;}
div[data-testid="stMetricValue"] {color:#22d3ee;}
.ids-title {font-size:1.9rem; font-weight:700; color:#e2e8f0; margin-bottom:0;}
.ids-sub {color:#94a3b8; margin-top:0;}
.synthetic-banner {background:#3b2a05; border:1px solid #f59e0b; color:#fde68a; padding:10px 14px;
  border-radius:8px; margin-bottom:12px;}
</style>""", unsafe_allow_html=True)


# ------------------------------------------------------------------ data access
@st.cache_resource(show_spinner=False)
def get_detector(model_path: str, mtime: float):
    # path + mtime are the cache key, so a retrained model is picked up without a restart
    return IntrusionDetector(Path(model_path), config.LABEL_ENCODER_PATH)


def load_detector():
    try:
        mtime = config.MODEL_PATH.stat().st_mtime if config.MODEL_PATH.exists() else 0
        return get_detector(str(config.MODEL_PATH), mtime), None
    except ModelNotFoundError as exc:
        return None, str(exc)
    except Exception as exc:  # corrupt / incompatible pickle - show, don't crash
        return None, f"Model could not be loaded: {exc}"


def load_metrics() -> dict | None:
    if not config.METRICS_PATH.exists():
        return None
    try:
        return json.loads(config.METRICS_PATH.read_text())
    except json.JSONDecodeError as exc:
        st.error(f"metrics.json is unreadable: {exc}")
        return None


def last_results() -> pd.DataFrame | None:
    if "results" in st.session_state:
        return st.session_state["results"]
    if config.LAST_RESULTS_PATH.exists():
        return pd.read_csv(config.LAST_RESULTS_PATH)
    return None


def setup_instructions(reason: str) -> None:
    st.warning(reason)
    st.markdown("""
**Setup steps**
1. Install dependencies: `pip install -r requirements.txt`
2. Train a model:
   * Demo (synthetic data): `python -m src.train_model --synthetic`
   * Real data: download CIC-IDS2017 *MachineLearningCSV* and run
     `python -m src.train_model --data dataset/MachineLearningCVE`
3. Reload this page.
""")


def synthetic_banner(metrics: dict | None) -> None:
    if metrics and metrics.get("data_source") == "synthetic":
        st.markdown('<div class="synthetic-banner">⚠️ <b>Demo mode:</b> the model was trained on '
                    '<b>synthetic</b> data. Metrics and detections illustrate the pipeline only and are '
                    '<b>not</b> real-world IDS performance.</div>', unsafe_allow_html=True)


alerts = AlertManager(config.ALERTS_PATH, config.DETECTION_HISTORY_PATH)
metrics = load_metrics()

# --------------------------------------------------------------------- sidebar
with st.sidebar:
    st.markdown("## 🛡️ CyberSentinel IDS")
    st.caption("AI-Powered Network Intrusion Detection")
    page = st.radio("Navigation", ["Overview", "Traffic Analysis", "Intrusion Detection",
                                   "Security Alerts", "Model Performance", "System Information"])
    st.divider()
    detector, model_error = load_detector()
    st.markdown(f"**Model:** {'🟢 Loaded' if detector else '🔴 Not trained'}")
    if metrics:
        st.markdown(f"**Data source:** {metrics['data_source']}")
    st.caption("Passive analysis only - no traffic is blocked.")

st.markdown('<p class="ids-title">AI-Powered Network Intrusion Detection System</p>'
            f'<p class="ids-sub">{page}</p>', unsafe_allow_html=True)
synthetic_banner(metrics)

# -------------------------------------------------------------------- overview
if page == "Overview":
    history, all_alerts = alerts.load_history(), alerts.load_alerts()
    total = int(history["records_analyzed"].sum()) if not history.empty else 0
    suspicious = int(history["suspicious"].sum()) if not history.empty else 0
    c = st.columns(5)
    c[0].metric("Records analyzed", f"{total:,}")
    c[1].metric("Benign", f"{total - suspicious:,}")
    c[2].metric("Suspicious", f"{suspicious:,}")
    c[3].metric("Detection rate", f"{(suspicious / total * 100) if total else 0:.2f}%")
    c[4].metric("Security alerts", f"{len(all_alerts):,}")
    if total == 0:
        st.info("No traffic analyzed yet. Go to **Intrusion Detection** to upload a CSV or run the demo sample.")
    else:
        left, right = st.columns(2)
        fig = go.Figure(go.Pie(labels=["Benign", "Suspicious"], values=[total - suspicious, suspicious],
                               hole=0.6, marker_colors=[BLUE, RED]))
        left.plotly_chart(fig.update_layout(title="Benign vs suspicious (all runs)", **PLOT), width="stretch")
        if not all_alerts.empty:
            sev = all_alerts["severity"].value_counts().reindex(config.SEVERITY_ORDER, fill_value=0)
            fig = px.bar(x=sev.index, y=sev.values, color=sev.index, color_discrete_map=SEV_COLORS,
                         labels={"x": "Severity", "y": "Alerts"})
            right.plotly_chart(fig.update_layout(title="Alerts by severity", showlegend=False, **PLOT),
                               width="stretch")
        st.subheader("Recent detection runs")
        st.dataframe(history.sort_values("timestamp", ascending=False).head(10), width="stretch", hide_index=True)

# ------------------------------------------------------------ traffic analysis
elif page == "Traffic Analysis":
    res = last_results()
    if res is None or res.empty:
        st.info("No detection results yet. Run an analysis on the **Intrusion Detection** page first.")
    else:
        st.caption(f"Latest analysis: {len(res):,} records")
        left, right = st.columns(2)
        counts = res["Is_Attack"].map({True: "Suspicious", False: "Benign"}).value_counts()
        fig = px.bar(x=counts.index, y=counts.values, color=counts.index,
                     color_discrete_map={"Benign": BLUE, "Suspicious": RED}, labels={"x": "", "y": "Records"})
        left.plotly_chart(fig.update_layout(title="Normal vs suspicious traffic", showlegend=False, **PLOT),
                          width="stretch")
        cats = res.loc[res["Is_Attack"], "Prediction"].value_counts()
        fig = px.pie(names=cats.index, values=cats.values, hole=0.5,
                     color_discrete_sequence=px.colors.sequential.Tealgrn_r)
        right.plotly_chart(fig.update_layout(title="Attack category distribution", **PLOT), width="stretch")

        left, right = st.columns(2)
        if "Destination Port" in res:
            top = res.groupby("Destination Port")["Is_Attack"].agg(["count", "sum"]).nlargest(10, "count")
            fig = go.Figure([go.Bar(name="All", x=top.index.astype(str), y=top["count"], marker_color=BLUE),
                             go.Bar(name="Suspicious", x=top.index.astype(str), y=top["sum"], marker_color=RED)])
            left.plotly_chart(fig.update_layout(title="Traffic distribution - top destination ports",
                                                barmode="overlay", **PLOT), width="stretch")
        fig = px.histogram(res, x="Attack_Probability", nbins=40, color_discrete_sequence=[CYAN])
        right.plotly_chart(fig.update_layout(title="Attack probability distribution", **PLOT), width="stretch")

        history = alerts.load_history()
        if len(history) > 0:
            history["timestamp"] = pd.to_datetime(history["timestamp"], format="ISO8601")
            fig = go.Figure([
                go.Scatter(x=history["timestamp"], y=history["records_analyzed"], name="Records", line_color=BLUE),
                go.Scatter(x=history["timestamp"], y=history["suspicious"], name="Suspicious", line_color=RED)])
            st.plotly_chart(fig.update_layout(title="Traffic trends over detection runs", **PLOT), width="stretch")

# --------------------------------------------------------- intrusion detection
elif page == "Intrusion Detection":
    if detector is None:
        setup_instructions(model_error)
    else:
        st.write(f"Upload a CSV of CICFlowMeter flow records. Required columns ({len(detector.features)}):")
        st.code(", ".join(detector.features), language=None)
        uploaded = st.file_uploader("Traffic CSV", type=["csv"])
        synthetic = bool(metrics) and metrics.get("data_source") == "synthetic"
        sample_label = "synthetic" if synthetic else "held-out test-split flows"
        use_sample = config.SAMPLE_TRAFFIC_PATH.exists() and st.button(
            f"Analyze bundled demo sample ({sample_label})")
        df, source = None, None
        if uploaded is not None:
            try:
                df, source = pd.read_csv(uploaded, low_memory=False), uploaded.name
            except Exception as exc:
                st.error(f"Could not read CSV: {exc}")
        elif use_sample:
            df, source = pd.read_csv(config.SAMPLE_TRAFFIC_PATH), f"demo_sample ({sample_label})"

        if df is not None and (uploaded is None or st.button("Analyze uploaded traffic", type="primary")):
            try:
                with st.spinner("Analyzing traffic..."):
                    out = detector.detect(df, source=source)
                res = out["results"]
                st.session_state["results"] = res
                res.to_csv(config.LAST_RESULTS_PATH, index=False)
                ev, val = out["event"], out["validation"]
                st.success(f"Analyzed {ev['records_analyzed']:,} records: {ev['suspicious']:,} suspicious, "
                           f"{ev['alerts_created']} new alerts ({ev['alerts_merged']} merged as duplicates).")
                if val["rows_rejected"] or val["cells_imputed"]:
                    st.caption(f"Validation: {val['rows_rejected']} empty rows rejected, "
                               f"{val['cells_imputed']} missing/invalid values imputed.")
            except ValueError as exc:
                st.error(f"Invalid input: {exc}")

        res = st.session_state.get("results")
        if res is not None:
            only = st.checkbox("Show suspicious records only", value=True)
            view = res[res["Is_Attack"]] if only else res
            cols = ["Prediction", "Confidence", "Attack_Probability", "Severity"] + \
                   [c for c in ("Destination Port", "Flow Duration", "Total Fwd Packets") if c in view]
            st.dataframe(view[cols].head(1000), width="stretch")
            st.download_button("Export detection results (CSV)", res.to_csv(index=False),
                               "detection_results.csv", "text/csv")

# ------------------------------------------------------------- security alerts
elif page == "Security Alerts":
    all_alerts = alerts.load_alerts()
    if all_alerts.empty:
        st.info("No alerts yet. Alerts are created when analyzed traffic is classified as suspicious.")
    else:
        f1, f2, f3 = st.columns([2, 2, 3])
        sev = f1.multiselect("Severity", config.SEVERITY_ORDER[::-1])
        status = f2.multiselect("Status", config.ALERT_STATUSES)
        search = f3.text_input("Search (ID, class, description, source)")
        view = alerts.get_alerts(sev, status, search.strip() or None)
        st.caption(f"{len(view):,} of {len(all_alerts):,} alerts")
        st.dataframe(view.drop(columns=["fingerprint"]), width="stretch", hide_index=True,
                     column_config={"confidence": st.column_config.ProgressColumn(
                         "confidence", min_value=0, max_value=1, format="%.2f")})
        st.download_button("Export alert report (CSV)", view.to_csv(index=False), "alert_report.csv", "text/csv")

        st.subheader("Update investigation status")
        u1, u2, u3 = st.columns([3, 2, 1])
        alert_id = u1.selectbox("Alert ID", view["alert_id"].tolist() if not view.empty else [])
        new_status = u2.selectbox("New status", config.ALERT_STATUSES)
        if u3.button("Update", width="stretch") and alert_id:
            try:
                alerts.update_status(alert_id, new_status)
                st.success(f"{alert_id} -> {new_status}")
                st.rerun()
            except (KeyError, ValueError) as exc:
                st.error(str(exc))

# ----------------------------------------------------------- model performance
elif page == "Model Performance":
    if not metrics:
        setup_instructions("No trained model metrics found.")
    else:
        primary = metrics["primary_model"]
        m = metrics["models"][primary]
        st.caption(f"{primary} on held-out test split ({metrics['test_size']:,} records). "
                   "Positive class = ATTACK.")
        c = st.columns(6)
        for col, (label, key) in zip(c, [("Accuracy", "accuracy"), ("Precision", "precision"),
                                         ("Recall", "recall"), ("F1-score", "f1"),
                                         ("False positive rate", "false_positive_rate"), ("ROC-AUC", "roc_auc")]):
            col.metric(label, f"{m[key]:.4f}" if m[key] is not None else "n/a")

        left, right = st.columns(2)
        cm = m["confusion_matrix_binary"]
        fig = px.imshow(cm, text_auto=",d", x=["BENIGN", "ATTACK"], y=["BENIGN", "ATTACK"],
                        color_continuous_scale="Blues", labels=dict(x="Predicted", y="Actual"))
        left.plotly_chart(fig.update_layout(title="Confusion matrix", **PLOT), width="stretch")
        fi = pd.Series(metrics["feature_importance"]).head(12)[::-1]
        fig = px.bar(x=fi.values, y=fi.index, orientation="h", color_discrete_sequence=[CYAN],
                     labels={"x": "Importance", "y": ""})
        right.plotly_chart(fig.update_layout(title="Feature importance (top 12)", **PLOT), width="stretch")

        rows = [{"Model": n, "Accuracy": v["accuracy"], "Precision": v["precision"], "Recall": v["recall"],
                 "F1": v["f1"], "FPR": v["false_positive_rate"], "ROC-AUC": v["roc_auc"],
                 "Train time (s)": v["train_time_s"], "Predict ms / 1k rows": v["predict_time_per_1k_ms"]}
                for n, v in metrics["models"].items()]
        st.subheader("Model comparison")
        st.dataframe(pd.DataFrame(rows).round(4), width="stretch", hide_index=True)

        classes = metrics["classes"]
        cmm = pd.DataFrame(m["confusion_matrix_multiclass"], index=classes, columns=classes)
        fig = px.imshow(cmm.div(cmm.sum(axis=1).clip(lower=1), axis=0).round(3), text_auto=True,
                        color_continuous_scale="Blues", labels=dict(x="Predicted", y="Actual"))
        st.plotly_chart(fig.update_layout(title="Per-category confusion matrix (row-normalised)", **PLOT),
                        width="stretch")
        st.info("Recall (share of attacks detected) and false positive rate (share of benign traffic "
                "flagged) matter most for an IDS: missed attacks go uninvestigated, while false alarms "
                "cause alert fatigue. No model detects every attack.")

# ---------------------------------------------------------- system information
elif page == "System Information":
    c = st.columns(3)
    c[0].metric("Model status", "Loaded" if detector else "Not trained")
    c[1].metric("Last training", metrics["trained_at"][:19].replace("T", " ") + " UTC" if metrics else "-")
    c[2].metric("Alerts stored", f"{len(alerts.load_alerts()):,}")
    if detector is None:
        setup_instructions(model_error)
    if metrics:
        st.subheader("Dataset")
        st.json({"source": metrics["data_source"], "file": metrics["dataset"],
                 "train_rows": metrics["train_size"], "test_rows": metrics["test_size"],
                 "classes": metrics["classes"], "cleaning": metrics["cleaning_report"]})
        st.bar_chart(pd.Series(metrics["class_distribution"], name="records"))
    st.subheader("Configuration")
    st.json({
        "model_path": str(config.MODEL_PATH), "alerts_path": str(config.ALERTS_PATH),
        "random_state": config.RANDOM_STATE, "test_size": config.TEST_SIZE,
        "alert_min_attack_probability": config.ALERT_MIN_ATTACK_PROBABILITY,
        "dedup_window_seconds": config.DEDUP_WINDOW_SECONDS,
        "severity_thresholds": dict(config.SEVERITY_THRESHOLDS),
        "category_base_risk": config.CATEGORY_BASE_RISK,
    })
