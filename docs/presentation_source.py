"""Generate the 12-slide project presentation (docs/IDS_Project_Presentation.pptx).

Reuses the drawing canvas, palette and data loading of poster_source.py, so all
results come from models/metrics.json and real dashboard screenshots. Synthetic
results are labelled as such on every slide that shows them.

Run from the project root:   python docs/presentation_source.py
"""
from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from pptx import Presentation  # noqa: E402
from pptx.util import Mm  # noqa: E402

from poster_source import (  # noqa: E402
    AMBER, BG, BLUE, CARD, CARD_EDGE, CYAN, DOCS, MUTED, RED, REFERENCES, SLATE, TEXT, TILE, WHITE,
    PptxCanvas, architecture, badge, best_model, confusion, load_data, network_motif, results_banner,
    shield, text_width, weakest_class,
)

SW, SH = 338.667, 190.5      # 13.333 x 7.5 in (16:9)
MX = 16.0                    # side margin
TOTAL = 12


def frame(prs, title: str, n: int, notes: str):
    """New dark content slide with title, footer and speaker notes."""
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    c = PptxCanvas(slide, SW, SH, BG)
    c.text(MX, 10, SW - 2 * MX, 16, title, size=30, bold=True, color=WHITE, valign="middle", name="Title")
    c.text(MX, SH - 11, 200, 6, "AI-Powered Network Intrusion Detection System", size=10.5, color=MUTED,
           valign="middle", name="Footer")
    c.text(SW - MX - 30, SH - 11, 30, 6, f"{n} / {TOTAL}", size=10.5, color=MUTED, align="right",
           valign="middle", name="Slide number")
    slide.notes_slide.notes_text_frame.text = notes
    return c


def panel(c, x, y, w, h, name=None):
    c.rect(x, y, w, h, fill=CARD, edge=CARD_EDGE, lw=1, radius=3, name=name)


def build(d: dict, path: Path) -> None:
    m, state = d["m"], d["state"]
    prim = m["models"][m["primary_model"]] if m else None
    prs = Presentation()
    prs.slide_width, prs.slide_height = Mm(SW), Mm(SH)

    # 1 ---------------------------------------------------------------- title
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    c = PptxCanvas(slide, SW, SH, BG)
    network_motif(c, 0, 0, SW, SH, n=40, seed=5, alpha=0.16)
    shield(c, 58, 92, 74)
    c.text(108, 50, 215, 46, ["AI-Powered Network Intrusion", "Detection System"], size=38, bold=True,
           color=WHITE, line_spacing=1.1, space_after=0, name="Title")
    c.text(108, 98, 215, 12, "Using Machine Learning", size=26, bold=True, color=CYAN, valign="middle")
    c.text(108, 113, 215, 10, "Intelligent Network Traffic Analysis and Cyber Threat Detection", size=17,
           color=TEXT, valign="middle")
    c.text(108, 136, 215, 18, ["Saurab Banstola", "Howard University  ·  December 2026"], size=14,
           color=MUTED, line_spacing=1.3, space_after=0)
    slide.notes_slide.notes_text_frame.text = (
        "Introduce yourself and the project in one sentence: a machine-learning IDS that classifies "
        "network flows, raises severity-scored alerts and shows them in a SOC-style dashboard.")

    # 2 -------------------------------------------------------------- problem
    c = frame(prs, "Why network intrusion detection needs machine learning", 2,
              "Signature tools only catch what they already know. The hard parts are class imbalance, "
              "missed attacks, false alarms and messy real data, and they drive every design decision later.")
    c.text(MX, 34, 118, 110, [
        "A Network Intrusion Detection System monitors traffic for signs of attack: denial of service, "
        "scanning, brute-force logins, botnets.",
        "Signature rules miss new or modified attacks. Machine learning learns the statistical shape of "
        "malicious flows from labelled data."], size=18, space_after=12)
    probs = [("1", "Class imbalance", "Benign traffic dominates, so accuracy alone is misleading"),
             ("2", "Missed attacks", "False negatives are silent and never investigated"),
             ("3", "Alert fatigue", "False positives bury analysts and erode trust"),
             ("4", "Messy data", "Inconsistent headers, Infinity/NaN values, duplicate flows")]
    gx, gy, gw, gh = 146, 34, (SW - MX - 146 - 8) / 2, 62
    for i, (num, t, s) in enumerate(probs):
        x, y = gx + (i % 2) * (gw + 8), gy + (i // 2) * (gh + 8)
        panel(c, x, y, gw, gh, name=f"Challenge {t}")
        badge(c, x + 13, y + 14, 7, num, size=15, fill=CYAN, color=BG, edge=CYAN)
        c.text(x + 25, y + 7, gw - 31, 14, t, size=18, bold=True, color=WHITE, valign="middle")
        c.text(x + 8, y + 27, gw - 16, gh - 31, s, size=16, color=TEXT)

    # 3 ----------------------------------------------------------- objectives
    c = frame(prs, "Project objectives", 3,
              "Five objectives, each mapped to a module: preprocessing and training, the detection engine, "
              "the alert manager and the dashboard.")
    objs = [("Identify", "suspicious network traffic in flow records"),
            ("Apply ML", "Random Forest with a Logistic Regression baseline"),
            ("Classify", "BENIGN vs ATTACK, plus the attack category"),
            ("Alert", "severity-scored, de-duplicated security alerts"),
            ("Visualise", "results in an interactive SOC dashboard")]
    ow = (SW - 2 * MX - 4 * 7) / 5
    for i, (t, s) in enumerate(objs):
        x = MX + i * (ow + 7)
        panel(c, x, 44, ow, 108, name=f"Objective {i + 1}")
        badge(c, x + ow / 2, 66, 11, str(i + 1), size=22, fill=CYAN, color=BG, edge=CYAN)
        c.text(x + 5, 84, ow - 10, 12, t, size=19, bold=True, color=WHITE, align="center", valign="middle")
        c.text(x + 6, 99, ow - 12, 48, s, size=15, color=TEXT, align="center")
    if ow:  # arrows between cards
        for i in range(4):
            x = MX + (i + 1) * (ow + 7) - 6.4
            c.arrow(x, 66, x + 5.8, 66, CYAN, lw=1.8)

    # 4 -------------------------------------------------------------- dataset
    c = frame(prs, "Dataset: CIC-IDS2017 flow records", 4,
              "CIC-IDS2017 was captured by the Canadian Institute for Cybersecurity in a realistic testbed. "
              "We use 25 header and timing features only. Point out whether the chart shows synthetic or "
              "real data; the label on the slide says which.")
    c.text(MX, 34, 140, 70, [
        {"text": "Five days of benign and attack traffic from a realistic testbed (UNB CIC)", "bullet": True},
        {"text": "~80 CICFlowMeter features per flow; this system uses 25 header and timing features, "
                 "never payload", "bullet": True},
        {"text": "Pipeline handles the dataset's known issues: spaced headers, Infinity/NaN, duplicates, "
                 "mis-encoded labels", "bullet": True}], size=15.5, space_after=8)
    c.text(MX, 112, 140, 8, "Traffic categories used by the model", size=14, bold=True, color=CYAN,
           valign="middle")
    cats = m["classes"] if m else ["BENIGN", "DoS", "DDoS", "PortScan", "Brute Force", "Web Attack", "Bot"]
    cx, cy = MX, 123
    for cat in cats:
        w = text_width(cat, 13, True) + 8
        if cx + w > MX + 140:
            cx, cy = MX, cy + 11
        c.rect(cx, cy, w, 8.5, fill="#0d2a4d" if cat != "BENIGN" else "#123a2a",
               edge=CYAN if cat != "BENIGN" else "#34d399", lw=1, radius=4.2)
        c.text(cx, cy, w, 8.5, cat, size=13, bold=True, color=WHITE, align="center", valign="middle",
               line_spacing=1.0)
        cx += w + 3.5
    px = MX + 152
    panel(c, px, 34, SW - MX - px, 134)
    if m:
        dist = m["class_distribution"]
        src = "SYNTHETIC demo data" if state == "synthetic" else m["data_source"]
        c.text(px + 7, 38, SW - MX - px - 14, 9, f"Class distribution after cleaning ({src})", size=14,
               bold=True, color=AMBER if state == "synthetic" else CYAN, valign="middle")
        c.bar_chart(px + 5, 49, SW - MX - px - 10, 115, list(dist), list(dist.values()), BLUE, font=13,
                    name="Class distribution chart")
    else:
        c.text(px, 34, SW - MX - px, 134, "PLACEHOLDER: train the model to show the class distribution",
               size=15, color=AMBER, align="center", valign="middle")

    # 5 ---------------------------------------------------------- methodology
    c = frame(prs, "Methodology: from raw flows to analyst alerts", 5,
              "Walk the pipeline left to right. Stress leakage protection: duplicates are removed before the "
              "split and the imputer and scaler are fitted on training data only, inside one sklearn Pipeline.")
    steps = [("Dataset\nCollection", "CIC-IDS2017 CSVs or synthetic demo"),
             ("Data\nPreprocessing", "header fixes, Inf/NaN, de-duplication"),
             ("Feature\nEngineering", "25 features, category mapping"),
             ("ML\nTraining", "stratified 80/20, balanced, seed 42"),
             ("Model\nEvaluation", "recall, FPR, F1, ROC-AUC"),
             ("Intrusion\nDetection", "probability, category, severity"),
             ("Security\nDashboard", "alerts, triage, export")]
    sw = (SW - 2 * MX) / 7
    for i, (t, s) in enumerate(steps):
        cx = MX + i * sw + sw / 2
        if i < 6:
            c.arrow(cx + 13, 70, cx + sw - 13, 70, CYAN, lw=2)
        badge(c, cx, 70, 11, str(i + 1), size=22, fill=CYAN if i in (0, 6) else TILE,
              color=BG if i in (0, 6) else CYAN)
        c.text(cx - sw / 2 + 2, 86, sw - 4, 18, t.split("\n"), size=15, bold=True, color=WHITE, align="center",
               line_spacing=1.1, space_after=0)
        c.text(cx - sw / 2 + 3, 107, sw - 6, 30, s, size=12.5, color=MUTED, align="center")
    panel(c, MX, 140, SW - 2 * MX, 28)
    c.text(MX + 8, 140, SW - 2 * MX - 16, 28,
           "Leakage protection: duplicates removed before the split · imputer and scaler fitted on the training "
           "split only · the same saved Pipeline is used for training and prediction", size=14, color=TEXT,
           valign="middle")

    # 6 --------------------------------------------------------- architecture
    c = frame(prs, "System architecture", 6,
              "Two paths share one preprocessing layer: offline training writes the model store, and the "
              "detection engine loads it. Alerts are advisory: the system never blocks traffic.")
    architecture(c, MX, 32, 205, 140, k=0.82)
    nx = MX + 215
    panel(c, nx, 32, SW - MX - nx, 140)
    c.text(nx + 8, 37, SW - MX - nx - 16, 10, "Design choices", size=17, bold=True, color=CYAN, valign="middle")
    c.text(nx + 8, 51, SW - MX - nx - 16, 118, [{"text": t, "bullet": True} for t in [
        "Passive and advisory: no traffic is blocked automatically",
        "Config-driven severity: risk = category weight × attack probability",
        "Duplicate alerts merged within a 5-minute window",
        "Live capture is a separate, experimental prototype"]], size=14, space_after=7)

    # 7 ------------------------------------------------------- implementation
    c = frame(prs, "Implementation", 7,
              "Modules are small and single-purpose; imports and paths go through src/config.py. Mention "
              "the test suite and that the dashboard starts cleanly even with no model.")
    mods = [("preprocessing.py", "Loading, header normalisation, cleaning, stratified split, synthetic demo data"),
            ("train_model.py", "Trains RF, LR and DT; saves model, label encoder and metrics.json"),
            ("evaluation.py", "Binary and per-category metrics, FPR, ROC-AUC, figures"),
            ("detection.py", "Validates input, predicts, assigns severity, triggers alerts"),
            ("alert_manager.py", "CSV alert store: de-duplication, filtering, status updates, event log"),
            ("dashboard/app.py", "Streamlit SOC dashboard with six views")]
    mw, mh = (SW - 2 * MX - 2 * 7) / 3, 52
    for i, (t, s) in enumerate(mods):
        x, y = MX + (i % 3) * (mw + 7), 32 + (i // 3) * (mh + 7)
        panel(c, x, y, mw, mh, name=f"Module {t}")
        c.text(x + 7, y + 5, mw - 14, 11, t, size=16, bold=True, color=CYAN, valign="middle")
        c.text(x + 7, y + 18, mw - 14, mh - 21, s, size=14, color=TEXT)
    tests = d["tests"]
    c.rect(MX, 152, SW - 2 * MX, 18, fill=TILE, edge=CYAN, lw=1, radius=3)
    c.text(MX + 8, 152, SW - 2 * MX - 16, 18,
           f"{tests} automated pytest tests: preprocessing, training, prediction, invalid input, alerts, "
           "dashboard startup" if tests else "Automated pytest suite", size=14, bold=True, color=WHITE,
           valign="middle")

    # 8 ----------------------------------------------------------- algorithms
    c = frame(prs, "Machine learning algorithms", 8,
              "Random Forest is the deployed model. Logistic Regression is the baseline it must beat; the "
              "Decision Tree shows what averaging many trees adds. All share the same pipeline and seed.")
    algos = [("RF", "Random Forest", "Primary model",
              "100 trees with balanced class weights. Handles noisy, non-linear flow features and gives "
              "confidence scores and feature importance."),
             ("LR", "Logistic Regression", "Baseline",
              "Linear model on standardised features: a simple, interpretable reference point."),
             ("DT", "Decision Tree", "Comparison",
              "One interpretable tree (max depth 20): shows the gain from bagging many trees.")]
    aw = (SW - 2 * MX - 2 * 8) / 3
    for i, (ab, t, role, s) in enumerate(algos):
        x = MX + i * (aw + 8)
        panel(c, x, 34, aw, 98, name=f"Algorithm {t}")
        badge(c, x + 18, 52, 11, ab, size=18, fill=CYAN if i == 0 else TILE, color=BG if i == 0 else CYAN)
        c.text(x + 34, 44, aw - 40, 10, t, size=19, bold=True, color=WHITE, valign="middle")
        c.text(x + 34, 54, aw - 40, 8, role, size=13, color=CYAN, valign="middle")
        c.text(x + 9, 72, aw - 18, 58, s, size=16, color=TEXT)
    c.rect(MX, 140, SW - 2 * MX, 26, fill=TILE, edge=CARD_EDGE, lw=1, radius=3)
    c.text(MX + 8, 140, SW - 2 * MX - 16, 26,
           "Decision rule: attack probability = 1 − P(BENIGN); flagged when ≥ 0.5, then labelled with the most "
           "likely attack category.", size=14.5, color=TEXT, valign="middle")

    # 9 -------------------------------------------------------------- results
    c = frame(prs, "Results and performance", 9,
              "Read the banner first: it states whether these numbers come from synthetic demo data or the "
              "CIC-IDS2017 test split. Emphasise recall and false positive rate over accuracy.")
    text, fg, bgc = results_banner(d)
    c.rect(MX, 30, SW - 2 * MX, 13, fill=bgc, edge=fg, lw=1.2, radius=2.5, name="Data-source banner")
    c.text(MX + 5, 30, SW - 2 * MX - 10, 13, text, size=12, bold=True, color=fg, valign="middle",
           line_spacing=1.15)
    tiles = [("Accuracy", "accuracy"), ("Precision", "precision"), ("Recall", "recall"), ("F1-score", "f1"),
             ("False positive rate", "false_positive_rate")]
    tw = (SW - 2 * MX - 4 * 6) / 5
    for i, (lbl, key) in enumerate(tiles):
        x = MX + i * (tw + 6)
        c.rect(x, 47, tw, 26, fill=TILE, edge=CARD_EDGE if prim else AMBER, lw=1, radius=2.5, dash=not prim)
        c.text(x, 48.5, tw, 14, f"{prim[key] * 100:.1f}%" if prim else "—", size=26, bold=True,
               color=(RED if key == "false_positive_rate" else CYAN) if prim else AMBER, align="center",
               valign="middle", line_spacing=1.0)
        c.text(x, 63, tw, 8, lbl, size=12.5, color=TEXT, align="center", valign="middle")
    if m:
        colors = {"Random Forest": CYAN, "Logistic Regression": BLUE, "Decision Tree": SLATE}
        c.column_chart(MX, 78, 190, 92, ["Accuracy", "Precision", "Recall", "F1"],
                       [(n, [m["models"][n][k] for k in ("accuracy", "precision", "recall", "f1")],
                         colors.get(n, SLATE)) for n in m["models"]], font=12, name="Model comparison chart")
        c.text(MX + 200, 78, SW - 2 * MX - 200, 8, f"{m['primary_model']} confusion matrix", size=13,
               bold=True, color=CYAN, valign="middle")
        confusion(c, MX + 200, 88, SW - 2 * MX - 200, 82, prim["confusion_matrix_binary"], k=0.95)
    else:
        c.text(MX, 78, SW - 2 * MX, 92, "PLACEHOLDER: charts appear after training", size=16, color=AMBER,
               align="center", valign="middle")

    # 10 ----------------------------------------------------------- dashboard
    c = frame(prs, "Security dashboard", 10,
              "If presenting live, run: streamlit run dashboard/app.py, then analyse the demo sample and "
              "update an alert's status. The screenshots are from the running app.")
    shots = d["shots"]
    pics = [("02_traffic_analysis", "Traffic analysis view, captured from the running app")]
    ph = 124
    pw = ph * 1600 / 950
    for i, (key, cap) in enumerate(pics):
        x = MX
        if key in shots:
            c.image(shots[key], x, 36, pw, ph, edge=CARD_EDGE, name=f"Screenshot {cap}")
        else:
            c.rect(x, 36, pw, ph, fill=TILE, edge=AMBER, dash=True, lw=1)
        c.text(x, 38 + ph, pw, 8, cap, size=12, color=MUTED, valign="middle")
    fx = MX + pw + 8
    panel(c, fx, 36, SW - MX - fx, 132)
    c.text(fx + 7, 41, SW - MX - fx - 14, 10, "Six views", size=17, bold=True, color=CYAN, valign="middle")
    c.text(fx + 7, 55, SW - MX - fx - 14, 110, [{"text": t, "bullet": True} for t in [
        "Overview KPIs", "Traffic analysis", "CSV upload and detection", "Alert search, filter, triage",
        "Model performance", "System information"]], size=14, space_after=6)

    # 11 -------------------------------------------------- conclusion & future
    c = frame(prs, "Conclusion and future improvements", 11,
              "Close on the honest picture: the pipeline works end to end; real-world performance must be "
              "measured on CIC-IDS2017 and on traffic from the target network.")
    panel(c, MX, 32, 150, 136)
    c.text(MX + 8, 37, 134, 10, "Conclusion", size=18, bold=True, color=CYAN, valign="middle")
    concl = ["Raw flows become prioritised, de-duplicated alerts with confidence and severity",
             "Analysts triage the most suspicious traffic first; nothing is blocked automatically"]
    if m:
        bm = best_model(m)
        concl.append(f"{bm} gave the best F1-score of the models tested"
                     + (" (synthetic demo data; confirm on CIC-IDS2017)" if state == "synthetic" else ""))
        if state == "real":
            wc, wr, wn = weakest_class(m)
            concl.append(f"Rare attacks remain the gap: {wc} recall {wr:.2f} on {wn} test flows")
    c.text(MX + 8, 53, 134, 112, [{"text": t, "bullet": True} for t in concl], size=17, space_after=14)
    fx0 = MX + 158
    fut = [("RT", "Real-time monitoring", "streaming CICFlowMeter features"),
           ("ML", "Improved models", "gradient boosting, deep learning"),
           ("TI", "Threat intelligence", "IP and domain reputation feeds"),
           ("AD", "Anomaly detection", "unsupervised, for zero-day attacks")]
    fw, fh = (SW - MX - fx0 - 7) / 2, 64
    for i, (ab, t, s) in enumerate(fut):
        x, y = fx0 + (i % 2) * (fw + 7), 32 + (i // 2) * (fh + 8)
        panel(c, x, y, fw, fh, name=f"Future {t}")
        badge(c, x + 15, y + 16, 9, ab, size=14, fill=TILE)
        c.text(x + 8, y + 30, fw - 16, 10, t, size=16, bold=True, color=WHITE, valign="middle")
        c.text(x + 8, y + 41, fw - 16, 20, s, size=13.5, color=MUTED)

    # 12 ----------------------------------------------------------- questions
    slide = prs.slides.add_slide(prs.slide_layouts[6])
    c = PptxCanvas(slide, SW, SH, BG)
    network_motif(c, 0, 0, SW, 70, n=22, seed=9, alpha=0.14)
    c.text(MX, 18, SW - 2 * MX, 22, "Thank you  ·  Questions?", size=36, bold=True, color=WHITE,
           align="center", valign="middle", name="Title")
    c.text(MX, 42, SW - 2 * MX, 10, "Live demo:  streamlit run dashboard/app.py", size=16, color=CYAN,
           align="center", valign="middle")
    panel(c, MX, 66, SW - 2 * MX, 80)
    c.text(MX + 8, 71, 100, 10, "References", size=16, bold=True, color=CYAN, valign="middle")
    c.text(MX + 8, 84, SW - 2 * MX - 16, 76, REFERENCES, size=13, color=TEXT, line_spacing=1.2,
           space_after=5)
    slide.notes_slide.notes_text_frame.text = (
        "Likely questions: why Random Forest; why recall and FPR rather than accuracy; how severity is "
        "computed; why live capture is experimental (feature-schema mismatch with CICFlowMeter).")

    prs.save(path)


def main() -> None:
    d = load_data()
    out = DOCS / "IDS_Project_Presentation.pptx"
    build(d, out)
    print(f"metrics state: {d['state']}  ->  wrote docs/{out.name}")


if __name__ == "__main__":
    main()
