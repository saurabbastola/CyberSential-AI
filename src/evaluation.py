"""Model evaluation metrics and visualisations.

Why recall and false-positive rate matter most for an IDS:
* Recall (detection rate) = share of real attacks the model flags. A missed
  attack (false negative) is silent - nobody investigates it.
* False-positive rate = share of benign flows wrongly flagged. Because benign
  traffic dominates real networks, even a 1 % FPR can mean thousands of false
  alerts a day, causing alert fatigue so analysts start ignoring real alerts.
Accuracy alone is misleading on imbalanced traffic: a model that labels
everything BENIGN can still score >80 % accuracy on CIC-IDS2017.

CLI:
    python -m src.evaluation                 # print metrics + regenerate figures
    python -m src.evaluation --data new.csv  # evaluate saved model on another labelled CSV
"""
from __future__ import annotations

import argparse
import json
import logging
import time
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt  # noqa: E402
import numpy as np  # noqa: E402
import seaborn as sns  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    accuracy_score, classification_report, confusion_matrix, f1_score,
    precision_score, recall_score, roc_auc_score, roc_curve,
)

from src import config  # noqa: E402

logger = logging.getLogger(__name__)


def decide(proba: np.ndarray, classes: list[str],
           threshold: float = config.ALERT_MIN_ATTACK_PROBABILITY):
    """Turn class probabilities into (category, is_attack, attack_probability).

    attack_probability = 1 - P(BENIGN). A record is an attack when that
    exceeds the threshold; its category is then the most likely attack class.
    Used identically by evaluation and the live detection engine.
    """
    classes = list(classes)
    if config.BENIGN_LABEL in classes:
        b = classes.index(config.BENIGN_LABEL)
        attack_prob = 1.0 - proba[:, b]
        masked = proba.copy()
        masked[:, b] = -1
        top_attack = np.array(classes, dtype=object)[masked.argmax(axis=1)]
    else:  # binary model trained on BENIGN/ATTACK strings is covered above
        raise ValueError("Model classes must include 'BENIGN'.")
    is_attack = attack_prob >= threshold
    category = np.where(is_attack, top_attack, config.BENIGN_LABEL)
    return category, is_attack, attack_prob


def evaluate(pipeline, X_test, y_test, classes: list[str]) -> dict:
    """Compute binary (BENIGN vs ATTACK) and per-category metrics."""
    start = time.perf_counter()
    proba = pipeline.predict_proba(X_test)
    predict_time = time.perf_counter() - start

    y_true_cat = np.asarray(y_test, dtype=object)
    y_pred_cat, y_pred_bin, attack_prob = decide(proba, classes)
    y_true_bin = y_true_cat != config.BENIGN_LABEL

    tn, fp, fn, tp = confusion_matrix(y_true_bin, y_pred_bin, labels=[False, True]).ravel()
    fpr_curve, tpr_curve, _ = roc_curve(y_true_bin, attack_prob)
    keep = np.unique(np.linspace(0, len(fpr_curve) - 1, min(200, len(fpr_curve))).astype(int))

    return {
        "accuracy": float(accuracy_score(y_true_bin, y_pred_bin)),
        "precision": float(precision_score(y_true_bin, y_pred_bin, zero_division=0)),
        "recall": float(recall_score(y_true_bin, y_pred_bin, zero_division=0)),
        "f1": float(f1_score(y_true_bin, y_pred_bin, zero_division=0)),
        "false_positive_rate": float(fp / (fp + tn)) if (fp + tn) else 0.0,
        "roc_auc": float(roc_auc_score(y_true_bin, attack_prob)) if len(set(y_true_bin)) > 1 else None,
        "multiclass_accuracy": float(accuracy_score(y_true_cat, y_pred_cat)),
        "multiclass_macro_f1": float(f1_score(y_true_cat, y_pred_cat, average="macro", zero_division=0)),
        "predict_time_s": round(predict_time, 4),
        "predict_time_per_1k_ms": round(predict_time / max(len(X_test), 1) * 1e6, 4),
        "confusion_matrix_binary": [[int(tn), int(fp)], [int(fn), int(tp)]],
        "confusion_matrix_multiclass": confusion_matrix(y_true_cat, y_pred_cat, labels=classes).tolist(),
        "classification_report": classification_report(
            y_true_cat, y_pred_cat, labels=classes, output_dict=True, zero_division=0),
        "roc_curve": {"fpr": fpr_curve[keep].round(5).tolist(), "tpr": tpr_curve[keep].round(5).tolist()},
    }


# ------------------------------------------------------------------- figures
def _suffix(metrics: dict) -> str:
    return "  [SYNTHETIC DEMO DATA]" if metrics.get("data_source") == "synthetic" else ""


def plot_all(metrics: dict, out_dir: Path = config.FIGURES_DIR) -> list[Path]:
    """Write evaluation figures as PNG files. Returns the created paths."""
    out_dir.mkdir(parents=True, exist_ok=True)
    sns.set_theme(style="darkgrid")
    primary = metrics["models"][metrics["primary_model"]]
    sfx, paths = _suffix(metrics), []

    def save(fig, name):
        p = out_dir / name
        fig.tight_layout()
        fig.savefig(p, dpi=150)
        plt.close(fig)
        paths.append(p)

    fig, ax = plt.subplots(figsize=(5, 4.2))
    sns.heatmap(np.array(primary["confusion_matrix_binary"]), annot=True, fmt=",d", cmap="Blues",
                xticklabels=["BENIGN", "ATTACK"], yticklabels=["BENIGN", "ATTACK"], ax=ax)
    ax.set(xlabel="Predicted", ylabel="Actual", title=f"Confusion matrix - {metrics['primary_model']}{sfx}")
    ax.title.set_fontsize(9)
    save(fig, "confusion_matrix_binary.png")

    classes = metrics["classes"]
    fig, ax = plt.subplots(figsize=(1.0 * len(classes) + 3, 0.8 * len(classes) + 2.5))
    cm = np.array(primary["confusion_matrix_multiclass"], dtype=float)
    cm_norm = cm / np.maximum(cm.sum(axis=1, keepdims=True), 1)
    sns.heatmap(cm_norm, annot=True, fmt=".2f", cmap="Blues", xticklabels=classes, yticklabels=classes, ax=ax)
    ax.set(xlabel="Predicted", ylabel="Actual", title=f"Per-category confusion matrix (row-normalised){sfx}")
    save(fig, "confusion_matrix_multiclass.png")

    names = list(metrics["models"])
    keys = ["accuracy", "precision", "recall", "f1"]
    fig, ax = plt.subplots(figsize=(8, 4))
    width = 0.8 / len(names)
    for i, n in enumerate(names):
        ax.bar(np.arange(len(keys)) + i * width, [metrics["models"][n][k] for k in keys], width, label=n)
    ax.set_xticks(np.arange(len(keys)) + width * (len(names) - 1) / 2, ["Accuracy", "Precision", "Recall", "F1"])
    ax.set(ylim=(0, 1.05), title=f"Model comparison (BENIGN vs ATTACK){sfx}")
    ax.legend(loc="lower right")
    save(fig, "model_comparison.png")

    fi = metrics.get("feature_importance") or {}
    if fi:
        top = sorted(fi.items(), key=lambda kv: kv[1])[-15:]
        fig, ax = plt.subplots(figsize=(7, 5))
        ax.barh([k for k, _ in top], [v for _, v in top], color="#1f77b4")
        ax.set(title=f"Random Forest feature importance (top 15){sfx}", xlabel="Mean decrease in impurity")
        save(fig, "feature_importance.png")

    fig, ax = plt.subplots(figsize=(5.5, 4.5))
    for n in names:
        rc, auc = metrics["models"][n]["roc_curve"], metrics["models"][n]["roc_auc"]
        ax.plot(rc["fpr"], rc["tpr"], label=f"{n} (AUC={auc:.3f})" if auc is not None else n)
    ax.plot([0, 1], [0, 1], "k--", lw=0.8)
    ax.set(xlabel="False positive rate", ylabel="True positive rate (recall)", title=f"ROC curve{sfx}")
    ax.title.set_fontsize(10)
    ax.legend(loc="lower right", fontsize=8)
    save(fig, "roc_curve.png")
    return paths


def print_summary(metrics: dict) -> None:
    if metrics.get("data_source") == "synthetic":
        print("!! SYNTHETIC DEMO DATA - these numbers are NOT real-world IDS performance !!")
    print(f"Trained {metrics['trained_at']} on {metrics['data_source']} "
          f"({metrics['train_size']:,} train / {metrics['test_size']:,} test rows)")
    header = f"{'Model':<22}{'Acc':>8}{'Prec':>8}{'Recall':>8}{'F1':>8}{'FPR':>8}{'AUC':>8}{'Train s':>9}"
    print(header + "\n" + "-" * len(header))
    for name, m in metrics["models"].items():
        auc = f"{m['roc_auc']:.4f}" if m["roc_auc"] is not None else "n/a"
        print(f"{name:<22}{m['accuracy']:>8.4f}{m['precision']:>8.4f}{m['recall']:>8.4f}"
              f"{m['f1']:>8.4f}{m['false_positive_rate']:>8.4f}{auc:>8}{m['train_time_s']:>9.2f}")


def load_metrics(path: Path = config.METRICS_PATH) -> dict:
    if not path.exists():
        raise FileNotFoundError(f"No metrics at {path}. Train a model first: python -m src.train_model")
    return json.loads(path.read_text())


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Evaluate the trained IDS model.")
    parser.add_argument("--data", help="Optional labelled CSV to evaluate the saved model on.")
    args = parser.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(levelname)s %(message)s")

    if args.data:
        from src.detection import IntrusionDetector
        from src.preprocessing import clean_dataset, load_dataset, validate_dataset
        det = IntrusionDetector()
        df = load_dataset(args.data)
        validate_dataset(df, features=det.features)
        df, _ = clean_dataset(df, det.features)
        classes = det.classes
        df.loc[~df["Category"].isin(classes), "Category"] = "Other Attack"
        result = evaluate(det.pipeline, df[det.features], df["Category"], classes)
        for k in ("accuracy", "precision", "recall", "f1", "false_positive_rate", "roc_auc"):
            print(f"{k:<22}{result[k]}")
        return

    metrics = load_metrics()
    print_summary(metrics)
    for p in plot_all(metrics):
        print(f"figure: {p}")


if __name__ == "__main__":
    main()
