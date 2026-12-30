"""Train, evaluate and persist the intrusion detection models.

Usage:
    python -m src.train_model --synthetic                       # demo model, synthetic data
    python -m src.train_model --data dataset/network_traffic.csv
    python -m src.train_model --data dataset/MachineLearningCVE/                 # full CIC-IDS2017
    python -m src.train_model --data dataset/MachineLearningCVE/ --max-rows 500000  # low-memory sample

Random Forest is the primary (deployed) model. Logistic Regression is the
baseline and a Decision Tree is an optional third model for comparison.
All models are trained on the attack CATEGORY (multiclass); the BENIGN vs
ATTACK decision is derived as attack_probability = 1 - P(BENIGN).
"""
from __future__ import annotations

import argparse
import json
import logging
import time
from datetime import datetime, timezone
from pathlib import Path

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.preprocessing import LabelEncoder
from sklearn.tree import DecisionTreeClassifier

from src import config
from src.evaluation import evaluate, plot_all, print_summary
from src.preprocessing import (
    class_distribution, clean_dataset, generate_synthetic_dataset,
    load_dataset, make_pipeline, split_data, validate_dataset,
)

logger = logging.getLogger(__name__)
PRIMARY_MODEL = "Random Forest"


def build_models(include_third: bool = True) -> dict:
    """(estimator, needs_scaling) for each model, all with fixed random seeds."""
    models = {
        PRIMARY_MODEL: (RandomForestClassifier(
            n_estimators=100, min_samples_leaf=2, class_weight="balanced_subsample",
            n_jobs=-1, random_state=config.RANDOM_STATE), False),
        "Logistic Regression": (LogisticRegression(
            max_iter=1000, class_weight="balanced", random_state=config.RANDOM_STATE), True),
    }
    if include_third:
        models["Decision Tree"] = (DecisionTreeClassifier(
            max_depth=20, class_weight="balanced", random_state=config.RANDOM_STATE), False)
    return models


def train(data_path: str | Path | None = None, synthetic: bool = False,
          max_rows: int | None = None, include_third: bool = True,
          models_dir: Path = config.MODELS_DIR, figures_dir: Path | None = config.FIGURES_DIR,
          synthetic_rows: int = 20000) -> dict:
    """Run the full pipeline and save model, label encoder and metrics.json."""
    models_dir = Path(models_dir)
    if synthetic:
        logger.warning("Using SYNTHETIC data - results are NOT real-world performance.")
        df = generate_synthetic_dataset(synthetic_rows)
        config.DATASET_DIR.mkdir(parents=True, exist_ok=True)
        df.to_csv(config.SYNTHETIC_DATASET_PATH, index=False)
        # Unlabelled sample for the dashboard / CLI detection demo.
        sample = generate_synthetic_dataset(2000, seed=config.RANDOM_STATE + 1)
        sample.drop(columns=[config.LABEL_COLUMN]).to_csv(config.SAMPLE_TRAFFIC_PATH, index=False)
        source, data_ref = "synthetic", str(config.SYNTHETIC_DATASET_PATH.name)
    else:
        data_path = Path(data_path or config.DATASET_PATH)
        df = load_dataset(data_path, max_rows=max_rows)
        source, data_ref = "CIC-IDS2017", str(data_path)

    features = validate_dataset(df)
    df, cleaning = clean_dataset(df, features)
    dist = class_distribution(df)
    logger.info("Class distribution after cleaning:\n%s", dist)

    encoder = LabelEncoder().fit(df["Category"])
    classes = encoder.classes_.tolist()
    if config.BENIGN_LABEL not in classes or len(classes) < 2:
        raise ValueError("Training data must contain BENIGN and at least one attack class.")

    X_train, X_test, y_train, y_test = split_data(df, features)
    y_train_enc = encoder.transform(y_train)
    if not synthetic:
        # Unlabelled demo sample for the dashboard, drawn from the held-out test split only.
        config.DATASET_DIR.mkdir(parents=True, exist_ok=True)
        X_test.sample(n=min(2000, len(X_test)), random_state=config.RANDOM_STATE).to_csv(
            config.SAMPLE_TRAFFIC_PATH, index=False)

    metrics = {
        "data_source": source,
        "dataset": data_ref,
        "trained_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "task": "multiclass" if len(classes) > 2 else "binary",
        "classes": classes,
        "features": features,
        "cleaning_report": cleaning,
        "class_distribution": dist["count"].astype(int).to_dict(),
        "train_size": int(len(X_train)),
        "test_size": int(len(X_test)),
        "random_state": config.RANDOM_STATE,
        "primary_model": PRIMARY_MODEL,
        "models": {},
    }

    pipelines = {}
    for name, (estimator, scale) in build_models(include_third).items():
        logger.info("Training %s ...", name)
        pipe = make_pipeline(estimator, scale)
        start = time.perf_counter()
        pipe.fit(X_train, y_train_enc)
        train_time = time.perf_counter() - start
        # Evaluate with decoded class names (pipeline outputs follow encoder order).
        result = evaluate(pipe, X_test, y_test, classes)
        result["train_time_s"] = round(train_time, 3)
        metrics["models"][name] = result
        pipelines[name] = pipe
        logger.info("%s: recall=%.4f FPR=%.4f F1=%.4f (%.1fs)",
                    name, result["recall"], result["false_positive_rate"], result["f1"], train_time)

    rf = pipelines[PRIMARY_MODEL].named_steps["model"]
    metrics["feature_importance"] = {
        f: round(float(v), 6) for f, v in sorted(zip(features, rf.feature_importances_), key=lambda kv: -kv[1])
    }

    models_dir.mkdir(parents=True, exist_ok=True)
    joblib.dump(pipelines[PRIMARY_MODEL], models_dir / config.MODEL_PATH.name, compress=3)
    joblib.dump(encoder, models_dir / config.LABEL_ENCODER_PATH.name)
    (models_dir / config.METRICS_PATH.name).write_text(json.dumps(metrics, indent=2))
    logger.info("Saved model, label encoder and metrics to %s", models_dir)

    if figures_dir is not None:
        plot_all(metrics, Path(figures_dir))
    return metrics


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Train the IDS models.")
    src = parser.add_mutually_exclusive_group()
    src.add_argument("--data", help="CSV file or folder of CIC-IDS2017 CSVs (default: dataset/network_traffic.csv)")
    src.add_argument("--synthetic", action="store_true",
                     help="Train on a generated SYNTHETIC demo dataset (not real-world performance).")
    parser.add_argument("--max-rows", type=int, help="Down-sample large data (keeps rare classes).")
    parser.add_argument("--no-third-model", action="store_true", help="Skip the Decision Tree comparison.")
    args = parser.parse_args(argv)

    config.LOGS_DIR.mkdir(parents=True, exist_ok=True)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s",
                        handlers=[logging.StreamHandler(), logging.FileHandler(config.APP_LOG_PATH)])
    try:
        metrics = train(args.data, args.synthetic, args.max_rows, not args.no_third_model)
    except (FileNotFoundError, ValueError) as exc:
        logger.error("%s", exc)
        raise SystemExit(1) from exc
    print_summary(metrics)


if __name__ == "__main__":
    main()
