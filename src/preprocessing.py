"""Dataset loading, validation, cleaning and preprocessing for CIC-IDS2017.

Dataset-specific adjustments handled here (all seen in the public CSVs):
* Column names carry leading/trailing spaces (" Destination Port").
* The eight daily CSV files are not guaranteed identical: some exports differ
  in naming (CICFlowMeter v3 vs v4 names) or contain a duplicated
  "Fwd Header Length" column. Headers are normalised, aliased and only the
  columns shared by every file are kept.
* "Flow Bytes/s" and "Flow Packets/s" contain Infinity / NaN values.
* Web-attack labels contain a mis-encoded dash ("Web Attack \ufffd XSS").
* The data contains many exact duplicate flows; they are removed BEFORE the
  train/test split so identical rows cannot leak from train into test.
"""
from __future__ import annotations

import logging
import re
from pathlib import Path

import numpy as np
import pandas as pd
from sklearn.impute import SimpleImputer
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from src import config

logger = logging.getLogger(__name__)


class DatasetError(ValueError):
    """Raised when a dataset cannot be used for training or detection."""


# --------------------------------------------------------------------- headers
def normalize_columns(df: pd.DataFrame) -> pd.DataFrame:
    """Strip/collapse whitespace in headers, apply aliases, drop duplicate columns."""
    df = df.copy()
    cols = [re.sub(r"\s+", " ", str(c)).strip() for c in df.columns]
    df.columns = [config.COLUMN_ALIASES.get(c, c) for c in cols]
    dupes = df.columns[df.columns.duplicated()].tolist()
    if dupes:
        logger.warning("Dropping duplicated columns: %s", sorted(set(dupes)))
        df = df.loc[:, ~df.columns.duplicated()]
    return df


# --------------------------------------------------------------------- loading
def load_dataset(path: str | Path, max_rows: int | None = None) -> pd.DataFrame:
    """Load one CSV, or every CSV in a directory (e.g. the 8 CIC-IDS2017 files).

    When files disagree on columns, only the columns common to all files are
    kept and the dropped ones are logged.
    """
    path = Path(path)
    if not path.exists():
        raise FileNotFoundError(
            f"Dataset not found at '{path}'. Download CIC-IDS2017 "
            "(MachineLearningCSV.zip) from https://www.unb.ca/cic/datasets/ids-2017.html "
            "and pass the CSV or extracted folder with --data, or train the "
            "demo model with --synthetic."
        )
    files = sorted(path.glob("*.csv")) if path.is_dir() else [path]
    if not files:
        raise FileNotFoundError(f"No CSV files found in '{path}'.")

    frames = []
    for f in files:
        try:
            frame = pd.read_csv(f, low_memory=False, encoding="utf-8", encoding_errors="replace")
        except (pd.errors.ParserError, pd.errors.EmptyDataError) as exc:
            raise DatasetError(f"Could not parse '{f.name}': {exc}") from exc
        frames.append(normalize_columns(frame))
        logger.info("Loaded %s: %d rows, %d columns", f.name, len(frame), frame.shape[1])

    common = set(frames[0].columns).intersection(*(set(fr.columns) for fr in frames[1:]))
    for f, fr in zip(files, frames):
        extra = set(fr.columns) - common
        if extra:
            logger.warning("%s: dropping %d columns not present in all files: %s",
                           f.name, len(extra), sorted(extra))
    ordered = [c for c in frames[0].columns if c in common]
    df = pd.concat([fr[ordered] for fr in frames], ignore_index=True)

    if max_rows and len(df) > max_rows:
        df = cap_rows_per_class(df, max_rows)
    return df


def cap_rows_per_class(df: pd.DataFrame, max_rows: int) -> pd.DataFrame:
    """Down-sample to at most max_rows, keeping natural class proportions.

    Every class first gets a floor of min(class_size, max_rows / (4 * n_classes))
    rows, so rare attack classes are never sampled away; the rest of the budget
    is shared in proportion to class size, so BENIGN keeps its real-world
    majority and precision is not inflated by an artificially balanced test set.
    """
    if config.LABEL_COLUMN not in df.columns:
        return df.sample(n=max_rows, random_state=config.RANDOM_STATE)
    counts = df[config.LABEL_COLUMN].value_counts()
    base = counts.clip(upper=max(1, max_rows // (4 * len(counts))))
    pool = counts - base
    budget = max(max_rows - int(base.sum()), 0)
    extra = (pool / pool.sum() * budget).astype(int) if pool.sum() else pool * 0
    quota = (base + extra.clip(upper=pool)).to_dict()
    parts = [g.sample(n=int(quota[lbl]), random_state=config.RANDOM_STATE)
             for lbl, g in df.groupby(config.LABEL_COLUMN)]
    logger.info("Sampled dataset down to %d rows (proportional, rare-class floor).", sum(quota.values()))
    return pd.concat(parts, ignore_index=True)


# ------------------------------------------------------------------ validation
def validate_dataset(df: pd.DataFrame, require_label: bool = True,
                     features: list[str] | None = None) -> list[str]:
    """Check that required columns exist. Returns the usable feature list.

    Raises DatasetError when the label or more than half the features are missing.
    """
    features = features or config.FEATURES
    if df.empty:
        raise DatasetError("Dataset is empty.")
    if require_label and config.LABEL_COLUMN not in df.columns:
        raise DatasetError(f"Required column '{config.LABEL_COLUMN}' is missing.")
    present = [f for f in features if f in df.columns]
    missing = [f for f in features if f not in df.columns]
    if len(present) < len(features) / 2:
        raise DatasetError(
            f"Only {len(present)}/{len(features)} expected features found. "
            f"Missing: {missing}. Is this a CICFlowMeter / CIC-IDS2017 file?"
        )
    if missing:
        logger.warning("Missing features (will be excluded): %s", missing)
    return present


# -------------------------------------------------------------------- cleaning
def clean_label(raw: object) -> str:
    """'Web Attack \ufffd XSS' -> 'Web Attack XSS'; trims whitespace."""
    text = re.sub(r"[^A-Za-z0-9\- ]", " ", str(raw))
    return re.sub(r"\s+", " ", text).strip()


def label_to_category(label: str) -> str:
    if label.upper() == config.BENIGN_LABEL:
        return config.BENIGN_LABEL
    return config.LABEL_CATEGORY_MAP.get(label, "Other Attack")


def clean_dataset(df: pd.DataFrame, features: list[str]) -> tuple[pd.DataFrame, dict]:
    """Clean a labelled dataset. Returns (clean_df, report).

    Steps: numeric coercion, +/-inf -> NaN, drop rows without label, drop
    rows where every feature is missing, drop exact duplicates, derive the
    attack 'Category'. Remaining NaNs are imputed inside the model pipeline
    (fitted on the training split only, so no leakage).
    """
    report = {"rows_in": int(len(df))}
    df = df[features + [config.LABEL_COLUMN]].copy()
    df[features] = df[features].apply(pd.to_numeric, errors="coerce")
    df[features] = df[features].replace([np.inf, -np.inf], np.nan)
    report["missing_values"] = int(df[features].isna().sum().sum())

    df = df.dropna(subset=[config.LABEL_COLUMN])
    df = df.dropna(subset=features, how="all")
    before = len(df)
    df = df.drop_duplicates()
    report["duplicates_removed"] = int(before - len(df))

    df[config.LABEL_COLUMN] = df[config.LABEL_COLUMN].map(clean_label)
    df["Category"] = df[config.LABEL_COLUMN].map(label_to_category)

    # Merge categories too small for a stratified split into "Other Attack".
    counts = df["Category"].value_counts()
    rare = [c for c, n in counts.items() if n < config.MIN_CLASS_SAMPLES and c != config.BENIGN_LABEL]
    if rare:
        logger.warning("Merging rare categories into 'Other Attack': %s", rare)
        df.loc[df["Category"].isin(rare), "Category"] = "Other Attack"
    report["merged_rare_categories"] = rare
    report["rows_out"] = int(len(df))
    return df.reset_index(drop=True), report


def class_distribution(df: pd.DataFrame, column: str = "Category") -> pd.DataFrame:
    counts = df[column].value_counts()
    return pd.DataFrame({"count": counts, "percent": (counts / counts.sum() * 100).round(3)})


# ------------------------------------------------------------ split & pipeline
def split_data(df: pd.DataFrame, features: list[str], target: str = "Category"):
    """Stratified train/test split (run after de-duplication to avoid leakage)."""
    return train_test_split(
        df[features], df[target],
        test_size=config.TEST_SIZE,
        random_state=config.RANDOM_STATE,
        stratify=df[target],
    )


def build_preprocessor(scale: bool) -> list[tuple[str, object]]:
    """Pipeline steps shared by training and prediction.

    Median imputation always; standard scaling only for scale-sensitive models
    (Logistic Regression). Tree ensembles are scale-invariant.
    """
    steps: list[tuple[str, object]] = [("imputer", SimpleImputer(strategy="median"))]
    if scale:
        steps.append(("scaler", StandardScaler()))
    return steps


def make_pipeline(estimator, scale: bool) -> Pipeline:
    return Pipeline(build_preprocessor(scale) + [("model", estimator)])


# ---------------------------------------------------------- synthetic fallback
# Per-class (mean, sigma) of log1p values for the main flow characteristics.
# Profiles overlap on purpose so the demo task is not trivially separable.
_SYNTH_PROFILES = {
    #  label            share  duration  fwd_pkts bwd_pkts fwd_len  bwd_len  iat    ports
    "BENIGN":          (0.70, (11, 3.0), (1.8, 1.0), (1.8, 1.1), (6.0, 2.0), (7.0, 2.5), (9.5, 3.0), None),
    "DoS Hulk":        (0.08, (13, 1.5), (1.6, 0.6), (1.5, 0.7), (5.8, 1.2), (8.5, 1.5), (11.5, 1.8), [80]),
    "DDoS":            (0.06, (12, 2.0), (1.4, 0.6), (1.3, 0.8), (3.5, 1.5), (8.8, 1.2), (11.0, 2.0), [80]),
    "PortScan":        (0.06, (3.5, 1.5), (0.7, 0.3), (0.6, 0.3), (0.5, 1.0), (1.5, 1.2), (3.5, 1.5), "random"),
    "FTP-Patator":     (0.03, (14, 1.5), (2.3, 0.4), (2.4, 0.4), (4.0, 0.6), (5.0, 0.6), (11.5, 1.2), [21]),
    "SSH-Patator":     (0.03, (14, 1.5), (3.0, 0.4), (3.1, 0.4), (7.5, 0.6), (8.0, 0.6), (11.0, 1.2), [22]),
    "Web Attack XSS":  (0.02, (13, 2.5), (1.9, 0.9), (1.8, 0.9), (6.5, 1.8), (7.0, 2.0), (10.5, 2.5), [80]),
    "Bot":             (0.02, (11, 3.0), (1.6, 0.8), (1.5, 0.8), (5.5, 1.8), (5.8, 2.0), (10.0, 2.8), [8080, 80, 443]),
}
_COMMON_PORTS = [80, 443, 53, 22, 21, 8080, 123, 3389, 445, 25]


def generate_synthetic_dataset(n_rows: int = 20000, seed: int = config.RANDOM_STATE) -> pd.DataFrame:
    """Create a SYNTHETIC CIC-IDS2017-shaped dataset for demos and tests.

    The numbers are random draws from hand-written profiles. Results obtained
    on this data say NOTHING about real-world detection performance.
    """
    rng = np.random.default_rng(seed)
    frames = []
    for label, (share, dur, fpk, bpk, flen, blen, iat, ports) in _SYNTH_PROFILES.items():
        n = max(int(n_rows * share), 30)
        ln = lambda p: np.expm1(np.clip(rng.normal(p[0], p[1], n), 0, None))  # noqa: E731
        duration, fwd_pk, bwd_pk = ln(dur), np.ceil(ln(fpk)) + 1, np.floor(ln(bpk))
        fwd_len, bwd_len, iat_mean = ln(flen), ln(blen), ln(iat)
        if ports is None:
            port = rng.choice(_COMMON_PORTS + list(rng.integers(1024, 65535, 20)), n)
        elif ports == "random":
            port = rng.integers(1, 65535, n)
        else:
            port = rng.choice(ports, n)
        total_pk = fwd_pk + bwd_pk
        secs = np.maximum(duration, 1) / 1e6
        syn_heavy = label in ("PortScan", "DDoS")
        frames.append(pd.DataFrame({
            "Destination Port": port,
            "Flow Duration": duration,
            "Total Fwd Packets": fwd_pk,
            "Total Backward Packets": bwd_pk,
            "Total Length of Fwd Packets": fwd_len,
            "Total Length of Bwd Packets": bwd_len,
            "Fwd Packet Length Max": fwd_len / fwd_pk * rng.uniform(1, 2.5, n),
            "Fwd Packet Length Mean": fwd_len / fwd_pk,
            "Bwd Packet Length Max": bwd_len / np.maximum(bwd_pk, 1) * rng.uniform(1, 2.5, n),
            "Bwd Packet Length Mean": bwd_len / np.maximum(bwd_pk, 1),
            "Flow Bytes/s": (fwd_len + bwd_len) / secs,
            "Flow Packets/s": total_pk / secs,
            "Flow IAT Mean": iat_mean,
            "Flow IAT Std": iat_mean * rng.uniform(0.2, 2.0, n),
            "Flow IAT Max": iat_mean * rng.uniform(1.0, 4.0, n),
            "Fwd IAT Mean": iat_mean * rng.uniform(0.5, 1.5, n),
            "Bwd IAT Mean": iat_mean * rng.uniform(0.5, 1.5, n),
            "FIN Flag Count": rng.binomial(1, 0.1 if syn_heavy else 0.4, n),
            "SYN Flag Count": rng.binomial(1, 0.7 if syn_heavy else 0.15, n),
            "RST Flag Count": rng.binomial(1, 0.3 if label == "PortScan" else 0.05, n),
            "PSH Flag Count": rng.binomial(1, 0.2 if syn_heavy else 0.45, n),
            "ACK Flag Count": rng.binomial(1, 0.3 if syn_heavy else 0.6, n),
            "Average Packet Size": (fwd_len + bwd_len) / total_pk,
            "Init_Win_bytes_forward": rng.choice([-1, 229, 8192, 29200, 65535], n),
            "Init_Win_bytes_backward": rng.choice([-1, 0, 235, 28960, 65160], n),
            "Label": label,
        }))
    df = pd.concat(frames, ignore_index=True)
    # Inject the same data-quality issues the real dataset has.
    idx = rng.choice(len(df), size=max(len(df) // 200, 1), replace=False)
    df.loc[idx[: len(idx) // 2], "Flow Bytes/s"] = np.inf
    df.loc[idx[len(idx) // 2:], "Flow IAT Std"] = np.nan
    return df.sample(frac=1, random_state=seed).reset_index(drop=True)
