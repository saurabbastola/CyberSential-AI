# System Architecture

## 1. Overview

The system has two paths that share one preprocessing layer and one model store:

* **Offline training path**: labelled flow CSVs → preprocessing → model training → evaluation → model store.
* **Detection path**: unlabelled flow records (CSV upload, CLI, or the experimental live prototype) →
  validation → saved pipeline → decision and severity → alert manager → dashboard.

```mermaid
flowchart LR
    subgraph Inputs
        A[CIC-IDS2017 CSVs]
        B[Uploaded CSV / CLI]
        L[Live capture<br/>experimental]
    end
    subgraph Core
        P[preprocessing.py<br/>normalise · validate · clean]
        T[train_model.py<br/>RF · LR · DT]
        E[evaluation.py<br/>metrics · figures]
        S[(models/<br/>intrusion_model.pkl<br/>label_encoder.pkl<br/>metrics.json)]
        D[detection.py<br/>validate · predict · severity]
        M[alert_manager.py<br/>alerts.csv · detection_history.csv]
    end
    UI[dashboard/app.py<br/>Streamlit SOC]
    A --> P --> T --> E --> S
    B --> D
    L -.-> D
    S --> D --> M --> UI
    S --> UI
```

## 2. Modules

| Module | Responsibility | Key functions / classes |
|---|---|---|
| `src/config.py` | Single source of paths (env-overridable), feature list, header aliases, label→category map, severity rules, alert settings | constants |
| `src/preprocessing.py` | Load one CSV or a folder; reconcile columns across files; validate; clean (Inf→NaN, drop unlabelled/empty rows, de-duplicate, label clean-up, rare-class merge); stratified split; pipeline steps; synthetic demo data | `load_dataset`, `validate_dataset`, `clean_dataset`, `split_data`, `make_pipeline`, `generate_synthetic_dataset` |
| `src/train_model.py` | Train all models, evaluate, persist the Random Forest pipeline, label encoder and `metrics.json`, write figures | `train`, `build_models`, CLI |
| `src/evaluation.py` | Decision rule shared with detection, binary and per-category metrics, figures, evaluation CLI | `decide`, `evaluate`, `plot_all` |
| `src/detection.py` | Validate input records, predict, compute confidence and severity, create alerts, log events | `IntrusionDetector`, `assign_severity`, CLI |
| `src/alert_manager.py` | CSV alert store with atomic writes, fingerprint de-duplication, filtering, search, status workflow, detection-event log | `AlertManager` |
| `dashboard/app.py` | Six-page Streamlit UI; degrades to setup instructions without a model | n/a |
| `live_monitor/live_capture.py` | Optional passive flow-metadata extraction (Scapy), approximating CICFlowMeter features | `FlowAggregator`, CLI |

## 3. Data flow in detail

### 3.1 Training

1. `load_dataset` reads every CSV, strips and aliases headers, drops duplicated columns, and keeps only
   columns shared by every file (dropped columns are logged).
2. `validate_dataset` requires the `Label` column and at least half of the 25 configured features.
3. `clean_dataset` coerces features to numeric, maps ±Infinity to NaN, drops unlabelled and all-empty rows,
   removes exact duplicates **before** splitting (so identical flows cannot sit in both train and test),
   cleans labels, maps them to categories, and merges categories with fewer than 20 rows into `Other Attack`.
4. `split_data`: stratified 80/20 split, `random_state=42`.
5. Each model is a `Pipeline`: `SimpleImputer(median)` → (`StandardScaler` for Logistic Regression only)
   → estimator. Imputer and scaler are fitted on the training split only.
6. Models are trained on the **category** label. The binary decision is derived, not trained separately.
7. The Random Forest pipeline, the `LabelEncoder` and `metrics.json` (all metrics, ROC points, confusion
   matrices, feature importance, class distribution, cleaning report, timestamp, data source) are saved.

### 3.2 Decision rule (shared by evaluation and detection)

```
attack_probability = 1 − P(BENIGN)
is_attack          = attack_probability ≥ ALERT_MIN_ATTACK_PROBABILITY (0.5)
category           = most probable non-BENIGN class if is_attack else BENIGN
confidence         = attack_probability if is_attack else 1 − attack_probability
```

### 3.3 Severity (configurable risk score)

```
risk = CATEGORY_BASE_RISK[category] × attack_probability
CRITICAL ≥ 0.85 > HIGH ≥ 0.65 > MEDIUM ≥ 0.45 > LOW
```

Base risks (e.g. Heartbleed/Infiltration 1.0, DDoS 0.95, DoS 0.9, PortScan 0.6) are policy choices in
`config.py`. Severity says how urgently to look, not how much damage an attack caused.

### 3.4 Alerting

* Fingerprint = SHA-1 of `(classification, destination port, source)`.
* If an open alert (`NEW`/`INVESTIGATING`) with the same fingerprint was last seen within
  `DEDUP_WINDOW_SECONDS` (300 s), its `occurrences` count, `last_seen`, highest severity and highest
  confidence are updated instead of creating a new alert. Resolved alerts are never reopened.
* Status workflow: `NEW → INVESTIGATING → RESOLVED | FALSE_POSITIVE`.
* Every detection run appends one row to `detection_history.csv` (records, suspicious, rate, alerts
  created/merged).
* Writes go to a temporary file followed by an atomic rename, so a crash never leaves a half-written file.

## 4. Security and safety properties

* **Advisory only**: no blocking, firewall changes or automated response.
* **No payload use**: every feature is derived from packet headers and timing.
* **Input validation at trust boundaries**: uploaded CSVs are checked for required columns, numeric
  content and size (≤ 2 M rows); invalid cells are imputed and fully invalid rows rejected and reported.
* **No credentials** anywhere in the code or configuration.
* **Live prototype**: requires `--i-am-authorized`, sniffs with `store=False`, reads only header fields.

## 5. Design trade-offs

| Decision | Why | Cost |
|---|---|---|
| One multiclass model, binary decision derived | Category and binary answers always agree; one model to maintain | Binary threshold tuning affects which category is shown |
| CSV alert store | Zero setup, human-readable, easy to export | Not concurrent-safe; migrate to SQLite for multiple analysts |
| 25 features instead of ~80 | Interpretable, robust to header variants, cheaper live extraction | May lose some signal versus the full feature set |
| Class-balanced weights | Raises recall on minority attack classes | Can raise false positives (visible in Logistic Regression) |
