# AI-Powered Network Intrusion Detection System Using Machine Learning

**Project Report**

Author: Saurab Banstola · Howard University · December 2026

> **Note on results.** All experimental numbers in this report were produced by the implemented code,
> trained and evaluated on the full CIC-IDS2017 *MachineLearningCSV* release (downloaded from UNB on
> 29 December 2026, MD5 verified). The evaluation uses a random, stratified, flow-level 80/20 split, which
> is known to give optimistic estimates on this dataset (Engelen et al., 2021). Treat the numbers as an
> upper bound, not as expected performance on a different network.

---

## Abstract

Network intrusion detection systems (NIDS) help security teams find malicious activity hidden in large
volumes of network traffic. Signature-based tools cannot recognise attacks they have no rule for, which
motivates learning-based approaches. This project designs and implements a complete, modular NIDS in
Python. It processes CICFlowMeter flow records (the format of the CIC-IDS2017 benchmark), trains a Random
Forest classifier alongside a Logistic Regression baseline and a Decision Tree comparison model, and
classifies each flow as benign or as one of several attack categories. Each suspicious flow receives an
attack probability and a configurable severity level (LOW to CRITICAL), and the system raises
de-duplicated security alerts with an investigation workflow. A Streamlit dashboard presents traffic
statistics, alerts and model performance. The pipeline handles the dataset's known data-quality problems
and guards against train/test leakage. An automated test suite of 31 tests verifies preprocessing, model
persistence, prediction, invalid-input handling, alert storage and dashboard startup. Trained on
2.48 million de-duplicated CIC-IDS2017 flows and evaluated on a held-out test split of 496,035 flows, the
Random Forest detected 99.86 % of attacks (recall) while flagging 0.10 % of benign flows (false-positive
rate), with F1 = 0.997. The Logistic Regression baseline reached similar recall but flagged 26 % of benign
traffic. Rare classes remain the weak point: Infiltration recall was 0.71 on only 7 test flows.

## 1. Introduction

Modern organisations depend on networks that are probed and attacked continuously. Intrusion detection
is the process of monitoring events in a computer system or network and analysing them for signs of
possible incidents (Scarfone & Mell, 2007). A NIDS observes traffic, either packets or summarised flows,
and alerts analysts in a Security Operations Centre (SOC) to activity that may be malicious.

Two broad detection approaches exist. *Signature-based* detection matches traffic against known attack
patterns: it is precise but blind to novel or modified attacks. *Anomaly or learning-based* detection
builds a model of traffic behaviour and flags deviations or learned attack patterns, a line of work dating
back to Denning (1987). Supervised machine learning on labelled flow features is a practical middle ground:
the model learns the statistical characteristics of attack classes from examples and generalises to
variations of them.

## 2. Problem Statement

Identifying malicious traffic accurately is hard because:

1. **Class imbalance.** Benign traffic vastly outnumbers attacks, so a model can score high accuracy while
   missing most attacks.
2. **Cost asymmetry.** A false negative (missed attack) goes uninvestigated, while false positives consume
   analyst time and cause *alert fatigue*. Both rates must be measured, not just accuracy.
3. **Data quality.** Real flow datasets contain inconsistent headers, infinite and missing values,
   duplicate records and labelling errors (Engelen et al., 2021).
4. **Operational usability.** A raw prediction per flow is not actionable; analysts need prioritised,
   de-duplicated alerts and a clear interface.
5. **Generalisation limits.** Models trained in a lab may not transfer to a different network
   (Sommer & Paxson, 2010).

## 3. Project Objectives

* Identify suspicious network traffic in flow records.
* Apply machine learning (Random Forest, with baselines) for intrusion detection.
* Classify traffic as BENIGN or ATTACK and, where the data supports it, by attack category.
* Generate automated, severity-scored security alerts with logging and an investigation workflow.
* Visualise detection results and model performance in a SOC-style dashboard.
* Provide an offline dataset mode and a separate, authorised-only live-monitoring prototype.

## 4. Existing System

Typical existing approaches include:

* **Signature-based NIDS** (e.g. Snort, Suricata rule sets): effective for known threats; need constant
  rule updates; miss zero-day and obfuscated attacks.
* **Threshold and heuristic monitoring** (e.g. "more than N connections per second"): simple, but noisy
  and easy to evade.
* **Academic ML models**: often reported only as accuracy on a benchmark, without an alerting layer,
  severity, de-duplication, an analyst interface or tests, which makes them hard to operate or verify.

## 5. Proposed System

The proposed system is an end-to-end, tested pipeline:

* Robust ingestion of CICFlowMeter CSVs, with header reconciliation across files.
* Leakage-aware preprocessing, with the same saved sklearn `Pipeline` used for training and prediction.
* A Random Forest primary model, a Logistic Regression baseline and a Decision Tree comparison.
* A detection engine that outputs category, attack probability, confidence and a configurable severity.
* An alert manager with fingerprint de-duplication, status workflow and event logging.
* A Streamlit SOC dashboard that keeps working without a model and shows setup steps instead.
* Advisory operation only: nothing is blocked automatically.

## 6. System Requirements

**Software:** Python ≥ 3.11; pandas, NumPy, scikit-learn, joblib, Matplotlib, Seaborn, Streamlit, Plotly,
pytest, python-pptx; optional Scapy and Wireshark. Development and testing used Python 3.11.16,
scikit-learn 1.9.1, pandas 3.1.2 and Streamlit 1.69.0 on macOS.

**Hardware:** training all three models on the full dataset took 188 s wall-clock with a 5.4 GB peak
memory footprint on a 15-core Apple Silicon Mac with 24 GB RAM. On smaller machines, `--max-rows` samples
the data while keeping natural class proportions and a minimum number of rows per rare class.

## 7. System Architecture

See `docs/system_architecture.md` for the full diagram and module table. In summary, inputs (CIC-IDS2017
CSVs, uploaded CSVs, the optional live prototype) pass through a preprocessing and validation layer.
The training path writes a model store (`intrusion_model.pkl`, `label_encoder.pkl`, `metrics.json`).
The detection engine loads the store, scores records and passes suspicious ones to the alert manager.
The dashboard reads alerts, detection history and metrics.

## 8. Methodology

1. **Dataset collection.** CIC-IDS2017 CSVs; synthetic demonstration data when they are unavailable.
2. **Preprocessing.** Header normalisation and aliasing, common-column reconciliation, numeric coercion,
   ±Infinity → NaN, removal of unlabelled and all-empty rows, duplicate removal, label clean-up.
3. **Feature engineering.** 25 header and timing features (Table 1); raw labels mapped to attack
   categories; categories with fewer than 20 rows merged into `Other Attack`; median imputation;
   standard scaling for Logistic Regression.
4. **Training.** Stratified 80/20 split (seed 42); class-balanced weights; three models.
5. **Evaluation.** Binary metrics with ATTACK as the positive class (accuracy, precision, recall, F1,
   false-positive rate, ROC-AUC), per-category report, confusion matrices, training and prediction time.
6. **Detection.** Shared decision rule (Section 10.3), severity scoring, alert generation.
7. **Visualisation.** Streamlit dashboard and generated figures.

**Leakage protection.** Duplicates are removed before splitting; the imputer and scaler are fitted inside
the pipeline on the training split only; the test split is used only once, for final evaluation.

## 9. Dataset Description

**CIC-IDS2017** (Sharafaldin, Lashkari & Ghorbani, 2018) was produced by the Canadian Institute for
Cybersecurity. It contains five days (3–7 July 2017) of benign background traffic and attacks executed in
a controlled testbed, including DoS (Hulk, GoldenEye, slowloris, Slowhttptest), DDoS, PortScan, FTP and SSH
brute force (Patator), web attacks (brute force, XSS, SQL injection), botnet (Ares), infiltration and
Heartbleed. Flows were extracted with CICFlowMeter into roughly 80 features per flow. Known issues
(Engelen et al., 2021) include labelling and flow-construction artefacts, so results on it should be read
with care.

**Category mapping used by the implementation:** BENIGN; DoS (four DoS variants); DDoS; PortScan; Brute
Force (FTP-Patator, SSH-Patator); Web Attack (three variants); Bot; Infiltration; Heartbleed; unknown
labels → Other Attack. Categories below 20 samples are merged into Other Attack.

**Table 1: features used (25).** Destination Port; Flow Duration; Total Fwd/Backward Packets; Total Length
of Fwd/Bwd Packets; Fwd/Bwd Packet Length Max and Mean; Flow Bytes/s; Flow Packets/s; Flow IAT Mean, Std,
Max; Fwd/Bwd IAT Mean; FIN, SYN, RST, PSH, ACK flag counts; Average Packet Size; Init_Win_bytes
forward/backward. None depend on payload content.

**Data actually used.** All eight *MachineLearningCSV* files (78 features + label each) were loaded:
2,830,743 rows. Cleaning found 5,734 missing or infinite feature values (imputed in the pipeline), removed
350,569 exact duplicate rows, and left **2,480,174 flows**. Heartbleed (11 flows) fell below the 20-row
minimum and was merged into *Other Attack*.

**Table 1b: class distribution after cleaning.**

| Category | Flows | Share |
|---|---|---|
| BENIGN | 2,054,453 | 82.84 % |
| DoS | 193,596 | 7.81 % |
| DDoS | 128,013 | 5.16 % |
| PortScan | 90,819 | 3.66 % |
| Brute Force | 9,150 | 0.37 % |
| Web Attack | 2,143 | 0.09 % |
| Bot | 1,953 | 0.08 % |
| Infiltration | 36 | 0.001 % |
| Other Attack (Heartbleed) | 11 | < 0.001 % |

**Synthetic demonstration dataset.** `generate_synthetic_dataset` draws flows in CIC-IDS2017's schema from
hand-written per-class distributions. It is used only by the automated tests and the offline demo mode;
none of the results below come from it.

## 10. Algorithms Used

### 10.1 Random Forest (primary)

An ensemble of decision trees, each trained on a bootstrap sample with random feature subsets at each
split; predictions average the trees' class probabilities (Breiman, 2001). It handles non-linear
interactions and unscaled, heavy-tailed features, is robust to noise, provides calibrated-enough
probability estimates for thresholding, and exposes feature importances. Configuration: 100 trees,
`min_samples_leaf=2`, `class_weight="balanced_subsample"`, seed 42.

### 10.2 Baselines

* **Logistic Regression** on standardised features (`class_weight="balanced"`, `max_iter=1000`): a linear
  reference point showing how much non-linear modelling adds.
* **Decision Tree** (`max_depth=20`, balanced): a single interpretable tree showing the gain from bagging.

### 10.3 Decision rule and severity

`attack_probability = 1 − P(BENIGN)`. A flow is flagged when this is ≥ 0.5, and is then labelled with
its most probable attack category. Severity: `risk = base_risk(category) × attack_probability`, with
CRITICAL ≥ 0.85, HIGH ≥ 0.65, MEDIUM ≥ 0.45, otherwise LOW. Base risks are configurable policy values;
severity is a triage aid, not a measure of real impact.

## 11. Implementation

| File | Purpose |
|---|---|
| `src/config.py` | Paths (environment-overridable), features, aliases, label map, severity and alert settings |
| `src/preprocessing.py` | Loading, validation, cleaning, splitting, pipeline steps, synthetic data |
| `src/train_model.py` | Training CLI, persistence of model, encoder and metrics |
| `src/evaluation.py` | Metrics, figures, evaluation CLI |
| `src/detection.py` | `IntrusionDetector`, severity, CLI |
| `src/alert_manager.py` | CSV alert store, de-duplication, status workflow, event log |
| `dashboard/app.py` | Streamlit dashboard (6 pages) |
| `live_monitor/live_capture.py` | Optional passive flow-feature prototype |

The alert store writes atomically (temporary file, then rename). Uploaded input is validated for required
columns, numeric content and size. The dashboard caches the model keyed on file path and modification
time, so a retrained model is picked up without restarting.

**Live prototype.** Scapy sniffs with `store=False` and reads only IP/TCP/UDP header fields and timing.
Packets are aggregated into bidirectional flows with an idle timeout, and the 25 features are computed.
Because CICFlowMeter's exact flow logic differs, its classifications are indicative only. It requires an
explicit `--i-am-authorized` flag.

## 12. Testing

The test suite (`python -m pytest -v`) contains **31 tests, all passing** on the development machine:

| File | Tests | Covers |
|---|---|---|
| `test_preprocessing.py` | 10 | header normalisation, single-file and multi-file loading with inconsistent columns, missing file, validation errors, Inf/NaN/duplicate cleaning, label clean-up, rare-class merging, stratified disjoint split, per-class sampling |
| `test_detection.py` | 12 | training artefacts, model loading, prediction ranges and consistency, alert creation and logging, missing model, invalid inputs (3 cases), garbage-value imputation and rejection, severity rules, dashboard startup on every page with a model, dashboard without a model, live flow aggregator |
| `test_alert_manager.py` | 9 | required alert fields, in-batch and cross-batch duplicate merging, resolved alerts not merged, persistence, filtering and search, status validation, invalid detections, event logging, empty store |

Manual checks performed: full CIC-IDS2017 training through the CLI, the evaluation CLI, CLI detection on
held-out test flows, and the dashboard served by `streamlit run` with every page visited in a browser
(screenshots in `docs/screenshots/`).

**Not tested:** live packet capture (needs root and a network interface; only the flow aggregator is
unit-tested); Windows.

## 13. Results and Discussion

> Held-out CIC-IDS2017 test split: 496,035 flows (random stratified 80/20, seed 42); training split
> 1,984,139 flows. Positive class = ATTACK.

**Table 2: binary detection on the held-out test split.**

| Model | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | Train time (s) |
|---|---|---|---|---|---|---|---|
| Random Forest | 0.9990 | 0.9954 | 0.9986 | 0.9970 | 0.0010 | 0.9999 | 33.9 |
| Logistic Regression | 0.7836 | 0.4422 | 0.9985 | 0.6130 | 0.2610 | 0.9829 | 115.0 |
| Decision Tree | 0.9968 | 0.9825 | 0.9993 | 0.9909 | 0.0037 | 0.9995 | 20.3 |

Random Forest confusion matrix: TN 410,499 · FP 392 · FN 123 · TP 85,021.

**Table 3: Random Forest per-category results (test split).**

| Category | Precision | Recall | F1 | Support |
|---|---|---|---|---|
| BENIGN | 1.000 | 0.999 | 0.999 | 410,891 |
| Bot | 0.804 | 0.864 | 0.833 | 390 |
| Brute Force | 1.000 | 0.999 | 1.000 | 1,830 |
| DDoS | 1.000 | 1.000 | 1.000 | 25,603 |
| DoS | 0.997 | 0.999 | 0.998 | 38,719 |
| Infiltration | 1.000 | 0.714 | 0.833 | 7 |
| Other Attack (Heartbleed) | 1.000 | 1.000 | 1.000 | 2 |
| PortScan | 0.989 | 0.999 | 0.994 | 18,164 |
| Web Attack | 0.974 | 0.977 | 0.976 | 429 |

Multiclass accuracy: RF 0.9989, DT 0.9968, LR 0.7786 (macro-F1 0.959 / 0.893 / 0.527).

**Discussion.**

* **Random Forest is the best operating point.** It combined 99.86 % recall with a 0.10 % false-positive
  rate: 392 false alarms among 410,891 benign test flows, against 123 missed attacks.
* **Why recall alone misleads.** Logistic Regression reached almost the same recall (0.9985) but
  flagged 107,229 benign flows (FPR 26 %), so only 44 % of its alerts were real. In a SOC that would be
  unusable alert fatigue. Its accuracy (0.78) is even below the 0.83 a model that always answers BENIGN
  would score.
* **Bagging matters.** The single Decision Tree had slightly higher recall but 3.9× the false positives of
  the forest (1,514 vs 392), and much weaker rare-class performance (macro-F1 0.893 vs 0.959).
* **Rare classes are the real gap.** Infiltration (36 flows in the whole dataset, 7 in test) had recall
  0.71, and Bot had recall 0.86 with precision 0.80. The headline numbers are dominated by large, easy
  classes (DoS, DDoS, PortScan).
* **Feature importance.** Destination Port (0.139), Init_Win_bytes_backward (0.090), Total Length of Fwd
  Packets (0.078) and Fwd Packet Length Max (0.075) ranked highest. Port and TCP-window features can encode
  testbed-specific artefacts (fixed victim ports, OS defaults), a known shortcut risk on CIC-IDS2017.
* **Why the scores are an upper bound.** A random flow-level split places flows from the same attack
  session, hosts and minutes in both training and test sets, so the test is easier than detecting a new
  attack on a new network. Engelen et al. (2021) also document labelling and flow-construction errors in
  this dataset.
* **Cost.** Random Forest prediction took about 0.43 ms per 1,000 flows on the development machine.

## 14. Reproducing the Experiment

```bash
# download MachineLearningCSV.zip from https://www.unb.ca/cic/datasets/ids-2017.html into dataset/
python -m src.train_model --data dataset/MachineLearningCVE
python -m src.evaluation
python docs/poster_source.py && python docs/presentation_source.py
```

Training is deterministic (seed 42), so the same data reproduces Tables 2–3. A stricter next experiment
is a time-based split (train on earlier days, test on later ones), though CIC-IDS2017 runs different
attacks on different days, so per-category results would then measure detection of unseen attack types.

## 15. Limitations

* Random flow-level evaluation is optimistic; no time-based or cross-dataset evaluation yet.
* Very rare classes (Infiltration: 36 flows, Heartbleed: 11) are too small for reliable training or
  measurement.
* Lab benchmark ≠ production network; concept drift and new attack types reduce performance.
* Flow features without IP/time context cannot reconstruct multi-stage campaigns.
* Severity weights are hand-set.
* CSV alert storage is single-user.
* Live feature extraction approximates CICFlowMeter and is not validated.

## 16. Future Scope

Real-time streaming feature extraction; gradient boosting and deep models; threat-intelligence enrichment
(IP and domain reputation); unsupervised anomaly detection for zero-day attacks; per-alert explanations
(SHAP); SIEM integration; database-backed alerting with user roles; day-based and cross-dataset evaluation.

## 17. Conclusion

The project delivers a working, tested, end-to-end machine-learning NIDS: from raw flow CSVs through a
leakage-aware training pipeline to prioritised, de-duplicated, severity-scored alerts in an analyst
dashboard. On the full CIC-IDS2017 dataset the Random Forest detected 99.86 % of attacks while raising
false alarms on only 0.10 % of benign flows, clearly outperforming the linear baseline on the two metrics
that matter most for intrusion detection. These figures come from a random split of a lab dataset and are
an upper bound; rare attack classes and generalisation to new networks remain the open problems. The
system is designed to support analysts, not replace them or act on traffic.

## References

1. Sharafaldin, I., Lashkari, A. H., & Ghorbani, A. A. (2018). Toward Generating a New Intrusion Detection
   Dataset and Intrusion Traffic Characterization. *Proc. 4th Int. Conf. on Information Systems Security
   and Privacy (ICISSP)*, 108–116.
2. Breiman, L. (2001). Random Forests. *Machine Learning*, 45(1), 5–32.
3. Pedregosa, F., et al. (2011). Scikit-learn: Machine Learning in Python. *Journal of Machine Learning
   Research*, 12, 2825–2830.
4. Scarfone, K., & Mell, P. (2007). *Guide to Intrusion Detection and Prevention Systems (IDPS)*. NIST
   Special Publication 800-94.
5. Sommer, R., & Paxson, V. (2010). Outside the Closed World: On Using Machine Learning for Network
   Intrusion Detection. *IEEE Symposium on Security and Privacy*, 305–316.
6. Engelen, G., Rimmer, V., & Joosen, W. (2021). Troubleshooting an Intrusion Detection Dataset: the
   CICIDS2017 Case Study. *IEEE Security and Privacy Workshops (SPW)*, 7–12.
7. Denning, D. E. (1987). An Intrusion-Detection Model. *IEEE Transactions on Software Engineering*,
   SE-13(2), 222–232.
8. Canadian Institute for Cybersecurity. Intrusion Detection Evaluation Dataset (CIC-IDS2017).
   https://www.unb.ca/cic/datasets/ids-2017.html
