# Network Intrusion Detection with Machine Learning

This is my intrusion detection project. It takes network flow records (the kind CICFlowMeter produces),
decides whether each flow looks benign or malicious, guesses what kind of attack it is, and turns the
suspicious ones into alerts you can triage in a small Streamlit dashboard.

I trained and tested it on the full CIC-IDS2017 dataset from the Canadian Institute for Cybersecurity:
about 2.8 million flows, 2.48 million after removing duplicates.

![Model performance page](docs/screenshots/05_model_performance.png)

## What it does

- Loads the CIC-IDS2017 CSVs and cleans them up. The raw files are messier than you'd expect: column
  names have leading spaces, some rate columns contain `Infinity`, the Web Attack labels have a broken
  dash character, and there are about 350k exact duplicate rows.
- Trains a Random Forest as the main model, with Logistic Regression as a baseline and a single Decision
  Tree for comparison.
- Classifies each flow as BENIGN or as an attack category: DoS, DDoS, PortScan, Brute Force, Web Attack,
  Bot, Infiltration, or "Other Attack" for anything too rare to learn (Heartbleed has only 11 rows).
- Gives every suspicious flow a severity (LOW, MEDIUM, HIGH or CRITICAL) and raises an alert. Repeated
  alerts for the same thing within five minutes get merged so the list doesn't flood.
- Shows everything in a dashboard: an overview, traffic charts, CSV upload, alert triage with status
  updates, model performance, and system info.

It only raises alerts. It never blocks traffic or takes any action on the network.

## Results

Evaluated on a held-out 20% test split (496,035 flows), counting "attack" as the positive class:

| Model | Accuracy | Precision | Recall | F1 | False-positive rate |
|---|---|---|---|---|---|
| Random Forest | 0.9990 | 0.9954 | 0.9986 | 0.9970 | 0.0010 |
| Logistic Regression | 0.7836 | 0.4422 | 0.9985 | 0.6130 | 0.2610 |
| Decision Tree | 0.9968 | 0.9825 | 0.9993 | 0.9909 | 0.0037 |

The Random Forest raised 392 false alarms out of 410,891 benign flows and missed 123 of 85,144 attacks.

The Logistic Regression row is the one I find most interesting. Its recall is almost identical to the
forest's, but it flagged about a quarter of all normal traffic. In a real SOC that would bury analysts
in false alarms, which is why I care more about recall *and* false-positive rate together than about
accuracy. Its accuracy (0.78) is actually worse than a model that just says "benign" every time (0.83).

Rare attacks are still the weak spot. Infiltration recall was 0.71, though that's on only 7 test flows,
and Bot recall was 0.86.

These numbers are best-case. I used a random split, so flows from the same attack
sessions end up in both the training and test sets. Engelen et al. (2021) showed that this makes
CIC-IDS2017 look easier than it is. I wouldn't expect anything like 99.9% on a different network.

The full tables and discussion are in [docs/project_report.md](docs/project_report.md).

## Running it

You'll need Python 3.11 or newer.

```bash
python3.11 -m venv .venv
source .venv/bin/activate          # on Windows: .venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

### Get the data

Download `MachineLearningCSV.zip` from the
[CIC-IDS2017 page](https://www.unb.ca/cic/datasets/ids-2017.html). They ask you to fill in a short
form first. Unzip it so the eight CSVs end up in `dataset/MachineLearningCVE/`. The data isn't in this
repo because it's about 885 MB.

### Train

```bash
python -m src.train_model --data dataset/MachineLearningCVE
```

On my Mac (15 cores, 24 GB RAM) this takes about three minutes and peaks at around 5.4 GB of memory.
If your machine has less memory, add `--max-rows 500000`. It samples the data but keeps the real class
balance, so the results stay comparable.

If you just want to try things without downloading anything, `python -m src.train_model --synthetic`
trains on generated fake traffic. The dashboard marks it clearly as demo data, and those numbers mean
nothing about real performance.

### Evaluate, detect, and open the dashboard

```bash
python -m src.evaluation                     # prints the metrics table and redraws the figures
python -m src.detection --input dataset/sample_traffic_for_detection.csv --output results.csv
streamlit run dashboard/app.py               # then open http://localhost:8501
```

In the dashboard, go to **Intrusion Detection** and either upload a CSV or click the button to analyse
the bundled sample. That sample comes from the held-out test split, so the model never saw it during
training.

### Tests

```bash
python -m pytest -v
```

There are 31 tests covering the data cleaning, training, prediction, bad input, the alert store, and
whether the dashboard starts with and without a trained model.

## How it's put together

```mermaid
flowchart TD
    A[CIC-IDS2017 CSVs] --> P[Preprocessing]
    B[Uploaded CSV] --> D
    P --> T[Training] --> S[(Saved model + metrics)]
    S --> D[Detection engine] --> M[Alert manager] --> UI[Dashboard]
```

```
src/config.py          settings: paths, features, severity rules
src/preprocessing.py   loading and cleaning the data
src/train_model.py     training and saving the models
src/evaluation.py      metrics and charts
src/detection.py       scoring new traffic and raising alerts
src/alert_manager.py   storing alerts, merging duplicates, status updates
dashboard/app.py       the Streamlit dashboard
live_monitor/          optional live-capture experiment (see below)
tests/                 pytest suite
docs/                  report, architecture notes, poster, slides, screenshots
```

More detail is in [docs/system_architecture.md](docs/system_architecture.md), and setup help (including
Windows and troubleshooting) is in [docs/installation_guide.md](docs/installation_guide.md).

### How severity works

Severity is a simple rule I chose, not something the model learned. Each attack type has a weight in
`src/config.py` (DDoS 0.95, PortScan 0.6, and so on), and that weight is multiplied by the model's attack
probability. The result is bucketed into LOW, MEDIUM, HIGH or CRITICAL. It tells an analyst what to look
at first. It doesn't measure how much damage an attack caused.

## Screenshots

| Overview | Alert triage |
|---|---|
| ![Overview](docs/screenshots/01_overview.png) | ![Alerts](docs/screenshots/04_security_alerts.png) |

## Poster and slides

The `docs/` folder has an A1 research poster (PDF, PNG and an editable PowerPoint) and a 12-slide
presentation. Both are generated from the trained model's metrics and the screenshots, so if you retrain
you can rebuild them:

```bash
python docs/poster_source.py
python docs/presentation_source.py
```

## Live monitoring experiment

`live_monitor/live_capture.py` is a side experiment that watches a network interface with Scapy, builds
flows from packet headers, and optionally runs them through the model. It only reads header information
(never payloads), never sends or blocks anything, and refuses to start unless you pass
`--i-am-authorized`. Only use it on networks you own or have permission to monitor.

```bash
pip install -r requirements-live.txt
sudo python -m live_monitor.live_capture --iface en0 --duration 60 --i-am-authorized --classify
```

I'd treat its predictions as rough. My flow features only approximate what CICFlowMeter computes, and
the model was trained on CICFlowMeter's exact numbers.

## Limitations and what I'd do next

- The evaluation uses a random split, so the scores are optimistic. A time-based split (train on earlier
  days, test on later ones) would be a tougher and fairer test.
- The rarest attacks (Infiltration, Heartbleed) have too few examples to learn or measure reliably.
- CIC-IDS2017 is a lab dataset with known labelling problems. Real networks look different and change
  over time.
- Alerts are stored in a CSV file, which is fine for one person but not for a team. A database would be
  the next step.
- I'd like to add anomaly detection for attacks the model has never seen, threat-intelligence lookups for
  IPs and domains, and per-alert explanations so analysts can see why something was flagged.

## License

MIT. See [LICENSE](LICENSE).
