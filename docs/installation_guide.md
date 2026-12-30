# Installation Guide

Tested on macOS (Apple Silicon) with Python 3.11.16. The commands below cover Linux and Windows too.
Windows was not tested.

## 1. Prerequisites

* Python **3.11 or newer** (`python3 --version` / `py --version`)
* ~1 GB free disk for dependencies; ~3 GB more if you use the full CIC-IDS2017 CSVs
* Optional: Wireshark (manual traffic inspection), Scapy + admin rights (live prototype)

## 2. Create and activate a virtual environment

```bash
cd Intrusion_Detection_System

# Linux / macOS
python3.11 -m venv .venv
source .venv/bin/activate

# Windows (PowerShell)
py -3.11 -m venv .venv
.venv\Scripts\Activate.ps1
# Windows (cmd.exe)
.venv\Scripts\activate.bat
```

If PowerShell blocks activation: `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned`.

## 3. Install dependencies

```bash
pip install --upgrade pip
pip install -r requirements.txt
# optional live prototype
pip install -r requirements-live.txt
```

## 4. Prepare the dataset

**Option A: real data (CIC-IDS2017)**

1. Open <https://www.unb.ca/cic/datasets/ids-2017.html> and request the download.
2. Download `MachineLearningCSV.zip` and extract it into `dataset/`, giving
   `dataset/MachineLearningCVE/*.csv` (8 files).
3. Optionally merge the files into one CSV:
   ```bash
   python -c "from src.preprocessing import load_dataset; load_dataset('dataset/MachineLearningCVE').to_csv('dataset/network_traffic.csv', index=False)"
   ```

**Option B: synthetic demo**. Nothing to download. `--synthetic` generates labelled demo data and an
unlabelled detection sample in `dataset/`. Results are **not** real-world performance.

## 5. Train

```bash
python -m src.train_model --synthetic                                        # demo
python -m src.train_model --data dataset/MachineLearningCVE                  # real data (full)
python -m src.train_model --data dataset/network_traffic.csv                  # merged CSV
```

Full-data training took ~3 minutes with a 5.4 GB peak memory footprint on a 24 GB, 15-core Mac. On
smaller machines add `--max-rows 500000`: it samples while keeping natural class proportions and a floor
of rows for rare classes. Add `--no-third-model` to skip the Decision Tree.

## 6. Evaluate

```bash
python -m src.evaluation
python -m src.evaluation --data path/to/other_labelled.csv
```

## 7. Run detection from the command line

```bash
python -m src.detection --input dataset/sample_traffic_for_detection.csv --output results.csv
```

## 8. Start the dashboard

```bash
streamlit run dashboard/app.py
# then open http://localhost:8501
```

Without a trained model the dashboard shows setup steps instead of failing.

## 9. Run the tests

```bash
python -m pytest -v
```

Tests use temporary directories (via `IDS_*_DIR` environment variables set in `tests/conftest.py`), so
they never touch your real `models/`, `logs/` or `dataset/` folders.

## 10. Regenerate the poster and slides

```bash
python docs/poster_source.py
python docs/presentation_source.py
```

## 11. Optional: live monitoring prototype

```bash
# Linux / macOS (root needed to sniff)
sudo .venv/bin/python -m live_monitor.live_capture --iface eth0 --duration 60 --i-am-authorized
# Windows: install Npcap, run the terminal as Administrator
python -m live_monitor.live_capture --iface "Ethernet" --duration 60 --i-am-authorized
```

Only on networks you own or are authorised to monitor.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `Dataset not found` | Pass `--data` with the CSV/folder path, or use `--synthetic` |
| `Only N/25 expected features found` | The file is not a CICFlowMeter export; check headers or extend `COLUMN_ALIASES` in `src/config.py` |
| `MemoryError` during training | Use `--max-rows 300000` (or smaller) |
| Dashboard says model not trained | Run a training command, then reload the page |
| `ModuleNotFoundError: src` | Run commands from the project root (`Intrusion_Detection_System/`) |
| Scapy permission error | Run with `sudo` / as Administrator; install Npcap on Windows |
