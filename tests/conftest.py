"""Shared fixtures. Redirects every data path to a temp dir BEFORE src is imported,
so tests never touch the real models/, logs/ or dataset/ folders."""
import os
import sys
import tempfile
from pathlib import Path

_TMP = Path(tempfile.mkdtemp(prefix="ids_tests_"))
for var, sub in [("IDS_DATASET_DIR", "dataset"), ("IDS_MODELS_DIR", "models"),
                 ("IDS_LOGS_DIR", "logs"), ("IDS_FIGURES_DIR", "figures")]:
    os.environ[var] = str(_TMP / sub)
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

import pytest  # noqa: E402

from src import config  # noqa: E402
from src.alert_manager import AlertManager  # noqa: E402
from src.preprocessing import generate_synthetic_dataset  # noqa: E402


@pytest.fixture(scope="session")
def trained_model():
    """Train a small synthetic model once per test session."""
    from src.train_model import train
    metrics = train(synthetic=True, synthetic_rows=3000, include_third=False,
                    models_dir=config.MODELS_DIR, figures_dir=None)
    return metrics


@pytest.fixture
def alert_manager(tmp_path):
    return AlertManager(tmp_path / "alerts.csv", tmp_path / "history.csv")


@pytest.fixture
def traffic():
    return generate_synthetic_dataset(600, seed=7)
