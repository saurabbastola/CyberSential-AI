import numpy as np
import pandas as pd
import pytest

from src import config
from src.preprocessing import (
    DatasetError, cap_rows_per_class, clean_dataset, clean_label, label_to_category,
    load_dataset, normalize_columns, split_data, validate_dataset,
)


def test_normalize_columns_strips_aliases_and_dedupes():
    df = pd.DataFrame([[1, 2, 3, 4]], columns=[" Destination Port", "Dst Port", "Flow  Duration ", " Label"])
    out = normalize_columns(df)
    assert list(out.columns) == ["Destination Port", "Flow Duration", "Label"]


def test_load_dataset_single_file(tmp_path, traffic):
    p = tmp_path / "t.csv"
    traffic.to_csv(p, index=False)
    assert len(load_dataset(p)) == len(traffic)


def test_load_dataset_directory_keeps_common_columns(tmp_path, traffic):
    a, b = traffic.iloc[:100].copy(), traffic.iloc[100:200].copy()
    b = b.drop(columns=["Flow IAT Max"]).rename(columns={"Destination Port": " Destination Port"})
    a.to_csv(tmp_path / "a.csv", index=False)
    b.to_csv(tmp_path / "b.csv", index=False)
    df = load_dataset(tmp_path)
    assert len(df) == 200
    assert "Flow IAT Max" not in df.columns and "Destination Port" in df.columns


def test_load_dataset_missing_file_gives_instructions(tmp_path):
    with pytest.raises(FileNotFoundError, match="CIC-IDS2017"):
        load_dataset(tmp_path / "nope.csv")


def test_validate_requires_label_and_features(traffic):
    with pytest.raises(DatasetError):
        validate_dataset(traffic.drop(columns=["Label"]))
    with pytest.raises(DatasetError):
        validate_dataset(traffic[["Label", "Flow Duration"]])
    with pytest.raises(DatasetError):
        validate_dataset(pd.DataFrame())
    assert validate_dataset(traffic) == config.FEATURES


def test_clean_dataset_handles_inf_nan_duplicates(traffic):
    df = pd.concat([traffic, traffic.iloc[10:20]], ignore_index=True)
    df.loc[0, "Flow Bytes/s"] = np.inf
    df.loc[1, config.FEATURES] = np.nan   # fully empty row -> dropped
    df.loc[2, "Label"] = None             # unlabelled -> dropped
    clean, report = clean_dataset(df, config.FEATURES)
    assert report["duplicates_removed"] >= 10
    assert not np.isinf(clean[config.FEATURES].to_numpy(dtype=float)).any()
    assert report["rows_out"] < report["rows_in"]
    assert set(clean["Category"]) <= set(config.LABEL_CATEGORY_MAP.values()) | {"Other Attack"}


def test_label_cleaning_and_mapping():
    assert clean_label("Web Attack \ufffd XSS") == "Web Attack XSS"
    assert label_to_category(clean_label(" DoS Hulk ")) == "DoS"
    assert label_to_category("benign") == "BENIGN"
    assert label_to_category("Something New") == "Other Attack"


def test_rare_categories_merged(traffic):
    df = traffic.copy()
    df.loc[df.index[:3], "Label"] = "Heartbleed"
    clean, report = clean_dataset(df, config.FEATURES)
    assert "Heartbleed" in report["merged_rare_categories"]
    assert "Heartbleed" not in set(clean["Category"])


def test_split_is_stratified_and_disjoint(traffic):
    clean, _ = clean_dataset(traffic, config.FEATURES)
    X_tr, X_te, y_tr, y_te = split_data(clean, config.FEATURES)
    assert set(X_tr.index).isdisjoint(X_te.index)
    assert abs(len(X_te) / len(clean) - config.TEST_SIZE) < 0.01
    assert set(y_te) == set(y_tr)


def test_cap_rows_keeps_rare_classes(traffic):
    capped = cap_rows_per_class(traffic, 200)
    assert len(capped) <= 200
    assert set(capped["Label"]) == set(traffic["Label"])
    # BENIGN keeps roughly its natural share instead of being balanced away
    share = lambda d: (d["Label"] == "BENIGN").mean()  # noqa: E731
    assert abs(share(capped) - share(traffic)) < 0.1
