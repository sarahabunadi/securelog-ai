from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from typing import Iterable
import joblib
import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import StandardScaler

from src.securelog.features import assign_ten_minute_windows

NUMERIC_FEATURE_COLS: list[str] = [
    "event_count",
    "failure_count",
    "success_count",
    "distinct_sources",
    "distinct_countries",
    "off_hours_count",
]

FEATURE_SET_V1_CORE: list[str] = [
    "event_count",
    "failure_count",
    "success_count",
]

FEATURE_SET_V2_FULL: list[str] = list(NUMERIC_FEATURE_COLS)


@dataclass
class TrainedDetectorBundle:
    model: IsolationForest
    scaler: StandardScaler
    feature_names: list[str]
    random_state: int
    version: str
    threshold: float
    train_windows: int
    val_windows: int
    test_windows: int


def build_window_feature_table(records: Iterable[dict[str, object]]) -> pd.DataFrame:
    df = assign_ten_minute_windows(records)
    if df.empty:
        cols = ["account", "window_start", "window_end", "day_index"] + NUMERIC_FEATURE_COLS
        return pd.DataFrame(columns=cols)

    rows: list[dict[str, object]] = []
    for (account, w_start, w_end), grp in df.groupby(
        ["account", "window_start", "window_end"], sort=False
    ):
        rows.append(
            {
                "account": account,
                "window_start": pd.Timestamp(w_start),
                "window_end": pd.Timestamp(w_end),
                "event_count": int(len(grp)),
                "failure_count": int((grp["outcome"] == "FAILURE").sum()),
                "success_count": int((grp["outcome"] == "SUCCESS").sum()),
                "distinct_sources": int(grp["source_ip"].nunique()),
                "distinct_countries": int(grp["country"].nunique()),
                "off_hours_count": int(grp["is_off_hours"].sum()),
            }
        )

    feat_df = (
        pd.DataFrame(rows)
        .sort_values(by=["window_start", "account"], kind="mergesort")
        .reset_index(drop=True)
    )
    min_date = feat_df["window_start"].dt.normalize().min()
    feat_df["day_index"] = ((feat_df["window_start"].dt.normalize() - min_date).dt.days + 1).astype(int)

    # Historical-only per-account baseline prior to current row (no future data leakage)
    feat_df["hist_avg_failures"] = (
        feat_df.groupby("account")["failure_count"]
        .transform(lambda s: s.shift(1).expanding().mean())
        .fillna(0.0)
        .round(2)
    )
    return feat_df


def split_time_partitions(
    feat_df: pd.DataFrame,
) -> tuple[pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    if feat_df.empty:
        empty = feat_df.copy()
        return empty, empty, empty

    max_day = int(feat_df["day_index"].max())
    if max_day >= 11:
        train_df = feat_df[feat_df["day_index"] <= 7].copy()
        val_df = feat_df[(feat_df["day_index"] >= 8) & (feat_df["day_index"] <= 10)].copy()
        test_df = feat_df[feat_df["day_index"] >= 11].copy()
        return train_df, val_df, test_df

    ordered = feat_df.sort_values(by=["window_start", "account"], kind="mergesort").reset_index(drop=True)
    n = len(ordered)
    i1 = max(1, int(n * 0.6))
    i2 = max(i1 + 1, int(n * 0.8)) if n >= 5 else i1
    return ordered.iloc[:i1].copy(), ordered.iloc[i1:i2].copy(), ordered.iloc[i2:].copy()


def _prepare_matrix(df: pd.DataFrame, feature_names: list[str]) -> np.ndarray:
    if df.empty:
        return np.empty((0, len(feature_names)), dtype=float)
    mat = df[feature_names].apply(pd.to_numeric, errors="coerce").fillna(0.0).to_numpy(dtype=float)
    return mat


def fit_isolation_forest(
    records: Iterable[dict[str, object]],
    feature_names: list[str] | None = None,
    random_state: int = 42,
    version: str = "iforest-v1",
) -> tuple[TrainedDetectorBundle, pd.DataFrame, pd.DataFrame, pd.DataFrame]:
    selected_features = list(feature_names) if feature_names is not None else list(NUMERIC_FEATURE_COLS)
    feat_df = build_window_feature_table(records)
    train_df, val_df, test_df = split_time_partitions(feat_df)

    x_train = _prepare_matrix(train_df, selected_features)
    scaler = StandardScaler()
    x_train_scaled = scaler.fit_transform(x_train) if len(x_train) > 0 else x_train

    model = IsolationForest(
        n_estimators=100,
        contamination="auto",
        random_state=random_state,
    )
    if len(x_train_scaled) > 0:
        model.fit(x_train_scaled)

    threshold = -0.05
    if len(val_df) > 0 and len(x_train_scaled) > 0:
        x_val_scaled = scaler.transform(_prepare_matrix(val_df, selected_features))
        val_scores = model.score_samples(x_val_scaled)
        threshold = float(np.quantile(val_scores, 0.15))

    bundle = TrainedDetectorBundle(
        model=model,
        scaler=scaler,
        feature_names=selected_features,
        random_state=random_state,
        version=version,
        threshold=threshold,
        train_windows=int(len(train_df)),
        val_windows=int(len(val_df)),
        test_windows=int(len(test_df)),
    )
    return bundle, train_df, val_df, test_df


def score_windows(bundle: TrainedDetectorBundle, df: pd.DataFrame) -> np.ndarray:
    if df.empty:
        return np.empty((0,), dtype=float)
    x_scaled = bundle.scaler.transform(_prepare_matrix(df, bundle.feature_names))
    return bundle.model.score_samples(x_scaled)


def _compute_metrics(y_true: np.ndarray, y_pred: np.ndarray) -> dict[str, object]:
    tp = int(np.sum((y_true == 1) & (y_pred == 1)))
    fp = int(np.sum((y_true == 0) & (y_pred == 1)))
    tn = int(np.sum((y_true == 0) & (y_pred == 0)))
    fn = int(np.sum((y_true == 1) & (y_pred == 0)))
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    return {
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "tp": tp,
        "fp": fp,
        "tn": tn,
        "fn": fn,
    }


def evaluate_on_test(
    records: Iterable[dict[str, object]],
    bundle: TrainedDetectorBundle,
    labels_csv_path: str | Path | None = None,
) -> dict[str, object]:
    _, _, _, test_df = fit_isolation_forest(records, feature_names=bundle.feature_names, random_state=bundle.random_state)
    if test_df.empty:
        return {"test_windows": 0, "rule_metrics": {}, "model_metrics": {}, "hard_windows": []}

    rule_pred = (
        (test_df["failure_count"] >= 2)
        | ((test_df["failure_count"] >= 1) & (test_df["success_count"] >= 1))
        | ((test_df["off_hours_count"] >= 1) & (test_df["failure_count"] >= 1))
    ).to_numpy(dtype=int)

    scores = score_windows(bundle, test_df)
    model_pred = (scores <= bundle.threshold).astype(int)

    y_true: np.ndarray | None = None
    label_source = "heuristic_behavioral_proxy"
    if labels_csv_path and Path(labels_csv_path).exists():
        lbl_df = pd.read_csv(labels_csv_path)
        rec_df = pd.DataFrame(list(records))
        if not lbl_df.empty and not rec_df.empty and "event_id" in lbl_df.columns and "event_id" in rec_df.columns:
            merged_ev = rec_df.merge(lbl_df, on="event_id", how="left")
            merged_ev["ts_utc"] = pd.to_datetime(merged_ev["timestamp_utc"], utc=True)
            merged_ev["window_start"] = merged_ev["ts_utc"].dt.floor("10min")
            attack_cols = [c for c in lbl_df.columns if c != "event_id"]
            if attack_cols:
                merged_ev["is_attack_ev"] = (
                    merged_ev[attack_cols]
                    .apply(pd.to_numeric, errors="coerce")
                    .fillna(0)
                    .max(axis=1)
                    > 0
                ).astype(int)
                win_lbl = (
                    merged_ev.groupby(["account", "window_start"], as_index=False)["is_attack_ev"]
                    .max()
                )
                joined = test_df.merge(win_lbl, on=["account", "window_start"], how="left")
                joined["is_attack_ev"] = joined["is_attack_ev"].fillna(0).astype(int)
                y_true = joined["is_attack_ev"].to_numpy(dtype=int)
                label_source = str(labels_csv_path)

    if y_true is None:
        # Fallback proxy when external labels are absent: failure >= 2 or off-hours with failure
        y_true = rule_pred.copy()

    scored_test = test_df.copy()
    scored_test["iforest_score"] = scores
    scored_test["rule_flag"] = rule_pred
    scored_test["model_flag"] = model_pred
    scored_test["anomalous_gap"] = np.abs(scored_test["rule_flag"] - scored_test["model_flag"])
    hard_df = scored_test.sort_values(
        by=["anomalous_gap", "iforest_score", "failure_count"],
        ascending=[False, True, False],
    ).head(6)

    hard_windows = [
        {
            "account": str(r["account"]),
            "window_start": pd.Timestamp(r["window_start"]).isoformat(),
            "failures": int(r["failure_count"]),
            "hist_avg_failures": float(r["hist_avg_failures"]),
            "off_hours": int(r["off_hours_count"]),
            "iforest_score": round(float(r["iforest_score"]), 4),
            "rule_flag": int(r["rule_flag"]),
            "model_flag": int(r["model_flag"]),
        }
        for _, r in hard_df.iterrows()
    ]

    return {
        "test_windows": int(len(test_df)),
        "label_source": label_source,
        "rule_metrics": _compute_metrics(y_true, rule_pred),
        "model_metrics": _compute_metrics(y_true, model_pred),
        "hard_windows": hard_windows,
    }


def compare_feature_sets_on_val(records: Iterable[dict[str, object]]) -> dict[str, dict[str, object]]:
    rec_list = list(records)
    results: dict[str, dict[str, object]] = {}
    for name, cols in [("V1_core", FEATURE_SET_V1_CORE), ("V2_full", FEATURE_SET_V2_FULL)]:
        b, _, val_df, _ = fit_isolation_forest(rec_list, feature_names=cols, random_state=42)
        val_scores = score_windows(b, val_df) if not val_df.empty else np.array([])
        flagged = int(np.sum(val_scores <= b.threshold)) if len(val_scores) > 0 else 0
        results[name] = {
            "features": cols,
            "val_windows": int(len(val_df)),
            "flagged_val_windows": flagged,
            "threshold": round(float(b.threshold), 4),
        }
    return results


def save_bundle(bundle: TrainedDetectorBundle, out_dir: str | Path) -> Path:
    target = Path(out_dir)
    target.mkdir(parents=True, exist_ok=True)
    bundle_path = target / "iforest_bundle.joblib"
    meta_path = target / "iforest_metadata.json"
    joblib.dump(bundle, bundle_path)
    meta_path.write_text(
        json.dumps(
            {
                "version": bundle.version,
                "random_state": bundle.random_state,
                "feature_names": bundle.feature_names,
                "threshold": bundle.threshold,
                "train_windows": bundle.train_windows,
                "val_windows": bundle.val_windows,
                "test_windows": bundle.test_windows,
            },
            indent=2,
        ),
        encoding="utf-8",
    )
    return bundle_path


def load_and_verify_bundle(bundle_path: str | Path, expected_features: list[str] | None = None) -> TrainedDetectorBundle:
    path = Path(bundle_path)
    if not path.exists() or not path.is_file():
        raise FileNotFoundError(f"Model bundle not found: {path}")
    loaded = joblib.load(path)
    if not isinstance(loaded, TrainedDetectorBundle):
        raise TypeError(f"Invalid model artifact type: {type(loaded).__name__}")
    req_features = list(expected_features) if expected_features is not None else list(NUMERIC_FEATURE_COLS)
    if list(loaded.feature_names) != req_features:
        raise ValueError(
            f"Feature schema mismatch: bundle has {loaded.feature_names}, expected {req_features}"
        )
    return loaded
