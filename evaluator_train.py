"""
FR07-01: trains the two LightGBM classifiers evaluator.py serves at
runtime — a payload classifier (SQLi/XSS/web-attack text) and a
network-flow classifier (port-scan true/false positive). Run this
offline, once (or whenever the combined dataset changes):

    .venv/bin/python evaluator_train.py

--------------------------------------------------------------------
DATASET PROVENANCE — four real, independently-sourced public datasets,
combined into one training table (never fabricated/synthetic):
--------------------------------------------------------------------
1. YangYang-Research/web-attack-detection (Hugging Face, MIT license)
   https://huggingface.co/datasets/YangYang-Research/web-attack-detection
   625,904 rows — Sentence/Label(0/1) — mixed web attacks (SQLi, XSS,
   command injection, LFI, path traversal) vs. benign text/HTTP content.
2. shengqin/web-attacks (Hugging Face)
   https://huggingface.co/datasets/shengqin/web-attacks
   53,910 rows — Payload/Label/text_label(normal|XSS|SQLi) — 3-class,
   binarized here (label 0 = normal, 1 = either attack type).
3. zrmarine/sql_injection (Hugging Face)
   https://huggingface.co/datasets/zrmarine/sql_injection
   30,919 rows — Query/Label(0/1) — SQLi-specific, matches the widely-
   cited ~30,919-row Kaggle SQLi set several 2026 papers reference.
4. CIC-IDS2017, Friday-Afternoon PortScan slice (Canadian Institute for
   Cybersecurity, University of New Brunswick — official network
   intrusion benchmark; mirrored as plain CSV on Hugging Face at
   https://huggingface.co/datasets/Mireu-Lab/CIC-IDS)
   286,467 rows — 79 numeric flow features, Label(BENIGN|PortScan) —
   directly relevant to FR03-08's port-scan false-positive concern;
   complements ground_truth.py's empirical comparison with a learned
   model's confidence score.

Datasets 1-3 (text payloads) are combined into ONE "payload" training
table with a `source` column preserving exactly which original dataset
each row came from — "combined but traceable", not a new, unsourced
dataset. Dataset 4 (numeric flow data) is a separate "network" table —
LightGBM needs engineered numeric features for text (see
evaluator_features.py), but CICIDS2017's columns are already numeric,
so there's nothing to re-engineer there; combining it into the SAME
table as the payload text would just mean 79 NaN columns for every text
row and vice versa, for no real benefit.

Row counts are capped (stratified) per source below for practical local
training time — documented explicitly, not silently truncated.
"""
import json
import os

import lightgbm as lgb
import numpy as np
import pandas as pd
import shap
from sklearn.metrics import accuracy_score, f1_score, precision_score, recall_score, roc_auc_score
from sklearn.model_selection import train_test_split

from evaluator_features import FEATURE_NAMES, extract_features

DATA_DIR = os.environ.get("EVALUATOR_RAW_DATA_DIR", "evaluator_data")
MODEL_DIR = "scripts/evaluator_models"
os.makedirs(MODEL_DIR, exist_ok=True)

# Per-source cap (stratified by label) — keeps combined training set in
# the low hundreds-of-thousands range instead of ~700k+, for a training
# run that finishes in minutes on a laptop rather than tying up the
# machine; still a large, real, multi-source sample, not a toy one.
PER_SOURCE_CAP = 60_000


def _stratified_cap(df: pd.DataFrame, label_col: str, cap: int) -> pd.DataFrame:
    if len(df) <= cap:
        return df
    frac = cap / len(df)
    parts = [g.sample(frac=frac, random_state=42) for _, g in df.groupby(label_col)]
    return pd.concat(parts, ignore_index=True)


def load_payload_dataset() -> pd.DataFrame:
    rows = []

    df1 = pd.read_csv(os.path.join(DATA_DIR, "web_attack_detection.csv"))
    df1 = _stratified_cap(df1, "Label", PER_SOURCE_CAP)
    rows.append(pd.DataFrame({
        "text": df1["Sentence"].astype(str), "label": df1["Label"].astype(int),
        "source": "YangYang-Research/web-attack-detection",
    }))

    df2 = pd.read_csv(os.path.join(DATA_DIR, "web_attacks_shengqin.csv"))
    df2 = _stratified_cap(df2, "Label", PER_SOURCE_CAP)
    rows.append(pd.DataFrame({
        "text": df2["Payload"].astype(str), "label": (df2["Label"].astype(int) > 0).astype(int),
        "source": "shengqin/web-attacks",
    }))

    df3 = pd.read_csv(os.path.join(DATA_DIR, "sql_injection_zrmarine.csv"))
    df3 = _stratified_cap(df3, "Label", PER_SOURCE_CAP)
    rows.append(pd.DataFrame({
        "text": df3["Query"].astype(str), "label": df3["Label"].astype(int),
        "source": "zrmarine/sql_injection",
    }))

    combined = pd.concat(rows, ignore_index=True)
    combined = combined.drop_duplicates(subset="text").reset_index(drop=True)
    return combined


def load_network_dataset() -> pd.DataFrame:
    df = pd.read_csv(os.path.join(DATA_DIR, "cicids2017_portscan.csv"))
    df.columns = [c.strip() for c in df.columns]
    df = _stratified_cap(df, "Label", PER_SOURCE_CAP)
    df["label"] = (df["Label"].astype(str).str.strip() != "BENIGN").astype(int)
    feature_cols = [c for c in df.columns if c not in ("Label", "label")]
    # Flow data has occasional inf/NaN (e.g. Flow_Bytes/s when duration=0) —
    # a real data-quality property of CICIDS2017 itself (documented in the
    # literature), not something to silently hide: drop non-finite rows.
    numeric = df[feature_cols].apply(pd.to_numeric, errors="coerce")
    finite_mask = np.isfinite(numeric.to_numpy()).all(axis=1)
    df = df.loc[finite_mask].reset_index(drop=True)
    numeric = numeric.loc[finite_mask].reset_index(drop=True)
    return numeric, df["label"], feature_cols


def train_payload_model():
    print("[Evaluator] Loading + combining payload datasets...")
    data = load_payload_dataset()
    print(f"[Evaluator] Combined payload dataset: {len(data)} rows after dedup.")
    print(data.groupby(["source", "label"]).size())

    print("[Evaluator] Extracting lexical features...")
    X = pd.DataFrame([extract_features(t) for t in data["text"]], columns=FEATURE_NAMES)
    y = data["label"].values

    X_train, X_test, y_train, y_test, src_train, src_test = train_test_split(
        X, y, data["source"], test_size=0.2, random_state=42, stratify=y
    )

    model = lgb.LGBMClassifier(
        n_estimators=200, max_depth=7, learning_rate=0.08, random_state=42, verbosity=-1,
    )
    model.fit(X_train, y_train)

    preds = model.predict(X_test)
    probs = model.predict_proba(X_test)[:, 1]
    metrics = {
        "accuracy": accuracy_score(y_test, preds),
        "precision": precision_score(y_test, preds),
        "recall": recall_score(y_test, preds),
        "f1": f1_score(y_test, preds),
        "roc_auc": roc_auc_score(y_test, probs),
        "test_rows": len(y_test),
        "train_rows": len(y_train),
    }
    print(f"[Evaluator] Payload model metrics: {metrics}")

    print("[Evaluator] Computing SHAP values (payload model)...")
    explainer = shap.TreeExplainer(model)
    sample = X_test.sample(min(2000, len(X_test)), random_state=42)
    shap_values = explainer.shap_values(sample)
    sv = shap_values[1] if isinstance(shap_values, list) else shap_values
    mean_abs = np.abs(sv).mean(axis=0)
    importance = sorted(zip(FEATURE_NAMES, mean_abs.tolist()), key=lambda x: -x[1])
    print("[Evaluator] Top payload features by mean |SHAP|:")
    for name, val in importance[:8]:
        print(f"    {name}: {val:.4f}")

    model.booster_.save_model(os.path.join(MODEL_DIR, "payload_model.txt"))
    with open(os.path.join(MODEL_DIR, "payload_metrics.json"), "w") as f:
        json.dump({
            "metrics": metrics,
            "feature_importance": importance,
            "dataset_sources": sorted(data["source"].unique().tolist()),
            "dataset_rows_by_source": data.groupby("source").size().to_dict(),
        }, f, indent=2, default=float)
    print(f"[Evaluator] Saved payload model + metrics to {MODEL_DIR}/")
    return metrics


def train_network_model():
    print("[Evaluator] Loading CICIDS2017 PortScan dataset...")
    X, y, feature_cols = load_network_dataset()
    print(f"[Evaluator] Network dataset: {len(X)} rows, {len(feature_cols)} features.")

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    model = lgb.LGBMClassifier(
        n_estimators=200, max_depth=7, learning_rate=0.08, random_state=42, verbosity=-1,
    )
    model.fit(X_train, y_train)

    preds = model.predict(X_test)
    probs = model.predict_proba(X_test)[:, 1]
    metrics = {
        "accuracy": accuracy_score(y_test, preds),
        "precision": precision_score(y_test, preds),
        "recall": recall_score(y_test, preds),
        "f1": f1_score(y_test, preds),
        "roc_auc": roc_auc_score(y_test, probs),
        "test_rows": len(y_test),
        "train_rows": len(y_train),
    }
    print(f"[Evaluator] Network model metrics: {metrics}")

    print("[Evaluator] Computing SHAP values (network model)...")
    explainer = shap.TreeExplainer(model)
    sample = X_test.sample(min(2000, len(X_test)), random_state=42)
    shap_values = explainer.shap_values(sample)
    sv = shap_values[1] if isinstance(shap_values, list) else shap_values
    mean_abs = np.abs(sv).mean(axis=0)
    importance = sorted(zip(feature_cols, mean_abs.tolist()), key=lambda x: -x[1])
    print("[Evaluator] Top network features by mean |SHAP|:")
    for name, val in importance[:8]:
        print(f"    {name}: {val:.4f}")

    model.booster_.save_model(os.path.join(MODEL_DIR, "network_model.txt"))
    with open(os.path.join(MODEL_DIR, "network_feature_cols.json"), "w") as f:
        json.dump(feature_cols, f)
    with open(os.path.join(MODEL_DIR, "network_metrics.json"), "w") as f:
        json.dump({"metrics": metrics, "feature_importance": importance}, f, indent=2, default=float)
    print(f"[Evaluator] Saved network model + metrics to {MODEL_DIR}/")
    return metrics


if __name__ == "__main__":
    train_payload_model()
    train_network_model()
