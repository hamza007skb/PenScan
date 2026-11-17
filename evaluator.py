"""
FR07 Evaluator & Result Reporting — loads the two trained LightGBM
models (see evaluator_train.py for how they were trained and on what
data) and blends them with rule-based heuristics into one confidence
score per finding, with SHAP-based feature importance for auditability
(FR07-03) and a confirmed/probable/possible classification (FR04-07).

Models are lazy-loaded once per process. Training is a separate,
offline step (evaluator_train.py) — this module only ever reads the
saved .txt model files; it never trains anything itself.
"""
import json
import os
from typing import Optional

import lightgbm as lgb
import numpy as np
import shap

from evaluator_features import FEATURE_NAMES, extract_features

MODEL_DIR = "scripts/evaluator_models"

_payload_model = None
_payload_explainer = None
_network_model = None
_network_explainer = None
_network_feature_cols = None


def _load_payload_model():
    global _payload_model, _payload_explainer
    if _payload_model is None:
        path = os.path.join(MODEL_DIR, "payload_model.txt")
        if not os.path.exists(path):
            return None, None
        _payload_model = lgb.Booster(model_file=path)
        _payload_explainer = shap.TreeExplainer(_payload_model)
    return _payload_model, _payload_explainer


def _load_network_model():
    global _network_model, _network_explainer, _network_feature_cols
    if _network_model is None:
        path = os.path.join(MODEL_DIR, "network_model.txt")
        cols_path = os.path.join(MODEL_DIR, "network_feature_cols.json")
        if not os.path.exists(path):
            return None, None, None
        _network_model = lgb.Booster(model_file=path)
        _network_explainer = shap.TreeExplainer(_network_model)
        with open(cols_path) as f:
            _network_feature_cols = json.load(f)
    return _network_model, _network_explainer, _network_feature_cols


def _shap_row(explainer, arr) -> list:
    """SHAP's TreeExplainer on a binary LightGBM Booster can return
    either one array (positive-class contributions) or a 2-item list
    ([class0, class1]) depending on the installed shap version — this
    normalizes to "the class-1 (positive/malicious) contribution row"
    either way, rather than assuming one shape and silently
    misreading the other."""
    shap_vals = explainer.shap_values(arr)
    if isinstance(shap_vals, list):
        return shap_vals[1][0]
    return shap_vals[0]


# FR07-01: "a combination of rule-based heuristics and a trained LightGBM
# classifier" — this is the rule-based half, applied alongside the model
# score, not instead of it.
_HIGH_SEVERITY_CATEGORIES = {"sql injection", "broken authentication", "remote code execution"}


def _rule_based_score(category: str, evidence: Optional[str], exploited: bool) -> float:
    score = 0.5
    cat_lower = (category or "").lower()
    if exploited:
        score += 0.35
    if any(k in cat_lower for k in _HIGH_SEVERITY_CATEGORIES):
        score += 0.1
    if evidence and len(evidence) > 20:
        score += 0.05
    return min(score, 1.0)


def _classification_label(confidence: float) -> str:
    """FR04-07: confirmed/probable/possible 3-tier classification."""
    if confidence >= 0.75:
        return "confirmed"
    if confidence >= 0.45:
        return "probable"
    return "possible"


def score_payload_finding(
    category: str, vuln_type: str, evidence: Optional[str] = None,
    payload: Optional[str] = None, exploited: bool = False,
) -> dict:
    """FR07-01/02/03, FR04-07: scores a web-attack-style finding
    (SQLi/XSS/misconfig/etc). `payload` is the actual attack string if
    one is available (e.g. parse_sqlmap_output's `payload` field,
    Agents/execution.py) — without it, this falls back to the rule-
    based score alone, since there's no text to run the classifier on."""
    rule_score = _rule_based_score(category, evidence, exploited)
    model_score = None
    top_features = []

    model, explainer = _load_payload_model()
    # Only ever run the payload classifier on an actual attack payload —
    # `evidence` is a human-readable description (e.g. "Access-control-
    # allow-origin header: *"), not an attack string; running the model
    # on it would score it as "not malicious-looking text" and drag a
    # legitimately confirmed, non-payload-based finding (CORS, exposed
    # /metrics, missing headers, ...) down toward "possible" for no
    # real reason. No payload means: rule-based score only.
    if model is not None and payload:
        feats = np.array([extract_features(payload)])
        model_score = float(model.predict(feats)[0])
        try:
            sv = _shap_row(explainer, feats)
            ranked = sorted(zip(FEATURE_NAMES, sv.tolist()), key=lambda x: -abs(x[1]))
            top_features = [{"feature": n, "shap_value": round(v, 4)} for n, v in ranked[:5]]
        except Exception:
            top_features = []

    # Blend: if the model has an opinion, weight it more than the
    # rule-based score (it's seen far more examples), but never discard
    # the rule-based signal entirely — it still catches things the
    # payload classifier never saw, e.g. a confirmed exploit with no
    # payload text at all (CORS misconfig, exposed /metrics, ...).
    confidence = (0.7 * model_score + 0.3 * rule_score) if model_score is not None else rule_score

    return {
        "confidence": round(confidence, 4),
        "classification": _classification_label(confidence),
        "rule_based_score": round(rule_score, 4),
        "model_score": round(model_score, 4) if model_score is not None else None,
        "top_features": top_features,
        "model_available": model is not None,
    }


def score_network_result(features: dict) -> dict:
    """FR03-08-adjacent: scores a port-scan/network result's features
    (same column names CICIDS2017 uses) for true/false-positive
    confidence — a LEARNED signal, independent of and complementary to
    ground_truth.py's EMPIRICAL comparison. Neither replaces the other;
    FR03-08 itself is satisfied by ground_truth.py regardless of whether
    this is ever called."""
    model, explainer, feature_cols = _load_network_model()
    if model is None or not feature_cols:
        return {"confidence": None, "classification": "unknown", "model_available": False}

    row = [[float(features.get(c, 0.0) or 0.0) for c in feature_cols]]
    arr = np.array(row)
    model_score = float(model.predict(arr)[0])
    try:
        sv = _shap_row(explainer, arr)
        ranked = sorted(zip(feature_cols, sv.tolist()), key=lambda x: -abs(x[1]))
        top_features = [{"feature": n, "shap_value": round(v, 4)} for n, v in ranked[:5]]
    except Exception:
        top_features = []

    return {
        "confidence": round(model_score, 4),
        "classification": _classification_label(model_score),
        "top_features": top_features,
        "model_available": True,
    }


def get_model_metrics() -> dict:
    """FR07-07: 'Evaluator accuracy metrics' for the dashboard summary —
    real held-out test-set metrics from evaluator_train.py's run, not a
    live/self-reported number."""
    result = {}
    for name, fname in (("payload", "payload_metrics.json"), ("network", "network_metrics.json")):
        path = os.path.join(MODEL_DIR, fname)
        if os.path.exists(path):
            with open(path) as f:
                result[name] = json.load(f)
    return result


# FR07-08: findings the Evaluator is unsure about need a human look
# before they go in the final report as-is.
LOW_CONFIDENCE_THRESHOLD = 0.45


def needs_human_validation(confidence: Optional[float]) -> bool:
    return confidence is None or confidence < LOW_CONFIDENCE_THRESHOLD
