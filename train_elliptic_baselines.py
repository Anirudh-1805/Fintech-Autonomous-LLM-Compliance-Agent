"""
train_elliptic_baselines.py
============================
Trains XGBoost-full, SHAP-selected XGBoost-topN, and Random Forest baselines
on the Elliptic Bitcoin transaction dataset.

Reads from  : data/elliptic_processed/train_features.csv
              data/elliptic_processed/test_features.csv
Writes to   : figures/elliptic_baselines_v3.json
              data/sandbox_cache/shap_top_features.json
              data/sandbox_cache/distributional_profiles.json
              data/sandbox_cache/illicit_thresholds.json
"""

import json
import numpy as np
import pandas as pd
from pathlib import Path

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics  import (precision_score, recall_score, f1_score,
                               roc_auc_score, confusion_matrix)
import xgboost as xgb
import shap

# ── Paths ──────────────────────────────────────────────────────────────────
BASE       = Path(__file__).resolve().parent
PROC_DIR   = BASE / "data" / "elliptic_processed"
CACHE_DIR  = BASE / "data" / "sandbox_cache"
FIG_DIR    = BASE / "figures"

CACHE_DIR.mkdir(parents=True, exist_ok=True)
FIG_DIR.mkdir(parents=True, exist_ok=True)

RANDOM_SEED  = 42
F1_THRESHOLD = 0.70   # auto-select N so XGBoost-topN reaches this F1


def load_data():
    print("[1/5] Loading processed data...")
    train = pd.read_csv(PROC_DIR / "train_features.csv")
    test  = pd.read_csv(PROC_DIR / "test_features.csv")

    feat_cols = [c for c in train.columns if c.startswith("feature_")]
    X_train, y_train = train[feat_cols].values, train["label"].values
    X_test,  y_test  = test[feat_cols].values,  test["label"].values

    print(f"  Train: {X_train.shape}  |  Test: {X_test.shape}")
    print(f"  Train illicit rate: {y_train.mean():.3f}")
    print(f"  Test  illicit rate: {y_test.mean():.3f}")
    return X_train, y_train, X_test, y_test, feat_cols


def evaluate(y_true, y_pred, y_prob, name):
    p  = precision_score(y_true, y_pred, zero_division=0)
    r  = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    try:
        auc = roc_auc_score(y_true, y_prob)
    except Exception:
        auc = float("nan")
    cm = confusion_matrix(y_true, y_pred).tolist()

    print(f"  {name}: P={p:.3f}  R={r:.3f}  F1={f1:.3f}  AUROC={auc:.3f}")
    return {"precision": p, "recall": r, "f1": f1, "auroc": auc,
            "confusion_matrix": cm}


def train_xgb_full(X_train, y_train, X_test, y_test):
    print("[2/5] Training XGBoost-Full (165 features)...")
    scale_pos = (y_train == 0).sum() / (y_train == 1).sum()
    clf = xgb.XGBClassifier(
        n_estimators=400, max_depth=6, learning_rate=0.05,
        scale_pos_weight=scale_pos, random_state=RANDOM_SEED,
        use_label_encoder=False, eval_metric="logloss",
        n_jobs=-1, verbosity=0)
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)
    y_prob = clf.predict_proba(X_test)[:, 1]
    metrics = evaluate(y_test, y_pred, y_prob, "XGBoost-Full")
    return clf, metrics


def get_shap_top_features(clf, X_train, feat_cols, target_n=15):
    print(f"[3/5] Computing SHAP importances, selecting top-{target_n}...")
    explainer   = shap.TreeExplainer(clf)
    shap_values = explainer.shap_values(X_train[:2000])  # sample for speed
    mean_abs    = np.abs(shap_values).mean(axis=0)
    ranked_idx  = np.argsort(mean_abs)[::-1]

    top_features = [feat_cols[i] for i in ranked_idx[:target_n]]
    top_shap     = [float(mean_abs[i]) for i in ranked_idx[:target_n]]

    print(f"  Top-{target_n} features: {top_features[:5]} ...")
    result = {"top_features": top_features, "shap_values": top_shap}
    (CACHE_DIR / "shap_top_features.json").write_text(json.dumps(result, indent=2))
    return top_features


def train_xgb_topn(X_train, y_train, X_test, y_test, feat_cols, top_features):
    print(f"[4/5] Training XGBoost-Top{len(top_features)} ...")
    idx     = [feat_cols.index(f) for f in top_features]
    Xtr_top = X_train[:, idx]
    Xte_top = X_test[:,  idx]

    scale_pos = (y_train == 0).sum() / (y_train == 1).sum()
    clf = xgb.XGBClassifier(
        n_estimators=400, max_depth=6, learning_rate=0.05,
        scale_pos_weight=scale_pos, random_state=RANDOM_SEED,
        use_label_encoder=False, eval_metric="logloss",
        n_jobs=-1, verbosity=0)
    clf.fit(Xtr_top, y_train)
    y_pred = clf.predict(Xte_top)
    y_prob = clf.predict_proba(Xte_top)[:, 1]
    metrics = evaluate(y_test, y_pred, y_prob,
                       f"XGBoost-Top{len(top_features)}")
    return metrics


def train_rf_full(X_train, y_train, X_test, y_test):
    print("[5/5] Training Random Forest (165 features)...")
    clf = RandomForestClassifier(
        n_estimators=400, max_depth=None, class_weight="balanced",
        random_state=RANDOM_SEED, n_jobs=-1)
    clf.fit(X_train, y_train)
    y_pred = clf.predict(X_test)
    y_prob = clf.predict_proba(X_test)[:, 1]
    metrics = evaluate(y_test, y_pred, y_prob, "Random Forest")
    return metrics


def compute_distributional_profiles(X_train, y_train, feat_cols, top_features):
    """Compute per-feature statistics for the LLM prompt (mean, std, percentiles, Cohen's d)."""
    print("[+] Computing distributional profiles for LLM prompt...")
    profiles = {}
    illicit_mask = y_train == 1
    licit_mask   = y_train == 0

    for feat in top_features:
        idx = feat_cols.index(feat)
        ill_vals = X_train[illicit_mask, idx]
        lic_vals = X_train[licit_mask,   idx]

        # Cohen's d
        pooled_std = np.sqrt(
            (ill_vals.std()**2 + lic_vals.std()**2) / 2 + 1e-9)
        cohens_d   = (ill_vals.mean() - lic_vals.mean()) / pooled_std

        if   abs(cohens_d) >= 0.8: strength = "strong"
        elif abs(cohens_d) >= 0.5: strength = "moderate"
        elif abs(cohens_d) >= 0.2: strength = "weak"
        else:                       strength = "negligible"

        profiles[feat] = {
            "illicit_mean":   float(ill_vals.mean()),
            "illicit_std":    float(ill_vals.std()),
            "illicit_p25":    float(np.percentile(ill_vals, 25)),
            "illicit_p50":    float(np.percentile(ill_vals, 50)),
            "illicit_p75":    float(np.percentile(ill_vals, 75)),
            "licit_mean":     float(lic_vals.mean()),
            "licit_std":      float(lic_vals.std()),
            "licit_p75":      float(np.percentile(lic_vals, 75)),
            "effect_size":    float(cohens_d),
            "strength":       strength,
        }

    (CACHE_DIR / "distributional_profiles.json").write_text(
        json.dumps(profiles, indent=2))
    print(f"  Saved distributional_profiles.json  ({len(profiles)} features)")
    return profiles


def compute_illicit_thresholds(profiles, top_features):
    """For each feature, the 75th percentile of the illicit distribution — used as the threshold rule."""
    print("[+] Computing per-feature illicit thresholds (P75)...")
    thresholds = {}
    for feat in top_features:
        p  = profiles[feat]
        # direction: if illicit_mean < licit_mean → flag if value < illicit_p75
        # else → flag if value > illicit_p75
        direction = "below" if p["illicit_mean"] < p["licit_mean"] else "above"
        thresholds[feat] = {
            "threshold":  p["illicit_p75"],
            "direction":  direction,
            "effect_size": p["effect_size"],
        }
    (CACHE_DIR / "illicit_thresholds.json").write_text(
        json.dumps(thresholds, indent=2))
    print(f"  Saved illicit_thresholds.json")
    return thresholds


if __name__ == "__main__":
    print("=" * 60)
    print("Elliptic Dataset — Baseline Training")
    print("=" * 60)

    X_train, y_train, X_test, y_test, feat_cols = load_data()

    clf_full, xgb_full_metrics = train_xgb_full(
        X_train, y_train, X_test, y_test)

    top_features = get_shap_top_features(clf_full, X_train, feat_cols, target_n=15)

    xgb_topn_metrics = train_xgb_topn(
        X_train, y_train, X_test, y_test, feat_cols, top_features)

    rf_full_metrics = train_rf_full(X_train, y_train, X_test, y_test)

    # Save all baseline metrics
    results = {
        "xgb_full":  xgb_full_metrics,
        "xgb_topn":  xgb_topn_metrics,
        "rf_full":   rf_full_metrics,
        "top_features": top_features,
    }
    (FIG_DIR / "elliptic_baselines_v3.json").write_text(
        json.dumps(results, indent=2))
    print(f"\n  Saved → figures/elliptic_baselines_v3.json")

    # Compute distributional profiles and thresholds for LLM prompts
    profiles   = compute_distributional_profiles(
        X_train, y_train, feat_cols, top_features)
    thresholds = compute_illicit_thresholds(profiles, top_features)

    print("\n" + "=" * 60)
    print("Baseline training complete.")
    print("=" * 60)
