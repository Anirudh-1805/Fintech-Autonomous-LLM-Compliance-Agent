"""
evaluate_llm_elliptic.py
========================
Evaluates an LLM agent (gpt-4o-mini / o4-mini) on illicit transaction
detection using the Elliptic Bitcoin dataset.

Prompt engineering versions:
  v1  — zero-shot, single batch
  v3  — sub-batched, honest prompt (no base-rate hint)
  v5  — distributional profiles (Cohen's d, p50 anchors)
  v6  — threshold rule (≥5 signals)
  v6b — threshold rule (≥7 signals, oracle-optimal)
  v7  — threshold rule, o4-mini
  v8  — distributional profiles, o4-mini (reasoning model)

Usage:
  python evaluate_llm_elliptic.py --version v6b --trials 10
"""

import argparse
import json
import os
import random
import re
import time
from pathlib import Path

import numpy as np
import pandas as pd
from openai import OpenAI
from sklearn.metrics import (confusion_matrix, f1_score, precision_score,
                              recall_score)

# ── Paths ──────────────────────────────────────────────────────────────────
BASE       = Path(__file__).resolve().parent
PROC_DIR   = BASE / "data" / "elliptic_processed"
CACHE_DIR  = BASE / "data" / "sandbox_cache"
FIG_DIR    = BASE / "figures"

FIG_DIR.mkdir(parents=True, exist_ok=True)

# ── OpenAI client ──────────────────────────────────────────────────────────
client = OpenAI(api_key=os.environ.get("OPENAI_API_KEY"))

# ── Constants ──────────────────────────────────────────────────────────────
RANDOM_SEED  = 42
BATCH_SIZE   = 15
N_EVAL       = 60      # 20 illicit + 40 licit
GPT_MODEL    = "gpt-4o-mini"
O4_MODEL     = "o4-mini"

# Semantic feature names (for LLM readability)
FEATURE_NAMES = {
    "feature_1":  "Transaction velocity",
    "feature_2":  "Layering depth",
    "feature_3":  "Mixing indicator",
    "feature_4":  "Value dispersion",
    "feature_5":  "Temporal activity",
    "feature_6":  "1-hop suspicion score",
    "feature_7":  "Fan-out ratio",
    "feature_8":  "Fan-in ratio",
    "feature_9":  "Output concentration",
    "feature_10": "Input concentration",
    "feature_11": "Round-amount frequency",
    "feature_12": "Self-loop indicator",
    "feature_13": "Counterparty diversity",
    "feature_14": "Time-gap regularity",
    "feature_15": "Graph centrality",
}


def load_eval_subset(seed=None):
    """Load the 60-entity stratified evaluation subset."""
    df = pd.read_csv(PROC_DIR / "eval_subset.csv")
    if seed is not None:
        df = df.sample(frac=1, random_state=seed).reset_index(drop=True)
    return df


def load_cache():
    profiles   = json.loads((CACHE_DIR / "distributional_profiles.json").read_text())
    thresholds = json.loads((CACHE_DIR / "illicit_thresholds.json").read_text())
    top_feats  = json.loads((CACHE_DIR / "shap_top_features.json").read_text())["top_features"]
    return profiles, thresholds, top_feats


# ── Prompt builders ────────────────────────────────────────────────────────

def build_prompt_v1(entities, top_feats):
    """Zero-shot: no calibration, single batch."""
    lines = []
    for idx, row in entities.iterrows():
        vals = ", ".join(
            f"{FEATURE_NAMES.get(f, f)}={row[f]:.3f}"
            for f in top_feats if f in row)
        lines.append(f"TX_{idx}: {vals}")
    entity_block = "\n".join(lines)

    return (
        "You are a financial crime analyst. Classify each Bitcoin transaction "
        "as ILLICIT or LICIT based on its feature profile.\n\n"
        f"{entity_block}\n\n"
        "Respond with one line per transaction: TX_<id>: ILLICIT or TX_<id>: LICIT"
    )


def build_prompt_v5(entities, top_feats, profiles):
    """Distributional profiles — Cohen's d anchors."""
    # Build profile summary
    profile_lines = []
    for feat in top_feats:
        p = profiles.get(feat, {})
        name = FEATURE_NAMES.get(feat, feat)
        d    = p.get("effect_size", 0)
        ill_med = p.get("illicit_p50", "?")
        lic_med = p.get("licit_mean", "?")
        direction = "LOWER in illicit" if d < 0 else "HIGHER in illicit"
        if abs(d) >= 0.5:
            profile_lines.append(
                f"  {name}: {direction} (Cohen's d={d:.2f}), "
                f"typical illicit≈{ill_med:.3f}, typical licit≈{lic_med:.3f}")

    profile_block = "\n".join(profile_lines)

    lines = []
    for idx, row in entities.iterrows():
        vals = ", ".join(
            f"{FEATURE_NAMES.get(f, f)}={row[f]:.3f}"
            for f in top_feats if f in row)
        lines.append(f"TX_{idx}: {vals}")
    entity_block = "\n".join(lines)

    return (
        "You are a Bitcoin forensic analyst. Use the reference profiles below "
        "to classify each transaction.\n\n"
        "== ILLICIT TRANSACTION SIGNATURES ==\n"
        "Features with strong discrimination (training set statistics):\n"
        f"{profile_block}\n\n"
        "== TRANSACTIONS TO CLASSIFY ==\n"
        f"{entity_block}\n\n"
        "For each transaction, compare values against the illicit signatures. "
        "Respond with: TX_<id>: ILLICIT or TX_<id>: LICIT"
    )


def build_prompt_v6b(entities, top_feats, thresholds, hit_threshold=7):
    """Hard threshold rule: flag if ≥hit_threshold features exceed illicit threshold."""
    rule_lines = []
    for feat in top_feats:
        t    = thresholds.get(feat, {})
        name = FEATURE_NAMES.get(feat, feat)
        direction = t.get("direction", "above")
        thresh    = t.get("threshold", 0)
        if direction == "below":
            rule_lines.append(f"  {name} < {thresh:.4f}  → +1 signal")
        else:
            rule_lines.append(f"  {name} > {thresh:.4f}  → +1 signal")

    rule_block = "\n".join(rule_lines)

    lines = []
    for idx, row in entities.iterrows():
        vals = ", ".join(
            f"{FEATURE_NAMES.get(f, f)}={row[f]:.3f}"
            for f in top_feats if f in row)
        lines.append(f"TX_{idx}: {vals}")
    entity_block = "\n".join(lines)

    return (
        "You are a financial crime detection system. Apply the following rule "
        "to classify Bitcoin transactions.\n\n"
        f"== DETECTION RULE ==\n"
        f"For each transaction, count how many of the following {len(top_feats)} "
        f"conditions are TRUE:\n"
        f"{rule_block}\n\n"
        f"DECISION: If the count ≥ {hit_threshold} → ILLICIT, otherwise → LICIT\n\n"
        f"== TRANSACTIONS ==\n"
        f"{entity_block}\n\n"
        "Apply the rule mechanically to each transaction. "
        "Respond with: TX_<id>: ILLICIT or TX_<id>: LICIT"
    )


# ── LLM call ───────────────────────────────────────────────────────────────

def call_llm(prompt, model=GPT_MODEL, max_retries=3):
    for attempt in range(max_retries):
        try:
            resp = client.chat.completions.create(
                model=model,
                messages=[{"role": "user", "content": prompt}],
                temperature=0.0,
            )
            return resp.choices[0].message.content
        except Exception as e:
            print(f"  API error (attempt {attempt+1}): {e}")
            time.sleep(2 ** attempt)
    return ""


def parse_response(response, entity_indices):
    """Extract ILLICIT/LICIT labels from LLM response."""
    predictions = {}
    for line in response.splitlines():
        m = re.search(r"TX_(\d+):\s*(ILLICIT|LICIT)", line, re.IGNORECASE)
        if m:
            idx  = int(m.group(1))
            pred = 1 if m.group(2).upper() == "ILLICIT" else 0
            predictions[idx] = pred
    # Default to 0 (LICIT) for any missing
    for idx in entity_indices:
        if idx not in predictions:
            predictions[idx] = 0
    return predictions


# ── Single trial ──────────────────────────────────────────────────────────

def run_trial(version, trial_seed, top_feats, profiles, thresholds, model):
    df = load_eval_subset(seed=trial_seed)
    all_preds  = {}
    all_labels = {}

    # Sub-batch
    batches = [df.iloc[i:i+BATCH_SIZE] for i in range(0, len(df), BATCH_SIZE)]
    # Shuffle batch order (positional bias mitigation)
    random.seed(trial_seed)
    random.shuffle(batches)

    for batch in batches:
        if version in ("v1",):
            prompt = build_prompt_v1(batch, top_feats)
        elif version in ("v5", "v8"):
            prompt = build_prompt_v5(batch, top_feats, profiles)
        elif version in ("v6", "v6b", "v7"):
            hit_thr = 7 if version in ("v6b", "v7") else 5
            prompt  = build_prompt_v6b(batch, top_feats, thresholds, hit_thr)
        else:
            prompt = build_prompt_v1(batch, top_feats)

        response = call_llm(prompt, model=model)
        preds    = parse_response(response, list(batch.index))
        for idx, row in batch.iterrows():
            all_preds[idx]  = preds.get(idx, 0)
            all_labels[idx] = int(row["label"])

    y_true = [all_labels[i] for i in sorted(all_labels)]
    y_pred = [all_preds[i]  for i in sorted(all_preds)]

    p  = precision_score(y_true, y_pred, zero_division=0)
    r  = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    cm = confusion_matrix(y_true, y_pred).tolist()

    return {"precision": p, "recall": r, "f1": f1,
            "confusion_matrix": cm,
            "y_true": y_true, "y_pred": y_pred}


# ── Multi-trial evaluation ─────────────────────────────────────────────────

def run_evaluation(version, n_trials, model):
    print(f"\n{'='*60}")
    print(f"  Version: {version}  |  Model: {model}  |  Trials: {n_trials}")
    print(f"{'='*60}")

    profiles, thresholds, top_feats = load_cache()
    trial_results = []

    for t in range(n_trials):
        seed = RANDOM_SEED + t
        print(f"  Trial {t+1}/{n_trials} (seed={seed})...", end=" ", flush=True)
        result = run_trial(version, seed, top_feats, profiles, thresholds, model)
        trial_results.append(result)
        print(f"P={result['precision']:.3f}  R={result['recall']:.3f}  "
              f"F1={result['f1']:.3f}")

    # Aggregate
    ps  = [r["precision"] for r in trial_results]
    rs  = [r["recall"]    for r in trial_results]
    f1s = [r["f1"]        for r in trial_results]

    summary = {
        "version":  version,
        "model":    model,
        "n_trials": n_trials,
        "pooled": {
            "precision": float(np.mean(ps)),
            "recall":    float(np.mean(rs)),
            "f1":        float(np.mean(f1s)),
            "std_f1":    float(np.std(f1s)),
        },
        "trials": trial_results,
    }

    print(f"\n  POOLED → P={np.mean(ps):.3f}  R={np.mean(rs):.3f}  "
          f"F1={np.mean(f1s):.3f} (±{np.std(f1s):.3f})")

    # Save
    out_file = FIG_DIR / f"elliptic_llm_results_{version}.json"
    out_file.write_text(json.dumps(summary, indent=2))
    print(f"  Saved → {out_file}")
    return summary


# ── CLI ────────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="LLM Elliptic Evaluation")
    parser.add_argument("--version", default="v6b",
                        choices=["v1","v3","v5","v6","v6b","v7","v8"],
                        help="Prompt engineering version")
    parser.add_argument("--trials", type=int, default=10,
                        help="Number of independent evaluation trials")
    args = parser.parse_args()

    model = O4_MODEL if args.version in ("v7", "v8") else GPT_MODEL
    run_evaluation(args.version, args.trials, model)
