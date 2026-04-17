"""
prepare_elliptic.py
====================
Parses the Elliptic Bitcoin transaction dataset CSVs, performs a temporal
train/test split (steps 1-34 for training, 35-49 for test), and creates a
stratified evaluation subset for LLM evaluation.

Expected files in data/:
  elliptic_txs_features.csv   — 203,769 rows × 167 cols (txId, time_step, f1…f165)
  elliptic_txs_classes.csv    — txId, class  (1=illicit, 2=licit, unknown)
  elliptic_txs_edgelist.csv   — txId1, txId2

Outputs (written to data/elliptic_processed/):
  train_features.csv / train_labels.csv
  test_features.csv  / test_labels.csv
  eval_subset.csv            — 60 entities (20 illicit, 40 licit), stratified
"""

import pandas as pd
import numpy as np
from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────────
BASE      = Path(__file__).resolve().parent
DATA_DIR  = BASE / "data"
RAW_DIR   = DATA_DIR / "elliptic_bitcoin_dataset"
OUT_DIR   = DATA_DIR / "elliptic_processed"
OUT_DIR.mkdir(parents=True, exist_ok=True)

RANDOM_SEED    = 42
N_EVAL_ILLICIT = 20
N_EVAL_LICIT   = 40
TRAIN_STEPS    = range(1, 35)    # steps 1-34
TEST_STEPS     = range(35, 50)   # steps 35-49


def load_raw():
    print("[1/4] Loading raw CSVs...")

    # Features — first col is txId, second is time_step, rest are f1..f165
    feat_path = RAW_DIR / "elliptic_txs_features.csv"
    feat = pd.read_csv(feat_path, header=None)
    n_cols = feat.shape[1]
    col_names = ["txId", "time_step"] + [f"feature_{i}" for i in range(1, n_cols - 1)]
    feat.columns = col_names

    # Classes — txId, class (1=illicit, 2=licit, unknown)
    cls_path = RAW_DIR / "elliptic_txs_classes.csv"
    cls = pd.read_csv(cls_path)
    cls.columns = ["txId", "class"]

    print(f"  Features shape : {feat.shape}")
    print(f"  Classes shape  : {cls.shape}")
    return feat, cls


def merge_and_label(feat, cls):
    print("[2/4] Merging features and labels...")
    df = feat.merge(cls, on="txId", how="left")

    # Drop unknowns for labelled evaluation
    labelled = df[df["class"] != "unknown"].copy()
    labelled["label"] = labelled["class"].astype(int).map({1: 1, 2: 0})
    labelled = labelled.drop(columns=["class"])

    print(f"  Labelled entities : {len(labelled):,}")
    print(f"  Illicit           : {labelled['label'].sum():,} "
          f"({labelled['label'].mean()*100:.1f}%)")
    return labelled


def temporal_split(labelled):
    print("[3/4] Applying temporal train/test split...")
    train = labelled[labelled["time_step"].isin(TRAIN_STEPS)].copy()
    test  = labelled[labelled["time_step"].isin(TEST_STEPS)].copy()

    print(f"  Train : {len(train):,} entities "
          f"(illicit={train['label'].sum():,})")
    print(f"  Test  : {len(test):,} entities "
          f"(illicit={test['label'].sum():,})")
    return train, test


def save_split(train, test):
    feature_cols = [c for c in train.columns
                    if c.startswith("feature_")]
    meta_cols    = ["txId", "time_step", "label"]

    train[meta_cols + feature_cols].to_csv(
        OUT_DIR / "train_features.csv", index=False)
    test[meta_cols + feature_cols].to_csv(
        OUT_DIR / "test_features.csv", index=False)

    print(f"  Saved train → {OUT_DIR / 'train_features.csv'}")
    print(f"  Saved test  → {OUT_DIR / 'test_features.csv'}")


def create_eval_subset(test):
    print("[4/4] Creating stratified LLM evaluation subset...")
    rng = np.random.default_rng(RANDOM_SEED)

    illicit = test[test["label"] == 1]
    licit   = test[test["label"] == 0]

    n_ill = min(N_EVAL_ILLICIT, len(illicit))
    n_lic = min(N_EVAL_LICIT,   len(licit))

    sampled_ill = illicit.sample(n=n_ill, random_state=RANDOM_SEED)
    sampled_lic = licit.sample(n=n_lic,   random_state=RANDOM_SEED)

    subset = pd.concat([sampled_ill, sampled_lic]).sample(
        frac=1, random_state=RANDOM_SEED).reset_index(drop=True)

    subset.to_csv(OUT_DIR / "eval_subset.csv", index=False)

    print(f"  Eval subset : {len(subset)} entities "
          f"({n_ill} illicit, {n_lic} licit)")
    print(f"  Saved → {OUT_DIR / 'eval_subset.csv'}")
    return subset


if __name__ == "__main__":
    print("=" * 60)
    print("Elliptic Dataset — Preparation Pipeline")
    print("=" * 60)

    feat, cls   = load_raw()
    labelled    = merge_and_label(feat, cls)
    train, test = temporal_split(labelled)
    save_split(train, test)
    subset      = create_eval_subset(test)

    print("\n" + "=" * 60)
    print("Preparation complete.")
    print("=" * 60)
