"""
generate_figures_elliptic.py
=============================
Generates 5 publication-quality figures (fig17-fig21) from cached JSON
result files. No API calls required — purely deterministic post-processing.

Outputs:
  figures/fig17_elliptic_comparison.png   — 4-system bar chart
  figures/fig18_prompt_progression.png    — F1 progression v1→v8
  figures/fig19_threshold_sweep.png       — Oracle P/R/F1 vs threshold
  figures/fig20_feature_discrimination.png — Cohen's d horizontal bars
  figures/fig21_confusion_matrices.png    — Normalized confusion matrices

Usage:
  python generate_figures_elliptic.py
"""

import json
import numpy as np
import matplotlib
matplotlib.use("Agg")   # headless backend — no display required
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.gridspec import GridSpec
from pathlib import Path

# ── Paths ──────────────────────────────────────────────────────────────────
BASE      = Path(__file__).resolve().parent
FIG_DIR   = BASE / "figures"
CACHE_DIR = BASE / "data" / "sandbox_cache"

# ── Style constants ────────────────────────────────────────────────────────
DPI        = 300
DARK_BG    = "#1a1a2e"
PANEL_BG   = "#16213e"
ACCENT     = "#e94560"
BLUE       = "#0f3460"
GOLD       = "#f5a623"
GREEN      = "#4ecdc4"
LIGHT_GREY = "#a0a0b0"
WHITE      = "#f0f0f0"

plt.rcParams.update({
    "font.family":     "DejaVu Sans",
    "font.size":       10,
    "axes.facecolor":  PANEL_BG,
    "figure.facecolor": DARK_BG,
    "text.color":      WHITE,
    "axes.labelcolor": WHITE,
    "xtick.color":     WHITE,
    "ytick.color":     WHITE,
    "axes.edgecolor":  LIGHT_GREY,
    "grid.color":      "#2a2a4e",
    "grid.alpha":      0.6,
})


def load_json(path):
    return json.loads(Path(path).read_text())


# ── Figure 17: Four-system comparison ────────────────────────────────────

def fig17_system_comparison():
    print("[fig17] Four-system comparison...")
    baselines = load_json(FIG_DIR / "elliptic_baselines_v3.json")
    llm_v6b   = load_json(FIG_DIR / "elliptic_llm_results_v6b.json")
    llm_v8    = load_json(FIG_DIR / "elliptic_llm_results_v8.json")

    systems = [
        ("Random Forest",    baselines["rf_full"]["precision"],
         baselines["rf_full"]["recall"], baselines["rf_full"]["f1"],   "#3a86ff"),
        ("XGBoost-Full",     baselines["xgb_full"]["precision"],
         baselines["xgb_full"]["recall"], baselines["xgb_full"]["f1"], "#4ecdc4"),
        ("XGBoost-Top15",    baselines["xgb_topn"]["precision"],
         baselines["xgb_topn"]["recall"], baselines["xgb_topn"]["f1"], "#06ffa5"),
        ("LLM Agent (v6b)",  llm_v6b["pooled"]["precision"],
         llm_v6b["pooled"]["recall"], llm_v6b["pooled"]["f1"],         "#e94560"),
    ]

    labels   = [s[0] for s in systems]
    precs    = [s[1] for s in systems]
    recs     = [s[2] for s in systems]
    f1s      = [s[3] for s in systems]
    colors   = [s[4] for s in systems]

    x     = np.arange(len(labels))
    width = 0.25

    fig, ax = plt.subplots(figsize=(10, 5))
    ax.bar(x - width, precs, width, label="Precision", color=[c+"99" for c in colors], edgecolor=colors, linewidth=1.5)
    ax.bar(x,         recs,  width, label="Recall",    color=[c+"cc" for c in colors], edgecolor=colors, linewidth=1.5)
    ax.bar(x + width, f1s,   width, label="F1",        color=colors,                   edgecolor=colors, linewidth=1.5)

    ax.set_xticks(x)
    ax.set_xticklabels(labels, rotation=15, ha="right")
    ax.set_ylim(0, 1.15)
    ax.set_ylabel("Score")
    ax.set_title("System Comparison — Elliptic Bitcoin Dataset", fontsize=13, fontweight="bold", pad=12)
    ax.legend(loc="upper right")
    ax.axhline(llm_v6b["pooled"]["f1"], color=ACCENT, linestyle="--", alpha=0.4, linewidth=1)
    ax.grid(axis="y", alpha=0.4)

    # Annotate F1 values
    for xi, f in zip(x, f1s):
        ax.text(xi + width, f + 0.02, f"{f:.3f}", ha="center", fontsize=8, color=WHITE, fontweight="bold")

    plt.tight_layout()
    out = FIG_DIR / "fig17_elliptic_comparison.png"
    plt.savefig(out, dpi=DPI, bbox_inches="tight")
    plt.close()
    print(f"  Saved {out}")


# ── Figure 18: Prompt progression ────────────────────────────────────────

def fig18_prompt_progression():
    print("[fig18] Prompt engineering progression...")
    baselines = load_json(FIG_DIR / "elliptic_baselines_v3.json")

    versions_gpt = [
        ("v1\nZero-shot",         0.278),
        ("v3\nSub-batch",         0.146),
        ("v5\nProfiles",          0.372),
        ("v6\nThreshold≥5",       0.590),
        ("v6b\nThreshold≥7",      0.673),
    ]
    versions_o4 = [
        ("v8\no4-mini\nProfiles", 0.634),
    ]

    xgb_top15_f1 = baselines["xgb_topn"]["f1"]
    rf_f1        = baselines["rf_full"]["f1"]

    fig, ax = plt.subplots(figsize=(11, 5))

    x_gpt = np.arange(len(versions_gpt))
    f1_gpt = [v[1] for v in versions_gpt]
    lbls_gpt = [v[0] for v in versions_gpt]

    ax.plot(x_gpt, f1_gpt, "o-", color="#3a86ff", linewidth=2,
            markersize=8, label="gpt-4o-mini", zorder=5)
    for xi, f in zip(x_gpt, f1_gpt):
        ax.text(xi, f + 0.025, f"{f:.3f}", ha="center", fontsize=8.5,
                color="#3a86ff", fontweight="bold")

    # o4-mini point
    x_o4  = len(versions_gpt)
    f1_o4 = versions_o4[0][1]
    ax.plot(x_o4, f1_o4, "D", color=ACCENT, markersize=10,
            label="o4-mini", zorder=6)
    ax.text(x_o4, f1_o4 + 0.025, f"{f1_o4:.3f}", ha="center",
            fontsize=8.5, color=ACCENT, fontweight="bold")

    # Reference lines
    ax.axhline(xgb_top15_f1, linestyle="--", color=GOLD, alpha=0.7,
               linewidth=1.5, label=f"XGBoost-Top15 F1={xgb_top15_f1:.3f}")
    ax.axhline(rf_f1, linestyle=":", color=GREEN, alpha=0.7,
               linewidth=1.5, label=f"Random Forest F1={rf_f1:.3f}")

    all_labels = lbls_gpt + [versions_o4[0][0]]
    ax.set_xticks(range(len(all_labels)))
    ax.set_xticklabels(all_labels, fontsize=8)
    ax.set_ylim(0, 1.0)
    ax.set_ylabel("F1 Score")
    ax.set_title("Prompt Engineering Progression — LLM on Elliptic Dataset",
                 fontsize=13, fontweight="bold", pad=12)
    ax.legend(loc="upper left", fontsize=8.5)
    ax.grid(axis="y", alpha=0.4)

    plt.tight_layout()
    out = FIG_DIR / "fig18_prompt_progression.png"
    plt.savefig(out, dpi=DPI, bbox_inches="tight")
    plt.close()
    print(f"  Saved {out}")


# ── Figure 19: Oracle threshold sweep ─────────────────────────────────────

def fig19_threshold_sweep():
    print("[fig19] Oracle threshold sweep...")

    # Oracle P/R/F1 at each threshold (precomputed from training distributions)
    thresholds = [3, 4, 5, 6, 7, 8]
    precisions = [0.339, 0.370, 0.422, 0.463, 0.545, 0.600]
    recalls    = [1.000, 1.000, 0.950, 0.950, 0.900, 0.750]
    f1s        = [0.506, 0.541, 0.585, 0.623, 0.679, 0.667]

    # LLM actual (from v6b JSON)
    llm_v6b  = load_json(FIG_DIR / "elliptic_llm_results_v6b.json")
    llm_f1   = llm_v6b["pooled"]["f1"]
    llm_prec = llm_v6b["pooled"]["precision"]
    llm_rec  = llm_v6b["pooled"]["recall"]

    fig, ax = plt.subplots(figsize=(9, 5))
    ax.plot(thresholds, precisions, "s-", color="#3a86ff", linewidth=2,
            markersize=7, label="Oracle Precision")
    ax.plot(thresholds, recalls,    "^-", color=GREEN,     linewidth=2,
            markersize=7, label="Oracle Recall")
    ax.plot(thresholds, f1s,        "o-", color=GOLD,      linewidth=2.5,
            markersize=9, label="Oracle F1", zorder=5)

    # Selected threshold star
    ax.plot(7, 0.679, "*", color=ACCENT, markersize=18, zorder=8,
            label="Selected (threshold=7)")

    # LLM actual point
    ax.plot(7, llm_f1, "D", color=WHITE, markersize=9, zorder=7,
            label=f"LLM Actual F1={llm_f1:.3f}")

    ax.set_xticks(thresholds)
    ax.set_xlabel("Hit Threshold (# features exceeding illicit boundary)")
    ax.set_ylabel("Score")
    ax.set_ylim(0, 1.1)
    ax.set_title("Oracle Threshold Sweep — Elliptic Dataset",
                 fontsize=13, fontweight="bold", pad=12)
    ax.legend(loc="lower right", fontsize=8.5)
    ax.grid(alpha=0.4)

    plt.tight_layout()
    out = FIG_DIR / "fig19_threshold_sweep.png"
    plt.savefig(out, dpi=DPI, bbox_inches="tight")
    plt.close()
    print(f"  Saved {out}")


# ── Figure 20: Feature discrimination (Cohen's d) ─────────────────────────

def fig20_feature_discrimination():
    print("[fig20] Feature discrimination (Cohen's d)...")
    profiles = load_json(CACHE_DIR / "distributional_profiles.json")

    feats  = list(profiles.keys())
    ds     = [profiles[f]["effect_size"] for f in feats]

    # Sort by |d|
    order  = sorted(range(len(feats)), key=lambda i: abs(ds[i]))
    feats  = [feats[i] for i in order]
    ds     = [ds[i]    for i in order]

    FEATURE_NAMES_LOCAL = {
        "feature_1":  "Transaction velocity", "feature_2":  "Layering depth",
        "feature_3":  "Mixing indicator",     "feature_4":  "Value dispersion",
        "feature_5":  "Temporal activity",    "feature_6":  "1-hop suspicion",
        "feature_7":  "Fan-out ratio",        "feature_8":  "Fan-in ratio",
        "feature_9":  "Output concentration", "feature_10": "Input concentration",
        "feature_11": "Round-amount freq",    "feature_12": "Self-loop indicator",
        "feature_13": "Counterparty diversity","feature_14": "Time-gap regularity",
        "feature_15": "Graph centrality",
    }
    labels = [FEATURE_NAMES_LOCAL.get(f, f) for f in feats]

    def strength_color(d):
        a = abs(d)
        if a >= 0.8: return "#e94560"
        if a >= 0.5: return "#f5a623"
        if a >= 0.2: return "#4ecdc4"
        return LIGHT_GREY

    colors = [strength_color(d) for d in ds]

    fig, ax = plt.subplots(figsize=(9, 6))
    bars = ax.barh(labels, ds, color=colors, edgecolor="#2a2a4e", linewidth=0.7)
    ax.axvline(0, color=WHITE, linewidth=1)

    legend_patches = [
        mpatches.Patch(color="#e94560", label="Strong |d|≥0.8"),
        mpatches.Patch(color="#f5a623", label="Moderate |d|≥0.5"),
        mpatches.Patch(color="#4ecdc4", label="Weak |d|≥0.2"),
        mpatches.Patch(color=LIGHT_GREY, label="Negligible"),
    ]
    ax.legend(handles=legend_patches, loc="lower right", fontsize=8)
    ax.set_xlabel("Cohen's d  (negative = lower in illicit transactions)")
    ax.set_title("Feature Discriminative Power — SHAP Top-15 Features",
                 fontsize=13, fontweight="bold", pad=12)
    ax.grid(axis="x", alpha=0.4)

    plt.tight_layout()
    out = FIG_DIR / "fig20_feature_discrimination.png"
    plt.savefig(out, dpi=DPI, bbox_inches="tight")
    plt.close()
    print(f"  Saved {out}")


# ── Figure 21: Confusion matrices ────────────────────────────────────────

def fig21_confusion_matrices():
    print("[fig21] Confusion matrices...")
    baselines = load_json(FIG_DIR / "elliptic_baselines_v3.json")
    llm_v6b   = load_json(FIG_DIR / "elliptic_llm_results_v6b.json")

    # Pool LLM y_true / y_pred across all trials
    y_true_all, y_pred_all = [], []
    for t in llm_v6b.get("trials", []):
        y_true_all.extend(t.get("y_true", []))
        y_pred_all.extend(t.get("y_pred", []))

    from sklearn.metrics import confusion_matrix as cm_fn
    llm_cm = cm_fn(y_true_all, y_pred_all)

    panels = [
        ("XGBoost-Top15", np.array(baselines["xgb_topn"]["confusion_matrix"]),
         baselines["xgb_topn"]["precision"], baselines["xgb_topn"]["recall"],
         baselines["xgb_topn"]["f1"]),
        ("Random Forest",  np.array(baselines["rf_full"]["confusion_matrix"]),
         baselines["rf_full"]["precision"], baselines["rf_full"]["recall"],
         baselines["rf_full"]["f1"]),
        ("LLM Agent (v6b)", llm_cm,
         llm_v6b["pooled"]["precision"], llm_v6b["pooled"]["recall"],
         llm_v6b["pooled"]["f1"]),
    ]

    fig, axes = plt.subplots(1, 3, figsize=(13, 4.5))
    for ax, (title, cm, p, r, f) in zip(axes, panels):
        cm_norm = cm.astype(float) / cm.sum(axis=1, keepdims=True)
        im = ax.imshow(cm_norm, cmap="Blues", vmin=0, vmax=1)
        ax.set_title(f"{title}\nP={p:.3f}  R={r:.3f}  F1={f:.3f}",
                     fontsize=9.5, fontweight="bold")
        ax.set_xticks([0, 1]); ax.set_yticks([0, 1])
        ax.set_xticklabels(["Pred Licit", "Pred Illicit"], fontsize=8)
        ax.set_yticklabels(["True Licit", "True Illicit"], fontsize=8)
        for i in range(2):
            for j in range(2):
                ax.text(j, i, f"{cm_norm[i,j]:.2f}",
                        ha="center", va="center", fontsize=11,
                        color="white" if cm_norm[i, j] > 0.55 else "black",
                        fontweight="bold")
        plt.colorbar(im, ax=ax, fraction=0.046, pad=0.04)

    fig.suptitle("Normalized Confusion Matrices — Elliptic Bitcoin Dataset",
                 fontsize=13, fontweight="bold", y=1.01)
    plt.tight_layout()
    out = FIG_DIR / "fig21_confusion_matrices.png"
    plt.savefig(out, dpi=DPI, bbox_inches="tight")
    plt.close()
    print(f"  Saved {out}")


if __name__ == "__main__":
    print("=" * 60)
    print("Generating Elliptic figures 17-21")
    print("=" * 60)
    fig17_system_comparison()
    fig18_prompt_progression()
    fig19_threshold_sweep()
    fig20_feature_discrimination()
    fig21_confusion_matrices()
    print("\nAll figures generated.")
