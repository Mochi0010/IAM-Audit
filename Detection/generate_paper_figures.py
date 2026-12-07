"""
generate_paper_figures.py — Publication-quality figure generator for IAM-Audit.

Reads from existing benchmark result CSVs and outputs 7 figures to:
    Detection/results/figures/

Run from the Detection/ directory:
    python generate_paper_figures.py

Requirements:
    pip install matplotlib numpy pandas scikit-learn scipy
"""

import os
import sys
import numpy as np
import pandas as pd
import matplotlib
import matplotlib.pyplot as plt
import matplotlib.patches as mpatches
from matplotlib.lines import Line2D
from matplotlib.ticker import MultipleLocator, AutoMinorLocator
from sklearn.metrics import precision_recall_curve, auc

# ── Output directory ──────────────────────────────────────────────────────────
SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
RESULTS_DIR = os.path.join(SCRIPT_DIR, "results", "mixed_temporal_benchmark")
SCALABILITY_CSV = os.path.join(SCRIPT_DIR, "results", "scalability_results.csv")
OUT_DIR = os.path.join(SCRIPT_DIR, "results", "figures")
os.makedirs(OUT_DIR, exist_ok=True)

# ── Colour palette (consistent across all figures) ───────────────────────────
PALETTE = {
    "Heuristic":        "#4C9BE8",   # sky blue
    "Isolation Forest": "#E8834C",   # warm orange
    "Static Fusion":    "#6ED88A",   # sage green
    "Drift":            "#C77DDE",   # lavender
    "Full Fusion":      "#F5C542",   # golden yellow
}
METHODS = list(PALETTE.keys())

BAND_COLORS = {
    "high":  "#6ED88A",
    "mid":   "#F5C542",
    "low":   "#E8834C",
    "weak":  "#E84C4C",
}

# ── Global matplotlib style ───────────────────────────────────────────────────
plt.rcParams.update({
    "figure.facecolor":  "#0F1117",
    "axes.facecolor":    "#181C25",
    "axes.edgecolor":    "#3A3F50",
    "axes.labelcolor":   "#D0D6E8",
    "axes.titlecolor":   "#EAEDF5",
    "axes.grid":         True,
    "grid.color":        "#2A2F3E",
    "grid.linewidth":    0.7,
    "xtick.color":       "#A0A8C0",
    "ytick.color":       "#A0A8C0",
    "text.color":        "#D0D6E8",
    "font.family":       "DejaVu Sans",
    "font.size":         11,
    "axes.titlesize":    13,
    "axes.labelsize":    11,
    "legend.facecolor":  "#1E2333",
    "legend.edgecolor":  "#3A3F50",
    "legend.fontsize":   9.5,
    "figure.dpi":        150,
    "savefig.dpi":       300,
    "savefig.bbox":      "tight",
    "savefig.facecolor": "#0F1117",
})


# ─────────────────────────────────────────────────────────────────────────────
# FIGURE 1 — Precision-Recall Curves
# ─────────────────────────────────────────────────────────────────────────────
def fig1_pr_curves():
    print("  [1/7] PR Curves ...")
    raw = pd.read_csv(os.path.join(RESULTS_DIR, "raw_predictions.csv"))

    score_cols = {
        "Heuristic":        "Score_Heuristic",
        "Isolation Forest": "Score_IsolationForest",
        "Static Fusion":    "Score_StaticFusion",
        "Drift":            "Score_Drift",
        "Full Fusion":      "Score_FullFusion",
    }

    fig, ax = plt.subplots(figsize=(7, 6))
    y_true = raw["GroundTruth"].values

    for method, col in score_cols.items():
        scores = raw[col].values
        prec, rec, _ = precision_recall_curve(y_true, scores)
        pr_auc = auc(rec, prec)
        ax.plot(rec, prec,
                color=PALETTE[method],
                linewidth=2.2,
                label=f"{method}  (AUC = {pr_auc:.3f})")

    ax.axhline(y=0.30, color="#555E75", linestyle="--", linewidth=1.2,
               label="Random baseline (prev = 30%)")

    ax.set_xlabel("Recall", fontsize=12)
    ax.set_ylabel("Precision", fontsize=12)
    ax.set_title("Fig 1 — Precision-Recall Curves (All Detectors)", fontsize=13, pad=12)
    ax.set_xlim(0, 1.01)
    ax.set_ylim(0, 1.05)
    ax.xaxis.set_minor_locator(AutoMinorLocator(5))
    ax.yaxis.set_minor_locator(AutoMinorLocator(5))
    ax.legend(loc="upper right", framealpha=0.85)
    fig.tight_layout()
    path = os.path.join(OUT_DIR, "fig1_pr_curves.png")
    fig.savefig(path)
    plt.close(fig)
    print(f"     -> {path}")


# ─────────────────────────────────────────────────────────────────────────────
# FIGURE 2 — Grouped Bar Chart: F1 by Category x Detector
# ─────────────────────────────────────────────────────────────────────────────
def fig2_category_f1():
    print("  [2/7] Category F1 grouped bars ...")
    cat = pd.read_csv(os.path.join(RESULTS_DIR, "category_metrics.csv"))

    categories = ["Static", "Temporal", "Mixed"]
    x = np.arange(len(categories))
    n = len(METHODS)
    width = 0.14
    offsets = np.linspace(-(n - 1) / 2, (n - 1) / 2, n) * width

    fig, ax = plt.subplots(figsize=(9, 5.5))

    for i, method in enumerate(METHODS):
        vals = []
        for cat_name in categories:
            row = cat[(cat["AnomalyType"] == cat_name) & (cat["Method"] == method)]
            vals.append(float(row["F1"].values[0]) if len(row) else 0.0)

        bars = ax.bar(x + offsets[i], vals,
                      width=width * 0.92,
                      color=PALETTE[method],
                      label=method,
                      alpha=0.92,
                      zorder=3)

        for bar, v in zip(bars, vals):
            if v > 0.04:
                ax.text(bar.get_x() + bar.get_width() / 2,
                        bar.get_height() + 0.012,
                        f"{v:.2f}",
                        ha="center", va="bottom",
                        fontsize=7.5, color="#D0D6E8")

    ax.set_xticks(x)
    ax.set_xticklabels(categories, fontsize=12)
    ax.set_ylabel("F1 Score", fontsize=12)
    ax.set_ylim(0, 1.02)
    ax.yaxis.set_minor_locator(AutoMinorLocator(4))
    ax.set_title("Fig 2 — F1 Score by Anomaly Category", fontsize=13, pad=12)
    ax.legend(loc="upper right", ncol=2, framealpha=0.85)
    fig.tight_layout()
    path = os.path.join(OUT_DIR, "fig2_category_f1.png")
    fig.savefig(path)
    plt.close(fig)
    print(f"     -> {path}")


# ─────────────────────────────────────────────────────────────────────────────
# FIGURE 3 — Subtype Recall: Horizontal Bar Chart (Full Fusion)
# ─────────────────────────────────────────────────────────────────────────────
def fig3_subtype_recall():
    print("  [3/7] Subtype recall bars ...")
    sub = pd.read_csv(os.path.join(RESULTS_DIR, "subtype_metrics.csv"))

    subtypes   = sub["Subtype"].tolist()
    ff_recalls = (sub["Full Fusion_Rate"] * 100).tolist()

    order = np.argsort(ff_recalls)
    subtypes   = [subtypes[i]   for i in order]
    ff_recalls = [ff_recalls[i] for i in order]

    def bar_color(r):
        if r >= 70: return BAND_COLORS["high"]
        if r >= 30: return BAND_COLORS["mid"]
        if r >= 10: return BAND_COLORS["low"]
        return BAND_COLORS["weak"]

    colors = [bar_color(r) for r in ff_recalls]

    fig, ax = plt.subplots(figsize=(9, 6.5))
    y_pos = np.arange(len(subtypes))

    bars = ax.barh(y_pos, ff_recalls, color=colors, height=0.68,
                   edgecolor="#0F1117", linewidth=0.5, zorder=3)

    for thresh, lc in [(70, BAND_COLORS["high"]),
                       (30, BAND_COLORS["mid"]),
                       (10, BAND_COLORS["low"])]:
        ax.axvline(thresh, color=lc, linestyle="--", linewidth=0.9, alpha=0.55, zorder=2)

    for bar, v in zip(bars, ff_recalls):
        ax.text(min(v + 1.5, 108), bar.get_y() + bar.get_height() / 2,
                f"{v:.0f}%",
                va="center", ha="left", fontsize=9, color="#D0D6E8")

    ax.set_yticks(y_pos)
    ax.set_yticklabels(subtypes, fontsize=10)
    ax.set_xlabel("Recall (%)", fontsize=12)
    ax.set_xlim(0, 118)
    ax.set_title("Fig 3 — Per-Subtype Recall: Full Fusion Detector", fontsize=13, pad=12)

    legend_patches = [
        mpatches.Patch(color=BAND_COLORS["high"], label=">= 70% — Robust"),
        mpatches.Patch(color=BAND_COLORS["mid"],  label="30-69% — Moderate"),
        mpatches.Patch(color=BAND_COLORS["low"],  label="10-29% — Subdued"),
        mpatches.Patch(color=BAND_COLORS["weak"], label="< 10% — Known Weakness"),
    ]
    ax.legend(handles=legend_patches, loc="lower right", framealpha=0.85, fontsize=9)
    fig.tight_layout()
    path = os.path.join(OUT_DIR, "fig3_subtype_recall.png")
    fig.savefig(path)
    plt.close(fig)
    print(f"     -> {path}")


# ─────────────────────────────────────────────────────────────────────────────
# FIGURE 4 — Alpha Sensitivity: Line Plot
# ─────────────────────────────────────────────────────────────────────────────
def fig4_alpha_sensitivity():
    print("  [4/7] Alpha sensitivity ...")
    df = pd.read_csv(os.path.join(RESULTS_DIR, "alpha_sensitivity.csv"))

    alphas    = df["Alpha"].values
    precision = df["Precision"].values
    recall    = df["Recall"].values
    f1        = df["F1"].values
    fpr       = df["FPR"].values

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(11, 5), sharey=False)

    ax1.plot(alphas, precision, "o-", color="#4C9BE8", linewidth=2.2,
             markersize=7, label="Precision")
    ax1.plot(alphas, recall,    "s-", color="#E8834C", linewidth=2.2,
             markersize=7, label="Recall")
    ax1.plot(alphas, f1,        "D-", color="#F5C542", linewidth=2.5,
             markersize=8, label="F1 Score", zorder=5)

    best_alpha = alphas[np.argmax(f1)]
    ax1.axvline(best_alpha, color="#F5C542", linestyle="--", linewidth=1.3, alpha=0.7)
    ax1.text(best_alpha + 0.02, min(f1) + 0.01,
             f"alpha={best_alpha:.2f}\n(Max F1)", color="#F5C542",
             fontsize=9, va="bottom")

    ax1.set_xlabel("Alpha (Static weight)", fontsize=12)
    ax1.set_ylabel("Score", fontsize=12)
    ax1.set_title("Precision / Recall / F1 vs Alpha", fontsize=12, pad=10)
    ax1.set_xlim(-0.05, 1.05)
    ax1.set_ylim(0.2, 1.0)
    ax1.xaxis.set_major_locator(MultipleLocator(0.25))
    ax1.legend(framealpha=0.85)

    ax2.plot(alphas, fpr, "^-", color="#C77DDE", linewidth=2.2,
             markersize=7, label="FPR")
    ax2.axhline(0.05, color="#E84C4C", linestyle=":", linewidth=1.2,
                label="5% FPR budget")
    ax2.axvline(best_alpha, color="#F5C542", linestyle="--", linewidth=1.3, alpha=0.7)
    ax2.set_xlabel("Alpha (Static weight)", fontsize=12)
    ax2.set_ylabel("False Positive Rate", fontsize=12)
    ax2.set_title("FPR vs Alpha", fontsize=12, pad=10)
    ax2.set_xlim(-0.05, 1.05)
    ax2.set_ylim(0, 0.12)
    ax2.xaxis.set_major_locator(MultipleLocator(0.25))
    ax2.legend(framealpha=0.85)

    fig.suptitle("Fig 4 — Fusion Weight (Alpha) Sensitivity Analysis", fontsize=13, y=1.01)
    fig.tight_layout()
    path = os.path.join(OUT_DIR, "fig4_alpha_sensitivity.png")
    fig.savefig(path)
    plt.close(fig)
    print(f"     -> {path}")


# ─────────────────────────────────────────────────────────────────────────────
# FIGURE 5 — Threshold Calibration Sweep
# ─────────────────────────────────────────────────────────────────────────────
def fig5_threshold_calibration():
    print("  [5/7] Threshold calibration sweep ...")
    sweep = pd.read_csv(
        os.path.join(RESULTS_DIR, "threshold_calibration", "validation_threshold_sweep.csv")
    )

    tau     = sweep["Threshold"].values
    f1_val  = sweep["F1"].values
    fpr_val = sweep["FPR"].values

    fig, ax1 = plt.subplots(figsize=(9, 5.5))
    ax2 = ax1.twinx()
    ax2.set_facecolor("#181C25")

    l1, = ax1.plot(tau, f1_val,  color="#F5C542", linewidth=2.4,
                   label="Val F1", zorder=4)
    l2, = ax2.plot(tau, fpr_val, color="#E84C4C", linewidth=1.8,
                   linestyle="--", label="Val FPR", zorder=3)
    ax2.axhline(0.05, color="#E84C4C", linestyle=":", linewidth=1.1, alpha=0.6)

    ops = [
        (25.33, "#A0A8C0", "Baseline\nt=25.33"),
        (22.0,  "#6ED88A", "Strategy B\nt=22.00"),
        (15.5,  "#4C9BE8", "Strategy A\nt=15.50"),
    ]
    for tau_val, col, label in ops:
        idx = (sweep["Threshold"] - tau_val).abs().argsort().iloc[0]
        row = sweep.iloc[idx]
        ax1.axvline(tau_val, color=col, linewidth=1.3, linestyle="-.", alpha=0.75)
        ax1.scatter([tau_val], [row["F1"]], color=col, s=60, zorder=6)
        ax1.text(tau_val + 0.3, row["F1"] + 0.012, label,
                 color=col, fontsize=8.5, va="bottom")

    ax1.set_xlabel("Decision Threshold (tau)", fontsize=12)
    ax1.set_ylabel("F1 Score (validation)", fontsize=12, color="#F5C542")
    ax2.set_ylabel("FPR (validation)",       fontsize=12, color="#E84C4C")
    ax1.tick_params(axis="y", colors="#F5C542")
    ax2.tick_params(axis="y", colors="#E84C4C")
    ax1.set_xlim(5, 40)
    ax1.set_ylim(0, 0.85)
    ax2.set_ylim(0, 0.80)
    ax1.xaxis.set_minor_locator(AutoMinorLocator(5))

    lines = [l1, l2,
             Line2D([0], [0], color="#E84C4C", linestyle=":",
                    linewidth=1.1, label="5% FPR budget")]
    ax1.legend(handles=lines, loc="upper right", framealpha=0.85)
    ax1.set_title("Fig 5 — Validation Threshold Calibration Sweep", fontsize=13, pad=12)

    fig.tight_layout()
    path = os.path.join(OUT_DIR, "fig5_threshold_calibration.png")
    fig.savefig(path)
    plt.close(fig)
    print(f"     -> {path}")


# ─────────────────────────────────────────────────────────────────────────────
# FIGURE 6 — Scalability: Stacked Bar + F1 Line
# ─────────────────────────────────────────────────────────────────────────────
def fig6_scalability():
    print("  [6/7] Scalability ...")
    df = pd.read_csv(SCALABILITY_CSV)

    entities = df["actual_entities"].values.astype(int)
    g_const  = df["graph_construction"].values
    feat_ext = df["feature_extraction"].values
    scoring  = df["scoring"].values
    total_rt = df["total_runtime"].values
    f1_vals  = df["f1"].values

    x = np.arange(len(entities))
    w = 0.55

    fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 5.5))

    ax1.bar(x, g_const,  width=w, color="#4C9BE8", label="Graph Construction", zorder=3)
    ax1.bar(x, feat_ext, width=w, bottom=g_const,
            color="#E8834C", label="Feature Extraction", zorder=3)
    ax1.bar(x, scoring,  width=w, bottom=g_const + feat_ext,
            color="#6ED88A", label="Anomaly Scoring", zorder=3)

    ax1b = ax1.twinx()
    ax1b.set_facecolor("#181C25")
    ax1b.plot(x, total_rt, "D--", color="#F5C542", linewidth=2,
              markersize=7, zorder=5, label="Total Runtime")
    for xi, rt in zip(x, total_rt):
        ax1b.text(xi, rt + 0.3, f"{rt:.1f}s",
                  ha="center", va="bottom", fontsize=9, color="#F5C542")

    ax1.set_xticks(x)
    ax1.set_xticklabels([str(e) for e in entities])
    ax1.set_xlabel("Entity Count", fontsize=11)
    ax1.set_ylabel("Runtime (s) — stacked stages", fontsize=11)
    ax1b.set_ylabel("Total Runtime (s)", fontsize=11, color="#F5C542")
    ax1b.tick_params(axis="y", colors="#F5C542")
    ax1.set_title("Pipeline Runtime Breakdown", fontsize=12, pad=10)

    handles1 = [
        mpatches.Patch(color="#4C9BE8", label="Graph Construction"),
        mpatches.Patch(color="#E8834C", label="Feature Extraction"),
        mpatches.Patch(color="#6ED88A", label="Anomaly Scoring"),
        Line2D([0], [0], color="#F5C542", linestyle="--",
               marker="D", markersize=6, label="Total Runtime"),
    ]
    ax1.legend(handles=handles1, loc="upper left", fontsize=9, framealpha=0.85)

    ax2.plot(entities, f1_vals, "o-", color="#C77DDE", linewidth=2.3,
             markersize=8, zorder=4)
    for xi, f1, rt in zip(entities, f1_vals, total_rt):
        ax2.text(xi, f1 + 0.015, f"F1={f1:.2f}\n{rt:.1f}s",
                 ha="center", va="bottom", fontsize=8.5, color="#D0D6E8")

    ax2.set_xlabel("Entity Count", fontsize=11)
    ax2.set_ylabel("F1 Score", fontsize=11)
    ax2.set_ylim(0, 0.85)
    ax2.set_title("Detection F1 vs Scale", fontsize=12, pad=10)

    fig.suptitle("Fig 6 — Pipeline Scalability Analysis", fontsize=13, y=1.01)
    fig.tight_layout()
    path = os.path.join(OUT_DIR, "fig6_scalability.png")
    fig.savefig(path)
    plt.close(fig)
    print(f"     -> {path}")


# ─────────────────────────────────────────────────────────────────────────────
# FIGURE 7 — Score Distribution Density: Normal vs Anomalous
# ─────────────────────────────────────────────────────────────────────────────
def fig7_score_distributions():
    print("  [7/7] Score distributions ...")
    raw = pd.read_csv(os.path.join(RESULTS_DIR, "raw_predictions.csv"))

    detectors = [
        ("Static Fusion", "Score_StaticFusion"),
        ("Full Fusion",   "Score_FullFusion"),
    ]

    fig, axes = plt.subplots(1, 2, figsize=(12, 5.5))

    for ax, (label, col) in zip(axes, detectors):
        normal    = raw.loc[raw["GroundTruth"] == 0, col].values
        anomalous = raw.loc[raw["GroundTruth"] == 1, col].values

        bins = np.linspace(0, 100, 60)

        ax.hist(normal,    bins=bins, alpha=0.60, color="#4C9BE8",
                label="Normal users",   density=True, zorder=3)
        ax.hist(anomalous, bins=bins, alpha=0.60, color="#E84C4C",
                label="Anomalous users", density=True, zorder=3)

        ax.axvline(25.33, color="#F5C542", linestyle="--", linewidth=1.8,
                   label="Baseline t=25.33", zorder=5)

        if label == "Full Fusion":
            ax.axvline(22.0, color="#6ED88A", linestyle="-.", linewidth=1.4,
                       label="Strategy B t=22.0", zorder=5)
            ax.axvline(15.5, color="#C77DDE", linestyle="-.", linewidth=1.4,
                       label="Strategy A t=15.5", zorder=5)

        ax.set_xlabel("Anomaly Score (0-100)", fontsize=11)
        ax.set_ylabel("Density", fontsize=11)
        ax.set_title(f"{label} — Score Distribution", fontsize=12, pad=10)
        ax.legend(framealpha=0.85, fontsize=9)
        ax.set_xlim(0, 100)

    fig.suptitle("Fig 7 — Score Distributions: Normal vs Anomalous Entities",
                 fontsize=13, y=1.01)
    fig.tight_layout()
    path = os.path.join(OUT_DIR, "fig7_score_distributions.png")
    fig.savefig(path)
    plt.close(fig)
    print(f"     -> {path}")


# ─────────────────────────────────────────────────────────────────────────────
# Entry point
# ─────────────────────────────────────────────────────────────────────────────
if __name__ == "__main__":
    print("\nIAM-Audit -- Paper Figure Generator")
    print(f"Output directory: {OUT_DIR}\n")

    fig1_pr_curves()
    fig2_category_f1()
    fig3_subtype_recall()
    fig4_alpha_sensitivity()
    fig5_threshold_calibration()
    fig6_scalability()
    fig7_score_distributions()

    print(f"\nAll 7 figures saved to:\n  {OUT_DIR}\n")
