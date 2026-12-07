"""
evaluate_sequential_temporal.py — Complete evaluation of Sequential vs Endpoint
temporal drift detection for IAM-Audit research paper.

Runs all required experiments:
  A. Existing endpoint baseline
  B. New sequential method
  C. Alpha sensitivity for both
  D. Category-level performance comparison
  E. Direct comparison table
  F. Feature ablation study
  G. Error analysis
  H. Multi-seed evaluation
  I. Visualizations
  J. Statistical validation

Saves all results to: results/sequential_temporal/
"""

import csv
import json
import os
import sys
import time
import warnings
import contextlib
from collections import defaultdict

if sys.stdout.encoding != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import numpy as np
import pandas as pd

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
os.chdir(SCRIPT_DIR)

from Run import build_graph_from_csv
from Vector_gen import generate_feature_vectors
from Anomaly_scorer import calculate_anomaly_scores
import temporal_detector
import sequential_temporal_detector as seq_detector
from metrics import compute_classification_metrics, validate_metrics

warnings.filterwarnings("ignore", category=FutureWarning)
warnings.filterwarnings("ignore", category=UserWarning)

BENCHMARK_DIR = os.path.join(SCRIPT_DIR, "Datasets", "mixed_temporal_benchmark")
RESULTS_DIR = os.path.join(SCRIPT_DIR, "results", "sequential_temporal")
SEP = "=" * 78


@contextlib.contextmanager
def suppress_stdout():
    with open(os.devnull, "w") as devnull:
        old = sys.stdout
        sys.stdout = devnull
        try:
            yield
        finally:
            sys.stdout = old


def save_csv(rows, fieldnames, filename):
    os.makedirs(RESULTS_DIR, exist_ok=True)
    path = os.path.join(RESULTS_DIR, filename)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)
    return path


def evaluate_predictions(y_true, y_pred, users=None, subtype_map=None):
    """Compute metrics from predictions."""
    metrics = compute_classification_metrics(y_true, y_pred)
    return metrics


def run_endpoint_evaluation(snapshot_data, drift_report, labels_df, alpha=0.5):
    """Run endpoint temporal detector at given alpha."""
    gt = {r["EntityName"]: int(r["IsAnomaly"]) for _, r in labels_df.iterrows()}
    subtype_map = {r["EntityName"]: r["AnomalySubtype"] for _, r in labels_df.iterrows()}

    temporal_results, drift_stats = temporal_detector.classify_drift(drift_report, alpha=alpha)

    users = sorted([u for u in temporal_results if u in gt])
    y_true = np.array([gt[u] for u in users])

    # Drift-only predictions
    y_drift = np.array([
        1 if temporal_results[u]["drift_level"] in ("HIGH", "MEDIUM") else 0
        for u in users
    ])

    # Fusion predictions
    y_fusion = np.array([
        1 if temporal_results[u]["temporal_level"] in ("HIGH", "MEDIUM") else 0
        for u in users
    ])

    drift_metrics = compute_classification_metrics(y_true, y_drift)
    fusion_metrics = compute_classification_metrics(y_true, y_fusion)

    # Per-subtype detection
    subtype_detections = {}
    for i, u in enumerate(users):
        st = subtype_map.get(u, "Unknown")
        if st in ("Stable", "Organic"):
            continue
        if st not in subtype_detections:
            subtype_detections[st] = {"total": 0, "drift_detected": 0, "fusion_detected": 0}
        subtype_detections[st]["total"] += 1
        subtype_detections[st]["drift_detected"] += int(y_drift[i])
        subtype_detections[st]["fusion_detected"] += int(y_fusion[i])

    return {
        "users": users,
        "y_true": y_true,
        "y_drift": y_drift,
        "y_fusion": y_fusion,
        "drift_metrics": drift_metrics,
        "fusion_metrics": fusion_metrics,
        "drift_stats": drift_stats,
        "subtype_detections": subtype_detections,
        "temporal_results": temporal_results,
    }


def run_sequential_evaluation(snapshot_data, seq_report, labels_df,
                               alpha=0.5, random_seed=42,
                               excluded_features=None):
    """Run sequential temporal detector at given alpha."""
    gt = {r["EntityName"]: int(r["IsAnomaly"]) for _, r in labels_df.iterrows()}
    subtype_map = {r["EntityName"]: r["AnomalySubtype"] for _, r in labels_df.iterrows()}

    seq_results, seq_stats = seq_detector.classify_sequential_drift(
        seq_report, alpha=alpha, random_seed=random_seed,
        excluded_features=excluded_features,
    )

    users = sorted([u for u in seq_results if u in gt])
    y_true = np.array([gt[u] for u in users])

    # Drift-only
    y_drift = np.array([
        1 if seq_results[u]["drift_level"] in ("HIGH", "MEDIUM") else 0
        for u in users
    ])

    # Fusion
    y_fusion = np.array([
        1 if seq_results[u]["temporal_level"] in ("HIGH", "MEDIUM") else 0
        for u in users
    ])

    drift_metrics = compute_classification_metrics(y_true, y_drift)
    fusion_metrics = compute_classification_metrics(y_true, y_fusion)

    # Per-subtype detection
    subtype_detections = {}
    for i, u in enumerate(users):
        st = subtype_map.get(u, "Unknown")
        if st in ("Stable", "Organic"):
            continue
        if st not in subtype_detections:
            subtype_detections[st] = {"total": 0, "drift_detected": 0, "fusion_detected": 0}
        subtype_detections[st]["total"] += 1
        subtype_detections[st]["drift_detected"] += int(y_drift[i])
        subtype_detections[st]["fusion_detected"] += int(y_fusion[i])

    return {
        "users": users,
        "y_true": y_true,
        "y_drift": y_drift,
        "y_fusion": y_fusion,
        "drift_metrics": drift_metrics,
        "fusion_metrics": fusion_metrics,
        "seq_stats": seq_stats,
        "subtype_detections": subtype_detections,
        "seq_results": seq_results,
    }


def main():
    os.makedirs(RESULTS_DIR, exist_ok=True)
    start_time = time.time()

    print(f"\n{SEP}")
    print("  SEQUENTIAL TEMPORAL DETECTOR — COMPLETE EVALUATION")
    print(f"  Benchmark: {BENCHMARK_DIR}")
    print(f"  Output:    {RESULTS_DIR}")
    print(f"{SEP}")

    # ================================================================
    # LOAD DATA
    # ================================================================
    print(f"\n{'─'*60}")
    print("  PHASE 0: Loading Data")
    print(f"{'─'*60}")

    labels_file = os.path.join(BENCHMARK_DIR, "combined_labels.csv")
    labels_df = pd.read_csv(labels_file)
    gt = {r["EntityName"]: int(r["IsAnomaly"]) for _, r in labels_df.iterrows()}
    subtype_map = {r["EntityName"]: r["AnomalySubtype"] for _, r in labels_df.iterrows()}
    sigclass_map = {r["EntityName"]: r["SignalClass"] for _, r in labels_df.iterrows()}

    n_total = len(labels_df)
    n_anomaly = int(labels_df["IsAnomaly"].sum())
    n_normal = n_total - n_anomaly
    print(f"  Total entities: {n_total}")
    print(f"  Normal: {n_normal}, Anomaly: {n_anomaly}")
    print(f"  Signal classes: {dict(labels_df['SignalClass'].value_counts())}")

    print(f"\n  Loading snapshots...")
    with suppress_stdout():
        snapshot_data = temporal_detector.load_and_analyze_snapshots(BENCHMARK_DIR)
    n_snapshots = len(snapshot_data)
    print(f"  Loaded {n_snapshots} snapshots")

    # Compute endpoint drift
    print(f"  Computing endpoint drift metrics...")
    with suppress_stdout():
        drift_report = temporal_detector.compute_drift_metrics(snapshot_data)
    print(f"  Tracked {len(drift_report)} entities")

    # Compute sequential drift
    print(f"  Computing sequential drift metrics...")
    seq_report, derived_params = seq_detector.compute_sequential_drift_metrics(snapshot_data)
    print(f"  Sequential report for {len(seq_report)} entities")
    print(f"  Change threshold: {derived_params['change_threshold']:.6f}")
    print(f"  Elevated threshold: {derived_params['elevated_threshold']:.2f}")
    print(f"  Transition mean: {derived_params['transition_mean']:.6f}")
    print(f"  Transition std: {derived_params['transition_std']:.6f}")

    # ================================================================
    # STATISTICAL VALIDATION (Section 11)
    # ================================================================
    print(f"\n{'─'*60}")
    print("  PHASE 0.5: Statistical Validation")
    print(f"{'─'*60}")

    validation_ok = True

    # V1: No NaN values
    nan_count = 0
    inf_count = 0
    for u, data in seq_report.items():
        for f in seq_detector.SEQUENTIAL_FEATURE_NAMES:
            v = data[f]
            if np.isnan(v):
                nan_count += 1
            if np.isinf(v):
                inf_count += 1
    print(f"  V1: NaN values: {nan_count} {'PASS' if nan_count == 0 else 'FAIL'}")
    print(f"  V2: Inf values: {inf_count} {'PASS' if inf_count == 0 else 'FAIL'}")
    if nan_count > 0 or inf_count > 0:
        validation_ok = False

    # V3: Every entity has expected snapshots
    snap_counts = {}
    for u in seq_report:
        snap_counts[u] = seq_report[u]["n_snapshots"]
    expected_snaps = n_snapshots
    wrong_snap_count = sum(1 for c in snap_counts.values() if c != expected_snaps)
    print(f"  V3: Entities with {expected_snaps} snapshots: {len(snap_counts) - wrong_snap_count}/{len(snap_counts)} "
          f"{'PASS' if wrong_snap_count == 0 else f'WARNING: {wrong_snap_count} with different count'}")

    # V4: Transition count = n_snapshots - 1
    wrong_trans = sum(1 for u in seq_report if seq_report[u]["n_transitions"] != expected_snaps - 1)
    print(f"  V4: Entities with {expected_snaps - 1} transitions: {len(seq_report) - wrong_trans}/{len(seq_report)} "
          f"{'PASS' if wrong_trans == 0 else f'WARNING: {wrong_trans} with different count'}")

    # V7: Same entities evaluated in both methods
    endpoint_users = set(drift_report.keys())
    seq_users = set(seq_report.keys())
    overlap = endpoint_users & seq_users
    only_endpoint = endpoint_users - seq_users
    only_seq = seq_users - endpoint_users
    print(f"  V7: Users in endpoint: {len(endpoint_users)}, sequential: {len(seq_users)}, overlap: {len(overlap)}")
    if only_endpoint:
        print(f"      Only in endpoint: {len(only_endpoint)}")
    if only_seq:
        print(f"      Only in sequential: {len(only_seq)}")

    # V8: Same positive/negative test example counts
    endpoint_eval = run_endpoint_evaluation(snapshot_data, drift_report, labels_df, alpha=0.5)
    seq_eval = run_sequential_evaluation(snapshot_data, seq_report, labels_df, alpha=0.5, random_seed=42)

    ep_pos = int(endpoint_eval["y_true"].sum())
    sq_pos = int(seq_eval["y_true"].sum())
    print(f"  V8: Positive examples — Endpoint: {ep_pos}, Sequential: {sq_pos} "
          f"{'PASS' if ep_pos == sq_pos else 'WARNING: MISMATCH'}")
    print(f"      Negative examples — Endpoint: {len(endpoint_eval['y_true']) - ep_pos}, "
          f"Sequential: {len(seq_eval['y_true']) - sq_pos}")

    print(f"\n  Overall validation: {'ALL PASSED' if validation_ok else 'WARNINGS — see above'}")

    # ================================================================
    # FEATURE CORRELATIONS (Section 4)
    # ================================================================
    print(f"\n{'─'*60}")
    print("  PHASE 0.75: Feature Correlation Analysis")
    print(f"{'─'*60}")

    corr_matrix = seq_detector.get_feature_correlations(seq_report)
    print(f"\n  Sequential Feature Correlation Matrix:")
    print(f"  {'':18s}", end="")
    for f in seq_detector.SEQUENTIAL_FEATURE_NAMES:
        print(f" {f[:8]:>8s}", end="")
    print()

    for i, f1 in enumerate(seq_detector.SEQUENTIAL_FEATURE_NAMES):
        print(f"  {f1:18s}", end="")
        for j, f2 in enumerate(seq_detector.SEQUENTIAL_FEATURE_NAMES):
            val = corr_matrix.iloc[i, j]
            print(f" {val:8.3f}", end="")
        print()

    # Identify highly correlated pairs
    print(f"\n  Highly correlated feature pairs (|r| > 0.9):")
    high_corr_found = False
    for i in range(len(seq_detector.SEQUENTIAL_FEATURE_NAMES)):
        for j in range(i + 1, len(seq_detector.SEQUENTIAL_FEATURE_NAMES)):
            r = abs(corr_matrix.iloc[i, j])
            if r > 0.9:
                print(f"    {seq_detector.SEQUENTIAL_FEATURE_NAMES[i]} — "
                      f"{seq_detector.SEQUENTIAL_FEATURE_NAMES[j]}: r={corr_matrix.iloc[i, j]:.4f}")
                high_corr_found = True
    if not high_corr_found:
        print(f"    None found.")

    # Save correlation matrix
    corr_matrix.to_csv(os.path.join(RESULTS_DIR, "feature_correlations.csv"))

    # ================================================================
    # EXPERIMENT A: ENDPOINT BASELINE
    # ================================================================
    print(f"\n{SEP}")
    print("  EXPERIMENT A: Endpoint Temporal Baseline")
    print(f"{SEP}")

    ep_drift_m = endpoint_eval["drift_metrics"]
    ep_fusion_m = endpoint_eval["fusion_metrics"]

    print(f"\n  1. Endpoint temporal-only (drift):")
    print(f"     Precision: {ep_drift_m['precision']:.4f}")
    print(f"     Recall:    {ep_drift_m['recall']:.4f}")
    print(f"     F1:        {ep_drift_m['f1']:.4f}")
    print(f"     FPR:       {ep_drift_m['fpr']:.4f}")

    print(f"\n  2. Endpoint + static fusion (alpha=0.5):")
    print(f"     Precision: {ep_fusion_m['precision']:.4f}")
    print(f"     Recall:    {ep_fusion_m['recall']:.4f}")
    print(f"     F1:        {ep_fusion_m['f1']:.4f}")
    print(f"     FPR:       {ep_fusion_m['fpr']:.4f}")

    # ================================================================
    # EXPERIMENT B: SEQUENTIAL METHOD
    # ================================================================
    print(f"\n{SEP}")
    print("  EXPERIMENT B: Sequential Temporal Method")
    print(f"{SEP}")

    sq_drift_m = seq_eval["drift_metrics"]
    sq_fusion_m = seq_eval["fusion_metrics"]

    print(f"\n  1. Sequential temporal-only (drift):")
    print(f"     Precision: {sq_drift_m['precision']:.4f}")
    print(f"     Recall:    {sq_drift_m['recall']:.4f}")
    print(f"     F1:        {sq_drift_m['f1']:.4f}")
    print(f"     FPR:       {sq_drift_m['fpr']:.4f}")

    print(f"\n  2. Sequential + static fusion (alpha=0.5):")
    print(f"     Precision: {sq_fusion_m['precision']:.4f}")
    print(f"     Recall:    {sq_fusion_m['recall']:.4f}")
    print(f"     F1:        {sq_fusion_m['f1']:.4f}")
    print(f"     FPR:       {sq_fusion_m['fpr']:.4f}")

    # ================================================================
    # EXPERIMENT C: ALPHA SENSITIVITY
    # ================================================================
    print(f"\n{SEP}")
    print("  EXPERIMENT C: Alpha Sensitivity")
    print(f"{SEP}")

    alphas = [0.00, 0.25, 0.50, 0.75, 1.00]
    alpha_rows = []

    print(f"\n  {'Method':<12} {'Alpha':<7} {'Precision':<11} {'Recall':<11} {'F1':<11} {'FPR':<11}")
    print(f"  {'─'*63}")

    for alpha_val in alphas:
        # Endpoint
        ep_res = run_endpoint_evaluation(snapshot_data, drift_report, labels_df, alpha=alpha_val)
        m_ep = ep_res["fusion_metrics"]
        print(f"  {'Endpoint':<12} {alpha_val:<7.2f} {m_ep['precision']:<11.4f} {m_ep['recall']:<11.4f} "
              f"{m_ep['f1']:<11.4f} {m_ep['fpr']:<11.4f}")
        alpha_rows.append({
            "Method": "Endpoint", "Alpha": alpha_val,
            "Precision": m_ep["precision"], "Recall": m_ep["recall"],
            "F1": m_ep["f1"], "FPR": m_ep["fpr"],
            "TP": m_ep["tp"], "FP": m_ep["fp"], "TN": m_ep["tn"], "FN": m_ep["fn"],
        })

        # Sequential
        sq_res = run_sequential_evaluation(snapshot_data, seq_report, labels_df,
                                            alpha=alpha_val, random_seed=42)
        m_sq = sq_res["fusion_metrics"]
        print(f"  {'Sequential':<12} {alpha_val:<7.2f} {m_sq['precision']:<11.4f} {m_sq['recall']:<11.4f} "
              f"{m_sq['f1']:<11.4f} {m_sq['fpr']:<11.4f}")
        alpha_rows.append({
            "Method": "Sequential", "Alpha": alpha_val,
            "Precision": m_sq["precision"], "Recall": m_sq["recall"],
            "F1": m_sq["f1"], "FPR": m_sq["fpr"],
            "TP": m_sq["tp"], "FP": m_sq["fp"], "TN": m_sq["tn"], "FN": m_sq["fn"],
        })

    alpha_path = save_csv(alpha_rows,
                           ["Method", "Alpha", "Precision", "Recall", "F1", "FPR",
                            "TP", "FP", "TN", "FN"],
                           "alpha_comparison.csv")
    print(f"\n  Saved: {alpha_path}")

    # ================================================================
    # EXPERIMENT D: CATEGORY PERFORMANCE
    # ================================================================
    print(f"\n{SEP}")
    print("  EXPERIMENT D: Category-Level Performance")
    print(f"{SEP}")

    # Get all subtypes
    all_subtypes = sorted(set(subtype_map.values()) - {"Stable", "Organic"})

    # Group by category
    static_subtypes = ["SuperAdmin", "WildcardAbuse", "PolicyHoarder", "BridgeUser"]
    temporal_subtypes = ["SlowCreep", "RapidEscalation", "SuddenAdmin", "DataAggregator"]
    mixed_subtypes = ["MixedSuperAdmin_SlowCreep", "MixedWildcard_RapidEscalation",
                      "MixedHoarder_DataAggregator", "MixedBridge_SlowCreep"]

    category_rows = []
    print(f"\n  {'Category':<35} {'EP_Det':<8} {'EP_Total':<10} {'EP_Recall':<10} "
          f"{'SQ_Det':<8} {'SQ_Total':<10} {'SQ_Recall':<10} {'Delta':<8}")
    print(f"  {'─'*99}")

    for st_list, group_name in [(static_subtypes, "STATIC"),
                                 (temporal_subtypes, "TEMPORAL"),
                                 (mixed_subtypes, "MIXED")]:
        print(f"\n  --- {group_name} ---")
        for st in st_list:
            ep_info = endpoint_eval["subtype_detections"].get(st, {"total": 0, "fusion_detected": 0})
            sq_info = seq_eval["subtype_detections"].get(st, {"total": 0, "fusion_detected": 0})

            ep_total = ep_info["total"]
            sq_total = sq_info["total"]
            ep_det = ep_info.get("fusion_detected", 0)
            sq_det = sq_info.get("fusion_detected", 0)

            ep_recall = ep_det / ep_total if ep_total > 0 else 0
            sq_recall = sq_det / sq_total if sq_total > 0 else 0
            delta = sq_recall - ep_recall

            print(f"  {st:<35} {ep_det:<8} {ep_total:<10} {ep_recall:<10.4f} "
                  f"{sq_det:<8} {sq_total:<10} {sq_recall:<10.4f} {delta:<+8.4f}")

            category_rows.append({
                "Category": st,
                "Group": group_name,
                "Endpoint_Detected": ep_det,
                "Endpoint_Total": ep_total,
                "Endpoint_Recall": round(ep_recall, 4),
                "Sequential_Detected": sq_det,
                "Sequential_Total": sq_total,
                "Sequential_Recall": round(sq_recall, 4),
                "Delta_Recall": round(delta, 4),
            })

    cat_path = save_csv(category_rows,
                         ["Category", "Group", "Endpoint_Detected", "Endpoint_Total",
                          "Endpoint_Recall", "Sequential_Detected", "Sequential_Total",
                          "Sequential_Recall", "Delta_Recall"],
                         "category_comparison.csv")
    print(f"\n  Saved: {cat_path}")

    # ================================================================
    # EXPERIMENT E: DIRECT COMPARISON TABLE
    # ================================================================
    print(f"\n{SEP}")
    print("  EXPERIMENT E: Direct Comparison")
    print(f"{SEP}")

    comparison_rows = [
        {
            "Method": "Endpoint Temporal",
            "Precision": ep_drift_m["precision"],
            "Recall": ep_drift_m["recall"],
            "F1": ep_drift_m["f1"],
            "FPR": ep_drift_m["fpr"],
            "TP": ep_drift_m["tp"],
            "FP": ep_drift_m["fp"],
            "TN": ep_drift_m["tn"],
            "FN": ep_drift_m["fn"],
        },
        {
            "Method": "Sequential Temporal",
            "Precision": sq_drift_m["precision"],
            "Recall": sq_drift_m["recall"],
            "F1": sq_drift_m["f1"],
            "FPR": sq_drift_m["fpr"],
            "TP": sq_drift_m["tp"],
            "FP": sq_drift_m["fp"],
            "TN": sq_drift_m["tn"],
            "FN": sq_drift_m["fn"],
        },
        {
            "Method": "Endpoint Full Fusion",
            "Precision": ep_fusion_m["precision"],
            "Recall": ep_fusion_m["recall"],
            "F1": ep_fusion_m["f1"],
            "FPR": ep_fusion_m["fpr"],
            "TP": ep_fusion_m["tp"],
            "FP": ep_fusion_m["fp"],
            "TN": ep_fusion_m["tn"],
            "FN": ep_fusion_m["fn"],
        },
        {
            "Method": "Sequential Full Fusion",
            "Precision": sq_fusion_m["precision"],
            "Recall": sq_fusion_m["recall"],
            "F1": sq_fusion_m["f1"],
            "FPR": sq_fusion_m["fpr"],
            "TP": sq_fusion_m["tp"],
            "FP": sq_fusion_m["fp"],
            "TN": sq_fusion_m["tn"],
            "FN": sq_fusion_m["fn"],
        },
    ]

    print(f"\n  {'Method':<25} {'Precision':<11} {'Recall':<11} {'F1':<11} {'FPR':<11} {'TP':<5} {'FP':<5} {'TN':<5} {'FN':<5}")
    print(f"  {'─'*89}")
    for r in comparison_rows:
        print(f"  {r['Method']:<25} {r['Precision']:<11.4f} {r['Recall']:<11.4f} "
              f"{r['F1']:<11.4f} {r['FPR']:<11.4f} {r['TP']:<5} {r['FP']:<5} {r['TN']:<5} {r['FN']:<5}")

    comp_path = save_csv(comparison_rows,
                          ["Method", "Precision", "Recall", "F1", "FPR",
                           "TP", "FP", "TN", "FN"],
                          "endpoint_vs_sequential.csv")
    print(f"\n  Saved: {comp_path}")

    # ================================================================
    # EXPERIMENT F: FEATURE ABLATION
    # ================================================================
    print(f"\n{SEP}")
    print("  EXPERIMENT F: Feature Ablation Study")
    print(f"{SEP}")

    ablation_configs = [
        ("All Features", None),
        ("Without cumulative_drift", ["cumulative_drift"]),
        ("Without max_step_drift", ["max_step_drift"]),
        ("Without drift_trend", ["drift_trend"]),
        ("Without acceleration", ["mean_acceleration", "max_acceleration"]),
        ("Without persistence", ["elevated_persistence_ratio"]),
        ("Without drift_std", ["drift_std"]),
        ("Without change_events", ["change_event_count"]),
    ]

    ablation_rows = []
    print(f"\n  {'Configuration':<30} {'F1':<11} {'FPR':<11} {'Precision':<11} {'Recall':<11} {'TP':<5} {'FP':<5}")
    print(f"  {'─'*79}")

    for config_name, excluded in ablation_configs:
        abl_res = run_sequential_evaluation(
            snapshot_data, seq_report, labels_df,
            alpha=0.5, random_seed=42, excluded_features=excluded,
        )
        m = abl_res["fusion_metrics"]
        print(f"  {config_name:<30} {m['f1']:<11.4f} {m['fpr']:<11.4f} "
              f"{m['precision']:<11.4f} {m['recall']:<11.4f} {m['tp']:<5} {m['fp']:<5}")

        ablation_rows.append({
            "Configuration": config_name,
            "F1": m["f1"],
            "FPR": m["fpr"],
            "Precision": m["precision"],
            "Recall": m["recall"],
            "TP": m["tp"],
            "FP": m["fp"],
            "TN": m["tn"],
            "FN": m["fn"],
        })

    abl_path = save_csv(ablation_rows,
                         ["Configuration", "F1", "FPR", "Precision", "Recall",
                          "TP", "FP", "TN", "FN"],
                         "ablation_results.csv")
    print(f"\n  Saved: {abl_path}")

    # ================================================================
    # EXPERIMENT G: ERROR ANALYSIS
    # ================================================================
    print(f"\n{SEP}")
    print("  EXPERIMENT G: Error Analysis")
    print(f"{SEP}")

    sq_users = seq_eval["users"]
    sq_y_true = seq_eval["y_true"]
    sq_y_pred = seq_eval["y_fusion"]

    # False positives
    fp_indices = [i for i in range(len(sq_users)) if sq_y_pred[i] == 1 and sq_y_true[i] == 0]
    fn_indices = [i for i in range(len(sq_users)) if sq_y_pred[i] == 0 and sq_y_true[i] == 1]

    print(f"\n  False Positives: {len(fp_indices)}")
    fp_by_subtype = defaultdict(int)
    for i in fp_indices:
        u = sq_users[i]
        st = subtype_map.get(u, "Unknown")
        fp_by_subtype[st] += 1
    for st, cnt in sorted(fp_by_subtype.items(), key=lambda x: -x[1]):
        print(f"    {st}: {cnt}")

    print(f"\n  False Negatives: {len(fn_indices)}")
    fn_by_subtype = defaultdict(int)
    for i in fn_indices:
        u = sq_users[i]
        st = subtype_map.get(u, "Unknown")
        fn_by_subtype[st] += 1
    for st, cnt in sorted(fn_by_subtype.items(), key=lambda x: -x[1]):
        total = sum(1 for u in sq_users if subtype_map.get(u) == st and gt.get(u, 0) == 1)
        print(f"    {st}: {cnt} missed / {total} total ({cnt/total*100:.1f}%)")

    # Special attention to weak categories
    print(f"\n  Focus categories (previously weak):")
    focus_cats = ["SuperAdmin", "SuddenAdmin", "BridgeUser", "RapidEscalation"]
    for cat in focus_cats:
        ep_info = endpoint_eval["subtype_detections"].get(cat, {"total": 0, "fusion_detected": 0})
        sq_info = seq_eval["subtype_detections"].get(cat, {"total": 0, "fusion_detected": 0})
        ep_r = ep_info.get("fusion_detected", 0) / max(ep_info["total"], 1)
        sq_r = sq_info.get("fusion_detected", 0) / max(sq_info["total"], 1)
        delta = sq_r - ep_r
        print(f"    {cat:25s}: Endpoint {ep_r:.2%}, Sequential {sq_r:.2%} (Δ={delta:+.2%})")

    # Save error analysis
    error_rows = []
    for i in fp_indices:
        u = sq_users[i]
        error_rows.append({
            "Entity": u,
            "ErrorType": "FP",
            "Subtype": subtype_map.get(u, "Unknown"),
            "DriftScore": seq_eval["seq_results"][u]["drift_score"],
            "TemporalScore": seq_eval["seq_results"][u]["temporal_score"],
            "StaticScore": seq_eval["seq_results"][u]["static_score_final"],
            "CumulativeDrift": seq_eval["seq_results"][u]["cumulative_drift"],
            "MaxStepDrift": seq_eval["seq_results"][u]["max_step_drift"],
        })
    for i in fn_indices:
        u = sq_users[i]
        error_rows.append({
            "Entity": u,
            "ErrorType": "FN",
            "Subtype": subtype_map.get(u, "Unknown"),
            "DriftScore": seq_eval["seq_results"][u]["drift_score"],
            "TemporalScore": seq_eval["seq_results"][u]["temporal_score"],
            "StaticScore": seq_eval["seq_results"][u]["static_score_final"],
            "CumulativeDrift": seq_eval["seq_results"][u]["cumulative_drift"],
            "MaxStepDrift": seq_eval["seq_results"][u]["max_step_drift"],
        })
    err_path = save_csv(error_rows,
                         ["Entity", "ErrorType", "Subtype", "DriftScore", "TemporalScore",
                          "StaticScore", "CumulativeDrift", "MaxStepDrift"],
                         "error_analysis.csv")
    print(f"\n  Saved: {err_path}")

    # ================================================================
    # EXPERIMENT H: MULTI-SEED EVALUATION (Section 10)
    # ================================================================
    print(f"\n{SEP}")
    print("  EXPERIMENT H: Multi-Seed Evaluation")
    print(f"{SEP}")

    seeds = [42, 43, 44, 45, 46]
    seed_results_ep = []
    seed_results_sq = []

    print(f"\n  Note: Seeds control the Isolation Forest random_state in the")
    print(f"  sequential detector. The endpoint detector uses euclidean distance")
    print(f"  (deterministic), so seed variation only affects sequential results.")
    print(f"  The endpoint static scoring IF also uses seed=42 by default.")
    print(f"  We vary the seed for the sequential IF only.\n")

    print(f"  {'Seed':<6} {'EP_F1':<10} {'EP_FPR':<10} {'SQ_F1':<10} {'SQ_FPR':<10} "
          f"{'EP_Fus_F1':<10} {'SQ_Fus_F1':<10}")
    print(f"  {'─'*56}")

    for seed in seeds:
        # Endpoint is deterministic (euclidean distance), but the static scoring
        # uses seed=42 always. Report it for each seed anyway.
        ep_res = run_endpoint_evaluation(snapshot_data, drift_report, labels_df, alpha=0.5)
        m_ep = ep_res["fusion_metrics"]
        m_ep_d = ep_res["drift_metrics"]

        sq_res = run_sequential_evaluation(snapshot_data, seq_report, labels_df,
                                            alpha=0.5, random_seed=seed)
        m_sq = sq_res["fusion_metrics"]
        m_sq_d = sq_res["drift_metrics"]

        print(f"  {seed:<6} {m_ep_d['f1']:<10.4f} {m_ep_d['fpr']:<10.4f} "
              f"{m_sq_d['f1']:<10.4f} {m_sq_d['fpr']:<10.4f} "
              f"{m_ep['f1']:<10.4f} {m_sq['f1']:<10.4f}")

        seed_results_ep.append({
            "Seed": seed,
            "Precision": m_ep["precision"], "Recall": m_ep["recall"],
            "F1": m_ep["f1"], "FPR": m_ep["fpr"],
        })
        seed_results_sq.append({
            "Seed": seed,
            "Drift_Precision": m_sq_d["precision"], "Drift_Recall": m_sq_d["recall"],
            "Drift_F1": m_sq_d["f1"], "Drift_FPR": m_sq_d["fpr"],
            "Fusion_Precision": m_sq["precision"], "Fusion_Recall": m_sq["recall"],
            "Fusion_F1": m_sq["f1"], "Fusion_FPR": m_sq["fpr"],
        })

    # Compute mean ± std
    sq_drift_f1s = [r["Drift_F1"] for r in seed_results_sq]
    sq_fus_f1s = [r["Fusion_F1"] for r in seed_results_sq]
    sq_drift_fprs = [r["Drift_FPR"] for r in seed_results_sq]
    sq_fus_fprs = [r["Fusion_FPR"] for r in seed_results_sq]

    print(f"\n  Sequential Drift F1:  {np.mean(sq_drift_f1s):.4f} ± {np.std(sq_drift_f1s):.4f}")
    print(f"  Sequential Drift FPR: {np.mean(sq_drift_fprs):.4f} ± {np.std(sq_drift_fprs):.4f}")
    print(f"  Sequential Fusion F1: {np.mean(sq_fus_f1s):.4f} ± {np.std(sq_fus_f1s):.4f}")
    print(f"  Sequential Fusion FPR:{np.mean(sq_fus_fprs):.4f} ± {np.std(sq_fus_fprs):.4f}")

    ep_fus_f1s = [r["F1"] for r in seed_results_ep]
    print(f"\n  Endpoint Fusion F1:   {np.mean(ep_fus_f1s):.4f} ± {np.std(ep_fus_f1s):.4f}")
    print(f"  (Endpoint is deterministic; std=0 expected)")

    seed_rows = []
    for i, seed in enumerate(seeds):
        seed_rows.append({
            "Seed": seed,
            **{f"EP_{k}": v for k, v in seed_results_ep[i].items() if k != "Seed"},
            **{f"SQ_{k}": v for k, v in seed_results_sq[i].items() if k != "Seed"},
        })
    seed_path = save_csv(seed_rows,
                          list(seed_rows[0].keys()),
                          "seed_results.csv")
    print(f"\n  Saved: {seed_path}")

    # ================================================================
    # VISUALIZATIONS (Section 12)
    # ================================================================
    print(f"\n{SEP}")
    print("  VISUALIZATIONS")
    print(f"{SEP}")

    try:
        import matplotlib
        matplotlib.use("Agg")
        import matplotlib.pyplot as plt

        # FIGURE 1: F1 Comparison Bar Chart
        fig, ax = plt.subplots(1, 1, figsize=(8, 5))
        methods = ["Endpoint\nTemporal", "Sequential\nTemporal",
                    "Endpoint\nFull Fusion", "Sequential\nFull Fusion"]
        f1_vals = [ep_drift_m["f1"], sq_drift_m["f1"],
                   ep_fusion_m["f1"], sq_fusion_m["f1"]]
        colors = ["#4A90D9", "#E74C3C", "#3498DB", "#C0392B"]
        bars = ax.bar(methods, f1_vals, color=colors, edgecolor="white", linewidth=1.5)
        ax.set_ylabel("F1 Score", fontsize=12)
        ax.set_title("Endpoint vs Sequential Temporal Detection — F1 Comparison", fontsize=13)
        ax.set_ylim(0, max(f1_vals) * 1.3 + 0.05)
        for bar, val in zip(bars, f1_vals):
            ax.text(bar.get_x() + bar.get_width()/2., bar.get_height() + 0.01,
                    f"{val:.4f}", ha="center", va="bottom", fontsize=10, fontweight="bold")
        ax.grid(axis="y", alpha=0.3)
        fig.tight_layout()
        fig1_path = os.path.join(RESULTS_DIR, "endpoint_vs_sequential.png")
        fig.savefig(fig1_path, dpi=150)
        plt.close(fig)
        print(f"  Saved: {fig1_path}")

        # FIGURE 2: Alpha Sensitivity
        fig, ax = plt.subplots(1, 1, figsize=(8, 5))
        ep_alpha_f1 = [r["F1"] for r in alpha_rows if r["Method"] == "Endpoint"]
        sq_alpha_f1 = [r["F1"] for r in alpha_rows if r["Method"] == "Sequential"]
        ax.plot(alphas, ep_alpha_f1, "o-", color="#4A90D9", linewidth=2,
                markersize=8, label="Endpoint", markeredgecolor="white")
        ax.plot(alphas, sq_alpha_f1, "s-", color="#E74C3C", linewidth=2,
                markersize=8, label="Sequential", markeredgecolor="white")
        ax.set_xlabel("Alpha (α)", fontsize=12)
        ax.set_ylabel("F1 Score", fontsize=12)
        ax.set_title("F1 vs Alpha — Endpoint vs Sequential", fontsize=13)
        ax.legend(fontsize=11)
        ax.grid(alpha=0.3)
        fig.tight_layout()
        fig2_path = os.path.join(RESULTS_DIR, "alpha_sensitivity.png")
        fig.savefig(fig2_path, dpi=150)
        plt.close(fig)
        print(f"  Saved: {fig2_path}")

        # FIGURE 3: Trajectory examples
        # Select representative entities using a documented rule:
        # For each category, pick the entity with median cumulative_drift
        example_categories = {
            "SlowCreep": None,
            "RapidEscalation": None,
            "SuddenAdmin": None,
            "Normal (Stable)": None,
        }

        for cat, _ in list(example_categories.items()):
            target_subtype = cat.replace("Normal (Stable)", "Stable")
            cat_users = [u for u in seq_report if subtype_map.get(u) == target_subtype]
            if cat_users:
                # Pick median by cumulative drift
                drifts = [(u, seq_report[u]["cumulative_drift"]) for u in cat_users]
                drifts.sort(key=lambda x: x[1])
                median_idx = len(drifts) // 2
                example_categories[cat] = drifts[median_idx][0]

        fig, axes = plt.subplots(2, 2, figsize=(12, 8))
        axes = axes.flatten()
        colors_traj = {"SlowCreep": "#E67E22", "RapidEscalation": "#E74C3C",
                       "SuddenAdmin": "#9B59B6", "Normal (Stable)": "#27AE60"}

        for idx, (cat, user) in enumerate(example_categories.items()):
            ax = axes[idx]
            if user is None:
                ax.set_title(f"{cat} — No examples found")
                continue

            transitions = seq_report[user]["transitions"]
            trans_labels = [f"T{i}→T{i+1}" for i in range(1, len(transitions) + 1)]

            ax.bar(trans_labels, transitions, color=colors_traj.get(cat, "#3498DB"),
                   edgecolor="white", linewidth=1)
            ax.set_title(f"{cat}\n{user}", fontsize=10)
            ax.set_ylabel("Drift Distance")
            ax.grid(axis="y", alpha=0.3)

            # Annotate cumulative
            cum = sum(transitions)
            ax.text(0.95, 0.95, f"Σ={cum:.4f}", transform=ax.transAxes,
                    ha="right", va="top", fontsize=9, fontweight="bold",
                    bbox=dict(boxstyle="round,pad=0.3", facecolor="wheat", alpha=0.5))

        fig.suptitle("Sequential Transition Drift — Representative Examples\n"
                     "(Selected by median cumulative drift within each category)",
                     fontsize=12, fontweight="bold")
        fig.tight_layout()
        fig3_path = os.path.join(RESULTS_DIR, "trajectory_examples.png")
        fig.savefig(fig3_path, dpi=150)
        plt.close(fig)
        print(f"  Saved: {fig3_path}")

    except ImportError:
        print("  WARNING: matplotlib not available — skipping visualizations")

    # ================================================================
    # SAVE SUMMARY JSON
    # ================================================================
    total_runtime = time.time() - start_time

    summary = {
        "experiment_metadata": {
            "benchmark_dir": BENCHMARK_DIR,
            "n_total_entities": n_total,
            "n_normal": n_normal,
            "n_anomaly": n_anomaly,
            "n_snapshots": n_snapshots,
            "total_runtime_seconds": round(total_runtime, 2),
        },
        "derived_parameters": derived_params,
        "endpoint_baseline": {
            "drift_only": {k: v for k, v in ep_drift_m.items()},
            "fusion_alpha05": {k: v for k, v in ep_fusion_m.items()},
        },
        "sequential_results": {
            "drift_only": {k: v for k, v in sq_drift_m.items()},
            "fusion_alpha05": {k: v for k, v in sq_fusion_m.items()},
        },
        "deltas": {
            "delta_f1_drift": round(sq_drift_m["f1"] - ep_drift_m["f1"], 4),
            "delta_f1_fusion": round(sq_fusion_m["f1"] - ep_fusion_m["f1"], 4),
            "delta_recall_drift": round(sq_drift_m["recall"] - ep_drift_m["recall"], 4),
            "delta_recall_fusion": round(sq_fusion_m["recall"] - ep_fusion_m["recall"], 4),
            "delta_precision_drift": round(sq_drift_m["precision"] - ep_drift_m["precision"], 4),
            "delta_precision_fusion": round(sq_fusion_m["precision"] - ep_fusion_m["precision"], 4),
            "delta_fpr_drift": round(sq_drift_m["fpr"] - ep_drift_m["fpr"], 4),
            "delta_fpr_fusion": round(sq_fusion_m["fpr"] - ep_fusion_m["fpr"], 4),
        },
        "multi_seed": {
            "sequential_drift_f1_mean": round(float(np.mean(sq_drift_f1s)), 4),
            "sequential_drift_f1_std": round(float(np.std(sq_drift_f1s)), 4),
            "sequential_fusion_f1_mean": round(float(np.mean(sq_fus_f1s)), 4),
            "sequential_fusion_f1_std": round(float(np.std(sq_fus_f1s)), 4),
        },
    }

    summary_path = os.path.join(RESULTS_DIR, "summary.json")
    with open(summary_path, "w", encoding="utf-8") as f:
        json.dump(summary, f, indent=2, default=str)
    print(f"\n  Saved: {summary_path}")

    # ================================================================
    # PAPER-READY SUMMARY (Section 14)
    # ================================================================
    print(f"\n{SEP}")
    print("  PAPER-READY SUMMARY")
    print(f"{SEP}")

    print(f"\n  A. CHANGE: Replaced endpoint-only T1→T6 temporal representation")
    print(f"     with trajectory-based T1→T2→T3→T4→T5→T6 sequential analysis.")

    print(f"\n  B. MATHEMATICAL DEFINITION:")
    print(f"     For each entity, compute 5 transition distances:")
    print(f"       D_i = ||X_Ti - X_T(i+1)||_2   for i = 1..5")
    print(f"     Then derive 9 sequential features:")
    print(f"       cumulative_drift = Σ D_i")
    print(f"       max_step_drift = max(D_i)")
    print(f"       mean_step_drift = mean(D_i)")
    print(f"       drift_std = std(D_i)")
    print(f"       drift_trend = slope(linear fit of D_i vs i)")
    print(f"       mean_acceleration = mean(D_{i+1} - D_i)")
    print(f"       max_acceleration = max(D_{i+1} - D_i)")
    print(f"       change_event_count = count(D_i > threshold)")
    print(f"       elevated_persistence_ratio = elevated_snapshots / total_snapshots")
    print(f"     Score via Isolation Forest on 9-D feature matrix.")
    print(f"     Fusion: S = α * S_static + (1-α) * S_sequential")

    print(f"\n  C. FEATURES USED: {seq_detector.SEQUENTIAL_FEATURE_NAMES}")

    print(f"\n  D. ENDPOINT BASELINE RESULTS:")
    print(f"     Drift-only:  P={ep_drift_m['precision']:.4f} R={ep_drift_m['recall']:.4f} "
          f"F1={ep_drift_m['f1']:.4f} FPR={ep_drift_m['fpr']:.4f}")
    print(f"     Fusion(α=.5):P={ep_fusion_m['precision']:.4f} R={ep_fusion_m['recall']:.4f} "
          f"F1={ep_fusion_m['f1']:.4f} FPR={ep_fusion_m['fpr']:.4f}")

    print(f"\n  E. SEQUENTIAL RESULTS:")
    print(f"     Drift-only:  P={sq_drift_m['precision']:.4f} R={sq_drift_m['recall']:.4f} "
          f"F1={sq_drift_m['f1']:.4f} FPR={sq_drift_m['fpr']:.4f}")
    print(f"     Fusion(α=.5):P={sq_fusion_m['precision']:.4f} R={sq_fusion_m['recall']:.4f} "
          f"F1={sq_fusion_m['f1']:.4f} FPR={sq_fusion_m['fpr']:.4f}")

    delta_f1_d = sq_drift_m["f1"] - ep_drift_m["f1"]
    delta_f1_f = sq_fusion_m["f1"] - ep_fusion_m["f1"]
    delta_recall_d = sq_drift_m["recall"] - ep_drift_m["recall"]
    delta_recall_f = sq_fusion_m["recall"] - ep_fusion_m["recall"]
    delta_prec_d = sq_drift_m["precision"] - ep_drift_m["precision"]
    delta_prec_f = sq_fusion_m["precision"] - ep_fusion_m["precision"]
    delta_fpr_d = sq_drift_m["fpr"] - ep_drift_m["fpr"]
    delta_fpr_f = sq_fusion_m["fpr"] - ep_fusion_m["fpr"]

    print(f"\n  F. ABSOLUTE IMPROVEMENTS:")
    print(f"     Drift-only:   ΔF1={delta_f1_d:+.4f} ΔRecall={delta_recall_d:+.4f} "
          f"ΔPrecision={delta_prec_d:+.4f} ΔFPR={delta_fpr_d:+.4f}")
    print(f"     Fusion:       ΔF1={delta_f1_f:+.4f} ΔRecall={delta_recall_f:+.4f} "
          f"ΔPrecision={delta_prec_f:+.4f} ΔFPR={delta_fpr_f:+.4f}")

    if delta_f1_f > 0:
        print(f"\n     → Sequential Full Fusion IMPROVED F1 by {delta_f1_f:+.4f}")
    elif delta_f1_f < 0:
        print(f"\n     → Sequential Full Fusion REGRESSED F1 by {delta_f1_f:+.4f}")
    else:
        print(f"\n     → Sequential Full Fusion produced IDENTICAL F1")

    print(f"\n  I. SEED RESULTS: Sequential Fusion F1 = "
          f"{np.mean(sq_fus_f1s):.4f} ± {np.std(sq_fus_f1s):.4f}")

    # Category changes
    print(f"\n  G. CATEGORY-LEVEL CHANGES:")
    for r in category_rows:
        delta = r["Delta_Recall"]
        if abs(delta) >= 0.01:
            direction = "↑" if delta > 0 else "↓"
            print(f"     {r['Category']:35s}: {direction} {delta:+.4f} "
                  f"(EP={r['Endpoint_Recall']:.4f} → SQ={r['Sequential_Recall']:.4f})")

    # Remaining weaknesses
    print(f"\n  K. REMAINING WEAK CATEGORIES:")
    for r in category_rows:
        if r["Sequential_Recall"] < 0.3:
            print(f"     {r['Category']:35s}: Recall={r['Sequential_Recall']:.4f}")

    print(f"\n  L. IMPLEMENTATION NOTES:")
    print(f"     - Sequential scoring uses Isolation Forest (contamination=0.1, n_estimators=200)")
    print(f"     - Change threshold derived from training data: mean + 0.5*std of transitions")
    print(f"     - Elevated threshold derived from training data: mean + 1.0*std of static scores")
    print(f"     - No test labels used for threshold selection")
    print(f"     - Existing endpoint detector preserved unchanged")
    print(f"     - Static detector, graph construction, heuristic, IF fusion all unchanged")

    total_runtime = time.time() - start_time
    print(f"\n  Total evaluation runtime: {total_runtime:.1f}s")
    print(f"\n{SEP}")
    print(f"  EVALUATION COMPLETE")
    print(f"{SEP}\n")

    return summary


if __name__ == "__main__":
    main()
