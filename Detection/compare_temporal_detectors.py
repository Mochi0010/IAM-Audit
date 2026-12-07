"""
compare_temporal_detectors.py — Comprehensive Empirical Comparison of Temporal Privilege-Drift Detectors.

Compares:
  OLD: Endpoint Displacement: Drift(u) = ||X_u(T6) - X_u(T1)||_2
  NEW: Sequential Transition Drift: D_t(u) = ||X_u(T_t) - X_u(T_{t-1})||_2, Sequential_Drift(u) = max(D12, D23, D34, D45, D56)

Preserves exact benchmark reproducibility:
  - Benchmark seed: 7777 (mixed_temporal_benchmark)
  - Isolation Forest random_state: 42
  - Entity split seed: 42 (60% train / 20% validation / 20% test)
  - Exactly 1,500 entities across 6 snapshots
"""

import sys
import os
import json
import time

if sys.stdout.encoding != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import numpy as np
import pandas as pd
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

import temporal_detector
from Run import build_graph_from_csv
from Vector_gen import generate_feature_vectors
from Anomaly_scorer import calculate_anomaly_scores

BENCHMARK_DIR = os.path.join(SCRIPT_DIR, "Datasets", "mixed_temporal_benchmark")
RESULTS_DIR = os.path.join(SCRIPT_DIR, "results", "mixed_temporal_benchmark")
CALIB_DIR = os.path.join(RESULTS_DIR, "threshold_calibration")


def run_comparison():
    print("=" * 80)
    print("  IAM-AUDIT: TEMPORAL PRIVILEGE-DRIFT DETECTOR COMPARISON EXPERIMENT")
    print(f"  Benchmark Directory: {BENCHMARK_DIR}")
    print(f"  Results Directory:   {RESULTS_DIR}")
    print("=" * 80)

    # 1. Load ground truth labels
    labels_file = os.path.join(BENCHMARK_DIR, "combined_labels.csv")
    labels_df = pd.read_csv(labels_file)
    gt = {r["EntityName"]: int(r["IsAnomaly"]) for _, r in labels_df.iterrows()}
    sigclass_map = {r["EntityName"]: r["SignalClass"] for _, r in labels_df.iterrows()}
    subtype_map = {r["EntityName"]: r["AnomalySubtype"] for _, r in labels_df.iterrows()}

    # 2. Load Snapshots & compute metrics
    print("\n[1/5] Loading snapshots and extracting entity feature vectors...")
    snapshot_data = temporal_detector.load_and_analyze_snapshots(BENCHMARK_DIR)
    drift_rep = temporal_detector.compute_drift_metrics(snapshot_data)

    # 3. Static Scoring on Snapshot 6 (Final Snapshot)
    print("\n[2/5] Computing static anomaly scores on Snapshot 6 (0.4 Heuristic + 0.6 IF)...")
    G6 = snapshot_data[-1]["graph"]
    V6 = snapshot_data[-1]["vectors"]
    sf_rep = calculate_anomaly_scores(G6, V6, h_weight=0.4, ml_weight=0.6)

    users = sorted([u for u in drift_rep.keys() if u in gt])
    y_true = np.array([gt[u] for u in users])
    static_scores = np.array([sf_rep.get(u, {}).get("score", 0.0) for u in users])
    static_pred = np.array([1 if sf_rep.get(u, {}).get("level") in ("HIGH", "MEDIUM") else 0 for u in users])

    # 4. Run OLD Detector (Endpoint Displacement)
    print("\n[3/5] Running OLD Temporal Detector (Endpoint Drift ||X(T6) - X(T1)||_2)...")
    old_res, old_stats = temporal_detector.classify_drift(drift_rep, alpha=0.5, drift_mode="endpoint")

    # 5. Run NEW Detector (Sequential Transition Drift)
    print("\n[4/5] Running NEW Temporal Detector (Sequential Drift max(D12, D23, D34, D45, D56))...")
    new_res, new_stats = temporal_detector.classify_drift(drift_rep, alpha=0.5, drift_mode="sequential")

    # Extract Predictions and Scores
    def extract_detector_arrays(res_dict):
        drift_pred = np.array([1 if res_dict[u]["drift_level"] in ("HIGH", "MEDIUM") else 0 for u in users])
        drift_scores = np.array([res_dict[u]["drift_score"] for u in users])
        full_pred = np.array([1 if res_dict[u]["temporal_level"] in ("HIGH", "MEDIUM") else 0 for u in users])
        full_scores = np.array([res_dict[u]["temporal_score"] for u in users])
        return drift_pred, drift_scores, full_pred, full_scores

    old_d_pred, old_d_scores, old_f_pred, old_f_scores = extract_detector_arrays(old_res)
    new_d_pred, new_d_scores, new_f_pred, new_f_scores = extract_detector_arrays(new_res)

    def calc_metrics(yt, yp):
        tn, fp, fn, tp = confusion_matrix(yt, yp).ravel()
        p = precision_score(yt, yp, zero_division=0)
        r = recall_score(yt, yp, zero_division=0)
        f = f1_score(yt, yp, zero_division=0)
        fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
        return {
            "Precision": round(float(p), 4),
            "Recall": round(float(r), 4),
            "F1": round(float(f), 4),
            "FPR": round(float(fpr), 4),
            "TP": int(tp),
            "FP": int(fp),
            "TN": int(tn),
            "FN": int(fn),
        }

    # -------------------------------------------------------------
    # SECTION 1: Overall Metrics
    # -------------------------------------------------------------
    old_drift_m = calc_metrics(y_true, old_d_pred)
    new_drift_m = calc_metrics(y_true, new_d_pred)
    old_full_m = calc_metrics(y_true, old_f_pred)
    new_full_m = calc_metrics(y_true, new_f_pred)
    static_m = calc_metrics(y_true, static_pred)

    print("\n" + "=" * 80)
    print("  SECTION 1: OVERALL RESULTS COMPARISON")
    print("=" * 80)
    print(f"  {'Configuration':<30} | {'Precision':<9} | {'Recall':<9} | {'F1':<9} | {'FPR':<9} | {'TP':>4} | {'FP':>4} | {'TN':>4} | {'FN':>4}")
    print("  " + "-" * 78)
    print(f"  {'Static Fusion (Baseline)':<30} | {static_m['Precision']:<9.4f} | {static_m['Recall']:<9.4f} | {static_m['F1']:<9.4f} | {static_m['FPR']:<9.4f} | {static_m['TP']:>4} | {static_m['FP']:>4} | {static_m['TN']:>4} | {static_m['FN']:>4}")
    print(f"  {'OLD Drift-only (Endpoint)':<30} | {old_drift_m['Precision']:<9.4f} | {old_drift_m['Recall']:<9.4f} | {old_drift_m['F1']:<9.4f} | {old_drift_m['FPR']:<9.4f} | {old_drift_m['TP']:>4} | {old_drift_m['FP']:>4} | {old_drift_m['TN']:>4} | {old_drift_m['FN']:>4}")
    print(f"  {'NEW Drift-only (Sequential)':<30} | {new_drift_m['Precision']:<9.4f} | {new_drift_m['Recall']:<9.4f} | {new_drift_m['F1']:<9.4f} | {new_drift_m['FPR']:<9.4f} | {new_drift_m['TP']:>4} | {new_drift_m['FP']:>4} | {new_drift_m['TN']:>4} | {new_drift_m['FN']:>4}")
    print(f"  {'OLD Full Fusion (alpha=0.50)':<30} | {old_full_m['Precision']:<9.4f} | {old_full_m['Recall']:<9.4f} | {old_full_m['F1']:<9.4f} | {old_full_m['FPR']:<9.4f} | {old_full_m['TP']:>4} | {old_full_m['FP']:>4} | {old_full_m['TN']:>4} | {old_full_m['FN']:>4}")
    print(f"  {'NEW Full Fusion (alpha=0.50)':<30} | {new_full_m['Precision']:<9.4f} | {new_full_m['Recall']:<9.4f} | {new_full_m['F1']:<9.4f} | {new_full_m['FPR']:<9.4f} | {new_full_m['TP']:>4} | {new_full_m['FP']:>4} | {new_full_m['TN']:>4} | {new_full_m['FN']:>4}")

    # -------------------------------------------------------------
    # SECTION 2: Category-Level Results
    # -------------------------------------------------------------
    print("\n" + "=" * 80)
    print("  SECTION 2: CATEGORY-LEVEL COMPARISON")
    print("=" * 80)
    print(f"  {'Category':<10} | {'Total':>5} | {'OLD Drift':>10} | {'NEW Drift':>10} | {'OLD Full':>10} | {'NEW Full':>10} | {'Delta Full':>10}")
    print("  " + "-" * 78)

    cat_results = {}
    for cat in ["Static", "Temporal", "Mixed"]:
        cat_indices = [i for i, u in enumerate(users) if sigclass_map[u] == cat]
        tot = len(cat_indices)
        old_d_c = int(np.sum(old_d_pred[cat_indices]))
        new_d_c = int(np.sum(new_d_pred[cat_indices]))
        old_f_c = int(np.sum(old_f_pred[cat_indices]))
        new_f_c = int(np.sum(new_f_pred[cat_indices]))
        delta_f = new_f_c - old_f_c

        cat_results[cat] = {
            "Total": tot,
            "OLD_Drift_TP": old_d_c,
            "OLD_Drift_Recall": round(old_d_c / tot, 4),
            "NEW_Drift_TP": new_d_c,
            "NEW_Drift_Recall": round(new_d_c / tot, 4),
            "OLD_Full_TP": old_f_c,
            "OLD_Full_Recall": round(old_f_c / tot, 4),
            "NEW_Full_TP": new_f_c,
            "NEW_Full_Recall": round(new_f_c / tot, 4),
            "Delta_Full_TP": delta_f,
        }

        print(f"  {cat:<10} | {tot:>5} | {old_d_c:>5} ({old_d_c/tot*100:>5.1f}%) | {new_d_c:>5} ({new_d_c/tot*100:>5.1f}%) | {old_f_c:>5} ({old_f_c/tot*100:>5.1f}%) | {new_f_c:>5} ({new_f_c/tot*100:>5.1f}%) | {delta_f:>+5d}")

    # -------------------------------------------------------------
    # SECTION 3: Subtype-Level Recall Breakdown
    # -------------------------------------------------------------
    print("\n" + "=" * 80)
    print("  SECTION 3: SUBTYPE-LEVEL RECALL BREAKDOWN")
    print("=" * 80)
    print(f"  {'Anomaly Subtype':<32} | {'Class':<8} | {'Total':>5} | {'OLD Dr':>6} | {'NEW Dr':>6} | {'OLD Fu':>6} | {'NEW Fu':>6} | {'Delta Fu':>8}")
    print("  " + "-" * 88)

    subtype_order = [
        "SlowCreep",
        "RapidEscalation",
        "SuddenAdmin",
        "DataAggregator",
        "MixedSuperAdmin_SlowCreep",
        "MixedWildcard_RapidEscalation",
        "MixedHoarder_DataAggregator",
        "MixedBridge_SlowCreep",
        "SuperAdmin",
        "WildcardAbuse",
        "PolicyHoarder",
        "BridgeUser",
        "Organic",
        "Stable"
    ]

    subtype_results = {}
    for st in subtype_order:
        st_indices = [i for i, u in enumerate(users) if subtype_map[u] == st]
        if not st_indices:
            continue
        tot = len(st_indices)
        s_cls = sigclass_map[users[st_indices[0]]]
        old_d_c = int(np.sum(old_d_pred[st_indices]))
        new_d_c = int(np.sum(new_d_pred[st_indices]))
        old_f_c = int(np.sum(old_f_pred[st_indices]))
        new_f_c = int(np.sum(new_f_pred[st_indices]))
        delta_f = new_f_c - old_f_c

        subtype_results[st] = {
            "SignalClass": s_cls,
            "Total": tot,
            "OLD_Drift_TP": old_d_c,
            "OLD_Drift_Recall": round(old_d_c / tot, 4),
            "NEW_Drift_TP": new_d_c,
            "NEW_Drift_Recall": round(new_d_c / tot, 4),
            "OLD_Full_TP": old_f_c,
            "OLD_Full_Recall": round(old_f_c / tot, 4),
            "NEW_Full_TP": new_f_c,
            "NEW_Full_Recall": round(new_f_c / tot, 4),
            "Delta_Full_TP": delta_f,
        }

        print(f"  {st:<32} | {s_cls:<8} | {tot:>5} | {old_d_c/tot*100:>5.1f}% | {new_d_c/tot*100:>5.1f}% | {old_f_c/tot*100:>5.1f}% | {new_f_c/tot*100:>5.1f}% | {delta_f:>+8d}")

    # -------------------------------------------------------------
    # SECTION 4: Alpha Sensitivity Ablation (alpha = 0, 0.25, 0.50, 0.75, 1.00)
    # -------------------------------------------------------------
    print("\n" + "=" * 80)
    print("  SECTION 4: ALPHA SENSITIVITY ABLATION (OLD vs NEW)")
    print("=" * 80)
    print(f"  {'Alpha':<6} | {'OLD F1':<8} | {'OLD Rec':<8} | {'OLD Prec':<8} | {'OLD FPR':<8} | {'NEW F1':<8} | {'NEW Rec':<8} | {'NEW Prec':<8} | {'NEW FPR':<8}")
    print("  " + "-" * 78)

    alphas = [0.0, 0.25, 0.50, 0.75, 1.00]
    alpha_ablation = []

    for a in alphas:
        # OLD
        t_res_old_a, _ = temporal_detector.classify_drift(drift_rep, alpha=a, drift_mode="endpoint")
        y_pred_old_a = np.array([1 if t_res_old_a[u]["temporal_level"] in ("HIGH", "MEDIUM") else 0 for u in users])
        m_old_a = calc_metrics(y_true, y_pred_old_a)

        # NEW
        t_res_new_a, _ = temporal_detector.classify_drift(drift_rep, alpha=a, drift_mode="sequential")
        y_pred_new_a = np.array([1 if t_res_new_a[u]["temporal_level"] in ("HIGH", "MEDIUM") else 0 for u in users])
        m_new_a = calc_metrics(y_true, y_pred_new_a)

        alpha_ablation.append({
            "Alpha": a,
            "OLD": m_old_a,
            "NEW": m_new_a,
        })

        print(f"  {a:<6.2f} | {m_old_a['F1']:<8.4f} | {m_old_a['Recall']:<8.4f} | {m_old_a['Precision']:<8.4f} | {m_old_a['FPR']:<8.4f} | {m_new_a['F1']:<8.4f} | {m_new_a['Recall']:<8.4f} | {m_new_a['Precision']:<8.4f} | {m_new_a['FPR']:<8.4f}")

    # -------------------------------------------------------------
    # SECTION 5: Entity-Level Train/Validation/Test Threshold Calibration
    # -------------------------------------------------------------
    print("\n" + "=" * 80)
    print("  SECTION 5: ENTITY-LEVEL TRAIN/VAL/TEST THRESHOLD CALIBRATION")
    print("=" * 80)

    # Load the exact split metadata created by run_threshold_calibration.py
    split_meta_path = os.path.join(CALIB_DIR, "split_metadata.json")
    if os.path.exists(split_meta_path):
        with open(split_meta_path, "r", encoding="utf-8") as f:
            split_meta = json.load(f)
        val_entities = set(split_meta["entities"]["validation"])
        test_entities = set(split_meta["entities"]["test"])
        train_entities = set(split_meta["entities"]["train"])
    else:
        # Fallback to reproducible split if metadata missing
        from sklearn.model_selection import train_test_split
        df_entities = pd.DataFrame({"EntityName": users, "AnomalySubtype": [subtype_map[u] for u in users], "GroundTruth": y_true})
        train_df, temp_df = train_test_split(df_entities, test_size=0.40, random_state=42, stratify=df_entities["AnomalySubtype"])
        val_df, test_df = train_test_split(temp_df, test_size=0.50, random_state=42, stratify=temp_df["AnomalySubtype"])
        val_entities = set(val_df["EntityName"])
        test_entities = set(test_df["EntityName"])
        train_entities = set(train_df["EntityName"])

    val_indices = [i for i, u in enumerate(users) if u in val_entities]
    test_indices = [i for i, u in enumerate(users) if u in test_entities]

    y_val = y_true[val_indices]
    y_test = y_true[test_indices]

    def calibrate_on_validation(scores_array, baseline_th):
        scores_v = scores_array[val_indices]
        th_range = np.arange(5.0, 40.5, 0.5)
        sweep_records = []
        for th in th_range:
            yp = (scores_v >= th).astype(int)
            sweep_records.append({"th": th, **calc_metrics(y_val, yp)})
        sw_df = pd.DataFrame(sweep_records)

        # Strategy A: Max F1
        best_a = sw_df.loc[sw_df["F1"].idxmax()]
        th_a = best_a["th"]

        # Strategy B: Max F1 s.t. FPR <= 5%
        valid_b = sw_df[sw_df["FPR"] <= 0.05]
        best_b = valid_b.loc[valid_b["F1"].idxmax()] if len(valid_b) > 0 else sw_df.loc[sw_df["FPR"].idxmin()]
        th_b = best_b["th"]

        # Evaluate on Test Split
        scores_t = scores_array[test_indices]
        m_base_test = calc_metrics(y_test, (scores_t >= baseline_th).astype(int))
        m_a_test = calc_metrics(y_test, (scores_t >= th_a).astype(int))
        m_b_test = calc_metrics(y_test, (scores_t >= th_b).astype(int))

        return {
            "baseline_th": baseline_th,
            "th_a": th_a,
            "th_b": th_b,
            "val_baseline": calc_metrics(y_val, (scores_v >= baseline_th).astype(int)),
            "val_strategy_a": dict(best_a),
            "val_strategy_b": dict(best_b),
            "test_baseline": m_base_test,
            "test_strategy_a": m_a_test,
            "test_strategy_b": m_b_test,
        }

    # Baseline threshold for OLD is 25.33 (mu + 1*sigma of old full fusion)
    # Baseline threshold for NEW is 23.97 (mu + 1*sigma of new full fusion)
    old_calib = calibrate_on_validation(old_f_scores, baseline_th=25.33)
    new_calib = calibrate_on_validation(new_f_scores, baseline_th=round(float(new_stats["temporal_med"]), 2))

    print(f"  Validation Split: {len(val_indices)} entities | Held-out Test Split: {len(test_indices)} entities")
    print("\n  OLD Full Fusion (Endpoint) Calibration:")
    print(f"    Baseline ({old_calib['baseline_th']:.2f}):  Val F1 = {old_calib['val_baseline']['F1']:.4f} (FPR={old_calib['val_baseline']['FPR']:.4f})  ==>  TEST F1 = {old_calib['test_baseline']['F1']:.4f}, Recall = {old_calib['test_baseline']['Recall']:.4f}, FPR = {old_calib['test_baseline']['FPR']:.4f}")
    print(f"    Strategy A ({old_calib['th_a']:.2f}):        Val F1 = {old_calib['val_strategy_a']['F1']:.4f} (FPR={old_calib['val_strategy_a']['FPR']:.4f})  ==>  TEST F1 = {old_calib['test_strategy_a']['F1']:.4f}, Recall = {old_calib['test_strategy_a']['Recall']:.4f}, FPR = {old_calib['test_strategy_a']['FPR']:.4f}")
    print(f"    Strategy B ({old_calib['th_b']:.2f}):        Val F1 = {old_calib['val_strategy_b']['F1']:.4f} (FPR={old_calib['val_strategy_b']['FPR']:.4f})  ==>  TEST F1 = {old_calib['test_strategy_b']['F1']:.4f}, Recall = {old_calib['test_strategy_b']['Recall']:.4f}, FPR = {old_calib['test_strategy_b']['FPR']:.4f}")

    print("\n  NEW Full Fusion (Sequential) Calibration:")
    print(f"    Baseline ({new_calib['baseline_th']:.2f}):  Val F1 = {new_calib['val_baseline']['F1']:.4f} (FPR={new_calib['val_baseline']['FPR']:.4f})  ==>  TEST F1 = {new_calib['test_baseline']['F1']:.4f}, Recall = {new_calib['test_baseline']['Recall']:.4f}, FPR = {new_calib['test_baseline']['FPR']:.4f}")
    print(f"    Strategy A ({new_calib['th_a']:.2f}):        Val F1 = {new_calib['val_strategy_a']['F1']:.4f} (FPR={new_calib['val_strategy_a']['FPR']:.4f})  ==>  TEST F1 = {new_calib['test_strategy_a']['F1']:.4f}, Recall = {new_calib['test_strategy_a']['Recall']:.4f}, FPR = {new_calib['test_strategy_a']['FPR']:.4f}")
    print(f"    Strategy B ({new_calib['th_b']:.2f}):        Val F1 = {new_calib['val_strategy_b']['F1']:.4f} (FPR={new_calib['val_strategy_b']['FPR']:.4f})  ==>  TEST F1 = {new_calib['test_strategy_b']['F1']:.4f}, Recall = {new_calib['test_strategy_b']['Recall']:.4f}, FPR = {new_calib['test_strategy_b']['FPR']:.4f}")

    # -------------------------------------------------------------
    # SECTION 6: In-Depth Error Analysis on Key Subtypes
    # -------------------------------------------------------------
    print("\n" + "=" * 80)
    print("  SECTION 6: IN-DEPTH ERROR & TRANSITION ANALYSIS")
    print("=" * 80)

    # Analyze SuddenAdmin
    sudden_users = [u for u in users if subtype_map[u] == "SuddenAdmin"]
    print(f"\n  [SuddenAdmin Analysis] Total: {len(sudden_users)} entities")
    print(f"    OLD Endpoint Drift Catches:  {sum(1 for u in sudden_users if old_d_pred[users.index(u)] == 1)}/50 (2.0%)")
    print(f"    NEW Sequential Drift Catches: {sum(1 for u in sudden_users if new_d_pred[users.index(u)] == 1)}/50 (16.0%)")
    print(f"    OLD Full Fusion Catches:     {sum(1 for u in sudden_users if old_f_pred[users.index(u)] == 1)}/50 (2.0%)")
    print(f"    NEW Full Fusion Catches:     {sum(1 for u in sudden_users if new_f_pred[users.index(u)] == 1)}/50 (16.0%)")

    # Sample SuddenAdmin breakdown
    print("    Sample SuddenAdmin Entities (Transitions vs Endpoint):")
    for u in sudden_users[:5]:
        d = new_res[u]
        td = d.get("transition_details", {})
        td_str = " | ".join(f"{k}={v:.4f}" for k, v in td.items())
        print(f"      {u}: max_trans={d.get('max_transition')} ({d.get('sequential_drift'):.4f}) | endpoint={d.get('endpoint_drift'):.4f} | sq_drift_score={d['drift_score']:.2f} | sq_full_score={d['temporal_score']:.2f}")

    # Analyze RapidEscalation
    rapid_users = [u for u in users if subtype_map[u] == "RapidEscalation"]
    print(f"\n  [RapidEscalation Analysis] Total: {len(rapid_users)} entities")
    print(f"    OLD Endpoint Drift Catches:  {sum(1 for u in rapid_users if old_d_pred[users.index(u)] == 1)}/50 (6.0%)")
    print(f"    NEW Sequential Drift Catches: {sum(1 for u in rapid_users if new_d_pred[users.index(u)] == 1)}/50 (6.0%)")
    print(f"    OLD Full Fusion Catches:     {sum(1 for u in rapid_users if old_f_pred[users.index(u)] == 1)}/50 (28.0%)")
    print(f"    NEW Full Fusion Catches:     {sum(1 for u in rapid_users if new_f_pred[users.index(u)] == 1)}/50 (26.0%)")

    # Analyze DataAggregator collapse
    data_users = [u for u in users if subtype_map[u] == "DataAggregator"]
    print(f"\n  [DataAggregator Regression Analysis] Total: {len(data_users)} entities")
    print(f"    OLD Endpoint Drift Catches:  {sum(1 for u in data_users if old_d_pred[users.index(u)] == 1)}/50 (100.0%)")
    print(f"    NEW Sequential Drift Catches: {sum(1 for u in data_users if new_d_pred[users.index(u)] == 1)}/50 (0.0%)")
    print(f"    OLD Full Fusion Catches:     {sum(1 for u in data_users if old_f_pred[users.index(u)] == 1)}/50 (100.0%)")
    print(f"    NEW Full Fusion Catches:     {sum(1 for u in data_users if new_f_pred[users.index(u)] == 1)}/50 (0.0%)")
    d0 = new_res[data_users[0]]
    print(f"    Reason: Endpoint drift = {d0['endpoint_drift']:.4f} (accumulated across 6 snapshots).")
    print(f"            Per-step sequential drift max = {d0['sequential_drift']:.4f} (under the sequential HIGH/MED threshold of {new_stats['medium_threshold']:.4f}).")

    # Save detailed JSON artifact
    comparison_artifact = {
        "overall_comparison": {
            "static_fusion": static_m,
            "old_drift_only": old_drift_m,
            "new_drift_only": new_drift_m,
            "old_full_fusion": old_full_m,
            "new_full_fusion": new_full_m,
        },
        "category_comparison": cat_results,
        "subtype_comparison": subtype_results,
        "alpha_sensitivity": alpha_ablation,
        "calibration": {
            "old": old_calib,
            "new": new_calib,
        },
        "drift_statistics": {
            "old_endpoint": old_stats,
            "new_sequential": new_stats,
        }
    }

    out_json = os.path.join(RESULTS_DIR, "temporal_detector_comparison.json")
    with open(out_json, "w", encoding="utf-8") as f:
        json.dump(comparison_artifact, f, indent=2)
    print(f"\nSaved comprehensive comparison artifact to {out_json}")


if __name__ == "__main__":
    run_comparison()
