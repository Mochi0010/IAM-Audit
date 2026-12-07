"""
sequential_temporal_detector.py — Sequential Temporal Drift Detector for IAM-Audit.

Implements a trajectory-based temporal representation that uses ALL available
snapshots T1→T2→T3→T4→T5→T6 instead of just endpoint T1→T6 distance.

For every entity, computes 8 sequential features from the 5 consecutive
transition distances D1..D5:
  1. cumulative_drift    — sum of all transition distances
  2. max_step_drift      — max single-step distance
  3. mean_step_drift     — mean transition distance
  4. drift_std           — std dev of transition distances
  5. drift_trend         — linear slope of D1..D5 vs [1..5]
  6. mean_acceleration   — mean of first differences of D1..D5
  7. max_acceleration    — max of first differences of D1..D5
  8. change_event_count  — number of transitions exceeding a threshold
  9. elevated_persistence_ratio — fraction of snapshots with elevated privilege

Scoring uses Isolation Forest on the sequential feature matrix, consistent
with the project's existing ML-based anomaly scoring approach.
"""

import sys
import os
import glob
import warnings

if sys.stdout.encoding != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
os.chdir(SCRIPT_DIR)

from Run import build_graph_from_csv
from Vector_gen import generate_feature_vectors
from Anomaly_scorer import calculate_anomaly_scores

warnings.filterwarnings("ignore", category=FutureWarning)

FEATURE_NAMES = ["degree_zscore", "closeness", "betweenness", "pagerank", "perm_entropy"]

SEQUENTIAL_FEATURE_NAMES = [
    "cumulative_drift",
    "max_step_drift",
    "mean_step_drift",
    "drift_std",
    "drift_trend",
    "mean_acceleration",
    "max_acceleration",
    "change_event_count",
    "elevated_persistence_ratio",
]


def load_and_analyze_snapshots(snapshot_dir):
    """Load snapshots — reuses the same logic as temporal_detector.py."""
    import temporal_detector
    return temporal_detector.load_and_analyze_snapshots(snapshot_dir)


def compute_sequential_drift_metrics(snapshot_data, change_threshold=None,
                                      elevated_threshold=None):
    """
    Compute sequential trajectory features for every entity across all snapshots.

    Parameters
    ----------
    snapshot_data : list of dicts from load_and_analyze_snapshots()
    change_threshold : float or None
        Threshold for counting "change events". If None, derived from
        training data (mean + 0.5*std of all transition distances).
    elevated_threshold : float or None
        Threshold for "elevated privilege state". If None, derived from
        training data (mean + 1*std of static risk scores).

    Returns
    -------
    sequential_report : dict
        user -> {sequential features, vectors, static scores, etc.}
    derived_params : dict
        Parameters derived from the data (thresholds, etc.)
    """
    # Collect per-user per-snapshot vectors and risk scores
    user_vectors = {}
    user_policies = {}
    user_risk_scores = {}  # per-snapshot risk scores

    for snap in snapshot_data:
        snap_id = snap["id"]
        for user in snap["entity_nodes"]:
            if user not in user_vectors:
                user_vectors[user] = {}
                user_policies[user] = {}
                user_risk_scores[user] = {}
            if user in snap["vectors"]:
                user_vectors[user][snap_id] = snap["vectors"][user]

            # Policies at this snapshot
            policies_in_snap = set()
            for neighbor in snap["graph"].neighbors(user):
                if snap["graph"].nodes[neighbor].get("type") == "Policy":
                    policies_in_snap.add(neighbor)
            user_policies[user][snap_id] = policies_in_snap

            # Static risk score at this snapshot
            risk = snap["risk_report"].get(user, {})
            user_risk_scores[user][snap_id] = risk.get("score", 0.0)

    # Collect all transition distances for threshold derivation
    all_transition_distances = []
    all_static_scores = []

    for user, vec_dict in user_vectors.items():
        snap_ids = sorted(vec_dict.keys())
        if len(snap_ids) < 2:
            continue

        for i in range(len(snap_ids) - 1):
            v_curr = vec_dict[snap_ids[i]]
            v_next = vec_dict[snap_ids[i + 1]]
            dist = float(np.linalg.norm(v_next - v_curr))
            all_transition_distances.append(dist)

        for sid in snap_ids:
            all_static_scores.append(user_risk_scores[user].get(sid, 0.0))

    all_transition_distances = np.array(all_transition_distances)
    all_static_scores = np.array(all_static_scores)

    # Derive thresholds from training data if not provided
    if change_threshold is None:
        td_mean = np.mean(all_transition_distances)
        td_std = np.std(all_transition_distances)
        change_threshold = td_mean + 0.5 * td_std

    if elevated_threshold is None:
        rs_mean = np.mean(all_static_scores)
        rs_std = np.std(all_static_scores)
        elevated_threshold = rs_mean + 1.0 * rs_std

    # Now compute sequential features for each user
    final_snap = snapshot_data[-1]
    first_snap = snapshot_data[0]

    sequential_report = {}

    for user, vec_dict in user_vectors.items():
        snap_ids = sorted(vec_dict.keys())
        if len(snap_ids) < 2:
            continue

        # Compute consecutive transition distances
        transitions = []
        for i in range(len(snap_ids) - 1):
            v_curr = vec_dict[snap_ids[i]]
            v_next = vec_dict[snap_ids[i + 1]]
            dist = float(np.linalg.norm(v_next - v_curr))
            transitions.append(dist)

        transitions = np.array(transitions)
        n_transitions = len(transitions)

        # Also compute endpoint drift for comparison
        v_first = vec_dict[snap_ids[0]]
        v_final = vec_dict[snap_ids[-1]]
        endpoint_drift = float(np.linalg.norm(v_final - v_first))

        # === FEATURE 1: Cumulative drift ===
        cumulative_drift = float(np.sum(transitions))

        # === FEATURE 2: Max single-step drift ===
        max_step_drift = float(np.max(transitions))

        # === FEATURE 3: Mean step drift ===
        mean_step_drift = float(np.mean(transitions))

        # === FEATURE 4: Drift variability (std dev) ===
        drift_std = float(np.std(transitions))

        # === FEATURE 5: Drift trend (linear slope) ===
        if n_transitions >= 2:
            x = np.arange(1, n_transitions + 1, dtype=float)
            x_mean = np.mean(x)
            y_mean = np.mean(transitions)
            drift_trend = float(
                np.sum((x - x_mean) * (transitions - y_mean))
                / np.sum((x - x_mean) ** 2)
            )
        else:
            drift_trend = 0.0

        # === FEATURE 6 & 7: Acceleration ===
        if n_transitions >= 2:
            accelerations = np.diff(transitions)
            mean_acceleration = float(np.mean(accelerations))
            max_acceleration = float(np.max(accelerations))
        else:
            mean_acceleration = 0.0
            max_acceleration = 0.0

        # === FEATURE 8: Change event count ===
        change_event_count = int(np.sum(transitions > change_threshold))

        # === FEATURE 9: Elevated persistence ratio ===
        elevated_count = 0
        for sid in snap_ids:
            score = user_risk_scores[user].get(sid, 0.0)
            if score >= elevated_threshold:
                elevated_count += 1
        elevated_persistence_ratio = elevated_count / len(snap_ids)

        # Static score from final snapshot
        static_score = final_snap["risk_report"].get(user, {}).get("score", 0.0)
        static_level = final_snap["risk_report"].get(user, {}).get("level", "LOW")

        # Policy changes
        first_policies = user_policies.get(user, {}).get(snap_ids[0], set())
        final_policies = user_policies.get(user, {}).get(snap_ids[-1], set())
        policy_change = len(final_policies) - len(first_policies)
        new_policies = final_policies - first_policies

        sequential_report[user] = {
            "vectors": vec_dict,
            "transitions": transitions.tolist(),
            "n_snapshots": len(snap_ids),
            "n_transitions": n_transitions,
            "endpoint_drift": endpoint_drift,
            # Sequential features
            "cumulative_drift": cumulative_drift,
            "max_step_drift": max_step_drift,
            "mean_step_drift": mean_step_drift,
            "drift_std": drift_std,
            "drift_trend": drift_trend,
            "mean_acceleration": mean_acceleration,
            "max_acceleration": max_acceleration,
            "change_event_count": change_event_count,
            "elevated_persistence_ratio": elevated_persistence_ratio,
            # Static info
            "static_score_final": static_score,
            "static_level_final": static_level,
            "policy_count_change": policy_change,
            "new_policies": new_policies,
        }

    derived_params = {
        "change_threshold": float(change_threshold),
        "elevated_threshold": float(elevated_threshold),
        "n_total_transitions": len(all_transition_distances),
        "transition_mean": float(np.mean(all_transition_distances)),
        "transition_std": float(np.std(all_transition_distances)),
        "static_score_mean": float(np.mean(all_static_scores)),
        "static_score_std": float(np.std(all_static_scores)),
    }

    return sequential_report, derived_params


def classify_sequential_drift(sequential_report, alpha=0.5,
                               random_seed=42,
                               excluded_features=None):
    """
    Score entities using Isolation Forest on the sequential feature matrix.

    Parameters
    ----------
    sequential_report : dict from compute_sequential_drift_metrics()
    alpha : float
        Fusion parameter: S = alpha * static + (1-alpha) * sequential_drift
    random_seed : int
        Random seed for Isolation Forest
    excluded_features : list of str or None
        Feature names to exclude (for ablation study)

    Returns
    -------
    results : dict
        user -> {all features + drift_score, drift_level, temporal_score, temporal_level}
    stats : dict
        Statistics about drift distribution and thresholds
    """
    if not sequential_report:
        return {}, {}

    users = sorted(sequential_report.keys())

    # Build feature matrix
    feature_names = list(SEQUENTIAL_FEATURE_NAMES)
    if excluded_features:
        feature_names = [f for f in feature_names if f not in excluded_features]

    X = np.array([
        [sequential_report[u][f] for f in feature_names]
        for u in users
    ])

    # Check for NaN/Inf
    if np.any(np.isnan(X)) or np.any(np.isinf(X)):
        # Replace NaN/Inf with 0
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

    # Use Isolation Forest for anomaly scoring (consistent with project)
    n_samples = X.shape[0]
    contamination = min(0.15, max(0.05, 0.1))  # Use 0.1 default

    if n_samples >= 5:
        model = IsolationForest(
            contamination=contamination,
            random_state=random_seed,
            n_estimators=200,
        )
        model.fit(X)

        raw_scores = model.decision_function(X)
        min_s, max_s = raw_scores.min(), raw_scores.max()

        if max_s - min_s == 0:
            normalized_scores = np.full(len(users), 50.0)
        else:
            # Invert so higher = more anomalous, scale to 0-100
            normalized_scores = (1.0 - (raw_scores - min_s) / (max_s - min_s)) * 100
    else:
        normalized_scores = np.full(len(users), 50.0)

    # Classify drift levels using μ+σ thresholds (consistent with project)
    drift_mean = np.mean(normalized_scores)
    drift_std_val = np.std(normalized_scores)
    high_thresh = drift_mean + 2 * drift_std_val if drift_std_val > 0 else drift_mean + 0.1
    med_thresh = drift_mean + 1 * drift_std_val if drift_std_val > 0 else drift_mean + 0.05

    results = {}
    for i, user in enumerate(users):
        d = sequential_report[user].copy()
        d["drift_score"] = round(float(normalized_scores[i]), 2)

        if normalized_scores[i] >= high_thresh:
            d["drift_level"] = "HIGH"
        elif normalized_scores[i] >= med_thresh:
            d["drift_level"] = "MEDIUM"
        else:
            d["drift_level"] = "LOW"

        # Fusion: temporal_score = alpha * static + (1-alpha) * drift
        static_normalized = d["static_score_final"]
        temporal_score = alpha * static_normalized + (1 - alpha) * d["drift_score"]
        d["temporal_score"] = round(temporal_score, 2)

        results[user] = d

    # Classify temporal levels
    all_combined = np.array([results[u]["temporal_score"] for u in users])
    comb_mean = np.mean(all_combined)
    comb_std = np.std(all_combined)
    comb_high = comb_mean + 2 * comb_std if comb_std > 0 else comb_mean + 0.1
    comb_med = comb_mean + 1 * comb_std if comb_std > 0 else comb_mean + 0.05

    for user in users:
        if results[user]["temporal_score"] >= comb_high:
            results[user]["temporal_level"] = "HIGH"
        elif results[user]["temporal_score"] >= comb_med:
            results[user]["temporal_level"] = "MEDIUM"
        else:
            results[user]["temporal_level"] = "LOW"

    stats = {
        "drift_mean": float(drift_mean),
        "drift_std": float(drift_std_val),
        "high_threshold": float(high_thresh),
        "medium_threshold": float(med_thresh),
        "combined_mean": float(comb_mean),
        "combined_std": float(comb_std),
        "combined_high_threshold": float(comb_high),
        "combined_medium_threshold": float(comb_med),
        "features_used": feature_names,
        "n_features": len(feature_names),
        "random_seed": random_seed,
    }

    return results, stats


def get_feature_correlations(sequential_report):
    """Compute correlation matrix between sequential features."""
    users = sorted(sequential_report.keys())
    X = np.array([
        [sequential_report[u][f] for f in SEQUENTIAL_FEATURE_NAMES]
        for u in users
    ])

    # Replace NaN/Inf
    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

    corr = np.corrcoef(X.T)
    corr = np.nan_to_num(corr, nan=0.0)

    return pd.DataFrame(corr, index=SEQUENTIAL_FEATURE_NAMES,
                        columns=SEQUENTIAL_FEATURE_NAMES)
