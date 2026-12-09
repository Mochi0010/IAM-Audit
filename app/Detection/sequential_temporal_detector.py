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
    import temporal_detector
    return temporal_detector.load_and_analyze_snapshots(snapshot_dir)

def compute_sequential_drift_metrics(snapshot_data, change_threshold=None,
                                      elevated_threshold=None):
    user_vectors = {}
    user_policies = {}
    user_risk_scores = {}

    for snap in snapshot_data:
        snap_id = snap["id"]
        for user in snap["entity_nodes"]:
            if user not in user_vectors:
                user_vectors[user] = {}
                user_policies[user] = {}
                user_risk_scores[user] = {}
            if user in snap["vectors"]:
                user_vectors[user][snap_id] = snap["vectors"][user]

            policies_in_snap = set()
            for neighbor in snap["graph"].neighbors(user):
                if snap["graph"].nodes[neighbor].get("type") == "Policy":
                    policies_in_snap.add(neighbor)
            user_policies[user][snap_id] = policies_in_snap

            risk = snap["risk_report"].get(user, {})
            user_risk_scores[user][snap_id] = risk.get("score", 0.0)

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

    if change_threshold is None:
        td_mean = np.mean(all_transition_distances)
        td_std = np.std(all_transition_distances)
        change_threshold = td_mean + 0.5 * td_std

    if elevated_threshold is None:
        rs_mean = np.mean(all_static_scores)
        rs_std = np.std(all_static_scores)
        elevated_threshold = rs_mean + 1.0 * rs_std

    final_snap = snapshot_data[-1]
    first_snap = snapshot_data[0]

    sequential_report = {}

    for user, vec_dict in user_vectors.items():
        snap_ids = sorted(vec_dict.keys())
        if len(snap_ids) < 2:
            continue

        transitions = []
        for i in range(len(snap_ids) - 1):
            v_curr = vec_dict[snap_ids[i]]
            v_next = vec_dict[snap_ids[i + 1]]
            dist = float(np.linalg.norm(v_next - v_curr))
            transitions.append(dist)

        transitions = np.array(transitions)
        n_transitions = len(transitions)

        v_first = vec_dict[snap_ids[0]]
        v_final = vec_dict[snap_ids[-1]]
        endpoint_drift = float(np.linalg.norm(v_final - v_first))

        cumulative_drift = float(np.sum(transitions))

        max_step_drift = float(np.max(transitions))

        mean_step_drift = float(np.mean(transitions))

        drift_std = float(np.std(transitions))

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

        if n_transitions >= 2:
            accelerations = np.diff(transitions)
            mean_acceleration = float(np.mean(accelerations))
            max_acceleration = float(np.max(accelerations))
        else:
            mean_acceleration = 0.0
            max_acceleration = 0.0

        change_event_count = int(np.sum(transitions > change_threshold))

        elevated_count = 0
        for sid in snap_ids:
            score = user_risk_scores[user].get(sid, 0.0)
            if score >= elevated_threshold:
                elevated_count += 1
        elevated_persistence_ratio = elevated_count / len(snap_ids)

        static_score = final_snap["risk_report"].get(user, {}).get("score", 0.0)
        static_level = final_snap["risk_report"].get(user, {}).get("level", "LOW")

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
            "cumulative_drift": cumulative_drift,
            "max_step_drift": max_step_drift,
            "mean_step_drift": mean_step_drift,
            "drift_std": drift_std,
            "drift_trend": drift_trend,
            "mean_acceleration": mean_acceleration,
            "max_acceleration": max_acceleration,
            "change_event_count": change_event_count,
            "elevated_persistence_ratio": elevated_persistence_ratio,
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
    if not sequential_report:
        return {}, {}

    users = sorted(sequential_report.keys())

    feature_names = list(SEQUENTIAL_FEATURE_NAMES)
    if excluded_features:
        feature_names = [f for f in feature_names if f not in excluded_features]

    X = np.array([
        [sequential_report[u][f] for f in feature_names]
        for u in users
    ])

    if np.any(np.isnan(X)) or np.any(np.isinf(X)):
        X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

    n_samples = X.shape[0]
    contamination = min(0.15, max(0.05, 0.1))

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
            normalized_scores = (1.0 - (raw_scores - min_s) / (max_s - min_s)) * 100
    else:
        normalized_scores = np.full(len(users), 50.0)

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

        static_normalized = d["static_score_final"]
        temporal_score = alpha * static_normalized + (1 - alpha) * d["drift_score"]
        d["temporal_score"] = round(temporal_score, 2)

        results[user] = d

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
    users = sorted(sequential_report.keys())
    X = np.array([
        [sequential_report[u][f] for f in SEQUENTIAL_FEATURE_NAMES]
        for u in users
    ])

    X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)

    corr = np.corrcoef(X.T)
    corr = np.nan_to_num(corr, nan=0.0)

    return pd.DataFrame(corr, index=SEQUENTIAL_FEATURE_NAMES,
                        columns=SEQUENTIAL_FEATURE_NAMES)
