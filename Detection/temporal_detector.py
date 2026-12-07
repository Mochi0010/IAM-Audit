import sys
import os
import glob
import argparse
import warnings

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

warnings.filterwarnings("ignore", category=FutureWarning)

FEATURE_NAMES = ["degree_zscore", "closeness", "betweenness", "pagerank", "perm_entropy"]


class C:
    BOLD      = "\033[1m"
    RED       = "\033[91m"
    GREEN     = "\033[92m"
    YELLOW    = "\033[93m"
    BLUE      = "\033[94m"
    CYAN      = "\033[96m"
    MAGENTA   = "\033[95m"
    DIM       = "\033[2m"
    RESET     = "\033[0m"
    UNDERLINE = "\033[4m"


def print_header(text, width=72):
    print(f"\n{C.BOLD}{C.BLUE}{'═' * width}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}  {text}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}{'═' * width}{C.RESET}")


def print_section(text):
    print(f"\n{C.BOLD}{C.CYAN}── {text} {'─' * max(1, 60 - len(text))}{C.RESET}")


def load_and_analyze_snapshots(snapshot_dir):
    pattern = os.path.join(snapshot_dir, "snapshot_*.csv")
    paths = sorted(glob.glob(pattern))

    if not paths:
        print(f"{C.RED}ERROR: No snapshot_*.csv files found in {snapshot_dir}{C.RESET}")
        sys.exit(1)

    print(f"  Found {len(paths)} snapshots in {snapshot_dir}")
    snapshot_data = []

    for path in paths:
        basename = os.path.basename(path)
        snap_id = int(basename.replace("snapshot_", "").replace(".csv", ""))

        import io
        with open(path, "rb") as f:
            raw = f.read()
        G = build_graph_from_csv(io.StringIO(raw.decode("utf-8")))
        vectors = generate_feature_vectors(G)
        risk_report = calculate_anomaly_scores(G, vectors)

        entity_nodes = list(risk_report.keys())
        df = pd.read_csv(path)

        print(f"    Snapshot {snap_id}: {len(entity_nodes)} entities, "
              f"{G.number_of_nodes()} graph nodes, {len(df)} rows")

        snapshot_data.append({
            "id": snap_id,
            "path": path,
            "graph": G,
            "vectors": vectors,
            "risk_report": risk_report,
            "entity_nodes": entity_nodes,
            "n_rows": len(df),
            "df": df,
        })

    snapshot_data.sort(key=lambda x: x["id"])
    return snapshot_data


def compute_drift_metrics(snapshot_data):
    user_vectors = {}
    user_policies = {}

    for snap in snapshot_data:
        snap_id = snap["id"]
        for user in snap["entity_nodes"]:
            if user not in user_vectors:
                user_vectors[user] = {}
                user_policies[user] = {}
            if user in snap["vectors"]:
                user_vectors[user][snap_id] = snap["vectors"][user]

            policies_in_snap = set()
            for neighbor in snap["graph"].neighbors(user):
                if snap["graph"].nodes[neighbor].get("type") == "Policy":
                    policies_in_snap.add(neighbor)
            user_policies[user][snap_id] = policies_in_snap

    final_snap = snapshot_data[-1]
    first_snap = snapshot_data[0]

    drift_report = {}

    for user, vec_dict in user_vectors.items():
        snap_ids = sorted(vec_dict.keys())
        if len(snap_ids) < 2:
            continue

        v_first = vec_dict[snap_ids[0]]
        v_final = vec_dict[snap_ids[-1]]
        delta = v_final - v_first

        eucl_drift = float(np.linalg.norm(delta))

        n_intervals = snap_ids[-1] - snap_ids[0]
        drift_rate = eucl_drift / max(n_intervals, 1)

        abs_delta = np.abs(delta)
        max_feat_idx = int(np.argmax(abs_delta))
        max_drift_feature = FEATURE_NAMES[max_feat_idx]

        avg_centralities = []
        for sid in snap_ids:
            avg_centralities.append(float(np.mean(vec_dict[sid])))
        is_monotonic = all(
            avg_centralities[i] <= avg_centralities[i + 1] + 1e-9
            for i in range(len(avg_centralities) - 1)
        )

        first_policies = user_policies.get(user, {}).get(snap_ids[0], set())
        final_policies = user_policies.get(user, {}).get(snap_ids[-1], set())
        policy_change = len(final_policies) - len(first_policies)
        new_policies = final_policies - first_policies

        static_score = final_snap["risk_report"].get(user, {}).get("score", 0.0)
        static_level = final_snap["risk_report"].get(user, {}).get("level", "LOW")

        drift_report[user] = {
            "vectors": vec_dict,
            "euclidean_drift": eucl_drift,
            "drift_rate": drift_rate,
            "per_feature_drift": delta,
            "max_drift_feature": max_drift_feature,
            "is_monotonic": is_monotonic,
            "n_snapshots": len(snap_ids),
            "policy_count_change": policy_change,
            "new_policies": new_policies,
            "static_score_final": static_score,
            "static_level_final": static_level,
        }

    return drift_report


def classify_drift(drift_report, alpha=0.5):
    if not drift_report:
        return {}

    all_drifts = np.array([d["euclidean_drift"] for d in drift_report.values()])
    drift_mean = np.mean(all_drifts)
    drift_std = np.std(all_drifts)

    high_thresh = drift_mean + 2 * drift_std if drift_std > 0 else drift_mean + 0.1
    med_thresh = drift_mean + 1 * drift_std if drift_std > 0 else drift_mean + 0.05

    drift_min, drift_max = all_drifts.min(), all_drifts.max()
    if drift_max - drift_min == 0:
        drift_range = 1.0
    else:
        drift_range = drift_max - drift_min

    temporal_results = {}

    for user, data in drift_report.items():
        d = data.copy()

        drift_score = ((d["euclidean_drift"] - drift_min) / drift_range) * 100
        d["drift_score"] = round(drift_score, 2)

        if d["euclidean_drift"] >= high_thresh:
            d["drift_level"] = "HIGH"
        elif d["euclidean_drift"] >= med_thresh:
            d["drift_level"] = "MEDIUM"
        else:
            d["drift_level"] = "LOW"

        static_normalized = d["static_score_final"]
        temporal_score = alpha * static_normalized + (1 - alpha) * drift_score
        d["temporal_score"] = round(temporal_score, 2)

        temporal_results[user] = d

    all_combined = np.array([d["temporal_score"] for d in temporal_results.values()])
    comb_mean = np.mean(all_combined)
    comb_std = np.std(all_combined)
    comb_high = comb_mean + 2 * comb_std if comb_std > 0 else comb_mean + 0.1
    comb_med = comb_mean + 1 * comb_std if comb_std > 0 else comb_mean + 0.05

    for user, d in temporal_results.items():
        if d["temporal_score"] >= comb_high:
            d["temporal_level"] = "HIGH"
        elif d["temporal_score"] >= comb_med:
            d["temporal_level"] = "MEDIUM"
        else:
            d["temporal_level"] = "LOW"

    return temporal_results, {
        "drift_mean": drift_mean,
        "drift_std": drift_std,
        "high_threshold": high_thresh,
        "medium_threshold": med_thresh,
    }


def evaluate(temporal_results, labels_path):
    from sklearn.metrics import (
        precision_score, recall_score, f1_score,
        roc_auc_score, average_precision_score,
    )

    labels_df = pd.read_csv(labels_path)
    gt = {row["EntityName"]: row["IsDrifting"] for _, row in labels_df.iterrows()}
    type_map = {row["EntityName"]: row["DriftType"] for _, row in labels_df.iterrows()}

    users = [u for u in temporal_results if u in gt]

    y_true = np.array([gt[u] for u in users])
    y_temporal_scores = np.array([temporal_results[u]["temporal_score"] for u in users])
    y_temporal_pred = np.array([
        1 if temporal_results[u]["temporal_level"] in ("HIGH", "MEDIUM") else 0
        for u in users
    ])
    y_drift_scores = np.array([temporal_results[u]["drift_score"] for u in users])
    y_drift_pred = np.array([
        1 if temporal_results[u]["drift_level"] in ("HIGH", "MEDIUM") else 0
        for u in users
    ])
    y_static_pred = np.array([
        1 if temporal_results[u]["static_level_final"] in ("HIGH", "MEDIUM") else 0
        for u in users
    ])

    def safe_metrics(y_t, y_p, y_s):
        p = precision_score(y_t, y_p, zero_division=0)
        r = recall_score(y_t, y_p, zero_division=0)
        f = f1_score(y_t, y_p, zero_division=0)
        try:
            auc = roc_auc_score(y_t, y_s)
        except ValueError:
            auc = float("nan")
        return {"precision": p, "recall": r, "f1": f, "roc_auc": auc}

    metrics_temporal = safe_metrics(y_true, y_temporal_pred, y_temporal_scores)
    metrics_drift = safe_metrics(y_true, y_drift_pred, y_drift_scores)
    metrics_static = safe_metrics(y_true, y_static_pred,
                                  np.array([temporal_results[u]["static_score_final"] for u in users]))

    type_results = {}
    for u in users:
        dtype = type_map.get(u)
        if dtype in ("Stable", "Organic"):
            continue
        if dtype not in type_results:
            type_results[dtype] = {"total": 0, "static": 0, "drift": 0, "temporal": 0, "names": []}
        type_results[dtype]["total"] += 1
        type_results[dtype]["static"] += int(y_static_pred[users.index(u)])
        type_results[dtype]["drift"] += int(y_drift_pred[users.index(u)])
        type_results[dtype]["temporal"] += int(y_temporal_pred[users.index(u)])
        type_results[dtype]["names"].append(u)

    temporal_only = []
    static_only = []
    both_catch = []
    for i, u in enumerate(users):
        if gt[u] == 0:
            continue
        t_caught = y_temporal_pred[i] == 1
        s_caught = y_static_pred[i] == 1
        if t_caught and not s_caught:
            temporal_only.append(u)
        elif s_caught and not t_caught:
            static_only.append(u)
        elif t_caught and s_caught:
            both_catch.append(u)

    return {
        "metrics_static": metrics_static,
        "metrics_drift": metrics_drift,
        "metrics_temporal": metrics_temporal,
        "type_results": type_results,
        "temporal_only": temporal_only,
        "static_only": static_only,
        "both_catch": both_catch,
        "users": users,
        "y_true": y_true,
        "y_temporal_pred": y_temporal_pred,
        "y_static_pred": y_static_pred,
        "type_map": type_map,
    }


def print_results(temporal_results, drift_stats, eval_data, snapshot_data):

    print_header("ANTIGRAVITY — TEMPORAL DRIFT ANALYSIS")

    print_section("Snapshot Overview")
    for snap in snapshot_data:
        print(f"  Snapshot {snap['id']}:  {snap['n_rows']:>5} rows,  "
              f"{len(snap['entity_nodes']):>4} entities,  "
              f"{snap['graph'].number_of_nodes():>5} graph nodes")

    print_section("Drift Statistics")
    print(f"  Mean drift (all users):    {drift_stats['drift_mean']:.6f}")
    print(f"  Std drift:                 {drift_stats['drift_std']:.6f}")
    print(f"  HIGH threshold (μ+2σ):     {drift_stats['high_threshold']:.6f}")
    print(f"  MEDIUM threshold (μ+1σ):   {drift_stats['medium_threshold']:.6f}")

    sorted_all = sorted(
        temporal_results.items(),
        key=lambda x: x[1]["temporal_score"],
        reverse=True,
    )
    
    flagged = [u for u in sorted_all if u[1]["temporal_level"] in ("HIGH", "MEDIUM")]
    
    if len(flagged) > 15:
        sorted_users = flagged
        print_section(f"Top {len(sorted_users)} Drifting Users (All High/Medium)")
    else:
        sorted_users = sorted_all[:15]
        print_section("Top 15 Drifting Users")

    print(f"  {'User':<30} {'Static':>7} {'Drift':>7} {'Combined':>9} {'Drift':>6} {'Temporal':>9} {'Policies':>9}")
    print(f"  {'':─<30} {'Score':─>7} {'Score':─>7} {'Score':─>9} {'Level':─>6} {'Level':─>9} {'Δ':─>9}")

    for user, data in sorted_users:
        s_color = C.GREEN
        if data["temporal_level"] == "HIGH":
            s_color = C.RED
        elif data["temporal_level"] == "MEDIUM":
            s_color = C.YELLOW

        policies_str = f"+{data['policy_count_change']}" if data["policy_count_change"] > 0 else str(data["policy_count_change"])
        max_tr = data.get("max_transition", "N/A")

        print(f"  {s_color}{user:<30}{C.RESET} "
              f"{data['static_score_final']:>7.2f} "
              f"{data['drift_score']:>7.2f} "
              f"{data['temporal_score']:>9.2f} "
              f"{s_color}{data['drift_level']:>6}{C.RESET} "
              f"{s_color}{data['temporal_level']:>9}{C.RESET} "
              f"{policies_str:>9}")

    print_section("Centrality Trajectories (Top Drifters)")
    for user, data in sorted_users[:8]:
        if data["drift_level"] == "LOW":
            continue
        vecs = data["vectors"]
        snap_ids = sorted(vecs.keys())
        values = [float(np.mean(vecs[s])) for s in snap_ids]

        v_min, v_max = min(values), max(values)
        v_range = v_max - v_min if v_max - v_min > 0 else 1
        spark_chars = "▁▂▃▄▅▆▇█"
        sparkline = ""
        for v in values:
            idx = int((v - v_min) / v_range * (len(spark_chars) - 1))
            sparkline += spark_chars[idx]

        color = C.RED if data["drift_level"] == "HIGH" else C.YELLOW
        print(f"  {color}{user:<30}{C.RESET} {sparkline}  "
              f"({values[0]:.4f} → {values[-1]:.4f})")

    if eval_data:
        print_section("Detection Performance Comparison")

        m_s = eval_data["metrics_static"]
        m_d = eval_data["metrics_drift"]
        m_t = eval_data["metrics_temporal"]

        print(f"\n  {'Method':<25} {'Precision':>10} {'Recall':>10} {'F1':>10} {'ROC-AUC':>10}")
        print(f"  {'─'*65}")

        for label, m in [("Static (final snapshot)", m_s),
                         ("Drift-only", m_d),
                         ("Temporal (combined)", m_t)]:
            f_color = C.GREEN if m["f1"] >= 0.8 else (C.YELLOW if m["f1"] >= 0.5 else C.RED)
            print(f"  {label:<25} {m['precision']:>10.4f} {m['recall']:>10.4f} "
                  f"{f_color}{m['f1']:>10.4f}{C.RESET} {m['roc_auc']:>10.4f}")

        f1_gain = m_t["f1"] - m_s["f1"]
        recall_gain = m_t["recall"] - m_s["recall"]
        print(f"\n  {C.BOLD}Temporal improvement over static:{C.RESET}")
        gain_color = C.GREEN if f1_gain > 0 else C.RED
        print(f"    F1:     {gain_color}{f1_gain:+.4f}{C.RESET}")
        print(f"    Recall: {gain_color}{recall_gain:+.4f}{C.RESET}")

        print_section("Per-Drift-Type Detection (Static vs Temporal)")
        print(f"\n  {'Type':<22} {'Static':>12} {'Drift':>12} {'Temporal':>12} {'Verdict'}")
        print(f"  {'─'*75}")

        for dtype in sorted(eval_data["type_results"].keys()):
            info = eval_data["type_results"][dtype]
            s_rate = info["static"] / info["total"] if info["total"] > 0 else 0
            d_rate = info["drift"] / info["total"] if info["total"] > 0 else 0
            t_rate = info["temporal"] / info["total"] if info["total"] > 0 else 0

            if t_rate > s_rate:
                verdict = f"{C.GREEN}✓ Temporal wins{C.RESET}"
            elif t_rate == s_rate and t_rate > 0:
                verdict = f"{C.YELLOW}= Tied{C.RESET}"
            elif t_rate == s_rate == 0:
                verdict = f"{C.RED}✗ Both miss{C.RESET}"
            else:
                verdict = f"{C.YELLOW}← Static wins{C.RESET}"

            print(f"  {dtype:<22} "
                  f"{info['static']}/{info['total']:>3} ({s_rate*100:>5.1f}%)  "
                  f"{info['drift']}/{info['total']:>3} ({d_rate*100:>5.1f}%)  "
                  f"{info['temporal']}/{info['total']:>3} ({t_rate*100:>5.1f}%)  "
                  f"{verdict}")

        print_section("Unique Catches")
        print(f"  {C.GREEN}Caught by BOTH static & temporal:{C.RESET} {len(eval_data['both_catch'])}")
        for u in eval_data["both_catch"]:
            print(f"    {C.DIM}{u} ({eval_data['type_map'].get(u, '?')}){C.RESET}")

        print(f"\n  {C.CYAN}Caught ONLY by temporal (static missed):{C.RESET} "
              f"{C.BOLD}{len(eval_data['temporal_only'])}{C.RESET}")
        for u in eval_data["temporal_only"]:
            d = temporal_results[u]
            print(f"    {C.CYAN}{u}{C.RESET}  "
                  f"type={eval_data['type_map'].get(u, '?')}  "
                  f"drift={d['drift_score']:.1f}  "
                  f"policies={d['policy_count_change']:+d}")

        print(f"\n  {C.YELLOW}Caught ONLY by static (temporal missed):{C.RESET} "
              f"{len(eval_data['static_only'])}")
        for u in eval_data["static_only"]:
            print(f"    {C.DIM}{u} ({eval_data['type_map'].get(u, '?')}){C.RESET}")

        n_drift_total = int(eval_data["y_true"].sum())
        n_static_caught = int((eval_data["y_static_pred"][eval_data["y_true"] == 1]).sum())
        n_temporal_caught = int((eval_data["y_temporal_pred"][eval_data["y_true"] == 1]).sum())

        print_section("Paper-Ready Summary")
        print(f"\n  {C.BOLD}\"Our temporal analysis detected {n_temporal_caught}/{n_drift_total} "
              f"({n_temporal_caught/n_drift_total*100:.0f}%) privilege-creep anomalies,")
        print(f"   compared to {n_static_caught}/{n_drift_total} "
              f"({n_static_caught/n_drift_total*100:.0f}%) for static-only analysis —")
        print(f"   an improvement of {n_temporal_caught - n_static_caught} additional detections "
              f"({(m_t['recall'] - m_s['recall'])*100:+.1f}% recall).\"{C.RESET}")
        print(f"\n  Static F1:   {m_s['f1']:.3f}")
        print(f"  Temporal F1: {m_t['f1']:.3f}  ({(m_t['f1']-m_s['f1'])*100:+.1f}%)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--snapshots", default="Datasets/Temporal",
                        help="Directory containing snapshot_*.csv files")
    parser.add_argument("--alpha", type=float, default=0.5,
                        help="Weight for static score in combined scoring (0-1, default 0.5)")
    args = parser.parse_args()

    snapshot_dir = args.snapshots
    labels_path = os.path.join(snapshot_dir, "temporal_labels.csv")

    print_section("Loading Snapshots")
    snapshot_data = load_and_analyze_snapshots(snapshot_dir)

    print_section("Computing Drift Metrics")
    drift_report = compute_drift_metrics(snapshot_data)
    print(f"  Tracked {len(drift_report)} users across {len(snapshot_data)} snapshots")

    print_section("Classifying Temporal Risk")
    temporal_results, drift_stats = classify_drift(drift_report, alpha=args.alpha)

    n_high = sum(1 for d in temporal_results.values() if d["temporal_level"] == "HIGH")
    n_med = sum(1 for d in temporal_results.values() if d["temporal_level"] == "MEDIUM")
    print(f"  HIGH risk: {n_high}  |  MEDIUM risk: {n_med}  |  LOW: {len(temporal_results) - n_high - n_med}")

    eval_data = None
    if os.path.exists(labels_path):
        print_section("Evaluating Against Ground Truth")
        eval_data = evaluate(temporal_results, labels_path)
        print(f"  Ground truth loaded: {int(eval_data['y_true'].sum())} drifting users, "
              f"{int((1 - eval_data['y_true']).sum())} stable")

    print_results(temporal_results, drift_stats, eval_data, snapshot_data)

    print(f"\n{C.BOLD}{C.BLUE}{'═' * 72}{C.RESET}")
    print(f"{C.DIM}  Temporal analysis complete.{C.RESET}\n")


if __name__ == "__main__":
    main()
