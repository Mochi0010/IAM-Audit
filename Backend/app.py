from flask import Flask, request, jsonify
from flask_cors import CORS
import sys
import os
import io
import time
import numpy as np

detection_path = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', 'Detection'))
if detection_path not in sys.path:
    sys.path.append(detection_path)

import Run
from Vector_gen import generate_feature_vectors
from Anomaly_scorer import calculate_anomaly_scores
import audit_evaluator

app = Flask(__name__)
CORS(app)


@app.route('/audit', methods=['POST'])
def audit():
    if 'file' not in request.files:
        return jsonify({"error": "No file uploaded"}), 400

    file = request.files['file']

    try:
        start_time = time.time()
        file_buffer = io.BytesIO(file.read())
        raw = file_buffer.read()
        text = raw.decode('utf-8') if isinstance(raw, bytes) else raw

        if text.strip().startswith('<'):
            import networkx as nx
            G = nx.read_graphml(io.StringIO(text))
        else:
            G = Run.build_graph_from_csv(io.StringIO(text))

        vectors = generate_feature_vectors(G)
        risk_report = calculate_anomaly_scores(G, vectors)
        runtime = time.time() - start_time

        # Build the normal audit response (same as Run.run_audit_from_buffer)
        report = {"users": []}
        for entity, data in risk_report.items():
            if data['level'] == "LOW":
                continue
            report["users"].append({
                "name": entity,
                "score": float(round(data['score'], 2)),
                "level": data['level'],
                "description": Run.generate_description(entity, G, data['level'])
            })
        report["users"] = sorted(report["users"], key=lambda x: x['score'], reverse=True)[:15]

        # Per-audit evaluation (prints to console, saves JSON record)
        try:
            audit_evaluator.evaluate_static_audit(
                risk_report=risk_report, G=G,
                runtime=runtime, labels_dir=None,
            )
        except Exception as eval_err:
            print(f"[EVAL WARNING] Per-audit evaluation failed: {eval_err}")

        return jsonify({"results": report})
    except Exception as e:
        return jsonify({"error": str(e)}), 500


@app.route('/temporal-audit', methods=['POST'])
def temporal_audit():
    files = request.files.getlist('snapshots')
    if not files or len(files) < 2:
        return jsonify({"error": "Upload at least 2 snapshot CSV files"}), 400

    try:
        start_time = time.time()
        file_entries = []
        for f in files:
            file_entries.append({
                "name": f.filename,
                "data": f.read(),
            })
        file_entries.sort(key=lambda x: x["name"])

        snapshots = []
        for idx, entry in enumerate(file_entries):
            text = entry["data"].decode("utf-8")
            G = Run.build_graph_from_csv(io.StringIO(text))
            vectors = generate_feature_vectors(G)
            risk_report = calculate_anomaly_scores(G, vectors)

            entity_nodes = list(risk_report.keys())

            snapshots.append({
                "id": idx + 1,
                "name": entry["name"],
                "graph": G,
                "vectors": vectors,
                "risk_report": risk_report,
                "entity_nodes": entity_nodes,
            })

        FEATURE_NAMES = ["degree_zscore", "closeness", "betweenness", "pagerank", "perm_entropy"]
        user_vectors = {}
        user_policies = {}

        for snap in snapshots:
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

        final_snap = snapshots[-1]
        drift_data = {}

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

            trajectory = []
            for sid in snap_ids:
                trajectory.append({
                    "snapshot": sid,
                    "value": round(float(np.mean(vec_dict[sid])), 6),
                })

            first_policies = user_policies.get(user, {}).get(snap_ids[0], set())
            final_policies = user_policies.get(user, {}).get(snap_ids[-1], set())
            policy_change = len(final_policies) - len(first_policies)
            new_policies = list(final_policies - first_policies)

            static_score = final_snap["risk_report"].get(user, {}).get("score", 0.0)
            static_level = final_snap["risk_report"].get(user, {}).get("level", "LOW")

            drift_data[user] = {
                "euclidean_drift": eucl_drift,
                "drift_rate": drift_rate,
                "max_drift_feature": FEATURE_NAMES[max_feat_idx],
                "trajectory": trajectory,
                "policy_change": policy_change,
                "new_policies": new_policies[:10],
                "static_score": static_score,
                "static_level": static_level,
            }

        all_drifts = np.array([d["euclidean_drift"] for d in drift_data.values()])
        drift_mean = float(np.mean(all_drifts))
        drift_std = float(np.std(all_drifts))
        high_thresh = drift_mean + 2 * drift_std if drift_std > 0 else drift_mean + 0.1
        med_thresh = drift_mean + 1 * drift_std if drift_std > 0 else drift_mean + 0.05

        drift_min = float(all_drifts.min())
        drift_max = float(all_drifts.max())
        drift_range = max(drift_max - drift_min, 1e-9)

        alpha = 0.5
        results_list = []

        for user, d in drift_data.items():
            drift_score = ((d["euclidean_drift"] - drift_min) / drift_range) * 100
            temporal_score = alpha * d["static_score"] + (1 - alpha) * drift_score

            if d["euclidean_drift"] >= high_thresh:
                drift_level = "HIGH"
            elif d["euclidean_drift"] >= med_thresh:
                drift_level = "MEDIUM"
            else:
                drift_level = "LOW"

            results_list.append({
                "name": user,
                "static_score": round(d["static_score"], 2),
                "drift_score": round(drift_score, 2),
                "temporal_score": round(temporal_score, 2),
                "static_level": d["static_level"],
                "drift_level": drift_level,
                "trajectory": d["trajectory"],
                "policy_change": d["policy_change"],
                "new_policies": d["new_policies"],
                "max_drift_feature": d["max_drift_feature"],
            })

        results_list.sort(key=lambda x: x["temporal_score"], reverse=True)
        flagged = [r for r in results_list if r["drift_level"] in ("HIGH", "MEDIUM")]
        top_results = flagged if flagged else results_list[:10]

        snapshot_info = []
        for snap in snapshots:
            snapshot_info.append({
                "id": snap["id"],
                "name": snap["name"],
                "entities": len(snap["entity_nodes"]),
                "nodes": snap["graph"].number_of_nodes(),
            })

        n_high = sum(1 for r in results_list if r["drift_level"] == "HIGH")
        n_med = sum(1 for r in results_list if r["drift_level"] == "MEDIUM")

        temporal_runtime = time.time() - start_time

        response_stats = {
            "total_users": len(results_list),
            "high_drift": n_high,
            "medium_drift": n_med,
            "drift_mean": round(drift_mean, 6),
            "drift_std": round(drift_std, 6),
            "n_snapshots": len(snapshots),
        }

        # Per-audit evaluation (prints to console, saves JSON record)
        try:
            audit_evaluator.evaluate_temporal_audit(
                results_list=results_list,
                snapshot_info=snapshot_info,
                stats=response_stats,
                runtime=temporal_runtime,
                labels_dir=None,
            )
        except Exception as eval_err:
            print(f"[EVAL WARNING] Per-audit temporal evaluation failed: {eval_err}")

        return jsonify({
            "results": {
                "users": top_results,
                "snapshots": snapshot_info,
                "stats": response_stats,
            }
        })

    except Exception as e:
        import traceback
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500


if __name__ == '__main__':
    app.run(port=5000, debug=True)