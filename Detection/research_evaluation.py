"""
research_evaluation.py — Strengthened Research Evaluation Framework for IAM-Audit.

Provides:
- Multi-seed repeated experiments with aggregate statistics
- Experiment metadata recording (dataset, params, alpha, timestamp, runtime)
- Train/val/test split infrastructure
- Dataset validation before evaluation
- Temporal coverage reports
- Results saved to results/research_v2/ (separate from original results)

Usage:
    # Multi-seed temporal evaluation
    python research_evaluation.py temporal \\
        --snapshot-dir Datasets/Temporal_v2 \\
        --seeds 42 43 44 45 46

    # Alpha tuning on training split
    python research_evaluation.py temporal \\
        --snapshot-dir Datasets/Temporal_v2/train \\
        --alpha-sweep 0.0 0.25 0.5 0.75 1.0 \\
        --purpose tuning

    # Multi-seed static evaluation
    python research_evaluation.py static \\
        --dataset Datasets/real_catalog_200_dataset.csv \\
        --labels Datasets/real_catalog_200_labels.csv \\
        --seeds 42 43 44 45 46

    # Full temporal evaluation with coverage report
    python research_evaluation.py temporal \\
        --snapshot-dir Datasets/Temporal_v2 \\
        --seeds 42 43 44 45 46 \\
        --coverage
"""

import argparse
import csv
import json
import os
import sys
import time
import warnings
from datetime import datetime

# Force UTF-8 output on Windows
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
from metrics import compute_classification_metrics, validate_metrics
from dataset_validator import (
    validate_temporal_dataset,
    validate_static_dataset,
    generate_temporal_coverage_report,
    save_coverage_report,
    print_validation_report,
    print_coverage_report,
)

warnings.filterwarnings("ignore", category=FutureWarning)

RESULTS_DIR = os.path.join(SCRIPT_DIR, "results", "research_v2")


class C:
    BOLD   = "\033[1m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    RED    = "\033[91m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"


SEP = "=" * 60


# ─────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────

def suppress_print(func, *args, **kwargs):
    """Run a function with stdout suppressed."""
    import io
    old_stdout = sys.stdout
    sys.stdout = io.StringIO()
    try:
        result = func(*args, **kwargs)
    finally:
        sys.stdout = old_stdout
    return result


def save_json(data, path):
    """Save a dict to JSON."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, default=str)
    return path


def save_csv_rows(rows, fieldnames, path):
    """Save a list of dicts to CSV."""
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return path


def create_experiment_metadata(
    experiment_type, dataset_name, dataset_params, seeds,
    model_params, alpha, anomaly_categories, purpose="evaluation",
):
    """Create experiment metadata dict."""
    return {
        "experiment_type": experiment_type,
        "dataset_name": dataset_name,
        "dataset_params": dataset_params,
        "seeds": seeds,
        "model_params": model_params,
        "alpha": alpha,
        "anomaly_categories": anomaly_categories,
        "purpose": purpose,
        "timestamp": datetime.now().isoformat(),
        "framework_version": "2.0",
    }


# ─────────────────────────────────────────────────────────────────────
# Static evaluation (single seed)
# ─────────────────────────────────────────────────────────────────────

def run_single_static_eval(dataset_path, labels_path, random_seed=42,
                            h_weight=0.4, ml_weight=0.6):
    """Run a single static evaluation. Returns metrics dict."""
    start = time.time()

    import io as _io
    with open(dataset_path, "rb") as f:
        raw = f.read()
    G = build_graph_from_csv(_io.StringIO(raw.decode("utf-8")))
    vectors = generate_feature_vectors(G)

    # Patch ML scores for reproducible seed
    import Anomaly_scorer as scorer
    original_fn = scorer._compute_ml_scores

    def patched(entity_nodes, node_vectors):
        from sklearn.ensemble import IsolationForest
        if len(entity_nodes) < 5:
            return {n: 0.5 for n in entity_nodes}
        nodes_wv = [n for n in entity_nodes if n in node_vectors]
        if len(nodes_wv) < 5:
            return {n: 0.5 for n in entity_nodes}
        X = np.array([node_vectors[n] for n in nodes_wv])
        mdl = IsolationForest(contamination=0.1, random_state=random_seed,
                               n_estimators=200)
        mdl.fit(X)
        raw_s = mdl.decision_function(X)
        mn, mx = raw_s.min(), raw_s.max()
        norm = (np.full_like(raw_s, 0.5) if mx - mn == 0
                else 1.0 - (raw_s - mn) / (mx - mn))
        ml = {nodes_wv[i]: float(norm[i]) for i in range(len(nodes_wv))}
        for n in entity_nodes:
            ml.setdefault(n, 0.5)
        return ml

    scorer._compute_ml_scores = patched
    risk_report = calculate_anomaly_scores(G, vectors,
                                            h_weight=h_weight,
                                            ml_weight=ml_weight)
    scorer._compute_ml_scores = original_fn
    runtime = time.time() - start

    labels_df = pd.read_csv(labels_path)
    gt = {row["EntityName"]: int(row["IsAnomaly"])
          for _, row in labels_df.iterrows()}

    entities = list(risk_report.keys())
    y_true = np.array([gt.get(e, 0) for e in entities])
    y_pred = np.array([
        1 if risk_report[e]["level"] in ("HIGH", "MEDIUM") else 0
        for e in entities
    ])

    metrics = compute_classification_metrics(y_true, y_pred)
    metrics["n_entities"] = len(entities)
    metrics["n_anomalies"] = int(y_true.sum())
    metrics["runtime"] = runtime
    metrics["seed"] = random_seed

    return metrics


# ─────────────────────────────────────────────────────────────────────
# Temporal evaluation (single seed — uses the existing detector)
# ─────────────────────────────────────────────────────────────────────

def run_single_temporal_eval(snapshot_dir, labels_path, random_seed=42, alpha=0.5):
    """Run a single temporal evaluation. Returns dict with static/drift/temporal metrics."""
    start = time.time()

    # Patch ML scores for reproducible seed
    import Anomaly_scorer as scorer
    original_fn = scorer._compute_ml_scores

    def patched(entity_nodes, node_vectors):
        from sklearn.ensemble import IsolationForest
        if len(entity_nodes) < 5:
            return {n: 0.5 for n in entity_nodes}
        nodes_wv = [n for n in entity_nodes if n in node_vectors]
        if len(nodes_wv) < 5:
            return {n: 0.5 for n in entity_nodes}
        X = np.array([node_vectors[n] for n in nodes_wv])
        mdl = IsolationForest(contamination=0.1, random_state=random_seed,
                               n_estimators=200)
        mdl.fit(X)
        raw_s = mdl.decision_function(X)
        mn, mx = raw_s.min(), raw_s.max()
        norm = (np.full_like(raw_s, 0.5) if mx - mn == 0
                else 1.0 - (raw_s - mn) / (mx - mn))
        ml = {nodes_wv[i]: float(norm[i]) for i in range(len(nodes_wv))}
        for n in entity_nodes:
            ml.setdefault(n, 0.5)
        return ml

    scorer._compute_ml_scores = patched

    snapshot_data = suppress_print(
        temporal_detector.load_and_analyze_snapshots, snapshot_dir)
    drift_report = temporal_detector.compute_drift_metrics(snapshot_data)
    temporal_results, drift_stats = temporal_detector.classify_drift(
        drift_report, alpha=alpha)
    eval_data = temporal_detector.evaluate(temporal_results, labels_path)
    
    scorer._compute_ml_scores = original_fn
    
    runtime = time.time() - start

    users = eval_data["users"]
    y_true = eval_data["y_true"]

    results = {}

    # Static-only
    y_static = eval_data["y_static_pred"]
    results["static"] = compute_classification_metrics(y_true, y_static)
    results["static"]["n_entities"] = len(y_true)
    results["static"]["n_anomalies"] = int(y_true.sum())
    results["static"]["runtime"] = runtime

    # Drift-only
    y_drift = np.array([
        1 if temporal_results[u]["drift_level"] in ("HIGH", "MEDIUM") else 0
        for u in users
    ])
    results["drift"] = compute_classification_metrics(y_true, y_drift)
    results["drift"]["n_entities"] = len(y_true)
    results["drift"]["n_anomalies"] = int(y_true.sum())
    results["drift"]["runtime"] = runtime

    # Temporal fusion
    y_temporal = eval_data["y_temporal_pred"]
    results["temporal"] = compute_classification_metrics(y_true, y_temporal)
    results["temporal"]["n_entities"] = len(y_true)
    results["temporal"]["n_anomalies"] = int(y_true.sum())
    results["temporal"]["runtime"] = runtime

    type_results = eval_data["type_results"]

    return results, type_results, eval_data, drift_stats, temporal_results


# ─────────────────────────────────────────────────────────────────────
# Multi-seed evaluation
# ─────────────────────────────────────────────────────────────────────

METRIC_KEYS = [
    "tp", "tn", "fp", "fn", "accuracy", "precision", "recall",
    "f1", "specificity", "fpr", "fnr", "runtime",
]


def compute_aggregate_stats(all_metrics):
    """Compute mean, std, min, max for each metric across multiple runs.

    Parameters
    ----------
    all_metrics : list of dict
        Each dict contains metric values from one seed.

    Returns
    -------
    aggregate : dict
        Keys: metric_name → {"mean", "std", "min", "max"}.
    """
    aggregate = {}
    for key in METRIC_KEYS:
        values = [m[key] for m in all_metrics if key in m]
        if not values:
            continue
        aggregate[key] = {
            "mean": float(np.mean(values)),
            "std": float(np.std(values)),
            "min": float(np.min(values)),
            "max": float(np.max(values)),
            "values": [float(v) for v in values],
        }
    return aggregate


def print_aggregate_stats(aggregate, title="Aggregate Results"):
    """Print aggregate statistics table."""
    print(f"\n{C.BOLD}{C.CYAN}── {title} ──{C.RESET}")
    print(f"\n  {'Metric':<15} {'Mean':>10} {'± Std':>10} {'Min':>10} {'Max':>10}")
    print(f"  {'─' * 55}")

    for key in METRIC_KEYS:
        if key not in aggregate:
            continue
        stats = aggregate[key]
        color = ""
        if key == "f1":
            color = C.GREEN if stats["mean"] >= 0.8 else (
                C.YELLOW if stats["mean"] >= 0.5 else C.RED)
        print(f"  {key:<15} {color}{stats['mean']:>10.4f}{C.RESET} "
              f"{'±':>2}{stats['std']:>8.4f} "
              f"{stats['min']:>10.4f} {stats['max']:>10.4f}")


def run_multi_seed_static(dataset_path, labels_path, seeds,
                           h_weight=0.4, ml_weight=0.6,
                           output_dir=None, purpose="evaluation"):
    """Run static evaluation across multiple seeds."""
    output_dir = output_dir or os.path.join(RESULTS_DIR, "static")
    os.makedirs(output_dir, exist_ok=True)

    print(f"\n{SEP}")
    print(f"MULTI-SEED STATIC EVALUATION")
    print(f"{'=' * 28}\n")
    print(f"  Dataset: {dataset_path}")
    print(f"  Seeds:   {seeds}")
    print(f"  Purpose: {purpose}\n")

    # Dataset validation
    val_report = validate_static_dataset(dataset_path, labels_path)
    print_validation_report(val_report)
    if not val_report["valid"]:
        print(f"  {C.RED}Dataset validation FAILED — aborting.{C.RESET}")
        return None

    all_metrics = []
    per_seed_rows = []

    for seed in seeds:
        print(f"  Running seed {seed}...", end=" ", flush=True)
        try:
            metrics = run_single_static_eval(
                dataset_path, labels_path, random_seed=seed,
                h_weight=h_weight, ml_weight=ml_weight)
            all_metrics.append(metrics)
            per_seed_rows.append({
                "seed": seed,
                **{k: metrics[k] for k in METRIC_KEYS if k in metrics},
                "n_entities": metrics["n_entities"],
                "n_anomalies": metrics["n_anomalies"],
            })
            print(f"P={metrics['precision']:.4f} R={metrics['recall']:.4f} "
                  f"F1={metrics['f1']:.4f}")
        except Exception as e:
            print(f"{C.RED}ERROR: {e}{C.RESET}")

    if not all_metrics:
        print(f"  {C.RED}No successful runs.{C.RESET}")
        return None

    # Aggregate
    aggregate = compute_aggregate_stats(all_metrics)
    print_aggregate_stats(aggregate, "Static Evaluation Aggregate")

    # Save per-seed results
    per_seed_path = save_csv_rows(
        per_seed_rows,
        ["seed", "n_entities", "n_anomalies"] + METRIC_KEYS,
        os.path.join(output_dir, "per_seed_results.csv"),
    )
    print(f"\n  Per-seed results: {per_seed_path}")

    # Save aggregate
    agg_path = save_json(aggregate, os.path.join(output_dir, "aggregate_results.json"))
    print(f"  Aggregate results: {agg_path}")

    # Save aggregate as CSV too
    agg_csv_rows = []
    for key in METRIC_KEYS:
        if key in aggregate:
            agg_csv_rows.append({
                "metric": key,
                **aggregate[key],
            })
    agg_csv_path = save_csv_rows(
        agg_csv_rows,
        ["metric", "mean", "std", "min", "max"],
        os.path.join(output_dir, "aggregate_results.csv"),
    )
    print(f"  Aggregate CSV: {agg_csv_path}")

    # Experiment metadata
    dataset_metadata = val_report.get("summary", {})
    exp_meta = create_experiment_metadata(
        experiment_type="static",
        dataset_name=os.path.basename(dataset_path),
        dataset_params=dataset_metadata,
        seeds=seeds,
        model_params={
            "h_weight": h_weight,
            "ml_weight": ml_weight,
            "isolation_forest_estimators": 200,
            "contamination": 0.1,
        },
        alpha=None,
        anomaly_categories=list(
            dataset_metadata.get("anomaly_type_distribution", {}).keys()),
        purpose=purpose,
    )
    exp_meta["total_runtime"] = sum(m.get("runtime", 0) for m in all_metrics)
    exp_meta["n_seeds"] = len(seeds)

    meta_path = save_json(exp_meta, os.path.join(output_dir, "experiment_metadata.json"))
    print(f"  Experiment metadata: {meta_path}")

    print(f"\n{SEP}\n")
    return aggregate


def run_multi_seed_temporal(snapshot_dir, labels_path, seeds, alpha=0.5,
                             output_dir=None, purpose="evaluation",
                             generate_coverage=True):
    """Run temporal evaluation across multiple seeds.

    Note: The temporal detector does not use a separate random seed
    (the Isolation Forest within each snapshot uses the default seed=42).
    Multi-seed here re-runs the full pipeline to measure runtime variance
    and validate determinism. For datasets generated with different seeds,
    use separate snapshot directories.
    """
    output_dir = output_dir or os.path.join(RESULTS_DIR, "temporal")
    os.makedirs(output_dir, exist_ok=True)

    print(f"\n{SEP}")
    print(f"MULTI-SEED TEMPORAL EVALUATION")
    print(f"{'=' * 30}\n")
    print(f"  Snapshot dir: {snapshot_dir}")
    print(f"  Alpha:        {alpha}")
    print(f"  Seeds:        {seeds}")
    print(f"  Purpose:      {purpose}\n")

    # Dataset validation
    val_report = validate_temporal_dataset(snapshot_dir)
    print_validation_report(val_report)
    if not val_report["valid"] and val_report.get("errors"):
        print(f"  {C.RED}Dataset validation FAILED — aborting.{C.RESET}")
        return None

    # Methods to evaluate
    method_names = ["static", "drift", "temporal"]
    all_method_metrics = {m: [] for m in method_names}
    per_seed_rows = []

    for seed_idx, seed in enumerate(seeds):
        print(f"  Running seed {seed} (run {seed_idx + 1}/{len(seeds)})...", end=" ", flush=True)
        try:
            results, type_results, eval_data, drift_stats, temporal_results = \
                run_single_temporal_eval(snapshot_dir, labels_path, random_seed=seed, alpha=alpha)

            for method in method_names:
                m = results[method]
                m["seed"] = seed
                all_method_metrics[method].append(m)

            # Per-seed row (temporal fusion metrics)
            tm = results["temporal"]
            per_seed_rows.append({
                "seed": seed,
                "method": "temporal",
                "n_entities": tm["n_entities"],
                "n_anomalies": tm["n_anomalies"],
                **{k: tm[k] for k in METRIC_KEYS if k in tm},
            })

            print(f"Temporal: P={tm['precision']:.4f} R={tm['recall']:.4f} "
                  f"F1={tm['f1']:.4f}")
            print(f"    (Diagnostic: IF seeded with {seed})")

            # Save first run's detailed results for coverage report
            if seed_idx == 0:
                first_results = results
                first_type_results = type_results
                first_eval_data = eval_data
                first_drift_stats = drift_stats
                first_temporal_results = temporal_results

        except Exception as e:
            print(f"{C.RED}ERROR: {e}{C.RESET}")
            import traceback
            traceback.print_exc()

    if not all_method_metrics["temporal"]:
        print(f"  {C.RED}No successful runs.{C.RESET}")
        return None

    # Aggregate for each method
    all_aggregates = {}
    for method in method_names:
        if all_method_metrics[method]:
            agg = compute_aggregate_stats(all_method_metrics[method])
            all_aggregates[method] = agg
            print_aggregate_stats(agg, f"Temporal Evaluation — {method.title()} Method")

    # Per-type detection results (from first run)
    if first_type_results:
        print(f"\n{C.BOLD}{C.CYAN}── Per-Pattern Detection (first run) ──{C.RESET}")
        print(f"\n  {'Pattern':<20} {'Total':<8} {'Static':<8} "
              f"{'Drift':<8} {'Temporal':<10}")
        print(f"  {'─' * 55}")
        for pattern in ["SlowCreep", "RapidEscalation", "SuddenAdmin", "DataAggregator"]:
            if pattern in first_type_results:
                info = first_type_results[pattern]
                print(f"  {pattern:<20} {info['total']:<8} "
                      f"{info['static']:<8} {info['drift']:<8} "
                      f"{info['temporal']:<10}")

    # Save per-seed results
    per_seed_path = save_csv_rows(
        per_seed_rows,
        ["seed", "method", "n_entities", "n_anomalies"] + METRIC_KEYS,
        os.path.join(output_dir, "per_seed_results.csv"),
    )
    print(f"\n  Per-seed results: {per_seed_path}")

    # Save aggregate for each method
    for method, agg in all_aggregates.items():
        agg_path = save_json(
            agg, os.path.join(output_dir, f"aggregate_{method}.json"))
        print(f"  Aggregate ({method}): {agg_path}")

        agg_csv_rows = []
        for key in METRIC_KEYS:
            if key in agg:
                agg_csv_rows.append({"metric": key, **agg[key]})
        save_csv_rows(
            agg_csv_rows,
            ["metric", "mean", "std", "min", "max"],
            os.path.join(output_dir, f"aggregate_{method}.csv"),
        )

    # Experiment metadata
    dataset_metadata = val_report.get("summary", {})
    exp_meta = create_experiment_metadata(
        experiment_type="temporal",
        dataset_name=os.path.basename(snapshot_dir),
        dataset_params=dataset_metadata,
        seeds=seeds,
        model_params={
            "isolation_forest_estimators": 200,
            "contamination": 0.1,
            "h_weight": 0.4,
            "ml_weight": 0.6,
        },
        alpha=alpha,
        anomaly_categories=[p for p in
            dataset_metadata.get("anomaly_type_distribution", {}).keys()
            if p not in ("Stable", "Organic")],
        purpose=purpose,
    )
    exp_meta["total_runtime"] = sum(
        m.get("runtime", 0) for m in all_method_metrics["temporal"])
    exp_meta["n_seeds"] = len(seeds)
    exp_meta["drift_stats"] = {
        k: float(v) for k, v in (first_drift_stats or {}).items()
    }

    meta_path = save_json(exp_meta, os.path.join(output_dir, "experiment_metadata.json"))
    print(f"  Experiment metadata: {meta_path}")

    # Temporal coverage report
    if generate_coverage:
        print(f"\n{C.BOLD}{C.CYAN}── Temporal Coverage Report ──{C.RESET}")
        coverage = generate_temporal_coverage_report(snapshot_dir, labels_path)
        if coverage:
            print_coverage_report(coverage)
            csv_p, json_p = save_coverage_report(coverage, output_dir)
            print(f"  Coverage CSV: {csv_p}")
            print(f"  Coverage JSON: {json_p}")

    print(f"\n{SEP}\n")
    return all_aggregates


# ─────────────────────────────────────────────────────────────────────
# Alpha sweep (for tuning)
# ─────────────────────────────────────────────────────────────────────

def run_alpha_sweep(snapshot_dir, labels_path, alpha_values,
                     output_dir=None, purpose="tuning"):
    """Run temporal evaluation across multiple alpha values for tuning."""
    output_dir = output_dir or os.path.join(RESULTS_DIR, "alpha_sweep")
    os.makedirs(output_dir, exist_ok=True)

    print(f"\n{SEP}")
    print(f"ALPHA SENSITIVITY SWEEP")
    print(f"{'=' * 23}\n")
    print(f"  Snapshot dir: {snapshot_dir}")
    print(f"  Alpha values: {alpha_values}")
    print(f"  Purpose:      {purpose}\n")

    alpha_rows = []

    print(f"  {'Alpha':<10} {'Precision':<12} {'Recall':<12} {'F1':<12} "
          f"{'Accuracy':<12} {'FPR':<12} {'FNR'}")
    print(f"  {'─' * 80}")

    best_f1 = -1
    best_alpha = None

    for alpha_val in alpha_values:
        try:
            results, _, _, _, _ = run_single_temporal_eval(
                snapshot_dir, labels_path, random_seed=42, alpha=alpha_val)
            m = results["temporal"]

            print(f"  {alpha_val:<10.2f} {m['precision']:<12.4f} {m['recall']:<12.4f} "
                  f"{m['f1']:<12.4f} {m['accuracy']:<12.4f} {m['fpr']:<12.4f} "
                  f"{m['fnr']:.4f}")

            alpha_rows.append({
                "alpha": alpha_val,
                "precision": m["precision"],
                "recall": m["recall"],
                "f1": m["f1"],
                "accuracy": m["accuracy"],
                "specificity": m["specificity"],
                "fpr": m["fpr"],
                "fnr": m["fnr"],
                "tp": m["tp"],
                "tn": m["tn"],
                "fp": m["fp"],
                "fn": m["fn"],
                "runtime": m["runtime"],
            })

            if m["f1"] > best_f1:
                best_f1 = m["f1"]
                best_alpha = alpha_val

        except Exception as e:
            print(f"  {alpha_val:<10.2f} {C.RED}ERROR: {e}{C.RESET}")

    if best_alpha is not None:
        print(f"\n  {C.GREEN}Best alpha: {best_alpha} (F1 = {best_f1:.4f}){C.RESET}")

    # Save
    csv_path = save_csv_rows(
        alpha_rows,
        ["alpha", "precision", "recall", "f1", "accuracy", "specificity",
         "fpr", "fnr", "tp", "tn", "fp", "fn", "runtime"],
        os.path.join(output_dir, "alpha_sweep_results.csv"),
    )
    print(f"\n  Alpha sweep results: {csv_path}")

    # Experiment metadata
    exp_meta = create_experiment_metadata(
        experiment_type="alpha_sweep",
        dataset_name=os.path.basename(snapshot_dir),
        dataset_params={},
        seeds=[42],
        model_params={"isolation_forest_estimators": 200, "contamination": 0.1},
        alpha=alpha_values,
        anomaly_categories=[],
        purpose=purpose,
    )
    exp_meta["best_alpha"] = best_alpha
    exp_meta["best_f1"] = best_f1

    meta_path = save_json(exp_meta, os.path.join(output_dir, "experiment_metadata.json"))
    print(f"  Experiment metadata: {meta_path}")

    print(f"\n  {C.YELLOW}NOTE: Alpha tuning results should NOT be reported as final paper "
          f"results.{C.RESET}")
    print(f"  {C.YELLOW}Use the best alpha on a held-out test split for final evaluation.{C.RESET}")

    print(f"\n{SEP}\n")
    return best_alpha, alpha_rows


# ─────────────────────────────────────────────────────────────────────
# Main CLI
# ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="IAM-Audit Research Evaluation Framework v2",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Multi-seed temporal evaluation
  python research_evaluation.py temporal \\
      --snapshot-dir Datasets/Temporal_v2 \\
      --seeds 42 43 44 45 46

  # Alpha tuning on training split
  python research_evaluation.py temporal \\
      --snapshot-dir Datasets/Temporal_v2/train \\
      --alpha-sweep 0.0 0.25 0.5 0.75 1.0 \\
      --purpose tuning

  # Multi-seed static evaluation
  python research_evaluation.py static \\
      --dataset Datasets/real_catalog_200_dataset.csv \\
      --labels Datasets/real_catalog_200_labels.csv \\
      --seeds 42 43 44 45 46
""",
    )

    subparsers = parser.add_subparsers(dest="command", help="Evaluation type")

    # Temporal subcommand
    temp_parser = subparsers.add_parser("temporal", help="Temporal evaluation")
    temp_parser.add_argument("--snapshot-dir", required=True,
                              help="Directory containing snapshot_*.csv files")
    temp_parser.add_argument("--seeds", type=int, nargs="+", default=[42],
                              help="Random seeds (default: [42])")
    temp_parser.add_argument("--alpha", type=float, default=0.5,
                              help="Temporal fusion alpha (default: 0.5)")
    temp_parser.add_argument("--alpha-sweep", type=float, nargs="+", default=None,
                              help="Run alpha sensitivity sweep instead of fixed alpha")
    temp_parser.add_argument("--purpose", type=str, default="evaluation",
                              choices=["evaluation", "tuning", "test"],
                              help="Purpose of this experiment run")
    temp_parser.add_argument("--output-dir", type=str, default=None,
                              help="Output directory for results")
    temp_parser.add_argument("--coverage", action="store_true", default=True,
                              help="Generate temporal coverage report")
    temp_parser.add_argument("--no-coverage", action="store_true",
                              help="Skip temporal coverage report")

    # Static subcommand
    stat_parser = subparsers.add_parser("static", help="Static evaluation")
    stat_parser.add_argument("--dataset", required=True,
                              help="Path to dataset CSV")
    stat_parser.add_argument("--labels", required=True,
                              help="Path to labels CSV")
    stat_parser.add_argument("--seeds", type=int, nargs="+", default=[42],
                              help="Random seeds (default: [42])")
    stat_parser.add_argument("--h-weight", type=float, default=0.4,
                              help="Heuristic weight (default: 0.4)")
    stat_parser.add_argument("--ml-weight", type=float, default=0.6,
                              help="ML weight (default: 0.6)")
    stat_parser.add_argument("--purpose", type=str, default="evaluation",
                              choices=["evaluation", "tuning", "test"],
                              help="Purpose of this experiment run")
    stat_parser.add_argument("--output-dir", type=str, default=None,
                              help="Output directory for results")

    args = parser.parse_args()

    if args.command is None:
        parser.print_help()
        sys.exit(1)

    print(f"\n{C.BOLD}{C.BLUE}{'=' * 60}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}  IAM-Audit — Research Evaluation Framework v2{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}{'=' * 60}{C.RESET}")

    if args.command == "temporal":
        labels_path = os.path.join(args.snapshot_dir, "temporal_labels.csv")

        if args.alpha_sweep:
            run_alpha_sweep(
                args.snapshot_dir, labels_path,
                alpha_values=args.alpha_sweep,
                output_dir=args.output_dir,
                purpose=args.purpose,
            )
        else:
            generate_cov = args.coverage and not args.no_coverage
            run_multi_seed_temporal(
                args.snapshot_dir, labels_path,
                seeds=args.seeds,
                alpha=args.alpha,
                output_dir=args.output_dir,
                purpose=args.purpose,
                generate_coverage=generate_cov,
            )

    elif args.command == "static":
        run_multi_seed_static(
            args.dataset, args.labels,
            seeds=args.seeds,
            h_weight=args.h_weight,
            ml_weight=args.ml_weight,
            output_dir=args.output_dir,
            purpose=args.purpose,
        )

    print(f"{C.DIM}  Research evaluation complete.{C.RESET}\n")


if __name__ == "__main__":
    main()
