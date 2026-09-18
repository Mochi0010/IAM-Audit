"""
audit_evaluator.py — Per-audit evaluation for IAM-Audit.

Called by the Flask backend after every audit (static or temporal).
Prints diagnostic metrics to the console and saves a JSON record to
``results/audit_runs/``.

Ground-truth labels are used only when a matching labels file is found
next to the uploaded dataset.  For arbitrary user uploads without labels,
classification metrics are shown as N/A.
"""

import json
import os
import sys
import time
from datetime import datetime

# Force UTF-8 output on Windows to avoid cp1252 encoding errors
if sys.stdout.encoding != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

import numpy as np

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)

from metrics import compute_classification_metrics, validate_metrics, format_metrics_console


RESULTS_DIR = os.path.join(SCRIPT_DIR, "results", "audit_runs")

# Module-level counter so multiple audits in the same process get unique IDs
_run_counter = 0


def _next_run_id():
    global _run_counter
    _run_counter += 1
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    return f"{ts}_{_run_counter:03d}"


def _save_record(record):
    os.makedirs(RESULTS_DIR, exist_ok=True)
    path = os.path.join(RESULTS_DIR, f"audit_{record['run_id']}.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(record, f, indent=2, default=str)
    return path


def _extract_anomaly_type(name):
    """Try to extract anomaly type from ANOMALY_Type_XX or DRIFT_Type_XX names."""
    for prefix in ("ANOMALY_", "DRIFT_"):
        if name.startswith(prefix):
            parts = name[len(prefix):].split("_")
            if parts:
                return parts[0]
    return None


def _classify_entities(risk_report):
    """Count HIGH / MEDIUM / LOW from a risk_report dict."""
    counts = {"HIGH": 0, "MEDIUM": 0, "LOW": 0}
    for data in risk_report.values():
        level = data.get("level", "LOW")
        counts[level] = counts.get(level, 0) + 1
    return counts


def _detect_ground_truth(entity_names, labels_dir=None):
    """
    Try to load ground-truth labels.  Returns (y_true_dict, labels_path)
    or (None, None) if not available.
    """
    if labels_dir is None:
        return None, None

    # Try common label file names
    candidates = [
        os.path.join(labels_dir, "labels.csv"),
        os.path.join(labels_dir, "temporal_labels.csv"),
    ]
    # Also try any *_labels.csv
    if os.path.isdir(labels_dir):
        for f in os.listdir(labels_dir):
            if f.endswith("_labels.csv"):
                candidates.append(os.path.join(labels_dir, f))

    import pandas as pd
    for path in candidates:
        if not os.path.exists(path):
            continue
        try:
            df = pd.read_csv(path)
            if "EntityName" in df.columns:
                if "IsAnomaly" in df.columns:
                    gt = {row["EntityName"]: int(row["IsAnomaly"])
                          for _, row in df.iterrows()}
                elif "IsDrifting" in df.columns:
                    gt = {row["EntityName"]: int(row["IsDrifting"])
                          for _, row in df.iterrows()}
                else:
                    continue
                # Check overlap
                overlap = sum(1 for e in entity_names if e in gt)
                if overlap >= len(entity_names) * 0.5:
                    return gt, path
        except Exception:
            continue

    return None, None


# ─────────────────────────────────────────────────────────────────────
# MODE B — Static Audit
# ─────────────────────────────────────────────────────────────────────

def evaluate_static_audit(risk_report, G, runtime, labels_dir=None,
                          run_id=None):
    """
    Print per-audit console metrics for a static audit and save a JSON
    record.  Called by the Flask ``/audit`` endpoint.

    Parameters
    ----------
    risk_report : dict   — entity → {"score": float, "level": str}
    G           : DiGraph — the IAM graph
    runtime     : float  — seconds elapsed for this audit
    labels_dir  : str|None — directory to search for ground-truth CSV
    run_id      : str|None — override auto-generated run ID
    """
    if run_id is None:
        run_id = _next_run_id()
    timestamp = datetime.now().isoformat()

    entity_names = list(risk_report.keys())
    n_entities = len(entity_names)

    # Count graph nodes by type
    n_policies = sum(1 for _, d in G.nodes(data=True) if d.get("type") == "Policy")
    n_actions  = sum(1 for _, d in G.nodes(data=True) if d.get("type") == "Action")

    level_counts = _classify_entities(risk_report)
    n_flagged = level_counts["HIGH"] + level_counts["MEDIUM"]

    # Anomaly type classification from entity names
    type_counts = {}
    for name in entity_names:
        atype = _extract_anomaly_type(name)
        if atype:
            if atype not in type_counts:
                type_counts[atype] = 0
            # Check if flagged
            if risk_report[name]["level"] in ("HIGH", "MEDIUM"):
                type_counts[atype] += 1
            else:
                type_counts.setdefault(atype, 0)

    # Count actual injected per type
    type_totals = {}
    for name in entity_names:
        atype = _extract_anomaly_type(name)
        if atype:
            type_totals[atype] = type_totals.get(atype, 0) + 1

    # Ground truth
    gt, gt_path = _detect_ground_truth(entity_names, labels_dir)
    has_gt = gt is not None

    metrics = None
    if has_gt:
        y_true = np.array([gt.get(e, 0) for e in entity_names])
        y_pred = np.array([1 if risk_report[e]["level"] in ("HIGH", "MEDIUM") else 0
                           for e in entity_names])
        metrics = compute_classification_metrics(y_true, y_pred)
        n_anomalies = int(np.sum(y_true))
    else:
        n_anomalies = None

    # ── Console output ──
    sep = "=" * 60
    print(f"\n{sep}")
    print("IAM-AUDIT — PER-AUDIT RESULTS")
    print(f"{'=' * len('IAM-AUDIT — PER-AUDIT RESULTS')}\n")

    print(f"{'Audit Run ID':<15}: {run_id}")
    print(f"{'Audit Type':<15}: STATIC")
    print(f"{'Timestamp':<15}: {timestamp}")

    print(f"\n## Dataset/Input Information\n")
    print(f"{'Entities':<15}: {n_entities}")
    print(f"{'Policies':<15}: {n_policies}")
    print(f"{'Actions':<15}: {n_actions}")

    print(f"\n## Results\n")
    print(f"{'Flagged Entities':<17}: {n_flagged}")
    print(f"{'HIGH Risk':<17}: {level_counts['HIGH']}")
    print(f"{'MEDIUM Risk':<17}: {level_counts['MEDIUM']}")
    print(f"{'LOW/Normal':<17}: {level_counts['LOW']}")

    if has_gt:
        print()
        print(format_metrics_console(
            metrics, "Classification Metrics",
            n_entities=n_entities, n_anomalies=n_anomalies,
            runtime=runtime, ground_truth=True))
        validate_metrics(metrics, n_entities=n_entities,
                         n_anomalies=n_anomalies, label=run_id)
    else:
        print()
        print(format_metrics_console(
            {}, "Classification Metrics",
            n_entities=n_entities,
            runtime=runtime, ground_truth=False))

    # Anomaly classification summary
    if type_totals:
        print("## Anomaly Classification Summary\n")
        for atype in sorted(type_totals.keys()):
            detected = type_counts.get(atype, 0)
            total = type_totals[atype]
            rate = detected / total * 100 if total > 0 else 0
            print(f"{'  ' + atype:<25}: {detected}/{total} ({rate:.1f}%)")
        print()

    print(sep)

    # ── Save record ──
    record = {
        "run_id": run_id,
        "timestamp": timestamp,
        "audit_type": "static",
        "n_entities": n_entities,
        "n_policies": n_policies,
        "n_actions": n_actions,
        "n_flagged": n_flagged,
        "level_counts": level_counts,
        "anomaly_type_counts": type_counts,
        "anomaly_type_totals": type_totals,
        "runtime": runtime,
        "ground_truth_available": has_gt,
        "ground_truth_path": gt_path,
        "config": {
            "h_weight": 0.4,
            "ml_weight": 0.6,
            "isolation_forest_estimators": 200,
            "contamination": 0.1,
            "random_state": 42,
        },
    }
    if has_gt and metrics is not None:
        record["metrics"] = {
            k: v for k, v in metrics.items()
        }
        record["n_anomalies"] = n_anomalies
    else:
        record["metrics"] = None

    saved_path = _save_record(record)
    print(f"  Audit record saved: {saved_path}\n")

    return record


# ─────────────────────────────────────────────────────────────────────
# MODE B — Temporal Audit
# ─────────────────────────────────────────────────────────────────────

def evaluate_temporal_audit(results_list, snapshot_info, stats,
                            runtime, labels_dir=None, run_id=None):
    """
    Print per-audit console metrics for a temporal audit and save a JSON
    record.

    Parameters
    ----------
    results_list  : list of dicts (each has name, static_score, drift_score,
                    temporal_score, drift_level, etc.)
    snapshot_info : list of dicts (id, name, entities, nodes)
    stats         : dict with total_users, high_drift, medium_drift, etc.
    runtime       : float
    labels_dir    : str|None
    run_id        : str|None
    """
    if run_id is None:
        run_id = _next_run_id()
    timestamp = datetime.now().isoformat()

    entity_names = [r["name"] for r in results_list]
    n_entities = len(entity_names)
    n_snapshots = stats.get("n_snapshots", len(snapshot_info))

    n_flagged = stats.get("high_drift", 0) + stats.get("medium_drift", 0)
    n_high = stats.get("high_drift", 0)
    n_med = stats.get("medium_drift", 0)
    n_low = n_entities - n_flagged

    # Score statistics
    static_scores = [r.get("static_score", 0) for r in results_list]
    drift_scores = [r.get("drift_score", 0) for r in results_list]
    temporal_scores = [r.get("temporal_score", 0) for r in results_list]

    # Temporal pattern summary
    type_counts = {}
    type_totals = {}
    for r in results_list:
        atype = _extract_anomaly_type(r["name"])
        if atype:
            type_totals[atype] = type_totals.get(atype, 0) + 1
            if r.get("drift_level", "LOW") in ("HIGH", "MEDIUM"):
                type_counts[atype] = type_counts.get(atype, 0) + 1

    # Ground truth
    gt, gt_path = _detect_ground_truth(entity_names, labels_dir)
    has_gt = gt is not None

    metrics = None
    if has_gt:
        y_true = np.array([gt.get(e, 0) for e in entity_names])
        y_pred = np.array([1 if r.get("drift_level", "LOW") in ("HIGH", "MEDIUM") else 0
                           for r in results_list])
        metrics = compute_classification_metrics(y_true, y_pred)
        n_anomalies = int(np.sum(y_true))
    else:
        n_anomalies = None

    # ── Console output ──
    sep = "=" * 60
    print(f"\n{sep}")
    print("IAM-AUDIT — PER-AUDIT RESULTS")
    print(f"{'=' * len('IAM-AUDIT — PER-AUDIT RESULTS')}\n")

    print(f"{'Audit Run ID':<15}: {run_id}")
    print(f"{'Audit Type':<15}: TEMPORAL")
    print(f"{'Timestamp':<15}: {timestamp}")

    print(f"\n{'Snapshots':<15}: {n_snapshots}")
    print(f"{'Entities':<15}: {n_entities}")

    print(f"\n## Results\n")
    print(f"{'Flagged Entities':<17}: {n_flagged}")
    print(f"{'HIGH Risk':<17}: {n_high}")
    print(f"{'MEDIUM Risk':<17}: {n_med}")
    print(f"{'LOW/Normal':<17}: {n_low}")

    print(f"\n## Static Score Statistics\n")
    if static_scores:
        print(f"{'Mean Static Score':<20}: {np.mean(static_scores):.4f}")
        print(f"{'Max Static Score':<20}: {np.max(static_scores):.4f}")

    print(f"\n## Drift Statistics\n")
    if drift_scores:
        print(f"{'Mean Drift Score':<20}: {np.mean(drift_scores):.4f}")
        print(f"{'Max Drift Score':<20}: {np.max(drift_scores):.4f}")

    print(f"\n## Temporal Score Statistics\n")
    if temporal_scores:
        print(f"{'Mean Temporal Score':<20}: {np.mean(temporal_scores):.4f}")
        print(f"{'Max Temporal Score':<20}: {np.max(temporal_scores):.4f}")

    if has_gt:
        print()
        print(format_metrics_console(
            metrics, "Classification Metrics",
            n_entities=n_entities, n_anomalies=n_anomalies,
            runtime=runtime, ground_truth=True))
        validate_metrics(metrics, n_entities=n_entities,
                         n_anomalies=n_anomalies, label=run_id)
    else:
        print()
        print(format_metrics_console(
            {}, "Classification Metrics",
            n_entities=n_entities,
            runtime=runtime, ground_truth=False))

    # Temporal pattern summary
    if type_totals:
        print("## Temporal Pattern Summary\n")
        for atype in sorted(type_totals.keys()):
            detected = type_counts.get(atype, 0)
            total = type_totals[atype]
            rate = detected / total * 100 if total > 0 else 0
            print(f"{'  ' + atype:<25}: {detected}/{total} ({rate:.1f}%)")
        print()

    print(sep)

    # ── Save record ──
    record = {
        "run_id": run_id,
        "timestamp": timestamp,
        "audit_type": "temporal",
        "n_entities": n_entities,
        "n_snapshots": n_snapshots,
        "n_flagged": n_flagged,
        "level_counts": {"HIGH": n_high, "MEDIUM": n_med, "LOW": n_low},
        "pattern_counts": type_counts,
        "pattern_totals": type_totals,
        "score_statistics": {
            "static_mean": float(np.mean(static_scores)) if static_scores else None,
            "static_max": float(np.max(static_scores)) if static_scores else None,
            "drift_mean": float(np.mean(drift_scores)) if drift_scores else None,
            "drift_max": float(np.max(drift_scores)) if drift_scores else None,
            "temporal_mean": float(np.mean(temporal_scores)) if temporal_scores else None,
            "temporal_max": float(np.max(temporal_scores)) if temporal_scores else None,
        },
        "runtime": runtime,
        "ground_truth_available": has_gt,
        "ground_truth_path": gt_path,
        "config": {
            "alpha": 0.5,
            "isolation_forest_estimators": 200,
            "contamination": 0.1,
            "random_state": 42,
        },
    }
    if has_gt and metrics is not None:
        record["metrics"] = {k: v for k, v in metrics.items()}
        record["n_anomalies"] = n_anomalies
    else:
        record["metrics"] = None

    saved_path = _save_record(record)
    print(f"  Audit record saved: {saved_path}\n")

    return record
