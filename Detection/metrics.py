"""
metrics.py — Centralised metric calculation for IAM-Audit.

Every evaluation path (console output, CSV export, per-audit reports, and
research benchmarks) MUST call these functions so that results can never
disagree across outputs.
"""

import numpy as np


def compute_confusion_matrix(y_true, y_pred):
    """Return TP, TN, FP, FN as a dict from numpy arrays."""
    y_true = np.asarray(y_true, dtype=int)
    y_pred = np.asarray(y_pred, dtype=int)

    tp = int(np.sum((y_pred == 1) & (y_true == 1)))
    fp = int(np.sum((y_pred == 1) & (y_true == 0)))
    fn = int(np.sum((y_pred == 0) & (y_true == 1)))
    tn = int(np.sum((y_pred == 0) & (y_true == 0)))

    return {"tp": tp, "tn": tn, "fp": fp, "fn": fn}


def compute_classification_metrics(y_true, y_pred):
    """
    Compute full classification metrics from binary ground-truth and
    prediction arrays.  Returns a dict containing TP/TN/FP/FN plus
    Accuracy, Precision, Recall, F1, Specificity, FPR, FNR.

    All divisions are safe against zero denominators.
    """
    cm = compute_confusion_matrix(y_true, y_pred)
    tp, tn, fp, fn = cm["tp"], cm["tn"], cm["fp"], cm["fn"]

    total = tp + tn + fp + fn
    accuracy   = (tp + tn) / total if total > 0 else 0.0
    precision  = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    recall     = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    f1         = (2 * precision * recall / (precision + recall)
                  if (precision + recall) > 0 else 0.0)
    specificity = tn / (tn + fp) if (tn + fp) > 0 else 0.0
    fpr        = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr        = fn / (fn + tp) if (fn + tp) > 0 else 0.0

    return {
        **cm,
        "accuracy":    accuracy,
        "precision":   precision,
        "recall":      recall,
        "f1":          f1,
        "specificity": specificity,
        "fpr":         fpr,
        "fnr":         fnr,
    }


def validate_metrics(metrics, n_entities=None, n_anomalies=None, label=""):
    """
    Run sanity checks on a metrics dict.  Prints WARNING lines for any
    inconsistency found.  Returns True if everything passes.
    """
    prefix = f"[{label}] " if label else ""
    ok = True

    tp, tn, fp, fn = metrics["tp"], metrics["tn"], metrics["fp"], metrics["fn"]

    # TP + FN must equal actual anomalies
    if n_anomalies is not None and (tp + fn) != n_anomalies:
        print(f"  WARNING: {prefix}TP + FN = {tp + fn} but actual anomalies = {n_anomalies}")
        ok = False

    # TN + FP must equal actual normal entities
    if n_entities is not None and n_anomalies is not None:
        n_normal = n_entities - n_anomalies
        if (tn + fp) != n_normal:
            print(f"  WARNING: {prefix}TN + FP = {tn + fp} but actual normal = {n_normal}")
            ok = False

    # Total must equal n_entities
    if n_entities is not None and (tp + tn + fp + fn) != n_entities:
        print(f"  WARNING: {prefix}TP+TN+FP+FN = {tp+tn+fp+fn} but total entities = {n_entities}")
        ok = False

    # Cross-check derived metrics
    eps = 1e-6

    if (tp + fp) > 0:
        expected_p = tp / (tp + fp)
        if abs(metrics["precision"] - expected_p) > eps:
            print(f"  WARNING: {prefix}Precision mismatch: stored={metrics['precision']:.6f} vs computed={expected_p:.6f}")
            ok = False

    if (tp + fn) > 0:
        expected_r = tp / (tp + fn)
        if abs(metrics["recall"] - expected_r) > eps:
            print(f"  WARNING: {prefix}Recall mismatch: stored={metrics['recall']:.6f} vs computed={expected_r:.6f}")
            ok = False

    p, r = metrics["precision"], metrics["recall"]
    expected_f1 = (2 * p * r / (p + r)) if (p + r) > 0 else 0.0
    if abs(metrics["f1"] - expected_f1) > eps:
        print(f"  WARNING: {prefix}F1 mismatch: stored={metrics['f1']:.6f} vs computed={expected_f1:.6f}")
        ok = False

    if (fp + tn) > 0:
        expected_fpr = fp / (fp + tn)
        if abs(metrics["fpr"] - expected_fpr) > eps:
            print(f"  WARNING: {prefix}FPR mismatch: stored={metrics['fpr']:.6f} vs computed={expected_fpr:.6f}")
            ok = False

    if (fn + tp) > 0:
        expected_fnr = fn / (fn + tp)
        if abs(metrics["fnr"] - expected_fnr) > eps:
            print(f"  WARNING: {prefix}FNR mismatch: stored={metrics['fnr']:.6f} vs computed={expected_fnr:.6f}")
            ok = False

    return ok


def format_metrics_console(metrics, title, n_entities=None, n_anomalies=None,
                           runtime=None, ground_truth=True):
    """
    Return a multi-line string with the metrics block formatted for console
    output.  If *ground_truth* is False, classification metrics are shown
    as N/A.
    """
    lines = [f"## {title}", ""]

    if n_entities is not None:
        lines.append(f"{'Entities':<15}: {n_entities}")
    if n_anomalies is not None:
        lines.append(f"{'Actual Anomaly':<15}: {n_anomalies}")

    if ground_truth:
        lines.append(f"{'TP':<15}: {metrics['tp']}")
        lines.append(f"{'TN':<15}: {metrics['tn']}")
        lines.append(f"{'FP':<15}: {metrics['fp']}")
        lines.append(f"{'FN':<15}: {metrics['fn']}")
        lines.append(f"{'Accuracy':<15}: {metrics['accuracy']:.4f}")
        lines.append(f"{'Precision':<15}: {metrics['precision']:.4f}")
        lines.append(f"{'Recall':<15}: {metrics['recall']:.4f}")
        lines.append(f"{'F1-Score':<15}: {metrics['f1']:.4f}")
        lines.append(f"{'Specificity':<15}: {metrics['specificity']:.4f}")
        lines.append(f"{'FPR':<15}: {metrics['fpr']:.4f}")
        lines.append(f"{'FNR':<15}: {metrics['fnr']:.4f}")
    else:
        lines.append(f"{'Ground Truth':<15}: NOT AVAILABLE")
        for m in ["Precision", "Recall", "F1-Score", "Accuracy",
                   "TP", "TN", "FP", "FN", "FPR", "FNR"]:
            lines.append(f"{m:<15}: N/A")

    if runtime is not None:
        lines.append(f"{'Runtime':<15}: {runtime:.4f} seconds")

    lines.append("")
    return "\n".join(lines)
