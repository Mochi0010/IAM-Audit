import sys, os, argparse, warnings
import numpy as np
import pandas as pd

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.chdir(os.path.dirname(os.path.abspath(__file__)))

from Run import build_graph_from_csv
from Vector_gen import generate_feature_vectors
from Anomaly_scorer import calculate_anomaly_scores

warnings.filterwarnings("ignore", category=FutureWarning)

class C:
    BOLD   = "\033[1m"
    RED    = "\033[91m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"
    UNDERLINE = "\033[4m"


def extract_anomaly_type(name):
    if not name.startswith("ANOMALY_"):
        return None
    parts = name.split("_")
    if len(parts) >= 2:
        return parts[1]
    return "Unknown"


def print_header(text, width=72):
    print(f"\n{C.BOLD}{C.BLUE}{'═' * width}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}  {text}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}{'═' * width}{C.RESET}")


def print_section(text):
    print(f"\n{C.BOLD}{C.CYAN}── {text} {'─' * (60 - len(text))}{C.RESET}")


def print_metric(label, value, color=C.RESET, width=30):
    print(f"  {label:<{width}} {color}{C.BOLD}{value}{C.RESET}")


def run_evaluation(dataset_path, random_seed=42):
    df = pd.read_csv(dataset_path)
    import io
    with open(dataset_path, "rb") as f:
        raw = f.read()
    G = build_graph_from_csv(io.StringIO(raw.decode("utf-8")))

    vectors = generate_feature_vectors(G)

    import Anomaly_scorer as scorer
    original_fn = scorer._compute_ml_scores

    def patched_ml_scores(entity_nodes, node_vectors):
        from sklearn.ensemble import IsolationForest
        if len(entity_nodes) < 5:
            return {n: 0.5 for n in entity_nodes}
        nodes_with_vectors = [n for n in entity_nodes if n in node_vectors]
        if len(nodes_with_vectors) < 5:
            return {n: 0.5 for n in entity_nodes}
        X = np.array([node_vectors[n] for n in nodes_with_vectors])
        model = IsolationForest(contamination=0.1, random_state=random_seed, n_estimators=200)
        model.fit(X)
        raw_scores = model.decision_function(X)
        min_s, max_s = raw_scores.min(), raw_scores.max()
        if max_s - min_s == 0:
            normalized = np.full_like(raw_scores, 0.5)
        else:
            normalized = 1.0 - (raw_scores - min_s) / (max_s - min_s)
        ml_scores = {nodes_with_vectors[i]: float(normalized[i]) for i in range(len(nodes_with_vectors))}
        for n in entity_nodes:
            if n not in ml_scores:
                ml_scores[n] = 0.5
        return ml_scores

    scorer._compute_ml_scores = patched_ml_scores
    risk_report = calculate_anomaly_scores(G, vectors)
    scorer._compute_ml_scores = original_fn

    all_entities = list(risk_report.keys())
    y_true = []
    y_scores = []
    y_pred = []
    entity_names = []
    anomaly_types = []

    for entity in all_entities:
        is_anomaly = entity.startswith("ANOMALY_")
        y_true.append(1 if is_anomaly else 0)
        y_scores.append(risk_report[entity]["score"])
        y_pred.append(1 if risk_report[entity]["level"] in ("HIGH", "MEDIUM") else 0)
        entity_names.append(entity)
        anomaly_types.append(extract_anomaly_type(entity))

    y_true = np.array(y_true)
    y_scores = np.array(y_scores)
    y_pred = np.array(y_pred)

    from sklearn.metrics import (
        precision_score, recall_score, f1_score,
        roc_auc_score, average_precision_score,
        confusion_matrix, classification_report
    )

    tp = int(np.sum((y_pred == 1) & (y_true == 1)))
    fp = int(np.sum((y_pred == 1) & (y_true == 0)))
    fn = int(np.sum((y_pred == 0) & (y_true == 1)))
    tn = int(np.sum((y_pred == 0) & (y_true == 0)))

    precision = precision_score(y_true, y_pred, zero_division=0)
    recall    = recall_score(y_true, y_pred, zero_division=0)
    f1        = f1_score(y_true, y_pred, zero_division=0)

    try:
        roc_auc = roc_auc_score(y_true, y_scores)
    except ValueError:
        roc_auc = float("nan")

    try:
        pr_auc = average_precision_score(y_true, y_scores)
    except ValueError:
        pr_auc = float("nan")

    type_results = {}
    for i, atype in enumerate(anomaly_types):
        if atype is None:
            continue
        if atype not in type_results:
            type_results[atype] = {"total": 0, "detected": 0, "scores": [], "names": []}
        type_results[atype]["total"] += 1
        type_results[atype]["detected"] += int(y_pred[i])
        type_results[atype]["scores"].append(y_scores[i])
        type_results[atype]["names"].append(entity_names[i])

    return {
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "roc_auc": roc_auc,
        "pr_auc": pr_auc,
        "tp": tp, "fp": fp, "fn": fn, "tn": tn,
        "y_true": y_true,
        "y_scores": y_scores,
        "y_pred": y_pred,
        "entity_names": entity_names,
        "anomaly_types": anomaly_types,
        "type_results": type_results,
        "risk_report": risk_report,
        "n_entities": len(all_entities),
        "n_anomalies": int(y_true.sum()),
        "n_normal": int((1 - y_true).sum()),
    }


def print_results(metrics, seed=None):

    seed_str = f" (seed={seed})" if seed is not None else ""
    print_header(f"ANTIGRAVITY — EVALUATION REPORT{seed_str}")

    print_section("Dataset Summary")
    print_metric("Total entities evaluated:", str(metrics["n_entities"]))
    print_metric("Normal users:", str(metrics["n_normal"]), C.GREEN)
    print_metric("Anomalous users (ground truth):", str(metrics["n_anomalies"]), C.RED)
    print_metric("Anomaly ratio:", f"{metrics['n_anomalies']/metrics['n_entities']*100:.1f}%")

    print_section("Confusion Matrix")
    tp, fp, fn, tn = metrics["tp"], metrics["fp"], metrics["fn"], metrics["tn"]
    print(f"""
                          {C.BOLD}Predicted{C.RESET}
                    Normal    Anomaly
                  ┌─────────┬─────────┐
    {C.BOLD}Actual{C.RESET}  Normal │ {C.GREEN}TN={tn:<5}{C.RESET} │ {C.YELLOW}FP={fp:<5}{C.RESET} │
                  ├─────────┼─────────┤
           Anomaly│ {C.RED}FN={fn:<5}{C.RESET} │ {C.GREEN}TP={tp:<5}{C.RESET} │
                  └─────────┴─────────┘
    """)

    print_section("Detection Metrics")

    p_color = C.GREEN if metrics["precision"] >= 0.8 else (C.YELLOW if metrics["precision"] >= 0.5 else C.RED)
    r_color = C.GREEN if metrics["recall"] >= 0.8 else (C.YELLOW if metrics["recall"] >= 0.5 else C.RED)
    f_color = C.GREEN if metrics["f1"] >= 0.8 else (C.YELLOW if metrics["f1"] >= 0.5 else C.RED)
    a_color = C.GREEN if metrics["roc_auc"] >= 0.8 else (C.YELLOW if metrics["roc_auc"] >= 0.5 else C.RED)

    print_metric("Precision:", f"{metrics['precision']:.4f}", p_color)
    print_metric("Recall:", f"{metrics['recall']:.4f}", r_color)
    print_metric("F1 Score:", f"{metrics['f1']:.4f}", f_color)
    print_metric("ROC-AUC:", f"{metrics['roc_auc']:.4f}", a_color)
    print_metric("PR-AUC (Avg Precision):", f"{metrics['pr_auc']:.4f}", a_color)

    print()
    if metrics["precision"] == 1.0 and metrics["recall"] == 1.0:
        print(f"  {C.GREEN}★ PERFECT DETECTION — All anomalies caught, zero false positives.{C.RESET}")
    else:
        if metrics["fp"] > 0:
            print(f"  {C.YELLOW}⚠ {metrics['fp']} false positive(s) — normal users incorrectly flagged.{C.RESET}")
        if metrics["fn"] > 0:
            print(f"  {C.RED}✗ {metrics['fn']} missed anomaly(ies) — anomalous users NOT detected.{C.RESET}")

    print_section("Per-Anomaly-Type Detection")

    type_results = metrics["type_results"]
    header = f"  {'Type':<20} {'Detected':<12} {'Rate':<10} {'Avg Score':<12} {'Verdict'}"
    print(f"{C.DIM}{header}{C.RESET}")
    print(f"  {'─'*70}")

    for atype in sorted(type_results.keys()):
        info = type_results[atype]
        rate = info["detected"] / info["total"] if info["total"] > 0 else 0
        avg_score = np.mean(info["scores"])
        verdict_color = C.GREEN if rate == 1.0 else (C.YELLOW if rate >= 0.5 else C.RED)
        verdict = "✓ All caught" if rate == 1.0 else (f"⚠ {info['total']-info['detected']} missed" if rate > 0 else "✗ All missed")

        print(f"  {atype:<20} {info['detected']}/{info['total']:<10} {rate*100:>5.1f}%     {avg_score:>6.2f}       {verdict_color}{verdict}{C.RESET}")

        if rate < 1.0:
            for j, name in enumerate(info["names"]):
                idx = metrics["entity_names"].index(name)
                status = "FLAGGED" if metrics["y_pred"][idx] else "MISSED"
                s_color = C.GREEN if status == "FLAGGED" else C.RED
                print(f"  {C.DIM}    └─ {name}: score={metrics['y_scores'][idx]:.2f}, "
                      f"level={metrics['risk_report'][name]['level']}, "
                      f"{s_color}{status}{C.RESET}")

    if metrics["fp"] > 0:
        print_section("False Positives (Normal users incorrectly flagged)")
        for i, name in enumerate(metrics["entity_names"]):
            if metrics["y_true"][i] == 0 and metrics["y_pred"][i] == 1:
                print(f"  {C.YELLOW}⚠ {name}{C.RESET}  score={metrics['y_scores'][i]:.2f}  "
                      f"level={metrics['risk_report'][name]['level']}")

    print_section("Score Distribution")

    normal_scores = metrics["y_scores"][metrics["y_true"] == 0]
    anomaly_scores = metrics["y_scores"][metrics["y_true"] == 1]

    print(f"  {'':>20} {'Min':>8} {'Mean':>8} {'Max':>8} {'Std':>8}")
    print(f"  {'─'*55}")
    if len(normal_scores) > 0:
        print(f"  {C.GREEN}{'Normal users':<20}{C.RESET} {normal_scores.min():>8.2f} {normal_scores.mean():>8.2f} "
              f"{normal_scores.max():>8.2f} {normal_scores.std():>8.2f}")
    if len(anomaly_scores) > 0:
        print(f"  {C.RED}{'Anomalous users':<20}{C.RESET} {anomaly_scores.min():>8.2f} {anomaly_scores.mean():>8.2f} "
              f"{anomaly_scores.max():>8.2f} {anomaly_scores.std():>8.2f}")

    if len(normal_scores) > 0 and len(anomaly_scores) > 0:
        gap = anomaly_scores.min() - normal_scores.max()
        gap_color = C.GREEN if gap > 0 else C.RED
        gap_label = "clean separation" if gap > 0 else "OVERLAP — scores overlap between classes"
        print(f"\n  {C.BOLD}Score gap:{C.RESET} {gap_color}{gap:+.2f} ({gap_label}){C.RESET}")

    print_section("Score Histogram")
    bins = np.linspace(0, 100, 11)
    normal_hist, _ = np.histogram(normal_scores, bins=bins)
    anomaly_hist, _ = np.histogram(anomaly_scores, bins=bins)
    max_count = max(max(normal_hist), max(anomaly_hist), 1)
    bar_width = 30

    print(f"  {'Range':<12} {'Normal':>7}  {'Bar':<{bar_width+2}}  {'Anomaly':>7}  {'Bar'}")
    print(f"  {'─'*75}")
    for i in range(len(bins) - 1):
        n_bar_len = int(normal_hist[i] / max_count * bar_width)
        a_bar_len = int(anomaly_hist[i] / max_count * bar_width)
        n_bar = C.GREEN + "█" * n_bar_len + C.RESET
        a_bar = C.RED + "█" * a_bar_len + C.RESET
        print(f"  {bins[i]:>4.0f}-{bins[i+1]:<5.0f}  {normal_hist[i]:>5}  {n_bar:<{bar_width+10}}  "
              f"{anomaly_hist[i]:>5}  {a_bar}")

    print(f"\n  Legend: {C.GREEN}█ Normal{C.RESET}  {C.RED}█ Anomaly{C.RESET}")


def print_aggregate(all_metrics):
    print_header("AGGREGATE RESULTS ACROSS SEEDS")

    keys = ["precision", "recall", "f1", "roc_auc", "pr_auc"]
    labels = ["Precision", "Recall", "F1 Score", "ROC-AUC", "PR-AUC"]

    print(f"\n  {'Metric':<25} {'Mean':>8} {'± Std':>10} {'Min':>8} {'Max':>8}")
    print(f"  {'─'*62}")

    for key, label in zip(keys, labels):
        vals = [m[key] for m in all_metrics]
        mean_v = np.mean(vals)
        std_v = np.std(vals)
        min_v = np.min(vals)
        max_v = np.max(vals)
        color = C.GREEN if mean_v >= 0.8 else (C.YELLOW if mean_v >= 0.5 else C.RED)
        print(f"  {label:<25} {color}{mean_v:>8.4f}{C.RESET} {C.DIM}± {std_v:<8.4f}{C.RESET} "
              f"{min_v:>8.4f} {max_v:>8.4f}")

    print(f"\n  {C.BOLD}Paper-ready summary:{C.RESET}")
    f1_vals = [m["f1"] for m in all_metrics]
    auc_vals = [m["roc_auc"] for m in all_metrics]
    print(f"  F1 = {np.mean(f1_vals):.3f} ± {np.std(f1_vals):.3f}  |  "
          f"AUC = {np.mean(auc_vals):.3f} ± {np.std(auc_vals):.3f}  "
          f"(n={len(all_metrics)} runs)")


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--dataset", default="Generated_Dataset.csv",
                        help="Path to labeled CSV dataset (default: Generated_Dataset.csv)")
    parser.add_argument("--seeds", type=int, default=1,
                        help="Number of random seeds for repeated evaluation (default: 1)")
    args = parser.parse_args()

    if not os.path.exists(args.dataset):
        print(f"{C.RED}ERROR: Dataset not found: {args.dataset}{C.RESET}")
        sys.exit(1)

    if args.seeds == 1:
        metrics = run_evaluation(args.dataset, random_seed=42)
        print_results(metrics, seed=42)
    else:
        all_metrics = []
        for i, seed in enumerate(range(42, 42 + args.seeds)):
            metrics = run_evaluation(args.dataset, random_seed=seed)
            if i == 0:
                print_results(metrics, seed=seed)
            else:
                print(f"\n{C.DIM}  Seed {seed}: P={metrics['precision']:.4f}  R={metrics['recall']:.4f}  "
                      f"F1={metrics['f1']:.4f}  AUC={metrics['roc_auc']:.4f}{C.RESET}")
            all_metrics.append(metrics)

        print_aggregate(all_metrics)

    print(f"\n{C.BOLD}{C.BLUE}{'═' * 72}{C.RESET}")
    print(f"{C.DIM}  Evaluation complete.{C.RESET}\n")


if __name__ == "__main__":
    main()
