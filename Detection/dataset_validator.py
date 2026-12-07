"""
dataset_validator.py — Dataset Validation and Temporal Coverage Reports.

Validates generated evaluation datasets before running experiments, and
produces temporal coverage reports showing how each anomaly evolves
across snapshots.

Usage:
    # Validate a temporal dataset
    python dataset_validator.py Datasets/Temporal_v2

    # Validate with verbose output
    python dataset_validator.py Datasets/Temporal_v2 --verbose

    # Validate a static dataset
    python dataset_validator.py --static Datasets/real_catalog_200_dataset.csv \
        --labels Datasets/real_catalog_200_labels.csv
"""

import argparse
import csv
import glob
import json
import os
import sys
from collections import defaultdict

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


class C:
    BOLD   = "\033[1m"
    GREEN  = "\033[92m"
    YELLOW = "\033[93m"
    BLUE   = "\033[94m"
    CYAN   = "\033[96m"
    RED    = "\033[91m"
    DIM    = "\033[2m"
    RESET  = "\033[0m"


# ─────────────────────────────────────────────────────────────────────
# Static dataset validation
# ─────────────────────────────────────────────────────────────────────

def validate_static_dataset(dataset_path, labels_path, verbose=False):
    """Validate a static evaluation dataset.

    Returns
    -------
    report : dict
        Validation report with entity counts, anomaly distribution, and
        any discrepancies found.
    """
    report = {
        "dataset_path": dataset_path,
        "labels_path": labels_path,
        "valid": True,
        "warnings": [],
        "errors": [],
    }

    if not os.path.exists(dataset_path):
        report["valid"] = False
        report["errors"].append(f"Dataset file not found: {dataset_path}")
        return report

    if not os.path.exists(labels_path):
        report["valid"] = False
        report["errors"].append(f"Labels file not found: {labels_path}")
        return report

    df = pd.read_csv(dataset_path)
    labels_df = pd.read_csv(labels_path)

    actual_entities = df["EntityName"].nunique()
    labeled_entities = len(labels_df)

    # Entity count check
    dataset_entity_set = set(df["EntityName"].unique())
    label_entity_set = set(labels_df["EntityName"].values)

    missing_labels = dataset_entity_set - label_entity_set
    extra_labels = label_entity_set - dataset_entity_set

    if missing_labels:
        report["warnings"].append(
            f"{len(missing_labels)} entities in dataset but missing from labels: "
            f"{list(missing_labels)[:5]}..."
        )
    if extra_labels:
        report["warnings"].append(
            f"{len(extra_labels)} entities in labels but missing from dataset: "
            f"{list(extra_labels)[:5]}..."
        )

    # Anomaly distribution
    anomaly_col = "IsAnomaly" if "IsAnomaly" in labels_df.columns else "IsDrifting"
    n_normal = int((labels_df[anomaly_col] == 0).sum())
    n_anomaly = int((labels_df[anomaly_col] == 1).sum())

    type_col = "AnomalyType" if "AnomalyType" in labels_df.columns else "DriftType"
    type_counts = {}
    if type_col in labels_df.columns:
        for _, row in labels_df.iterrows():
            t = row[type_col]
            type_counts[t] = type_counts.get(t, 0) + 1

    report["summary"] = {
        "actual_entities": actual_entities,
        "labeled_entities": labeled_entities,
        "normal_count": n_normal,
        "anomaly_count": n_anomaly,
        "anomaly_type_distribution": type_counts,
        "class_balance": {
            "normal_ratio": round(n_normal / max(labeled_entities, 1), 4),
            "anomaly_ratio": round(n_anomaly / max(labeled_entities, 1), 4),
        },
        "total_rows": len(df),
    }

    if report["warnings"]:
        report["valid"] = False

    return report


# ─────────────────────────────────────────────────────────────────────
# Temporal dataset validation
# ─────────────────────────────────────────────────────────────────────

def validate_temporal_dataset(snapshot_dir, verbose=False):
    """Validate a temporal evaluation dataset.

    Checks:
    - Snapshot files exist and have consistent entity sets
    - Labels file exists and has correct format
    - Entity counts match between snapshots and labels
    - Metadata file (if present) matches actual dataset

    Returns
    -------
    report : dict
        Validation report.
    """
    report = {
        "snapshot_dir": snapshot_dir,
        "valid": True,
        "warnings": [],
        "errors": [],
    }

    if not os.path.isdir(snapshot_dir):
        report["valid"] = False
        report["errors"].append(f"Snapshot directory not found: {snapshot_dir}")
        return report

    # Find snapshot files
    pattern = os.path.join(snapshot_dir, "snapshot_*.csv")
    snap_paths = sorted(glob.glob(pattern))

    if not snap_paths:
        report["valid"] = False
        report["errors"].append(f"No snapshot_*.csv files found in {snapshot_dir}")
        return report

    n_snapshots = len(snap_paths)

    # Check labels file
    labels_path = os.path.join(snapshot_dir, "temporal_labels.csv")
    if not os.path.exists(labels_path):
        report["valid"] = False
        report["errors"].append(f"Labels file not found: {labels_path}")
        return report

    labels_df = pd.read_csv(labels_path)

    # Validate entity consistency across snapshots
    snapshot_entities = {}
    snapshot_rows = {}
    for path in snap_paths:
        basename = os.path.basename(path)
        snap_id = int(basename.replace("snapshot_", "").replace(".csv", ""))
        df = pd.read_csv(path)
        entities = set(df["EntityName"].unique())
        snapshot_entities[snap_id] = entities
        snapshot_rows[snap_id] = len(df)

    # Check all snapshots have same entity set
    all_entity_sets = list(snapshot_entities.values())
    reference_set = all_entity_sets[0]
    for snap_id, entity_set in snapshot_entities.items():
        if entity_set != reference_set:
            missing = reference_set - entity_set
            extra = entity_set - reference_set
            if missing:
                report["warnings"].append(
                    f"Snapshot {snap_id} missing {len(missing)} entities from snapshot 1"
                )
            if extra:
                report["warnings"].append(
                    f"Snapshot {snap_id} has {len(extra)} extra entities not in snapshot 1"
                )

    # Check labels vs snapshot entities
    label_entities = set(labels_df["EntityName"].values)
    all_snapshot_entities = set()
    for eset in snapshot_entities.values():
        all_snapshot_entities.update(eset)

    missing_labels = all_snapshot_entities - label_entities
    extra_labels = label_entities - all_snapshot_entities

    if missing_labels:
        report["warnings"].append(
            f"{len(missing_labels)} entities in snapshots but missing from labels"
        )
    if extra_labels:
        report["warnings"].append(
            f"{len(extra_labels)} entities in labels but not in any snapshot"
        )

    # Anomaly distribution
    n_normal = 0
    n_organic = 0
    n_anomaly = 0
    type_counts = defaultdict(int)

    for _, row in labels_df.iterrows():
        dtype = row["DriftType"]
        type_counts[dtype] += 1
        if dtype == "Stable":
            n_normal += 1
        elif dtype == "Organic":
            n_organic += 1
        else:
            n_anomaly += 1

    total = len(labels_df)

    # Check metadata file if present
    metadata_path = os.path.join(snapshot_dir, "dataset_metadata.json")
    metadata = None
    if os.path.exists(metadata_path):
        with open(metadata_path, "r", encoding="utf-8") as f:
            metadata = json.load(f)

        # Validate metadata matches actual dataset
        meta_summary = metadata.get("summary", {})
        if meta_summary.get("total_entities") != total:
            report["warnings"].append(
                f"Metadata says {meta_summary.get('total_entities')} entities but "
                f"labels have {total}"
            )
        if meta_summary.get("n_snapshots") != n_snapshots:
            report["warnings"].append(
                f"Metadata says {meta_summary.get('n_snapshots')} snapshots but "
                f"found {n_snapshots}"
            )

    report["summary"] = {
        "n_snapshots": n_snapshots,
        "total_entities": total,
        "normal_count": n_normal,
        "organic_change_count": n_organic,
        "anomaly_count": n_anomaly,
        "anomaly_type_distribution": dict(type_counts),
        "class_balance": {
            "normal_ratio": round((n_normal + n_organic) / max(total, 1), 4),
            "anomaly_ratio": round(n_anomaly / max(total, 1), 4),
        },
        "snapshot_row_counts": snapshot_rows,
        "entity_overlap_consistent": len(report["warnings"]) == 0,
    }

    if metadata:
        report["metadata_present"] = True
        report["metadata"] = metadata
    else:
        report["metadata_present"] = False

    if report["warnings"] or report["errors"]:
        report["valid"] = len(report["errors"]) == 0  # warnings don't invalidate

    return report


# ─────────────────────────────────────────────────────────────────────
# Temporal coverage report
# ─────────────────────────────────────────────────────────────────────

def generate_temporal_coverage_report(snapshot_dir, labels_path=None):
    """Generate a temporal coverage report for each anomaly entity.

    For each temporal anomaly, records:
    - Anomaly type
    - Entity ID
    - First snapshot where abnormal behavior begins
    - Snapshots affected
    - Final privilege level (policies at last snapshot)
    - Total privilege change (policies added from first to last)
    - Ground-truth label

    Returns
    -------
    coverage_report : list of dict
        One entry per anomaly entity.
    """
    if labels_path is None:
        labels_path = os.path.join(snapshot_dir, "temporal_labels.csv")

    if not os.path.exists(labels_path):
        print(f"  {C.RED}ERROR: Labels file not found: {labels_path}{C.RESET}")
        return []

    labels_df = pd.read_csv(labels_path)
    gt = {row["EntityName"]: row["DriftType"] for _, row in labels_df.iterrows()}
    gt_drift = {row["EntityName"]: int(row["IsDrifting"]) for _, row in labels_df.iterrows()}

    # Load anomaly schedule from metadata if available
    metadata_path = os.path.join(snapshot_dir, "dataset_metadata.json")
    anomaly_schedule = {}
    if os.path.exists(metadata_path):
        with open(metadata_path, "r", encoding="utf-8") as f:
            metadata = json.load(f)
        for entry in metadata.get("anomaly_schedule", []):
            anomaly_schedule[entry["entity"]] = entry

    # Find snapshot files
    pattern = os.path.join(snapshot_dir, "snapshot_*.csv")
    snap_paths = sorted(glob.glob(pattern))

    # Load per-snapshot per-entity policy sets
    entity_policies = defaultdict(dict)  # entity → {snap_id → set of policy names}
    entity_actions = defaultdict(dict)   # entity → {snap_id → set of actions}

    for path in snap_paths:
        basename = os.path.basename(path)
        snap_id = int(basename.replace("snapshot_", "").replace(".csv", ""))
        df = pd.read_csv(path)

        for _, row in df.iterrows():
            entity = row["EntityName"]
            policy = row["PolicyName"]
            action = row.get("Action", "")
            if entity not in entity_policies:
                entity_policies[entity] = {}
            if snap_id not in entity_policies[entity]:
                entity_policies[entity][snap_id] = set()
            entity_policies[entity][snap_id].add(policy)

            if entity not in entity_actions:
                entity_actions[entity] = {}
            if snap_id not in entity_actions[entity]:
                entity_actions[entity][snap_id] = set()
            if pd.notna(action):
                entity_actions[entity][snap_id].add(str(action))

    # Build coverage report for anomaly entities only
    coverage = []
    anomaly_entities = [e for e, d in gt.items()
                        if d not in ("Stable", "Organic")]

    for entity in sorted(anomaly_entities):
        dtype = gt.get(entity, "Unknown")
        snap_ids = sorted(entity_policies.get(entity, {}).keys())

        if not snap_ids:
            coverage.append({
                "entity": entity,
                "anomaly_type": dtype,
                "first_abnormal_snapshot": None,
                "snapshots_affected": [],
                "final_policy_count": 0,
                "total_privilege_change": 0,
                "ground_truth_label": int(gt_drift.get(entity, 0)),
            })
            continue

        first_policies = entity_policies[entity].get(snap_ids[0], set())
        final_policies = entity_policies[entity].get(snap_ids[-1], set())
        first_actions = entity_actions[entity].get(snap_ids[0], set())
        final_actions = entity_actions[entity].get(snap_ids[-1], set())

        # Detect first snapshot where policies change
        first_abnormal = None
        snapshots_affected = []
        prev_policies = entity_policies[entity].get(snap_ids[0], set())

        for s in snap_ids[1:]:
            curr_policies = entity_policies[entity].get(s, set())
            if curr_policies != prev_policies:
                if first_abnormal is None:
                    first_abnormal = s
                snapshots_affected.append(s)
            prev_policies = curr_policies

        # Use anomaly_schedule info if available
        if entity in anomaly_schedule:
            sched = anomaly_schedule[entity]
            if first_abnormal is None:
                first_abnormal = sched.get("first_abnormal_snapshot")
            if not snapshots_affected:
                snapshots_affected = sched.get("snapshots_affected", [])

        policy_change = len(final_policies) - len(first_policies)
        action_change = len(final_actions) - len(first_actions)

        coverage.append({
            "entity": entity,
            "anomaly_type": dtype,
            "first_abnormal_snapshot": first_abnormal,
            "snapshots_affected": snapshots_affected,
            "initial_policy_count": len(first_policies),
            "final_policy_count": len(final_policies),
            "total_privilege_change": policy_change,
            "initial_action_count": len(first_actions),
            "final_action_count": len(final_actions),
            "total_action_change": action_change,
            "new_policies": sorted(list(final_policies - first_policies)),
            "ground_truth_label": int(gt_drift.get(entity, 0)),
        })

    return coverage


def save_coverage_report(coverage, output_dir):
    """Save temporal coverage report as CSV and JSON."""
    os.makedirs(output_dir, exist_ok=True)

    # CSV
    csv_path = os.path.join(output_dir, "temporal_coverage_report.csv")
    if coverage:
        fieldnames = [
            "entity", "anomaly_type", "first_abnormal_snapshot",
            "snapshots_affected", "initial_policy_count", "final_policy_count",
            "total_privilege_change", "initial_action_count", "final_action_count",
            "total_action_change", "ground_truth_label",
        ]
        with open(csv_path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames,
                                     extrasaction="ignore")
            writer.writeheader()
            for entry in coverage:
                row = dict(entry)
                row["snapshots_affected"] = ";".join(str(s) for s in row["snapshots_affected"])
                writer.writerow(row)

    # JSON (full detail)
    json_path = os.path.join(output_dir, "temporal_coverage_report.json")
    with open(json_path, "w", encoding="utf-8") as f:
        json.dump(coverage, f, indent=2, default=str)

    return csv_path, json_path


def print_validation_report(report, verbose=False):
    """Print a validation report to the console."""
    is_temporal = "n_snapshots" in report.get("summary", {})
    dataset_type = "Temporal" if is_temporal else "Static"

    print(f"\n{C.BOLD}{C.BLUE}{'=' * 60}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}  Dataset Validation Report ({dataset_type}){C.RESET}")
    print(f"{C.BOLD}{C.BLUE}{'=' * 60}{C.RESET}")

    summary = report.get("summary", {})

    if is_temporal:
        print(f"\n  Snapshot directory: {report['snapshot_dir']}")
        print(f"  Snapshots:         {summary.get('n_snapshots', 'N/A')}")
    else:
        print(f"\n  Dataset: {report.get('dataset_path', 'N/A')}")
        print(f"  Labels:  {report.get('labels_path', 'N/A')}")

    print(f"\n  {C.BOLD}Entity Counts:{C.RESET}")
    print(f"    Total entities:      {summary.get('total_entities', 'N/A')}")
    print(f"    Normal entities:     {summary.get('normal_count', 'N/A')}")
    if is_temporal:
        print(f"    Organic-change:      {summary.get('organic_change_count', 'N/A')}")
    print(f"    Anomalous entities:  {summary.get('anomaly_count', 'N/A')}")

    print(f"\n  {C.BOLD}Class Balance:{C.RESET}")
    cb = summary.get("class_balance", {})
    print(f"    Normal ratio:        {cb.get('normal_ratio', 'N/A')}")
    print(f"    Anomaly ratio:       {cb.get('anomaly_ratio', 'N/A')}")

    print(f"\n  {C.BOLD}Anomaly Type Distribution:{C.RESET}")
    type_dist = summary.get("anomaly_type_distribution", {})
    for atype, count in sorted(type_dist.items()):
        if atype not in ("Stable", "Organic", "Normal"):
            print(f"    {atype:<22} {count}")

    if is_temporal:
        print(f"\n  {C.BOLD}Snapshot Row Counts:{C.RESET}")
        for snap_id, count in sorted(summary.get("snapshot_row_counts", {}).items()):
            print(f"    Snapshot {snap_id}: {count} rows")

    # Warnings and errors
    if report.get("errors"):
        print(f"\n  {C.RED}{C.BOLD}ERRORS:{C.RESET}")
        for err in report["errors"]:
            print(f"    {C.RED}✗ {err}{C.RESET}")

    if report.get("warnings"):
        print(f"\n  {C.YELLOW}{C.BOLD}WARNINGS:{C.RESET}")
        for warn in report["warnings"]:
            print(f"    {C.YELLOW}⚠ {warn}{C.RESET}")

    if report["valid"] and not report.get("warnings"):
        print(f"\n  {C.GREEN}{C.BOLD}✓ Dataset validation PASSED{C.RESET}")
    elif report["valid"]:
        print(f"\n  {C.YELLOW}{C.BOLD}⚠ Dataset validation PASSED with warnings{C.RESET}")
    else:
        print(f"\n  {C.RED}{C.BOLD}✗ Dataset validation FAILED{C.RESET}")

    print(f"\n{C.BOLD}{C.BLUE}{'=' * 60}{C.RESET}\n")

    return report["valid"]


def print_coverage_report(coverage, verbose=False):
    """Print temporal coverage report to console."""
    if not coverage:
        print(f"\n  {C.YELLOW}No anomaly entities found for coverage report.{C.RESET}")
        return

    print(f"\n{C.BOLD}{C.CYAN}── Temporal Coverage Report ──{C.RESET}")
    print(f"\n  {'Entity':<30} {'Type':<18} {'1st Abnml':<10} "
          f"{'Snaps Affected':<16} {'Policies':<12} {'ΔActions'}")
    print(f"  {'─' * 100}")

    for entry in coverage:
        snaps_str = ",".join(str(s) for s in entry.get("snapshots_affected", []))
        if len(snaps_str) > 14:
            snaps_str = snaps_str[:11] + "..."

        first_abn = entry.get("first_abnormal_snapshot", "N/A")
        pol_change = entry.get("total_privilege_change", 0)
        act_change = entry.get("total_action_change", 0)
        pol_str = f"{entry.get('initial_policy_count', '?')}→{entry.get('final_policy_count', '?')}"

        color = C.RED if entry.get("ground_truth_label") == 1 else C.GREEN
        print(f"  {color}{entry['entity']:<30}{C.RESET} "
              f"{entry['anomaly_type']:<18} {str(first_abn):<10} "
              f"{snaps_str:<16} {pol_str:<12} {act_change:+d}")

        if verbose and entry.get("new_policies"):
            for pol in entry["new_policies"][:3]:
                print(f"  {C.DIM}    + {pol}{C.RESET}")

    print()


# ─────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="IAM-Audit Dataset Validator and Coverage Reporter",
    )
    parser.add_argument("snapshot_dir", nargs="?", default=None,
                        help="Temporal dataset directory (containing snapshot_*.csv)")
    parser.add_argument("--static", type=str, default=None,
                        help="Static dataset CSV path")
    parser.add_argument("--labels", type=str, default=None,
                        help="Labels CSV path (for static datasets)")
    parser.add_argument("--verbose", "-v", action="store_true",
                        help="Print detailed output")
    parser.add_argument("--coverage", action="store_true", default=True,
                        help="Generate temporal coverage report (default: True)")
    parser.add_argument("--output-dir", type=str, default=None,
                        help="Output directory for reports (default: same as dataset dir)")

    args = parser.parse_args()

    if args.static:
        # Static dataset validation
        labels_path = args.labels
        if labels_path is None:
            # Try to auto-detect labels file
            base = args.static.replace("_dataset.csv", "_labels.csv")
            if os.path.exists(base):
                labels_path = base
            else:
                print(f"{C.RED}ERROR: --labels required for static dataset validation{C.RESET}")
                sys.exit(1)

        report = validate_static_dataset(args.static, labels_path, verbose=args.verbose)
        print_validation_report(report, verbose=args.verbose)

        output_dir = args.output_dir or os.path.dirname(args.static)
        report_path = os.path.join(output_dir, "validation_report.json")
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report, f, indent=2, default=str)
        print(f"  Validation report saved: {report_path}")

    elif args.snapshot_dir:
        # Temporal dataset validation
        report = validate_temporal_dataset(args.snapshot_dir, verbose=args.verbose)
        is_valid = print_validation_report(report, verbose=args.verbose)

        output_dir = args.output_dir or args.snapshot_dir

        # Save validation report
        report_json = dict(report)
        # Remove non-serializable items
        report_json.pop("metadata", None)
        report_path = os.path.join(output_dir, "validation_report.json")
        with open(report_path, "w", encoding="utf-8") as f:
            json.dump(report_json, f, indent=2, default=str)
        print(f"  Validation report saved: {report_path}")

        # Temporal coverage report
        if args.coverage and is_valid:
            labels_path = os.path.join(args.snapshot_dir, "temporal_labels.csv")
            coverage = generate_temporal_coverage_report(
                args.snapshot_dir, labels_path)

            if coverage:
                print_coverage_report(coverage, verbose=args.verbose)
                csv_path, json_path = save_coverage_report(coverage, output_dir)
                print(f"  Coverage report saved: {csv_path}")
                print(f"  Coverage report saved: {json_path}")

    else:
        parser.print_help()
        sys.exit(1)


if __name__ == "__main__":
    main()
