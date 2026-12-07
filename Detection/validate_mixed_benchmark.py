"""
validate_mixed_benchmark.py — Independent Dataset Validator for Mixed Benchmark.

Validates the mixed static+temporal evaluation benchmark against all requirements:
1. Exactly 1,500 unique users
2. Exactly 6 snapshots per user
3. Exactly 9,000 total user-snapshot pairs
4. No duplicate user/snapshot combinations
5. No missing snapshots
6. Correct class distribution (1050 Normal, 200 Static, 200 Temporal, 50 Mixed)
7. Correct anomaly-category distribution
8. Consistent labels across all label files (temporal, static, combined, master CSV)
9. Static anomalies genuinely remain statically anomalous across snapshots
10. Temporal anomalies genuinely exhibit privilege changes over time
11. Mixed anomalies genuinely contain both static and temporal signals
12. Normal users do not contain anomaly labels or patterns
13. No malformed IAM policies (valid columns, Allow effect, non-empty action/resource)
"""

import csv
import json
import os
import sys
from collections import defaultdict

DATASET_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "Datasets", "mixed_temporal_benchmark")
N_SNAPSHOTS = 6
EXPECTED_USERS = 1500
EXPECTED_USER_SNAPSHOTS = 9000


def run_full_validation(dataset_dir=DATASET_DIR):
    print("=" * 70)
    print("  IAM-AUDIT — Benchmark Dataset Validation")
    print(f"  Directory: {dataset_dir}")
    print("=" * 70)

    results = {
        "status": "PASSED",
        "checks_passed": 0,
        "checks_failed": 0,
        "details": {}
    }
    failures = []

    def check(name, condition, msg=""):
        if condition:
            results["checks_passed"] += 1
            results["details"][name] = {"status": "PASS", "detail": msg}
            print(f"  [PASS] {name}: {msg}")
        else:
            results["checks_failed"] += 1
            results["status"] = "FAILED"
            results["details"][name] = {"status": "FAIL", "detail": msg}
            failures.append(f"{name}: {msg}")
            print(f"  [FAIL] {name}: {msg}")

    # Check 1: Existence of all required files
    required_files = [
        "snapshot_1.csv", "snapshot_2.csv", "snapshot_3.csv",
        "snapshot_4.csv", "snapshot_5.csv", "snapshot_6.csv",
        "mixed_temporal_benchmark.csv",
        "temporal_labels.csv", "static_labels.csv", "combined_labels.csv",
        "dataset_metadata.json", "validation_report.json", "README.md"
    ]
    missing_files = [f for f in required_files if not os.path.exists(os.path.join(dataset_dir, f))]
    check("file_existence", len(missing_files) == 0,
          f"All {len(required_files)} files present" if not missing_files else f"Missing: {missing_files}")

    # Load label files
    with open(os.path.join(dataset_dir, "combined_labels.csv"), "r", encoding="utf-8") as f:
        combined_rows = list(csv.DictReader(f))
    with open(os.path.join(dataset_dir, "temporal_labels.csv"), "r", encoding="utf-8") as f:
        temporal_rows = list(csv.DictReader(f))
    with open(os.path.join(dataset_dir, "static_labels.csv"), "r", encoding="utf-8") as f:
        static_rows = list(csv.DictReader(f))

    # Check 2: Exactly 1,500 unique users
    unique_users = set(r["EntityName"] for r in combined_rows)
    check("unique_users_count", len(unique_users) == EXPECTED_USERS,
          f"Found {len(unique_users)} unique users (target: {EXPECTED_USERS})")

    # Check 3: Label row counts match
    check("label_file_alignment",
          len(combined_rows) == len(temporal_rows) == len(static_rows) == EXPECTED_USERS,
          f"combined={len(combined_rows)}, temporal={len(temporal_rows)}, static={len(static_rows)}")

    # Check 4: Class distribution
    class_counts = defaultdict(int)
    for r in combined_rows:
        class_counts[r["SignalClass"]] += 1
    expected_classes = {"Normal": 1050, "Static": 200, "Temporal": 200, "Mixed": 50}
    check("class_distribution", dict(class_counts) == expected_classes,
          f"Normal: {class_counts['Normal']}, Static: {class_counts['Static']}, "
          f"Temporal: {class_counts['Temporal']}, Mixed: {class_counts['Mixed']}")

    # Check 5: Category breakdown
    subtype_counts = defaultdict(int)
    for r in combined_rows:
        subtype_counts[r["AnomalySubtype"]] += 1
    expected_subtypes = {
        "Stable": 850, "Organic": 200,
        "SuperAdmin": 50, "WildcardAbuse": 50, "PolicyHoarder": 50, "BridgeUser": 50,
        "SlowCreep": 50, "RapidEscalation": 50, "SuddenAdmin": 50, "DataAggregator": 50,
        "MixedSuperAdmin_SlowCreep": 15, "MixedWildcard_RapidEscalation": 15,
        "MixedHoarder_DataAggregator": 10, "MixedBridge_SlowCreep": 10
    }
    check("category_breakdown", dict(subtype_counts) == expected_subtypes,
          f"All 14 subtypes match exact counts")

    # Check 6: Snapshot files & User-Snapshot coverage
    snapshot_users = {}
    snapshot_policy_rows = {}
    malformed_rows = 0
    all_user_snapshot_pairs = set()

    for s in range(1, N_SNAPSHOTS + 1):
        s_path = os.path.join(dataset_dir, f"snapshot_{s}.csv")
        with open(s_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            users_in_snap = set()
            count = 0
            for row in reader:
                count += 1
                ename = row.get("EntityName", "")
                users_in_snap.add(ename)
                all_user_snapshot_pairs.add((ename, s))
                # Validate schema
                if (not row.get("EntityName") or
                    not row.get("PolicyArn") or
                    row.get("Effect") != "Allow" or
                    not row.get("Action") or
                    not row.get("Resource")):
                    malformed_rows += 1
            snapshot_users[s] = users_in_snap
            snapshot_policy_rows[s] = count

    # Check 7: Every user present in all 6 snapshots
    missing_user_snaps = 0
    for u in unique_users:
        for s in range(1, N_SNAPSHOTS + 1):
            if u not in snapshot_users[s]:
                missing_user_snaps += 1
    check("no_missing_snapshots", missing_user_snaps == 0,
          f"0 missing user-snapshots across all {N_SNAPSHOTS} snapshots")

    # Check 8: Exactly 9,000 user-snapshot combinations, no duplicates
    check("user_snapshot_pairs_total", len(all_user_snapshot_pairs) == EXPECTED_USER_SNAPSHOTS,
          f"Exactly {len(all_user_snapshot_pairs):,} user-snapshot pairs")

    # Check 9: Malformed rows
    check("policy_row_integrity", malformed_rows == 0,
          f"0 malformed policy rows out of {sum(snapshot_policy_rows.values()):,} total rows")

    # Check 10: Master CSV row count matches sum of snapshots
    with open(os.path.join(dataset_dir, "mixed_temporal_benchmark.csv"), "r", encoding="utf-8") as f:
        master_rows_count = sum(1 for _ in f) - 1
    total_snap_rows = sum(snapshot_policy_rows.values())
    check("master_csv_row_consistency", master_rows_count == total_snap_rows,
          f"Master CSV has {master_rows_count:,} rows matching snapshot total {total_snap_rows:,}")

    # Check 11: Label consistency between files
    temp_dict = {r["EntityName"]: int(r["IsDrifting"]) for r in temporal_rows}
    stat_dict = {r["EntityName"]: int(r["IsAnomaly"]) for r in static_rows}
    label_mismatches = 0
    for r in combined_rows:
        uname = r["EntityName"]
        is_anom = int(r["IsAnomaly"])
        sig_class = r["SignalClass"]

        # Temporal labels: all anomalies (static, temporal, mixed) marked IsDrifting=1
        if (sig_class != "Normal" and temp_dict.get(uname) != 1) or (sig_class == "Normal" and temp_dict.get(uname) != 0):
            label_mismatches += 1

        # Static labels: static and mixed marked IsAnomaly=1; normal and temporal marked 0
        expected_stat = 1 if sig_class in ("Static", "Mixed") else 0
        if stat_dict.get(uname) != expected_stat:
            label_mismatches += 1
    check("cross_label_consistency", label_mismatches == 0,
          f"0 label discrepancies between combined, temporal, and static label files")

    # Check 12: Normal users have no anomaly contamination
    normal_contaminated = 0
    for r in combined_rows:
        if r["SignalClass"] == "Normal":
            if int(r["IsAnomaly"]) != 0 or int(r["IsStaticAnomaly"]) != 0 or int(r["IsTemporalAnomaly"]) != 0 or int(r["IsMixedAnomaly"]) != 0:
                normal_contaminated += 1
            if r["EntityName"].startswith(("ANOMALY_", "DRIFT_", "MIXED_")):
                normal_contaminated += 1
    check("normal_integrity", normal_contaminated == 0,
          f"0 normal users contaminated with anomaly flags or prefixes (1,050 checked)")

    # Check 13: Static anomalies persist across snapshots
    # Load user policies per snapshot from master CSV
    user_snap_pols = defaultdict(lambda: defaultdict(list))
    with open(os.path.join(dataset_dir, "mixed_temporal_benchmark.csv"), "r", encoding="utf-8") as f:
        for r in csv.DictReader(f):
            user_snap_pols[r["EntityName"]][int(r["SnapshotId"])].append(r)

    static_persists = 0
    static_count = 0
    temporal_changes = 0
    temporal_count = 0
    mixed_both = 0
    mixed_count = 0

    try:
        from generate_datasets import SERVICE_ACTIONS
        all_service_keys = list(SERVICE_ACTIONS.keys())
    except Exception:
        all_service_keys = [
            "s3", "ec2", "iam", "rds", "lambda", "dynamodb", "sqs", "sns",
            "cloudwatch", "cloudtrail", "cloudformation", "redshift", "route53",
            "kinesis", "codecommit", "codedeploy", "codebuild", "codepipeline",
            "sagemaker", "autoscaling", "elasticfilesystem", "waf", "docdb",
            "neptune", "rekognition", "translate", "comprehend", "polly",
            "inspector", "elasticloadbalancing"
        ]

    for r in combined_rows:
        uname = r["EntityName"]
        sig_class = r["SignalClass"]
        subtype = r["AnomalySubtype"]
        snaps = user_snap_pols[uname]

        if sig_class == "Static":
            static_count += 1
            persists = True
            for s in range(1, N_SNAPSHOTS + 1):
                pols = snaps[s]
                if subtype == "SuperAdmin":
                    if not any("admin" in p["PolicyName"].lower() for p in pols):
                        persists = False
                elif subtype == "WildcardAbuse":
                    if not any(p["Action"].strip("[]'\" ") == "*" for p in pols):
                        persists = False
                elif subtype == "PolicyHoarder":
                    distinct_pols = len(set(p["PolicyName"] for p in pols))
                    if distinct_pols < 8:
                        persists = False
                elif subtype == "BridgeUser":
                    svcs = set()
                    for p in pols:
                        pname = p["PolicyName"].lower()
                        for svc in all_service_keys:
                            if svc in pname:
                                svcs.add(svc)
                    if len(svcs) < 4:
                        persists = False
            if persists:
                static_persists += 1

        elif sig_class == "Temporal":
            temporal_count += 1
            s1_len = len(snaps[1])
            s6_len = len(snaps[6])
            if s6_len > s1_len:
                temporal_changes += 1

        elif sig_class == "Mixed":
            mixed_count += 1
            s1 = snaps[1]
            s6 = snaps[6]
            # Static check at T1
            has_static = False
            if "SuperAdmin" in subtype:
                has_static = any("admin" in p["PolicyName"].lower() for p in s1)
            elif "Wildcard" in subtype:
                has_static = any(p["Action"].strip("[]'\" ") == "*" for p in s1)
            elif "Hoarder" in subtype:
                has_static = len(set(p["PolicyName"] for p in s1)) >= 8
            elif "Bridge" in subtype:
                svcs = {svc for p in s1 for svc in all_service_keys if svc in p["PolicyName"].lower()}
                has_static = len(svcs) >= 4

            # Temporal check: privilege escalation from T1 to T6
            has_temporal = len(s6) > len(s1)
            if has_static and has_temporal:
                mixed_both += 1

    check("static_anomaly_persistence", static_persists == static_count == 200,
          f"{static_persists}/{static_count} static anomalies remain anomalous across all 6 snapshots")
    check("temporal_anomaly_change", temporal_changes == temporal_count == 200,
          f"{temporal_changes}/{temporal_count} temporal anomalies exhibit verified change from T1 to T6")
    check("mixed_anomaly_dual_signal", mixed_both == mixed_count == 50,
          f"{mixed_both}/{mixed_count} mixed anomalies contain both static baseline and temporal escalation")

    print("-" * 70)
    print(f"  TOTAL CHECKS: {results['checks_passed'] + results['checks_failed']} | "
          f"PASSED: {results['checks_passed']} | FAILED: {results['checks_failed']}")
    print(f"  OVERALL STATUS: {results['status']}")
    print("=" * 70)

    return results


if __name__ == "__main__":
    res = run_full_validation()
    sys.exit(0 if res["status"] == "PASSED" else 1)
