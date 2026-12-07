"""
temporal_generator.py — Configurable Temporal Dataset Generator for IAM-Audit.

Generates multi-snapshot IAM datasets with controlled anomaly injection
for temporal drift evaluation.

Usage:
    # Original 4-snapshot dataset (unchanged defaults)
    python temporal_generator.py --legacy

    # New 8-snapshot benchmark
    python temporal_generator.py --snapshots 8 --normal 200 --organic 20 \
        --anomalies-per-type 5 --seed 42 --output-dir Datasets/Temporal_v2

    # Generate train/val/test split
    python temporal_generator.py --snapshots 8 --normal 200 --organic 20 \
        --anomalies-per-type 5 --split --seed 42

    # Custom per-type anomaly counts
    python temporal_generator.py --snapshots 8 --normal 200 --organic 20 \
        --slow-creep 6 --rapid-escalation 4 --sudden-admin 4 --data-aggregator 3
"""

import argparse
import csv
import json
import os
import random
import sys
import time
from collections import defaultdict

# Force UTF-8 output on Windows
if sys.stdout.encoding != "utf-8":
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, SCRIPT_DIR)
os.chdir(SCRIPT_DIR)

from generate_datasets import (
    load_aws_catalog,
    get_actions_for_policy,
    generate_rows_for_user,
    SERVICE_ACTIONS,
    CATALOG_PATH,
)

DEFAULT_OUTPUT_DIR = os.path.join(SCRIPT_DIR, "Datasets", "Temporal")
NUM_SNAPSHOTS = 4  # Preserved for legacy mode


class C:
    BOLD  = "\033[1m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    BLUE  = "\033[94m"
    CYAN  = "\033[96m"
    RED   = "\033[91m"
    DIM   = "\033[2m"
    RESET = "\033[0m"


def pick_policies(policy_list, n, is_readonly=True, is_fullaccess=False):
    selected = random.sample(policy_list, min(n, len(policy_list)))
    result = []
    for p in selected:
        actions = get_actions_for_policy(
            p["name"], is_readonly=is_readonly, is_fullaccess=is_fullaccess
        )
        result.append((p["name"], p["arn"], actions))
    return result


# ─────────────────────────────────────────────────────────────────────
# Legacy generator (original 4-snapshot logic, preserved exactly)
# ─────────────────────────────────────────────────────────────────────

def generate_temporal_datasets_legacy(catalog, seed=42):
    """Original 4-snapshot generation logic — preserved for backward compatibility."""
    random.seed(seed)

    readonly  = [p for p in catalog if p["is_readonly"] and not p["is_service_role"]]
    fullaccess = [p for p in catalog if p["is_fullaccess"] and not p["is_service_role"]]
    admin     = [p for p in catalog if p["is_admin"] and not p["is_service_role"]]
    mixed     = [p for p in catalog
                 if not p["is_readonly"] and not p["is_fullaccess"]
                 and not p["is_admin"] and not p["is_service_role"]]

    if len(readonly) < 10:
        readonly = [p for p in catalog if not p["is_service_role"]][:60]
    if len(admin) < 2:
        admin = [{"name": "AdministratorAccess",
                  "arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                  "is_admin": True, "is_readonly": False,
                  "is_fullaccess": False, "is_service_role": False}]
    if not fullaccess:
        fullaccess = [p for p in catalog if "full" in p["name"].lower()][:10]
    if not mixed:
        mixed = readonly[:20]

    user_snapshots = {}
    labels = []

    print(f"  Generating 150 stable users...")
    for i in range(150):
        name = f"User_Stable_{i:03d}"
        n_pol = random.choices([1, 2, 3], weights=[20, 45, 35])[0]
        policies = pick_policies(readonly, n_pol, is_readonly=True)
        user_snapshots[name] = {s: list(policies) for s in range(1, NUM_SNAPSHOTS + 1)}
        labels.append((name, "Stable"))

    print(f"  Generating 15 organic-growth users...")
    for i in range(15):
        name = f"User_Organic_{i:02d}"
        initial = pick_policies(readonly, random.randint(1, 2), is_readonly=True)
        extra = pick_policies(readonly, 1, is_readonly=True)
        user_snapshots[name] = {
            1: list(initial),
            2: list(initial),
            3: initial + extra,
            4: initial + extra,
        }
        labels.append((name, "Organic"))

    print(f"  Injecting 4 SlowCreep drift anomalies...")
    for i in range(4):
        name = f"DRIFT_SlowCreep_{i:02d}"
        p1 = pick_policies(readonly, 1, is_readonly=True)
        p2 = pick_policies(readonly, 1, is_readonly=True)
        p3 = pick_policies(mixed, 1, is_readonly=False)

        admin_p = random.choice(admin)
        p4 = [(admin_p["name"], admin_p["arn"],
               ["iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateRole",
                "sts:AssumeRole", "iam:PassRole", "ec2:RunInstances"])]

        user_snapshots[name] = {
            1: p1,
            2: p1 + p2,
            3: p1 + p2 + p3,
            4: p1 + p2 + p3 + p4,
        }
        labels.append((name, "SlowCreep"))

    print(f"  Injecting 3 RapidEscalation drift anomalies...")
    for i in range(3):
        name = f"DRIFT_RapidEscalation_{i:02d}"
        initial = pick_policies(readonly, 2, is_readonly=True)

        write_burst = pick_policies(
            fullaccess if fullaccess else readonly, 2,
            is_readonly=False, is_fullaccess=bool(fullaccess),
        )

        admin_p = random.choice(admin)
        iam_p = {"name": "IAMFullAccess",
                 "arn": "arn:aws:iam::aws:policy/IAMFullAccess"}
        admin_burst = [
            (admin_p["name"], admin_p["arn"], ["*"]),
            (iam_p["name"], iam_p["arn"],
             ["iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateRole",
              "iam:PassRole", "iam:DeleteUser"]),
        ]

        user_snapshots[name] = {
            1: list(initial),
            2: list(initial),
            3: initial + write_burst,
            4: initial + write_burst + admin_burst,
        }
        labels.append((name, "RapidEscalation"))

    print(f"  Injecting 3 SuddenAdmin drift anomalies...")
    for i in range(3):
        name = f"DRIFT_SuddenAdmin_{i:02d}"
        initial = pick_policies(readonly, 2, is_readonly=True)

        admin_p = random.choice(admin)
        admin_policy = [(admin_p["name"], admin_p["arn"], ["*"])]

        user_snapshots[name] = {
            1: list(initial),
            2: list(initial),
            3: list(initial),
            4: initial + admin_policy,
        }
        labels.append((name, "SuddenAdmin"))

    print(f"  Injecting 2 DataAggregator drift anomalies...")
    for i in range(2):
        name = f"DRIFT_DataAggregator_{i:02d}"

        s3_read = [("AmazonS3ReadOnlyAccess",
                     "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
                     ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"])]
        rds_read = [("AmazonRDSReadOnlyAccess",
                      "arn:aws:iam::aws:policy/AmazonRDSReadOnlyAccess",
                      ["rds:DescribeDBInstances", "rds:DescribeDBClusters",
                       "rds:ListTagsForResource"])]
        dynamo_read = [("AmazonDynamoDBReadOnlyAccess",
                         "arn:aws:iam::aws:policy/AmazonDynamoDBReadOnlyAccess",
                         ["dynamodb:GetItem", "dynamodb:Scan", "dynamodb:Query",
                          "dynamodb:DescribeTable"])]

        s3_write = [("AmazonS3FullAccess",
                      "arn:aws:iam::aws:policy/AmazonS3FullAccess",
                      ["s3:GetObject", "s3:PutObject", "s3:DeleteObject",
                       "s3:ListBucket", "s3:CreateBucket"])]
        rds_write = [("AmazonRDSFullAccess",
                       "arn:aws:iam::aws:policy/AmazonRDSFullAccess",
                       ["rds:DescribeDBInstances", "rds:CreateDBInstance",
                        "rds:DeleteDBInstance", "rds:ModifyDBInstance"])]
        dynamo_write = [("AmazonDynamoDBFullAccess",
                          "arn:aws:iam::aws:policy/AmazonDynamoDBFullAccess",
                          ["dynamodb:GetItem", "dynamodb:PutItem",
                           "dynamodb:DeleteItem", "dynamodb:Scan",
                           "dynamodb:CreateTable"])]

        user_snapshots[name] = {
            1: s3_read,
            2: s3_read + rds_read,
            3: s3_read + rds_read + dynamo_read,
            4: s3_write + rds_write + dynamo_write,
        }
        labels.append((name, "DataAggregator"))

    return user_snapshots, labels


# ─────────────────────────────────────────────────────────────────────
# Configurable generator (new — supports 8+ snapshots)
# ─────────────────────────────────────────────────────────────────────

def _prepare_catalog_pools(catalog):
    """Split the catalog into policy pools for use by generators."""
    readonly = [p for p in catalog if p["is_readonly"] and not p["is_service_role"]]
    fullaccess = [p for p in catalog if p["is_fullaccess"] and not p["is_service_role"]]
    admin = [p for p in catalog if p["is_admin"] and not p["is_service_role"]]
    mixed = [p for p in catalog
             if not p["is_readonly"] and not p["is_fullaccess"]
             and not p["is_admin"] and not p["is_service_role"]]

    if len(readonly) < 10:
        readonly = [p for p in catalog if not p["is_service_role"]][:60]
    if len(admin) < 2:
        admin = [{"name": "AdministratorAccess",
                  "arn": "arn:aws:iam::aws:policy/AdministratorAccess",
                  "is_admin": True, "is_readonly": False,
                  "is_fullaccess": False, "is_service_role": False}]
    if not fullaccess:
        fullaccess = [p for p in catalog if "full" in p["name"].lower()][:10]
    if not mixed:
        mixed = readonly[:20]

    return {
        "readonly": readonly,
        "fullaccess": fullaccess,
        "admin": admin,
        "mixed": mixed,
    }


def _generate_stable_users(pools, n_stable, n_snapshots):
    """Generate stable users with identical policies across all snapshots."""
    user_snapshots = {}
    labels = []

    for i in range(n_stable):
        name = f"User_Stable_{i:04d}"
        n_pol = random.choices([1, 2, 3], weights=[20, 45, 35])[0]
        policies = pick_policies(pools["readonly"], n_pol, is_readonly=True)
        user_snapshots[name] = {s: list(policies) for s in range(1, n_snapshots + 1)}
        labels.append((name, "Stable"))

    return user_snapshots, labels


def _generate_organic_users(pools, n_organic, n_snapshots):
    """Generate organic-change users with minor legitimate privilege changes.

    Organic users gain 1-2 read-only policies at random snapshots.
    Some organic users also gain a mixed (read+write) policy to create
    realistic feature overlap with early-stage anomalies.
    """
    user_snapshots = {}
    labels = []

    for i in range(n_organic):
        name = f"User_Organic_{i:03d}"
        initial = pick_policies(pools["readonly"], random.randint(1, 2), is_readonly=True)

        # Pick 1-2 snapshots to add policies (not the first snapshot)
        possible_change_points = list(range(2, n_snapshots + 1))
        n_changes = random.choices([1, 2], weights=[60, 40])[0]
        change_snapshots = sorted(random.sample(
            possible_change_points, min(n_changes, len(possible_change_points))
        ))

        # Generate extra policies — occasionally a mixed policy for overlap
        extras = []
        for _ in range(n_changes):
            if random.random() < 0.2 and pools["mixed"]:
                # 20% chance of a mixed policy (read+write) — creates feature overlap
                extras.append(pick_policies(pools["mixed"], 1, is_readonly=False))
            else:
                extras.append(pick_policies(pools["readonly"], 1, is_readonly=True))

        # Build per-snapshot policies
        current_policies = list(initial)
        snap_dict = {}
        change_idx = 0
        for s in range(1, n_snapshots + 1):
            if change_idx < len(change_snapshots) and s == change_snapshots[change_idx]:
                current_policies = current_policies + extras[change_idx]
                change_idx += 1
            snap_dict[s] = list(current_policies)

        user_snapshots[name] = snap_dict
        labels.append((name, "Organic"))

    return user_snapshots, labels


def _generate_slow_creep(pools, n_count, n_snapshots):
    """SlowCreep: gradual privilege increase across multiple snapshots.

    Starts at an early snapshot and adds 1 policy every 1-2 snapshots,
    culminating in admin-level access.
    """
    user_snapshots = {}
    labels = []
    anomaly_schedule = []

    for i in range(n_count):
        name = f"DRIFT_SlowCreep_{i:02d}"

        # Start adding policies between snapshot 2 and halfway through
        start_snap = random.randint(2, max(2, n_snapshots // 2))

        # Initial baseline: 1 read-only policy
        initial = pick_policies(pools["readonly"], 1, is_readonly=True)

        # Policies to add gradually
        additions = []
        additions.append(pick_policies(pools["readonly"], 1, is_readonly=True))
        additions.append(pick_policies(pools["mixed"], 1, is_readonly=False))

        # More mixed/write policies for longer sequences
        n_extra = max(1, (n_snapshots - start_snap) // 2 - 1)
        for _ in range(n_extra):
            if random.random() < 0.5 and pools["fullaccess"]:
                additions.append(pick_policies(pools["fullaccess"], 1,
                                               is_readonly=False, is_fullaccess=True))
            else:
                additions.append(pick_policies(pools["mixed"], 1, is_readonly=False))

        # Final admin escalation
        admin_p = random.choice(pools["admin"])
        admin_addition = [(admin_p["name"], admin_p["arn"],
                           ["iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateRole",
                            "sts:AssumeRole", "iam:PassRole", "ec2:RunInstances"])]
        additions.append(admin_addition)

        # Schedule additions across snapshots
        available_snaps = list(range(start_snap, n_snapshots + 1))
        # Space additions evenly across available snapshots
        if len(additions) <= len(available_snaps):
            step = max(1, len(available_snaps) // len(additions))
            add_snaps = []
            for j in range(len(additions)):
                idx = min(j * step, len(available_snaps) - 1)
                add_snaps.append(available_snaps[idx])
            # Ensure last addition is at or before final snapshot
            add_snaps[-1] = min(add_snaps[-1], n_snapshots)
        else:
            # More additions than snapshots — pack them
            add_snaps = available_snaps[:len(additions)]

        # Build per-snapshot policies
        current = list(initial)
        snap_dict = {}
        add_idx = 0
        first_abnormal = None
        for s in range(1, n_snapshots + 1):
            if add_idx < len(add_snaps) and s == add_snaps[add_idx]:
                current = current + additions[add_idx]
                if first_abnormal is None:
                    first_abnormal = s
                add_idx += 1
            snap_dict[s] = list(current)

        user_snapshots[name] = snap_dict
        labels.append((name, "SlowCreep"))
        anomaly_schedule.append({
            "entity": name,
            "type": "SlowCreep",
            "first_abnormal_snapshot": first_abnormal or start_snap,
            "snapshots_affected": list(range(first_abnormal or start_snap, n_snapshots + 1)),
        })

    return user_snapshots, labels, anomaly_schedule


def _generate_rapid_escalation(pools, n_count, n_snapshots):
    """RapidEscalation: normal for ~60% of snapshots, then burst in 2-3 consecutive snapshots."""
    user_snapshots = {}
    labels = []
    anomaly_schedule = []

    for i in range(n_count):
        name = f"DRIFT_RapidEscalation_{i:02d}"

        # Normal period: first ~60-75% of snapshots
        burst_start = max(3, int(n_snapshots * random.uniform(0.55, 0.75)))
        initial = pick_policies(pools["readonly"], 2, is_readonly=True)

        # Burst phase: write + admin in 2-3 consecutive snapshots
        write_burst = pick_policies(
            pools["fullaccess"] if pools["fullaccess"] else pools["readonly"], 2,
            is_readonly=False, is_fullaccess=bool(pools["fullaccess"]),
        )

        admin_p = random.choice(pools["admin"])
        iam_p = {"name": "IAMFullAccess",
                 "arn": "arn:aws:iam::aws:policy/IAMFullAccess"}
        admin_burst = [
            (admin_p["name"], admin_p["arn"], ["*"]),
            (iam_p["name"], iam_p["arn"],
             ["iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateRole",
              "iam:PassRole", "iam:DeleteUser"]),
        ]

        # Build per-snapshot policies
        snap_dict = {}
        burst_mid = min(burst_start + 1, n_snapshots)
        for s in range(1, n_snapshots + 1):
            if s < burst_start:
                snap_dict[s] = list(initial)
            elif s == burst_start:
                snap_dict[s] = initial + write_burst
            else:
                snap_dict[s] = initial + write_burst + admin_burst

        user_snapshots[name] = snap_dict
        labels.append((name, "RapidEscalation"))
        anomaly_schedule.append({
            "entity": name,
            "type": "RapidEscalation",
            "first_abnormal_snapshot": burst_start,
            "snapshots_affected": list(range(burst_start, n_snapshots + 1)),
        })

    return user_snapshots, labels, anomaly_schedule


def _generate_sudden_admin(pools, n_count, n_snapshots):
    """SuddenAdmin: normal for most snapshots, then abrupt admin grant at a single snapshot.

    The admin grant snapshot is randomized — not always the last snapshot.
    """
    user_snapshots = {}
    labels = []
    anomaly_schedule = []

    for i in range(n_count):
        name = f"DRIFT_SuddenAdmin_{i:02d}"
        initial = pick_policies(pools["readonly"], 2, is_readonly=True)

        admin_p = random.choice(pools["admin"])
        admin_policy = [(admin_p["name"], admin_p["arn"], ["*"])]

        # Admin grant happens at 75-100% of the way through snapshots
        grant_snap = random.randint(max(3, int(n_snapshots * 0.7)), n_snapshots)

        snap_dict = {}
        for s in range(1, n_snapshots + 1):
            if s < grant_snap:
                snap_dict[s] = list(initial)
            else:
                snap_dict[s] = initial + admin_policy

        user_snapshots[name] = snap_dict
        labels.append((name, "SuddenAdmin"))
        anomaly_schedule.append({
            "entity": name,
            "type": "SuddenAdmin",
            "first_abnormal_snapshot": grant_snap,
            "snapshots_affected": list(range(grant_snap, n_snapshots + 1)),
        })

    return user_snapshots, labels, anomaly_schedule


def _generate_data_aggregator(pools, n_count, n_snapshots):
    """DataAggregator: progressive accumulation of access to data services.

    Spreads data service accumulation across 4-6 snapshots, starting with
    read access and progressively upgrading to write access.
    """
    user_snapshots = {}
    labels = []
    anomaly_schedule = []

    data_services_read = [
        ("AmazonS3ReadOnlyAccess",
         "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
         ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"]),
        ("AmazonRDSReadOnlyAccess",
         "arn:aws:iam::aws:policy/AmazonRDSReadOnlyAccess",
         ["rds:DescribeDBInstances", "rds:DescribeDBClusters",
          "rds:ListTagsForResource"]),
        ("AmazonDynamoDBReadOnlyAccess",
         "arn:aws:iam::aws:policy/AmazonDynamoDBReadOnlyAccess",
         ["dynamodb:GetItem", "dynamodb:Scan", "dynamodb:Query",
          "dynamodb:DescribeTable"]),
        ("AmazonRedshiftReadOnlyAccess",
         "arn:aws:iam::aws:policy/AmazonRedshiftReadOnlyAccess",
         ["redshift:DescribeClusters", "redshift:DescribeClusterSnapshots",
          "redshift:DescribeClusterSubnetGroups"]),
    ]

    data_services_write = [
        ("AmazonS3FullAccess",
         "arn:aws:iam::aws:policy/AmazonS3FullAccess",
         ["s3:GetObject", "s3:PutObject", "s3:DeleteObject",
          "s3:ListBucket", "s3:CreateBucket"]),
        ("AmazonRDSFullAccess",
         "arn:aws:iam::aws:policy/AmazonRDSFullAccess",
         ["rds:DescribeDBInstances", "rds:CreateDBInstance",
          "rds:DeleteDBInstance", "rds:ModifyDBInstance"]),
        ("AmazonDynamoDBFullAccess",
         "arn:aws:iam::aws:policy/AmazonDynamoDBFullAccess",
         ["dynamodb:GetItem", "dynamodb:PutItem",
          "dynamodb:DeleteItem", "dynamodb:Scan",
          "dynamodb:CreateTable"]),
        ("AmazonRedshiftFullAccess",
         "arn:aws:iam::aws:policy/AmazonRedshiftFullAccess",
         ["redshift:DescribeClusters", "redshift:CreateCluster",
          "redshift:DeleteCluster", "redshift:ModifyCluster"]),
    ]

    for i in range(n_count):
        name = f"DRIFT_DataAggregator_{i:02d}"

        # Start accumulating at snapshot 2-3
        start_snap = random.randint(2, max(2, n_snapshots // 3))

        # Build accumulation schedule across available snapshots
        available_snaps = list(range(start_snap, n_snapshots + 1))
        n_services = len(data_services_read)

        # Phase 1: Accumulate read access to services (1 per snapshot)
        # Phase 2: Upgrade to write access (replace read with write)
        phases = []
        # Add read services one by one
        for j in range(n_services):
            phases.append(("add_read", j))
        # Upgrade to write (replace all reads with writes)
        phases.append(("upgrade_write", None))

        # Map phases to snapshots
        if len(phases) <= len(available_snaps):
            step = max(1, len(available_snaps) // len(phases))
            phase_snaps = []
            for j in range(len(phases)):
                idx = min(j * step, len(available_snaps) - 1)
                phase_snaps.append(available_snaps[idx])
        else:
            phase_snaps = available_snaps[:len(phases)]

        # Build per-snapshot policies
        current_reads = []
        snap_dict = {}
        write_mode = False
        phase_idx = 0

        for s in range(1, n_snapshots + 1):
            while phase_idx < len(phase_snaps) and s == phase_snaps[phase_idx]:
                action, svc_idx = phases[phase_idx]
                if action == "add_read":
                    current_reads.append(data_services_read[svc_idx])
                elif action == "upgrade_write":
                    write_mode = True
                phase_idx += 1

            if write_mode:
                # Replace with write versions of all accumulated services
                write_policies = []
                for j in range(len(current_reads)):
                    if j < len(data_services_write):
                        write_policies.append(data_services_write[j])
                snap_dict[s] = [tuple(p) for p in write_policies]
            else:
                snap_dict[s] = [tuple(p) for p in current_reads] if current_reads else \
                    [tuple(data_services_read[0])]

        # Ensure snapshot 1 has at least the first read service
        if not snap_dict.get(1):
            snap_dict[1] = [tuple(data_services_read[0])]

        user_snapshots[name] = snap_dict
        labels.append((name, "DataAggregator"))
        anomaly_schedule.append({
            "entity": name,
            "type": "DataAggregator",
            "first_abnormal_snapshot": start_snap,
            "snapshots_affected": list(range(start_snap, n_snapshots + 1)),
        })

    return user_snapshots, labels, anomaly_schedule


def generate_temporal_datasets_configurable(
    catalog, seed=42, n_snapshots=8, n_normal=200, n_organic=20,
    n_slow_creep=3, n_rapid_escalation=3, n_sudden_admin=3,
    n_data_aggregator=3,
):
    """Generate a configurable temporal dataset with n_snapshots snapshots.

    Parameters
    ----------
    catalog : list
        AWS managed policy catalog.
    seed : int
        Random seed for reproducibility.
    n_snapshots : int
        Number of temporal snapshots (≥4).
    n_normal : int
        Number of stable (no-change) entities.
    n_organic : int
        Number of organic-change entities (legitimate changes, not anomalous).
    n_slow_creep : int
        Number of SlowCreep anomaly instances.
    n_rapid_escalation : int
        Number of RapidEscalation anomaly instances.
    n_sudden_admin : int
        Number of SuddenAdmin anomaly instances.
    n_data_aggregator : int
        Number of DataAggregator anomaly instances.

    Returns
    -------
    user_snapshots : dict
        Mapping of entity name → {snapshot_id → [(policy_name, policy_arn, actions)]}.
    labels : list
        List of (entity_name, label_type) tuples.
    anomaly_schedule : list
        List of dicts describing when each anomaly begins/evolves.
    config : dict
        Configuration parameters used for this generation.
    """
    random.seed(seed)
    pools = _prepare_catalog_pools(catalog)

    all_snapshots = {}
    all_labels = []
    all_schedule = []

    # Stable users
    print(f"  Generating {n_normal} stable users...")
    snaps, labels = _generate_stable_users(pools, n_normal, n_snapshots)
    all_snapshots.update(snaps)
    all_labels.extend(labels)

    # Organic-change users
    print(f"  Generating {n_organic} organic-growth users...")
    snaps, labels = _generate_organic_users(pools, n_organic, n_snapshots)
    all_snapshots.update(snaps)
    all_labels.extend(labels)

    # Anomalies
    if n_slow_creep > 0:
        print(f"  Injecting {n_slow_creep} SlowCreep drift anomalies...")
        snaps, labels, schedule = _generate_slow_creep(pools, n_slow_creep, n_snapshots)
        all_snapshots.update(snaps)
        all_labels.extend(labels)
        all_schedule.extend(schedule)

    if n_rapid_escalation > 0:
        print(f"  Injecting {n_rapid_escalation} RapidEscalation drift anomalies...")
        snaps, labels, schedule = _generate_rapid_escalation(
            pools, n_rapid_escalation, n_snapshots)
        all_snapshots.update(snaps)
        all_labels.extend(labels)
        all_schedule.extend(schedule)

    if n_sudden_admin > 0:
        print(f"  Injecting {n_sudden_admin} SuddenAdmin drift anomalies...")
        snaps, labels, schedule = _generate_sudden_admin(
            pools, n_sudden_admin, n_snapshots)
        all_snapshots.update(snaps)
        all_labels.extend(labels)
        all_schedule.extend(schedule)

    if n_data_aggregator > 0:
        print(f"  Injecting {n_data_aggregator} DataAggregator drift anomalies...")
        snaps, labels, schedule = _generate_data_aggregator(
            pools, n_data_aggregator, n_snapshots)
        all_snapshots.update(snaps)
        all_labels.extend(labels)
        all_schedule.extend(schedule)

    config = {
        "seed": seed,
        "n_snapshots": n_snapshots,
        "n_normal": n_normal,
        "n_organic": n_organic,
        "n_slow_creep": n_slow_creep,
        "n_rapid_escalation": n_rapid_escalation,
        "n_sudden_admin": n_sudden_admin,
        "n_data_aggregator": n_data_aggregator,
        "total_entities": len(all_labels),
        "total_anomalies": n_slow_creep + n_rapid_escalation + n_sudden_admin + n_data_aggregator,
    }

    return all_snapshots, all_labels, all_schedule, config


# ─────────────────────────────────────────────────────────────────────
# Write functions
# ─────────────────────────────────────────────────────────────────────

def write_snapshot_csvs(user_snapshots, labels, output_dir, n_snapshots):
    """Write snapshot CSVs and labels to output_dir."""
    os.makedirs(output_dir, exist_ok=True)

    fieldnames = [
        "EntityName", "EntityArn", "EntityType",
        "PolicyArn", "PolicyName", "Effect", "Action", "Resource",
    ]

    snapshot_paths = []
    for snap_id in range(1, n_snapshots + 1):
        path = os.path.join(output_dir, f"snapshot_{snap_id}.csv")
        rows = []
        for user_name, snapshots in user_snapshots.items():
            if snap_id in snapshots:
                policies = snapshots[snap_id]
                rows.extend(generate_rows_for_user(user_name, "User", policies))

        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

        snapshot_paths.append(path)
        print(f"    Snapshot {snap_id}: {len(rows):>5} rows, "
              f"{len(user_snapshots)} users → {os.path.basename(path)}")

    labels_path = os.path.join(output_dir, "temporal_labels.csv")
    with open(labels_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["EntityName", "DriftType", "IsDrifting"])
        for name, dtype in labels:
            is_drift = 0 if dtype in ("Stable", "Organic") else 1
            writer.writerow([name, dtype, is_drift])

    return snapshot_paths, labels_path


def write_dataset_metadata(config, anomaly_schedule, labels, output_dir):
    """Write machine-readable dataset metadata JSON."""
    type_counts = defaultdict(int)
    for _, dtype in labels:
        type_counts[dtype] += 1

    n_anomalies = config["total_anomalies"]
    n_total = config["total_entities"]
    n_normal = type_counts.get("Stable", 0) + type_counts.get("Organic", 0)

    metadata = {
        "dataset_type": "temporal",
        "generation_timestamp": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "parameters": config,
        "summary": {
            "total_entities": n_total,
            "normal_entities": type_counts.get("Stable", 0),
            "organic_change_entities": type_counts.get("Organic", 0),
            "anomalous_entities": n_anomalies,
            "n_snapshots": config["n_snapshots"],
            "random_seed": config["seed"],
            "anomaly_rate": round(n_anomalies / max(n_total, 1), 4),
            "class_balance": {
                "normal_ratio": round(n_normal / max(n_total, 1), 4),
                "anomaly_ratio": round(n_anomalies / max(n_total, 1), 4),
            },
        },
        "anomaly_type_counts": {
            "SlowCreep": type_counts.get("SlowCreep", 0),
            "RapidEscalation": type_counts.get("RapidEscalation", 0),
            "SuddenAdmin": type_counts.get("SuddenAdmin", 0),
            "DataAggregator": type_counts.get("DataAggregator", 0),
        },
        "entity_type_counts": dict(type_counts),
        "anomaly_schedule": anomaly_schedule,
    }

    path = os.path.join(output_dir, "dataset_metadata.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)

    print(f"    Metadata saved: {os.path.basename(path)}")
    return path


def print_summary(labels, n_snapshots=None):
    type_counts = defaultdict(int)
    for _, dtype in labels:
        type_counts[dtype] += 1

    total = len(labels)
    normal_count = type_counts.get("Stable", 0) + type_counts.get("Organic", 0)
    drift_count = total - normal_count

    snap_str = f" ({n_snapshots} snapshots)" if n_snapshots else ""

    print(f"\n  {C.BOLD}┌──────────────────────────────────────────────────┐{C.RESET}")
    print(f"  {C.BOLD}│  Temporal Dataset Summary{snap_str:<23}│{C.RESET}")
    print(f"  {C.BOLD}├──────────────────────────────────────────────────┤{C.RESET}")
    print(f"  │  Total users:          {total:<25}│")
    print(f"  │  {C.GREEN}Normal (Stable):       {type_counts.get('Stable', 0):<25}{C.RESET}│")
    print(f"  │  {C.GREEN}Normal (Organic):      {type_counts.get('Organic', 0):<25}{C.RESET}│")
    print(f"  │  {C.RED}Drifting (anomaly):    {drift_count:<25}{C.RESET}│")
    print(f"  │  Drift rate:           {drift_count/total*100:.1f}%{' '*(22-len(f'{drift_count/total*100:.1f}%'))}│")
    print(f"  {C.BOLD}├──────────────────────────────────────────────────┤{C.RESET}")
    print(f"  │  {C.BOLD}Drift Breakdown:{C.RESET}                                 │")
    for dtype in ["SlowCreep", "RapidEscalation", "SuddenAdmin", "DataAggregator"]:
        count = type_counts.get(dtype, 0)
        if count > 0:
            print(f"  │    {C.YELLOW}{dtype:<22}{C.RESET} {count:>3} users          │")
    print(f"  {C.BOLD}└──────────────────────────────────────────────────┘{C.RESET}")

    print(f"\n  {C.DIM}Drift patterns:{C.RESET}")
    print(f"  {C.DIM}  SlowCreep:        Gradual +1 policy every 1-2 snapshots{C.RESET}")
    print(f"  {C.DIM}  RapidEscalation:  Normal early, burst in 2-3 snapshots{C.RESET}")
    print(f"  {C.DIM}  SuddenAdmin:      Normal then abrupt admin grant{C.RESET}")
    print(f"  {C.DIM}  DataAggregator:   Read→read→...→WRITE across data stores{C.RESET}")


# ─────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────

def main():
    parser = argparse.ArgumentParser(
        description="IAM-Audit Temporal Dataset Generator",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Examples:
  # Original 4-snapshot dataset (backward compatible)
  python temporal_generator.py --legacy

  # 8-snapshot benchmark with defaults
  python temporal_generator.py --snapshots 8

  # Fully configured benchmark
  python temporal_generator.py --snapshots 8 --normal 200 --organic 20 \\
      --anomalies-per-type 5 --seed 42 --output-dir Datasets/Temporal_v2

  # Custom per-type counts
  python temporal_generator.py --snapshots 8 --normal 200 --organic 20 \\
      --slow-creep 6 --rapid-escalation 4 --sudden-admin 4 --data-aggregator 3

  # Generate train/val/test split
  python temporal_generator.py --snapshots 8 --normal 200 --organic 20 \\
      --anomalies-per-type 5 --split --seed 42
""",
    )

    parser.add_argument("--legacy", action="store_true",
                        help="Generate original 4-snapshot dataset (backward compatible)")
    parser.add_argument("--snapshots", type=int, default=8,
                        help="Number of temporal snapshots (default: 8)")
    parser.add_argument("--normal", type=int, default=200,
                        help="Number of stable (no-change) entities (default: 200)")
    parser.add_argument("--organic", type=int, default=20,
                        help="Number of organic-change entities (default: 20)")
    parser.add_argument("--anomalies-per-type", type=int, default=None,
                        help="Number of anomaly instances per type (overrides individual counts)")
    parser.add_argument("--slow-creep", type=int, default=3,
                        help="Number of SlowCreep anomalies (default: 3)")
    parser.add_argument("--rapid-escalation", type=int, default=3,
                        help="Number of RapidEscalation anomalies (default: 3)")
    parser.add_argument("--sudden-admin", type=int, default=3,
                        help="Number of SuddenAdmin anomalies (default: 3)")
    parser.add_argument("--data-aggregator", type=int, default=3,
                        help="Number of DataAggregator anomalies (default: 3)")
    parser.add_argument("--seed", type=int, default=42,
                        help="Random seed (default: 42)")
    parser.add_argument("--output-dir", type=str, default=None,
                        help="Output directory (default: Datasets/Temporal for legacy, "
                             "Datasets/Temporal_v2 for configurable)")
    parser.add_argument("--split", action="store_true",
                        help="Generate train/val/test split with different seeds")

    args = parser.parse_args()

    print(f"\n{C.BOLD}{C.BLUE}{'=' * 60}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}  IAM-Audit — Temporal Dataset Generator{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}{'=' * 60}{C.RESET}")

    if not os.path.exists(CATALOG_PATH):
        print(f"\n  {C.RED}ERROR: AWS catalog not found at {CATALOG_PATH}{C.RESET}")
        sys.exit(1)

    catalog = load_aws_catalog(CATALOG_PATH)
    print(f"\n  Loaded {len(catalog)} AWS managed policies from catalog")

    if args.legacy:
        # ── Legacy mode: exact reproduction of original behavior ──
        output_dir = args.output_dir or DEFAULT_OUTPUT_DIR

        print(f"\n  {C.CYAN}── Generating 4 temporal snapshots (LEGACY mode) ──{C.RESET}")
        user_snapshots, labels = generate_temporal_datasets_legacy(catalog, seed=args.seed)

        print(f"\n  {C.CYAN}── Writing CSVs ──{C.RESET}")
        snapshot_paths, labels_path = write_snapshot_csvs(
            user_snapshots, labels, output_dir, NUM_SNAPSHOTS)

        print_summary(labels, n_snapshots=NUM_SNAPSHOTS)

        print(f"\n  {C.BOLD}Run temporal analysis:{C.RESET}")
        print(f"    python temporal_detector.py")
        print(f"    python temporal_detector.py --snapshots {output_dir}")
        print()
        return

    # ── Configurable mode ──
    if args.anomalies_per_type is not None:
        n_sc = n_re = n_sa = n_da = args.anomalies_per_type
    else:
        n_sc = args.slow_creep
        n_re = args.rapid_escalation
        n_sa = args.sudden_admin
        n_da = args.data_aggregator

    if args.split:
        # Generate train / val / test with different seeds
        base_dir = args.output_dir or os.path.join(SCRIPT_DIR, "Datasets", "Temporal_v2")
        splits = [
            ("train", args.seed),
            ("val", args.seed + 1000),
            ("test", args.seed + 2000),
        ]

        for split_name, split_seed in splits:
            split_dir = os.path.join(base_dir, split_name)
            print(f"\n  {C.CYAN}── Generating {split_name} split "
                  f"(seed={split_seed}, {args.snapshots} snapshots) ──{C.RESET}")

            user_snapshots, labels, schedule, config = \
                generate_temporal_datasets_configurable(
                    catalog, seed=split_seed, n_snapshots=args.snapshots,
                    n_normal=args.normal, n_organic=args.organic,
                    n_slow_creep=n_sc, n_rapid_escalation=n_re,
                    n_sudden_admin=n_sa, n_data_aggregator=n_da,
                )
            config["split"] = split_name
            config["purpose"] = split_name

            print(f"\n  {C.CYAN}── Writing {split_name} CSVs ──{C.RESET}")
            write_snapshot_csvs(user_snapshots, labels, split_dir, args.snapshots)
            write_dataset_metadata(config, schedule, labels, split_dir)
            print_summary(labels, n_snapshots=args.snapshots)

        print(f"\n  {C.BOLD}Train/Val/Test splits generated in: {base_dir}{C.RESET}")
        print(f"\n  {C.DIM}Usage:{C.RESET}")
        print(f"    Tune alpha on:   {os.path.join(base_dir, 'train')}")
        print(f"    Validate on:     {os.path.join(base_dir, 'val')}")
        print(f"    Final report on: {os.path.join(base_dir, 'test')}")
        print()
        return

    # Single dataset generation
    output_dir = args.output_dir or os.path.join(SCRIPT_DIR, "Datasets", "Temporal_v2")

    print(f"\n  {C.CYAN}── Generating {args.snapshots} temporal snapshots ──{C.RESET}")
    user_snapshots, labels, schedule, config = \
        generate_temporal_datasets_configurable(
            catalog, seed=args.seed, n_snapshots=args.snapshots,
            n_normal=args.normal, n_organic=args.organic,
            n_slow_creep=n_sc, n_rapid_escalation=n_re,
            n_sudden_admin=n_sa, n_data_aggregator=n_da,
        )

    print(f"\n  {C.CYAN}── Writing CSVs ──{C.RESET}")
    write_snapshot_csvs(user_snapshots, labels, output_dir, args.snapshots)
    write_dataset_metadata(config, schedule, labels, output_dir)

    print_summary(labels, n_snapshots=args.snapshots)

    print(f"\n  {C.BOLD}Run temporal analysis:{C.RESET}")
    print(f"    python temporal_detector.py --snapshots {output_dir}")
    print(f"\n  {C.BOLD}Run research evaluation:{C.RESET}")
    print(f"    python research_evaluation.py temporal --snapshot-dir {output_dir}")
    print()


if __name__ == "__main__":
    main()
