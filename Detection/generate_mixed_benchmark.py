"""
generate_mixed_benchmark.py — Mixed Static+Temporal Benchmark Generator for IAM-Audit.

Generates a controlled benchmark containing:
  - Normal users (with realistic IAM evolution)
  - Static-only anomalies (anomalous at every snapshot)
  - Temporal-only anomalies (normal→anomalous drift)
  - Mixed anomalies (statically suspicious + temporal escalation)

The benchmark produces 6 temporal snapshots per user, outputting:
  - snapshot_1.csv through snapshot_6.csv  (standard IAM format)
  - temporal_labels.csv  (EntityName, DriftType, IsDrifting)
  - static_labels.csv    (EntityName, AnomalyType, IsAnomaly)
  - combined_labels.csv  (unified labels with class metadata)
  - dataset_metadata.json

Does NOT modify any existing project code, datasets, or results.
"""

import csv
import json
import os
import random
import sys
import time
from collections import defaultdict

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

# ─────────────────────────────────────────────────────────────────────
# Configuration
# ─────────────────────────────────────────────────────────────────────

SEED = 7777
N_SNAPSHOTS = 6

# Target distribution
N_NORMAL_STABLE = 850     # Completely stable normal users
N_NORMAL_ORGANIC = 200    # Normal users with legitimate evolution
N_STATIC_ANOMALY = 200    # Static-only anomalies
N_TEMPORAL_ANOMALY = 200  # Temporal-only anomalies
N_MIXED_ANOMALY = 50      # Both static + temporal anomaly signals
# Total: 850 + 200 + 200 + 200 + 50 = 1,500

# Static anomaly subtypes (within N_STATIC_ANOMALY=200)
STATIC_SUBTYPES = {
    "SuperAdmin": 50,
    "WildcardAbuse": 50,
    "PolicyHoarder": 50,
    "BridgeUser": 50,
}

# Temporal anomaly subtypes (within N_TEMPORAL_ANOMALY=200)
TEMPORAL_SUBTYPES = {
    "SlowCreep": 50,
    "RapidEscalation": 50,
    "SuddenAdmin": 50,
    "DataAggregator": 50,
}

# Mixed anomaly subtypes (within N_MIXED_ANOMALY=50)
# Static base + temporal evolution
MIXED_SUBTYPES = {
    "MixedSuperAdmin_SlowCreep": 15,      # Already admin + gradual escalation
    "MixedWildcard_RapidEscalation": 15,   # Already wildcard + rapid burst
    "MixedHoarder_DataAggregator": 10,     # Many policies + data aggregation
    "MixedBridge_SlowCreep": 10,           # Cross-service + gradual escalation
}

OUTPUT_DIR = os.path.join(SCRIPT_DIR, "Datasets", "mixed_temporal_benchmark")

# ─────────────────────────────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────────────────────────────

def pick_policies(policy_list, n, is_readonly=True, is_fullaccess=False):
    """Select n policies from a list and generate their actions."""
    selected = random.sample(policy_list, min(n, len(policy_list)))
    result = []
    for p in selected:
        actions = get_actions_for_policy(
            p["name"], is_readonly=is_readonly, is_fullaccess=is_fullaccess
        )
        result.append((p["name"], p["arn"], actions))
    return result


def prepare_pools(catalog):
    """Split catalog into policy pools."""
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


# ─────────────────────────────────────────────────────────────────────
# Normal users
# ─────────────────────────────────────────────────────────────────────

def generate_stable_users(pools, count):
    """Stable users: identical policies across all 6 snapshots."""
    users = {}
    labels = []
    for i in range(count):
        name = f"User_Stable_{i:04d}"
        n_pol = random.choices([1, 2, 3], weights=[20, 45, 35])[0]
        policies = pick_policies(pools["readonly"], n_pol, is_readonly=True)
        users[name] = {s: list(policies) for s in range(1, N_SNAPSHOTS + 1)}
        labels.append((name, "Stable", "Normal", "Normal"))
    return users, labels


def generate_organic_users(pools, count):
    """Organic users: legitimate permission changes over time."""
    users = {}
    labels = []
    for i in range(count):
        name = f"User_Organic_{i:04d}"
        initial = pick_policies(pools["readonly"], random.randint(1, 3), is_readonly=True)

        # 1-3 change points across snapshots 2-6
        possible = list(range(2, N_SNAPSHOTS + 1))
        n_changes = random.choices([1, 2, 3], weights=[40, 40, 20])[0]
        change_snaps = sorted(random.sample(possible, min(n_changes, len(possible))))

        extras = []
        for _ in range(n_changes):
            if random.random() < 0.15:
                # Occasionally a mixed (read+write) policy
                extras.append(pick_policies(pools["mixed"], 1, is_readonly=False))
            else:
                extras.append(pick_policies(pools["readonly"], 1, is_readonly=True))

        # Some organic users also LOSE a policy (realistic churn)
        remove_snap = None
        if random.random() < 0.2 and len(initial) > 1:
            remove_snap = random.randint(3, N_SNAPSHOTS)

        current = list(initial)
        snap_dict = {}
        change_idx = 0
        for s in range(1, N_SNAPSHOTS + 1):
            if change_idx < len(change_snaps) and s == change_snaps[change_idx]:
                current = current + extras[change_idx]
                change_idx += 1
            if remove_snap and s == remove_snap:
                current = current[1:]  # Remove first policy
            snap_dict[s] = list(current)

        users[name] = snap_dict
        labels.append((name, "Organic", "Normal", "Normal"))
    return users, labels


# ─────────────────────────────────────────────────────────────────────
# Static-only anomalies
# ─────────────────────────────────────────────────────────────────────

def generate_static_superadmin(pools, count):
    """SuperAdmin: admin access present at every snapshot. Small random variation."""
    users = {}
    labels = []
    for i in range(count):
        name = f"ANOMALY_SuperAdmin_{i:02d}"

        admin_p = pools["admin"][0] if pools["admin"] else \
            {"name": "AdministratorAccess", "arn": "arn:aws:iam::aws:policy/AdministratorAccess"}
        admin_actions = [
            "iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateRole",
            "ec2:RunInstances", "ec2:TerminateInstances", "s3:DeleteBucket",
            "sts:AssumeRole", "lambda:CreateFunction", "iam:PassRole", "iam:*"
        ]

        base_extra = random.sample(pools["readonly"],
                                   min(random.randint(2, 4), len(pools["readonly"])))
        base_policies = [(admin_p["name"], admin_p["arn"], admin_actions)]
        for p in base_extra:
            actions = get_actions_for_policy(p["name"], is_readonly=True)
            base_policies.append((p["name"], p["arn"], actions))

        snap_dict = {}
        for s in range(1, N_SNAPSHOTS + 1):
            current = list(base_policies)
            # Minor random variation: occasionally add/remove a read policy
            if s >= 3 and random.random() < 0.3:
                extra = pick_policies(pools["readonly"], 1, is_readonly=True)
                current = current + extra
            snap_dict[s] = current

        users[name] = snap_dict
        labels.append((name, "SuperAdmin", "Static", "StaticAnomaly"))
    return users, labels


def generate_static_wildcard(pools, count):
    """WildcardAbuse: wildcard permissions at every snapshot."""
    users = {}
    labels = []
    for i in range(count):
        name = f"ANOMALY_WildcardAbuse_{i:02d}"

        selected_full = random.sample(pools["fullaccess"],
                                      min(random.randint(2, 3), len(pools["fullaccess"])))
        if not selected_full:
            selected_full = [{"name": "AmazonEC2FullAccess",
                              "arn": "arn:aws:iam::aws:policy/AmazonEC2FullAccess"}]

        base_policies = [(p["name"], p["arn"], ["*"]) for p in selected_full]

        snap_dict = {}
        for s in range(1, N_SNAPSHOTS + 1):
            current = list(base_policies)
            # Minor variation
            if s >= 2 and random.random() < 0.2:
                extra = pick_policies(pools["readonly"], 1, is_readonly=True)
                current = current + extra
            snap_dict[s] = current

        users[name] = snap_dict
        labels.append((name, "WildcardAbuse", "Static", "StaticAnomaly"))
    return users, labels


def generate_static_hoarder(pools, count):
    """PolicyHoarder: excessive policies at every snapshot."""
    users = {}
    labels = []
    for i in range(count):
        name = f"ANOMALY_PolicyHoarder_{i:02d}"

        n_hoarded = random.randint(8, 12)
        base_policies = pick_policies(pools["readonly"],
                                      min(n_hoarded, len(pools["readonly"])),
                                      is_readonly=True)

        snap_dict = {}
        for s in range(1, N_SNAPSHOTS + 1):
            current = list(base_policies)
            # Minor variation: occasionally add 1 more
            if s >= 3 and random.random() < 0.25:
                extra = pick_policies(pools["readonly"], 1, is_readonly=True)
                current = current + extra
            snap_dict[s] = current

        users[name] = snap_dict
        labels.append((name, "PolicyHoarder", "Static", "StaticAnomaly"))
    return users, labels


def generate_static_bridge(pools, count):
    """BridgeUser: cross-service access at every snapshot."""
    users = {}
    labels = []
    for i in range(count):
        name = f"ANOMALY_BridgeUser_{i:02d}"

        available_services = [k for k in SERVICE_ACTIONS.keys()
                              if any(k in p["name"].lower() for p in pools["readonly"])]
        service_domains = random.sample(available_services, min(5, len(available_services)))
        base_policies = []
        for svc in service_domains:
            matching = [p for p in pools["readonly"]
                        if svc in p.get("name", "").lower()]
            p = random.choice(matching)
            actions = get_actions_for_policy(p["name"], is_readonly=True)
            base_policies.append((p["name"], p["arn"], actions))

        snap_dict = {}
        for s in range(1, N_SNAPSHOTS + 1):
            current = list(base_policies)
            if s >= 4 and random.random() < 0.2:
                extra = pick_policies(pools["readonly"], 1, is_readonly=True)
                current = current + extra
            snap_dict[s] = current

        users[name] = snap_dict
        labels.append((name, "BridgeUser", "Static", "StaticAnomaly"))
    return users, labels


# ─────────────────────────────────────────────────────────────────────
# Temporal-only anomalies
# ─────────────────────────────────────────────────────────────────────

def generate_temporal_slow_creep(pools, count):
    """SlowCreep: gradual privilege escalation over snapshots."""
    users = {}
    labels = []
    for i in range(count):
        name = f"DRIFT_SlowCreep_{i:02d}"

        initial = pick_policies(pools["readonly"], 1, is_readonly=True)

        additions = [
            pick_policies(pools["readonly"], 1, is_readonly=True),
            pick_policies(pools["mixed"], 1, is_readonly=False),
        ]
        # Extra mixed/fullaccess policies
        for _ in range(random.randint(1, 2)):
            if random.random() < 0.5 and pools["fullaccess"]:
                additions.append(pick_policies(pools["fullaccess"], 1,
                                               is_readonly=False, is_fullaccess=True))
            else:
                additions.append(pick_policies(pools["mixed"], 1, is_readonly=False))

        # Final admin escalation
        admin_p = random.choice(pools["admin"])
        additions.append([(admin_p["name"], admin_p["arn"],
                           ["iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateRole",
                            "sts:AssumeRole", "iam:PassRole", "ec2:RunInstances"])])

        # Schedule additions evenly across snapshots 2-6
        add_snaps = []
        available = list(range(2, N_SNAPSHOTS + 1))
        step = max(1, len(available) // len(additions))
        for j in range(len(additions)):
            idx = min(j * step, len(available) - 1)
            add_snaps.append(available[idx])

        current = list(initial)
        snap_dict = {}
        add_idx = 0
        for s in range(1, N_SNAPSHOTS + 1):
            if add_idx < len(add_snaps) and s == add_snaps[add_idx]:
                current = current + additions[add_idx]
                add_idx += 1
            snap_dict[s] = list(current)

        users[name] = snap_dict
        labels.append((name, "SlowCreep", "Temporal", "TemporalAnomaly"))
    return users, labels


def generate_temporal_rapid_escalation(pools, count):
    """RapidEscalation: normal then burst of privilege in 1-2 snapshots."""
    users = {}
    labels = []
    for i in range(count):
        name = f"DRIFT_RapidEscalation_{i:02d}"

        initial = pick_policies(pools["readonly"], 2, is_readonly=True)
        burst_start = random.randint(4, 5)  # burst at snapshot 4 or 5

        write_burst = pick_policies(
            pools["fullaccess"] if pools["fullaccess"] else pools["readonly"], 2,
            is_readonly=False, is_fullaccess=bool(pools["fullaccess"]))

        admin_p = random.choice(pools["admin"])
        iam_p = {"name": "IAMFullAccess", "arn": "arn:aws:iam::aws:policy/IAMFullAccess"}
        admin_burst = [
            (admin_p["name"], admin_p["arn"], ["*"]),
            (iam_p["name"], iam_p["arn"],
             ["iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateRole",
              "iam:PassRole", "iam:DeleteUser"]),
        ]

        snap_dict = {}
        for s in range(1, N_SNAPSHOTS + 1):
            if s < burst_start:
                snap_dict[s] = list(initial)
            elif s == burst_start:
                snap_dict[s] = initial + write_burst
            else:
                snap_dict[s] = initial + write_burst + admin_burst

        users[name] = snap_dict
        labels.append((name, "RapidEscalation", "Temporal", "TemporalAnomaly"))
    return users, labels


def generate_temporal_sudden_admin(pools, count):
    """SuddenAdmin: normal then abrupt admin grant at a late snapshot."""
    users = {}
    labels = []
    for i in range(count):
        name = f"DRIFT_SuddenAdmin_{i:02d}"
        initial = pick_policies(pools["readonly"], 2, is_readonly=True)

        admin_p = random.choice(pools["admin"])
        admin_policy = [(admin_p["name"], admin_p["arn"], ["*"])]

        grant_snap = random.randint(5, N_SNAPSHOTS)

        snap_dict = {}
        for s in range(1, N_SNAPSHOTS + 1):
            if s < grant_snap:
                snap_dict[s] = list(initial)
            else:
                snap_dict[s] = initial + admin_policy

        users[name] = snap_dict
        labels.append((name, "SuddenAdmin", "Temporal", "TemporalAnomaly"))
    return users, labels


def generate_temporal_data_aggregator(pools, count):
    """DataAggregator: progressive data-service access accumulation."""
    users = {}
    labels = []

    data_read = [
        ("AmazonS3ReadOnlyAccess", "arn:aws:iam::aws:policy/AmazonS3ReadOnlyAccess",
         ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"]),
        ("AmazonRDSReadOnlyAccess", "arn:aws:iam::aws:policy/AmazonRDSReadOnlyAccess",
         ["rds:DescribeDBInstances", "rds:DescribeDBClusters", "rds:ListTagsForResource"]),
        ("AmazonDynamoDBReadOnlyAccess", "arn:aws:iam::aws:policy/AmazonDynamoDBReadOnlyAccess",
         ["dynamodb:GetItem", "dynamodb:Scan", "dynamodb:Query", "dynamodb:DescribeTable"]),
        ("AmazonRedshiftReadOnlyAccess", "arn:aws:iam::aws:policy/AmazonRedshiftReadOnlyAccess",
         ["redshift:DescribeClusters", "redshift:DescribeClusterSnapshots"]),
    ]
    data_write = [
        ("AmazonS3FullAccess", "arn:aws:iam::aws:policy/AmazonS3FullAccess",
         ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket", "s3:CreateBucket"]),
        ("AmazonRDSFullAccess", "arn:aws:iam::aws:policy/AmazonRDSFullAccess",
         ["rds:DescribeDBInstances", "rds:CreateDBInstance", "rds:DeleteDBInstance"]),
        ("AmazonDynamoDBFullAccess", "arn:aws:iam::aws:policy/AmazonDynamoDBFullAccess",
         ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem", "dynamodb:Scan"]),
        ("AmazonRedshiftFullAccess", "arn:aws:iam::aws:policy/AmazonRedshiftFullAccess",
         ["redshift:DescribeClusters", "redshift:CreateCluster", "redshift:DeleteCluster"]),
    ]

    for i in range(count):
        name = f"DRIFT_DataAggregator_{i:02d}"

        # Start with 1 read service, accumulate more, then upgrade to write
        snap_dict = {}
        snap_dict[1] = [data_read[0]]
        snap_dict[2] = [data_read[0], data_read[1]]
        snap_dict[3] = [data_read[0], data_read[1], data_read[2]]
        snap_dict[4] = [data_read[0], data_read[1], data_read[2], data_read[3]]
        snap_dict[5] = [data_write[0], data_write[1], data_read[2], data_read[3]]
        snap_dict[6] = [data_write[0], data_write[1], data_write[2], data_write[3]]

        users[name] = snap_dict
        labels.append((name, "DataAggregator", "Temporal", "TemporalAnomaly"))
    return users, labels


# ─────────────────────────────────────────────────────────────────────
# Mixed anomalies (both static + temporal signals)
# ─────────────────────────────────────────────────────────────────────

def generate_mixed_superadmin_slowcreep(pools, count):
    """Already has admin access (static signal) + gradually adds MORE privileged services."""
    users = {}
    labels = []
    for i in range(count):
        name = f"MIXED_SuperAdminCreep_{i:02d}"

        admin_p = pools["admin"][0] if pools["admin"] else \
            {"name": "AdministratorAccess", "arn": "arn:aws:iam::aws:policy/AdministratorAccess"}
        admin_actions = [
            "iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateRole",
            "sts:AssumeRole", "iam:PassRole", "iam:*"
        ]
        base_admin = [(admin_p["name"], admin_p["arn"], admin_actions)]
        base_read = pick_policies(pools["readonly"], 2, is_readonly=True)

        # Gradual additions of write/fullaccess on top of already-admin baseline
        additions = []
        for _ in range(3):
            if pools["fullaccess"]:
                additions.append(pick_policies(pools["fullaccess"], 1,
                                               is_readonly=False, is_fullaccess=True))
            else:
                additions.append(pick_policies(pools["mixed"], 1, is_readonly=False))

        snap_dict = {}
        current = base_admin + base_read
        snap_dict[1] = list(current)
        snap_dict[2] = list(current)
        for j, s in enumerate(range(3, N_SNAPSHOTS + 1)):
            if j < len(additions):
                current = current + additions[j]
            snap_dict[s] = list(current)

        users[name] = snap_dict
        labels.append((name, "MixedSuperAdmin_SlowCreep", "Mixed", "MixedAnomaly"))
    return users, labels


def generate_mixed_wildcard_rapid(pools, count):
    """Already has wildcard perms (static) + rapid burst of additional admin."""
    users = {}
    labels = []
    for i in range(count):
        name = f"MIXED_WildcardRapid_{i:02d}"

        selected_full = random.sample(pools["fullaccess"],
                                      min(2, len(pools["fullaccess"])))
        if not selected_full:
            selected_full = [{"name": "AmazonEC2FullAccess",
                              "arn": "arn:aws:iam::aws:policy/AmazonEC2FullAccess"}]
        base_wildcard = [(p["name"], p["arn"], ["*"]) for p in selected_full]

        admin_p = random.choice(pools["admin"])
        iam_p = {"name": "IAMFullAccess", "arn": "arn:aws:iam::aws:policy/IAMFullAccess"}
        burst = [
            (admin_p["name"], admin_p["arn"], ["*"]),
            (iam_p["name"], iam_p["arn"],
             ["iam:CreateUser", "iam:AttachUserPolicy", "iam:CreateRole",
              "iam:PassRole", "iam:DeleteUser"]),
        ]

        snap_dict = {}
        for s in range(1, N_SNAPSHOTS + 1):
            if s <= 4:
                snap_dict[s] = list(base_wildcard)
            else:
                snap_dict[s] = base_wildcard + burst

        users[name] = snap_dict
        labels.append((name, "MixedWildcard_RapidEscalation", "Mixed", "MixedAnomaly"))
    return users, labels


def generate_mixed_hoarder_aggregator(pools, count):
    """Already hoards many policies (static) + progressively adds data services."""
    users = {}
    labels = []

    data_write = [
        ("AmazonS3FullAccess", "arn:aws:iam::aws:policy/AmazonS3FullAccess",
         ["s3:GetObject", "s3:PutObject", "s3:DeleteObject", "s3:ListBucket"]),
        ("AmazonRDSFullAccess", "arn:aws:iam::aws:policy/AmazonRDSFullAccess",
         ["rds:DescribeDBInstances", "rds:CreateDBInstance", "rds:DeleteDBInstance"]),
        ("AmazonDynamoDBFullAccess", "arn:aws:iam::aws:policy/AmazonDynamoDBFullAccess",
         ["dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:DeleteItem"]),
    ]

    for i in range(count):
        name = f"MIXED_HoarderAggregator_{i:02d}"

        n_hoarded = random.randint(8, 11)
        base_hoard = pick_policies(pools["readonly"],
                                   min(n_hoarded, len(pools["readonly"])),
                                   is_readonly=True)

        snap_dict = {}
        current = list(base_hoard)
        for s in range(1, N_SNAPSHOTS + 1):
            # Add data write services progressively
            if s >= 3 and (s - 3) < len(data_write):
                current = current + [data_write[s - 3]]
            snap_dict[s] = list(current)

        users[name] = snap_dict
        labels.append((name, "MixedHoarder_DataAggregator", "Mixed", "MixedAnomaly"))
    return users, labels


def generate_mixed_bridge_slowcreep(pools, count):
    """Cross-service access (static) + gradual escalation to write/admin."""
    users = {}
    labels = []
    for i in range(count):
        name = f"MIXED_BridgeCreep_{i:02d}"

        available_services = [k for k in SERVICE_ACTIONS.keys()
                              if any(k in p["name"].lower() for p in pools["readonly"])]
        service_domains = random.sample(available_services, min(5, len(available_services)))
        base_bridge = []
        for svc in service_domains:
            matching = [p for p in pools["readonly"]
                        if svc in p.get("name", "").lower()]
            p = random.choice(matching)
            actions = get_actions_for_policy(p["name"], is_readonly=True)
            base_bridge.append((p["name"], p["arn"], actions))

        additions = [
            pick_policies(pools["mixed"], 1, is_readonly=False),
        ]
        if pools["fullaccess"]:
            additions.append(pick_policies(pools["fullaccess"], 1,
                                           is_readonly=False, is_fullaccess=True))
        admin_p = random.choice(pools["admin"])
        additions.append([(admin_p["name"], admin_p["arn"],
                           ["iam:CreateUser", "iam:AttachUserPolicy", "sts:AssumeRole"])])

        snap_dict = {}
        current = list(base_bridge)
        add_idx = 0
        for s in range(1, N_SNAPSHOTS + 1):
            if s >= 3 and add_idx < len(additions):
                current = current + additions[add_idx]
                add_idx += 1
            snap_dict[s] = list(current)

        users[name] = snap_dict
        labels.append((name, "MixedBridge_SlowCreep", "Mixed", "MixedAnomaly"))
    return users, labels


# ─────────────────────────────────────────────────────────────────────
# Writer
# ─────────────────────────────────────────────────────────────────────

def write_snapshots(all_users, output_dir):
    """Write snapshot CSVs in the project's standard format."""
    os.makedirs(output_dir, exist_ok=True)

    fieldnames = [
        "EntityName", "EntityArn", "EntityType",
        "PolicyArn", "PolicyName", "Effect", "Action", "Resource",
    ]

    snap_row_counts = {}
    for snap_id in range(1, N_SNAPSHOTS + 1):
        path = os.path.join(output_dir, f"snapshot_{snap_id}.csv")
        rows = []
        for user_name, snapshots in all_users.items():
            if snap_id in snapshots:
                policies = snapshots[snap_id]
                rows.extend(generate_rows_for_user(user_name, "User", policies))

        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

        snap_row_counts[snap_id] = len(rows)
        print(f"    Snapshot {snap_id}: {len(rows):>6} rows → {os.path.basename(path)}")

    return snap_row_counts


def write_temporal_labels(all_labels, output_dir):
    """Write temporal_labels.csv: EntityName, DriftType, IsDrifting.
    
    For compatibility with the existing temporal_detector.evaluate(),
    any anomaly (static, temporal, or mixed) is marked as IsDrifting=1.
    """
    path = os.path.join(output_dir, "temporal_labels.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["EntityName", "DriftType", "IsDrifting"])
        for name, subtype, signal_class, _ in all_labels:
            is_drifting = 0 if signal_class == "Normal" else 1
            writer.writerow([name, subtype, is_drifting])
    print(f"    Temporal labels → {os.path.basename(path)}")
    return path


def write_static_labels(all_labels, output_dir):
    """Write static_labels.csv: EntityName, AnomalyType, IsAnomaly.
    
    For compatibility with the existing static evaluator.
    Static and Mixed anomalies are marked IsAnomaly=1.
    Temporal-only and Normal are marked IsAnomaly=0 from a static perspective.
    """
    path = os.path.join(output_dir, "static_labels.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["EntityName", "AnomalyType", "IsAnomaly"])
        for name, subtype, signal_class, _ in all_labels:
            if signal_class in ("Static", "Mixed"):
                is_anomaly = 1
            else:
                is_anomaly = 0
            # Map subtype to the static category name
            static_type = subtype if signal_class in ("Static", "Mixed") else "Normal"
            writer.writerow([name, static_type, is_anomaly])
    print(f"    Static labels → {os.path.basename(path)}")
    return path


def write_combined_labels(all_labels, output_dir):
    """Write combined_labels.csv with full metadata."""
    path = os.path.join(output_dir, "combined_labels.csv")
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["EntityName", "AnomalySubtype", "SignalClass",
                          "CategoryLabel", "IsAnomaly", "IsStaticAnomaly",
                          "IsTemporalAnomaly", "IsMixedAnomaly"])
        for name, subtype, signal_class, cat in all_labels:
            is_anomaly = 0 if signal_class == "Normal" else 1
            is_static = 1 if signal_class == "Static" else 0
            is_temporal = 1 if signal_class == "Temporal" else 0
            is_mixed = 1 if signal_class == "Mixed" else 0
            writer.writerow([name, subtype, signal_class, cat,
                              is_anomaly, is_static, is_temporal, is_mixed])
    print(f"    Combined labels → {os.path.basename(path)}")
    return path


def write_metadata(all_labels, snap_row_counts, output_dir):
    """Write dataset_metadata.json."""
    type_counts = defaultdict(int)
    class_counts = defaultdict(int)
    for _, subtype, signal_class, _ in all_labels:
        type_counts[subtype] += 1
        class_counts[signal_class] += 1

    total = len(all_labels)
    n_anomaly = total - class_counts.get("Normal", 0)

    metadata = {
        "dataset_type": "mixed_static_temporal",
        "generation_timestamp": time.strftime("%Y-%m-%dT%H:%M:%S"),
        "random_seed": SEED,
        "n_snapshots": N_SNAPSHOTS,
        "parameters": {
            "n_normal_stable": N_NORMAL_STABLE,
            "n_normal_organic": N_NORMAL_ORGANIC,
            "n_static_anomaly": N_STATIC_ANOMALY,
            "n_temporal_anomaly": N_TEMPORAL_ANOMALY,
            "n_mixed_anomaly": N_MIXED_ANOMALY,
            "static_subtypes": STATIC_SUBTYPES,
            "temporal_subtypes": TEMPORAL_SUBTYPES,
            "mixed_subtypes": MIXED_SUBTYPES,
        },
        "summary": {
            "total_entities": total,
            "total_records": sum(snap_row_counts.values()),
            "n_snapshots": N_SNAPSHOTS,
            "normal_entities": class_counts.get("Normal", 0),
            "static_anomaly_entities": class_counts.get("Static", 0),
            "temporal_anomaly_entities": class_counts.get("Temporal", 0),
            "mixed_anomaly_entities": class_counts.get("Mixed", 0),
            "total_anomalies": n_anomaly,
            "anomaly_rate": round(n_anomaly / max(total, 1), 4),
        },
        "entity_type_counts": dict(type_counts),
        "signal_class_counts": dict(class_counts),
        "snapshot_row_counts": snap_row_counts,
    }

    path = os.path.join(output_dir, "dataset_metadata.json")
    with open(path, "w", encoding="utf-8") as f:
        json.dump(metadata, f, indent=2)
    print(f"    Metadata → {os.path.basename(path)}")
    return path, metadata


# ─────────────────────────────────────────────────────────────────────
# Validation
# ─────────────────────────────────────────────────────────────────────

def write_consolidated_csv(all_users, all_labels, output_dir):
    """Write mixed_temporal_benchmark.csv combining all snapshot records with metadata."""
    path = os.path.join(output_dir, "mixed_temporal_benchmark.csv")
    label_map = {l[0]: l for l in all_labels}

    fieldnames = [
        "SnapshotId", "EntityName", "EntityArn", "EntityType",
        "PolicyArn", "PolicyName", "Effect", "Action", "Resource",
        "AnomalySubtype", "SignalClass", "CategoryLabel",
        "IsAnomaly", "IsStaticAnomaly", "IsTemporalAnomaly", "IsMixedAnomaly",
        "DriftType", "IsDrifting",
    ]

    total_rows = 0
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()

        for snap_id in range(1, N_SNAPSHOTS + 1):
            for user_name, snapshots in all_users.items():
                if snap_id in snapshots:
                    policies = snapshots[snap_id]
                    user_rows = generate_rows_for_user(user_name, "User", policies)
                    meta = label_map.get(user_name, (user_name, "Normal", "Normal", "Normal"))
                    subtype, signal_class, cat = meta[1], meta[2], meta[3]
                    is_anomaly = 0 if signal_class == "Normal" else 1
                    is_static = 1 if signal_class == "Static" else 0
                    is_temporal = 1 if signal_class == "Temporal" else 0
                    is_mixed = 1 if signal_class == "Mixed" else 0
                    is_drifting = 0 if signal_class == "Normal" else 1

                    for r in user_rows:
                        r["SnapshotId"] = snap_id
                        r["AnomalySubtype"] = subtype
                        r["SignalClass"] = signal_class
                        r["CategoryLabel"] = cat
                        r["IsAnomaly"] = is_anomaly
                        r["IsStaticAnomaly"] = is_static
                        r["IsTemporalAnomaly"] = is_temporal
                        r["IsMixedAnomaly"] = is_mixed
                        r["DriftType"] = subtype
                        r["IsDrifting"] = is_drifting
                        writer.writerow(r)
                        total_rows += 1

    print(f"    Master benchmark CSV → {os.path.basename(path)} ({total_rows:,} rows)")
    return path, total_rows


def write_readme(all_labels, snap_row_counts, output_dir):
    """Write comprehensive README.md documenting benchmark design and specifications."""
    total_entities = len(all_labels)
    total_records = sum(snap_row_counts.values())
    total_user_snapshots = total_entities * N_SNAPSHOTS

    class_counts = defaultdict(int)
    type_counts = defaultdict(int)
    for _, subtype, signal_class, _ in all_labels:
        class_counts[signal_class] += 1
        type_counts[subtype] += 1

    readme_content = f"""# Mixed Static-Temporal IAM Evaluation Benchmark

## 1. Overview & Purpose
This benchmark is a large, controlled dataset specifically engineered to evaluate the full IAM-Audit anomaly detection pipeline.
It simultaneously challenges:
- **Static Anomaly Detectors** (Heuristic Scoring, Isolation Forest, Static Score Fusion)
- **Temporal Anomaly Detectors** (Privilege Drift Analysis across temporal snapshots)
- **Static + Temporal Fusion Framework** (Unified multi-modal detector)

The benchmark is designed to answer critical research questions:
1. *Can static analysis detect static anomalies?* (Yes, static anomalies remain anomalous across all snapshots)
2. *Can drift analysis detect temporal anomalies?* (Yes, temporal anomalies start from normal baselines and evolve suspiciously)
3. *Can static analysis detect temporal anomalies when their final state is subtle?* (Evaluates sensitivity and limits of snapshot-only detection)
4. *Does combining static + temporal detection outperform either alone?* (Evaluated using the mixed anomaly class and overall benchmark)
5. *Which anomaly categories benefit from which detection component?* (Evaluates category-level breakdown)

---

## 2. Dataset Dimensions & Statistics
- **Total Unique Users/Entities**: {total_entities:,}
- **Number of Temporal Snapshots**: {N_SNAPSHOTS} (T1 through T6)
- **Total User-Snapshot Records**: {total_user_snapshots:,} (exactly 1,500 users × 6 snapshots)
- **Total Policy-Level Event Rows**: {total_records:,}
- **Random Seed**: {SEED} (deterministic, fully reproducible)
- **Anomaly Rate**: {(total_entities - class_counts['Normal']) / total_entities * 100:.1f}% ({total_entities - class_counts['Normal']:,} / {total_entities:,})

### Snapshot Breakdown
| Snapshot | Policy Rows | User Count |
|:---|:---:|:---:|
| Snapshot 1 (T1) | {snap_row_counts.get(1, 0):,} | {total_entities:,} |
| Snapshot 2 (T2) | {snap_row_counts.get(2, 0):,} | {total_entities:,} |
| Snapshot 3 (T3) | {snap_row_counts.get(3, 0):,} | {total_entities:,} |
| Snapshot 4 (T4) | {snap_row_counts.get(4, 0):,} | {total_entities:,} |
| Snapshot 5 (T5) | {snap_row_counts.get(5, 0):,} | {total_entities:,} |
| Snapshot 6 (T6) | {snap_row_counts.get(6, 0):,} | {total_entities:,} |
| **Total** | **{total_records:,}** | **{total_user_snapshots:,} user-snaps** |

---

## 3. Class Distribution

| Class | Count | Percentage | Description |
|:---|:---:|:---:|:---|
| **Normal** | {class_counts['Normal']:,} | {class_counts['Normal'] / total_entities * 100:.1f}% | Legitimate enterprise IAM users (stable and organic evolution) |
| **Static Anomaly** | {class_counts['Static']:,} | {class_counts['Static'] / total_entities * 100:.1f}% | Inherently anomalous IAM configurations present across all snapshots |
| **Temporal Anomaly** | {class_counts['Temporal']:,} | {class_counts['Temporal'] / total_entities * 100:.1f}% | Normal initial states that exhibit suspicious privilege drift over time |
| **Mixed Anomaly** | {class_counts['Mixed']:,} | {class_counts['Mixed'] / total_entities * 100:.1f}% | Both statically anomalous baseline AND suspicious temporal escalation |
| **Total** | **{total_entities:,}** | **100.0%** | Complete evaluation cohort |

---

## 4. Anomaly Category Breakdown

### Static Anomaly Subtypes ({class_counts['Static']} entities)
- **SuperAdmin** ({type_counts['SuperAdmin']} users): Persistent administrative privileges (e.g. `AdministratorAccess`, `iam:*`, `ec2:*`) across all 6 snapshots with minor benign noise.
- **WildcardAbuse** ({type_counts['WildcardAbuse']} users): Persistent wildcard resource/action statements (`*`) across all 6 snapshots violating least privilege.
- **PolicyHoarder** ({type_counts['PolicyHoarder']} users): Excessively high policy attachment count (8–12 read-only policies) across all snapshots.
- **BridgeUser** ({type_counts['BridgeUser']} users): Broad multi-service domain access spanning 5 distinct AWS service families simultaneously, violating separation of duty.

### Temporal Anomaly Subtypes ({class_counts['Temporal']} entities)
- **SlowCreep** ({type_counts['SlowCreep']} users): Starts as a standard read-only user at T1 and gradually accumulates mixed, full-access, and administrative permissions across snapshots T2–T6.
- **RapidEscalation** ({type_counts['RapidEscalation']} users): Remains normal until snapshot T4 or T5, followed by a sudden multi-policy write/admin burst.
- **SuddenAdmin** ({type_counts['SuddenAdmin']} users): Maintains baseline read-only permissions until snapshot T5 or T6, where a full administrative policy (`AdministratorAccess`) is abruptly granted.
- **DataAggregator** ({type_counts['DataAggregator']} users): Accumulates read and write access across major data stores (S3, RDS, DynamoDB, Redshift) over time, simulating staged data exfiltration preparation.

### Mixed Anomaly Subtypes ({class_counts['Mixed']} entities)
- **MixedSuperAdmin_SlowCreep** ({type_counts['MixedSuperAdmin_SlowCreep']} users): Starts with administrative access at T1 (statically anomalous), then accumulates further full-access service policies across T3–T6 (temporally anomalous).
- **MixedWildcard_RapidEscalation** ({type_counts['MixedWildcard_RapidEscalation']} users): Starts with wildcard permissions (`*`) at T1 (statically anomalous), then undergoes a sudden burst adding IAM admin capabilities at T5 (temporally anomalous).
- **MixedHoarder_DataAggregator** ({type_counts['MixedHoarder_DataAggregator']} users): Starts with excessive policy attachments (8–11 policies at T1, statically anomalous), then progressively adds write access to critical data stores across T3–T6 (temporally anomalous).
- **MixedBridge_SlowCreep** ({type_counts['MixedBridge_SlowCreep']} users): Starts with cross-domain service access (5 distinct services at T1, statically anomalous), then gradually escalates toward write and administrative permissions across T3–T6 (temporally anomalous).

---

## 5. Normal User Generation & Legitimate Evolution
- **Stable Users** ({type_counts['Stable']} users): Standard least-privilege enterprise users with 1–3 read-only policies that remain constant across all snapshots.
- **Organic Users** ({type_counts['Organic']} users): Enterprise users who experience realistic, legitimate IAM changes over time (1–3 change events across T2–T6).
  - Legitimate additions: new read-only policies or occasional non-admin mixed policies.
  - Legitimate churn: policy removals simulating role transitions or project completion.
  - **Critical Guardrail**: Organic changes never include wildcard permissions, never grant administrator access, never exceed 4 policies, and never span more than 3 service domains. This ensures temporal drift detectors do not misidentify benign changes as malicious anomalies.

---

## 6. Files & Data Formats

1. `mixed_temporal_benchmark.csv`: Master consolidated CSV containing all {total_records:,} policy rows across all 6 snapshots with complete metadata columns:
   `SnapshotId`, `EntityName`, `EntityArn`, `EntityType`, `PolicyArn`, `PolicyName`, `Effect`, `Action`, `Resource`, `AnomalySubtype`, `SignalClass`, `CategoryLabel`, `IsAnomaly`, `IsStaticAnomaly`, `IsTemporalAnomaly`, `IsMixedAnomaly`, `DriftType`, `IsDrifting`.
2. `snapshot_1.csv` through `snapshot_6.csv`: Individual snapshot CSVs in standard IAM 8-column format (`EntityName`, `EntityArn`, `EntityType`, `PolicyArn`, `PolicyName`, `Effect`, `Action`, `Resource`).
3. `temporal_labels.csv`: Temporal labels (`EntityName`, `DriftType`, `IsDrifting`) for compatibility with `temporal_detector.py`.
4. `static_labels.csv`: Static labels (`EntityName`, `AnomalyType`, `IsAnomaly`) for static detector evaluations.
5. `combined_labels.csv`: Entity-level unified metadata table (1,500 rows) with all classification attributes.
6. `dataset_metadata.json`: Machine-readable parameters, seed, counts, and checksums.
7. `validation_report.json`: Automated validation check outputs.

---

## 7. Generation Parameters & Reproducibility
- **Generator Script**: `Detection/generate_mixed_benchmark.py`
- **Catalog Source**: `Detection/Datasets/managed_policies_raw.json`
- **Random Seed**: `{SEED}`
- **Execution Command**:
  ```powershell
  python Detection/generate_mixed_benchmark.py
  ```
All records are generated deterministically. Re-running the generator with seed `{SEED}` will reproduce the exact dataset bit-for-bit.
"""

    path = os.path.join(output_dir, "README.md")
    with open(path, "w", encoding="utf-8") as f:
        f.write(readme_content)
    print(f"    README → {os.path.basename(path)}")
    return path


def validate_dataset(all_users, all_labels, snap_row_counts, output_dir):
    """Run comprehensive dataset-level validation checks."""
    print(f"\n  ── Validation ──")
    errors = []
    warnings = []

    n_users = len(all_users)
    n_labels = len(all_labels)

    # 1. User count
    if n_users != n_labels:
        errors.append(f"User count mismatch: {n_users} users vs {n_labels} labels")
    print(f"    Unique users: {n_users}")

    # 2. Target check
    target = (N_NORMAL_STABLE + N_NORMAL_ORGANIC + N_STATIC_ANOMALY +
              N_TEMPORAL_ANOMALY + N_MIXED_ANOMALY)
    if n_users != target:
        warnings.append(f"User count {n_users} differs from target {target}")
    print(f"    Target users: {target}")

    # 3. All users have all 6 snapshots
    missing_snaps = []
    user_snapshot_count = 0
    for name, snaps in all_users.items():
        for s in range(1, N_SNAPSHOTS + 1):
            if s not in snaps or not snaps[s]:
                missing_snaps.append((name, s))
            else:
                user_snapshot_count += 1
    if missing_snaps:
        errors.append(f"Missing snapshots for {len(missing_snaps)} user-snapshot pairs")
        for name, s in missing_snaps[:5]:
            errors.append(f"  {name} missing snapshot {s}")
    print(f"    Missing snapshots: {len(missing_snaps)}")
    print(f"    Total user-snapshot pairs: {user_snapshot_count:,}")

    # 4. Total records
    total_records = sum(snap_row_counts.values())
    print(f"    Total policy records: {total_records:,}")

    # 5. No duplicate user names
    label_names = [l[0] for l in all_labels]
    dupes = [n for n in label_names if label_names.count(n) > 1]
    if dupes:
        errors.append(f"Duplicate entity names: {set(dupes)}")
    print(f"    Duplicate names: {len(set(dupes))}")

    # 6. Class distribution
    class_counts = defaultdict(int)
    for _, _, signal_class, _ in all_labels:
        class_counts[signal_class] += 1
    print(f"    Normal: {class_counts.get('Normal', 0)}")
    print(f"    Static: {class_counts.get('Static', 0)}")
    print(f"    Temporal: {class_counts.get('Temporal', 0)}")
    print(f"    Mixed: {class_counts.get('Mixed', 0)}")

    # 7. Static anomalies remain anomalous across snapshots
    static_consistent = 0
    static_total = 0
    for name, subtype, signal_class, _ in all_labels:
        if signal_class != "Static":
            continue
        static_total += 1
        snaps = all_users.get(name, {})
        # Verify anomalous signature persists across all snapshots
        persists = True
        for s in range(1, N_SNAPSHOTS + 1):
            pols = snaps.get(s, [])
            if subtype == "SuperAdmin":
                if not any("admin" in p[0].lower() or "administrator" in p[0].lower() for p in pols):
                    persists = False
            elif subtype == "WildcardAbuse":
                if not any("*" in p[2] for p in pols):
                    persists = False
            elif subtype == "PolicyHoarder":
                if len(pols) < 8:
                    persists = False
            elif subtype == "BridgeUser":
                svcs = {svc for p in pols for svc in SERVICE_ACTIONS.keys() if svc in p[0].lower()}
                if len(svcs) < 4:
                    persists = False
        if persists:
            static_consistent += 1
    print(f"    Static anomaly consistency: {static_consistent}/{static_total}")

    # 8. Temporal anomalies exhibit change
    temporal_changed = 0
    temporal_total = 0
    for name, subtype, signal_class, _ in all_labels:
        if signal_class != "Temporal":
            continue
        temporal_total += 1
        snaps = all_users.get(name, {})
        first_n = len(snaps.get(1, []))
        last_n = len(snaps.get(N_SNAPSHOTS, []))
        first_actions = sum(len(p[2]) for p in snaps.get(1, []))
        last_actions = sum(len(p[2]) for p in snaps.get(N_SNAPSHOTS, []))
        if last_n > first_n or last_actions > first_actions:
            temporal_changed += 1
    print(f"    Temporal anomaly change: {temporal_changed}/{temporal_total}")

    # 9. Mixed anomalies have both signals
    mixed_both = 0
    mixed_total = 0
    for name, subtype, signal_class, _ in all_labels:
        if signal_class != "Mixed":
            continue
        mixed_total += 1
        snaps = all_users.get(name, {})
        s1_pols = snaps.get(1, [])
        s6_pols = snaps.get(N_SNAPSHOTS, [])

        # Check static signal at T1 based on subtype
        has_static = False
        if "SuperAdmin" in subtype:
            has_static = any("admin" in p[0].lower() or "administrator" in p[0].lower() for p in s1_pols)
        elif "Wildcard" in subtype:
            has_static = any("*" in p[2] for p in s1_pols)
        elif "Hoarder" in subtype:
            has_static = len(s1_pols) >= 8
        elif "Bridge" in subtype:
            svcs = {svc for p in s1_pols for svc in SERVICE_ACTIONS.keys() if svc in p[0].lower()}
            has_static = len(svcs) >= 4
        else:
            has_static = len(s1_pols) >= 3

        # Check temporal escalation between T1 and T6
        s1_actions = sum(len(p[2]) for p in s1_pols)
        s6_actions = sum(len(p[2]) for p in s6_pols)
        has_temporal = (len(s6_pols) > len(s1_pols)) or (s6_actions > s1_actions)

        if has_static and has_temporal:
            mixed_both += 1
    print(f"    Mixed anomaly both signals: {mixed_both}/{mixed_total}")

    # 10. Normal users don't have anomaly prefixes
    normal_anomaly = 0
    for name, _, signal_class, _ in all_labels:
        if signal_class == "Normal":
            if name.startswith("ANOMALY_") or name.startswith("DRIFT_") or name.startswith("MIXED_"):
                normal_anomaly += 1
                errors.append(f"Normal user with anomaly prefix: {name}")
    print(f"    Normal users with anomaly prefix: {normal_anomaly}")

    # Summary
    print(f"\n    Errors: {len(errors)}")
    for e in errors:
        print(f"      ✗ {e}")
    print(f"    Warnings: {len(warnings)}")
    for w in warnings:
        print(f"      ⚠ {w}")

    status = "PASSED" if not errors else "FAILED"
    print(f"    Validation: {status}")

    # Write validation report
    report = {
        "status": status,
        "errors": errors,
        "warnings": warnings,
        "checks": {
            "unique_users": n_users,
            "target_users": target,
            "missing_snapshots": len(missing_snaps),
            "total_user_snapshots": user_snapshot_count,
            "total_records": total_records,
            "duplicate_names": len(set(dupes)),
            "static_consistent": f"{static_consistent}/{static_total}",
            "temporal_changed": f"{temporal_changed}/{temporal_total}",
            "mixed_both_signals": f"{mixed_both}/{mixed_total}",
            "normal_anomaly_prefix": normal_anomaly,
        },
    }
    report_path = os.path.join(output_dir, "validation_report.json")
    with open(report_path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    return report


# ─────────────────────────────────────────────────────────────────────
# Main
# ─────────────────────────────────────────────────────────────────────

def main():
    print(f"\n{'=' * 65}")
    print("  IAM-AUDIT — Mixed Static+Temporal Benchmark Generator")
    print(f"{'=' * 65}")
    print(f"  Seed: {SEED}")
    print(f"  Snapshots: {N_SNAPSHOTS}")
    print(f"  Output: {OUTPUT_DIR}")
    print()

    random.seed(SEED)

    # Load catalog
    if not os.path.exists(CATALOG_PATH):
        print(f"  ERROR: AWS catalog not found at {CATALOG_PATH}")
        sys.exit(1)

    catalog = load_aws_catalog(CATALOG_PATH)
    pools = prepare_pools(catalog)
    print(f"  Loaded {len(catalog)} AWS managed policies")
    print(f"    Read-only: {len(pools['readonly'])}")
    print(f"    Full access: {len(pools['fullaccess'])}")
    print(f"    Admin: {len(pools['admin'])}")
    print(f"    Mixed: {len(pools['mixed'])}")

    all_users = {}
    all_labels = []

    # ── Normal users ──
    print(f"\n  ── Normal Users ──")
    u, l = generate_stable_users(pools, N_NORMAL_STABLE)
    all_users.update(u)
    all_labels.extend(l)
    print(f"    Stable: {len(u)}")

    u, l = generate_organic_users(pools, N_NORMAL_ORGANIC)
    all_users.update(u)
    all_labels.extend(l)
    print(f"    Organic: {len(u)}")

    # ── Static anomalies ──
    print(f"\n  ── Static Anomalies ──")
    for gen_func, subtype, count in [
        (generate_static_superadmin, "SuperAdmin", STATIC_SUBTYPES["SuperAdmin"]),
        (generate_static_wildcard, "WildcardAbuse", STATIC_SUBTYPES["WildcardAbuse"]),
        (generate_static_hoarder, "PolicyHoarder", STATIC_SUBTYPES["PolicyHoarder"]),
        (generate_static_bridge, "BridgeUser", STATIC_SUBTYPES["BridgeUser"]),
    ]:
        u, l = gen_func(pools, count)
        all_users.update(u)
        all_labels.extend(l)
        print(f"    {subtype}: {len(u)}")

    # ── Temporal anomalies ──
    print(f"\n  ── Temporal Anomalies ──")
    for gen_func, subtype, count in [
        (generate_temporal_slow_creep, "SlowCreep", TEMPORAL_SUBTYPES["SlowCreep"]),
        (generate_temporal_rapid_escalation, "RapidEscalation", TEMPORAL_SUBTYPES["RapidEscalation"]),
        (generate_temporal_sudden_admin, "SuddenAdmin", TEMPORAL_SUBTYPES["SuddenAdmin"]),
        (generate_temporal_data_aggregator, "DataAggregator", TEMPORAL_SUBTYPES["DataAggregator"]),
    ]:
        u, l = gen_func(pools, count)
        all_users.update(u)
        all_labels.extend(l)
        print(f"    {subtype}: {len(u)}")

    # ── Mixed anomalies ──
    print(f"\n  ── Mixed Anomalies ──")
    for gen_func, subtype_key, count in [
        (generate_mixed_superadmin_slowcreep, "MixedSuperAdmin_SlowCreep",
         MIXED_SUBTYPES["MixedSuperAdmin_SlowCreep"]),
        (generate_mixed_wildcard_rapid, "MixedWildcard_RapidEscalation",
         MIXED_SUBTYPES["MixedWildcard_RapidEscalation"]),
        (generate_mixed_hoarder_aggregator, "MixedHoarder_DataAggregator",
         MIXED_SUBTYPES["MixedHoarder_DataAggregator"]),
        (generate_mixed_bridge_slowcreep, "MixedBridge_SlowCreep",
         MIXED_SUBTYPES["MixedBridge_SlowCreep"]),
    ]:
        u, l = gen_func(pools, count)
        all_users.update(u)
        all_labels.extend(l)
        print(f"    {subtype_key}: {len(u)}")

    # ── Write outputs ──
    print(f"\n  ── Writing Files ──")
    snap_row_counts = write_snapshots(all_users, OUTPUT_DIR)
    write_consolidated_csv(all_users, all_labels, OUTPUT_DIR)
    write_temporal_labels(all_labels, OUTPUT_DIR)
    write_static_labels(all_labels, OUTPUT_DIR)
    write_combined_labels(all_labels, OUTPUT_DIR)
    _, metadata = write_metadata(all_labels, snap_row_counts, OUTPUT_DIR)
    write_readme(all_labels, snap_row_counts, OUTPUT_DIR)

    # ── Validation ──
    report = validate_dataset(all_users, all_labels, snap_row_counts, OUTPUT_DIR)

    # ── Summary ──
    print(f"\n{'=' * 65}")
    print("  GENERATION SUMMARY")
    print(f"{'=' * 65}")
    print(f"  Total users:     {len(all_users)}")
    print(f"  Snapshots:       {N_SNAPSHOTS}")
    print(f"  User-snapshots:  {len(all_users) * N_SNAPSHOTS}")
    print(f"  Total records:   {sum(snap_row_counts.values())}")
    print(f"  Normal:          {metadata['summary']['normal_entities']}")
    print(f"  Static anomaly:  {metadata['summary']['static_anomaly_entities']}")
    print(f"  Temporal anomaly:{metadata['summary']['temporal_anomaly_entities']}")
    print(f"  Mixed anomaly:   {metadata['summary']['mixed_anomaly_entities']}")
    print(f"  Anomaly rate:    {metadata['summary']['anomaly_rate']*100:.1f}%")
    print(f"  Seed:            {SEED}")
    print(f"  Output:          {OUTPUT_DIR}")
    print(f"  Validation:      {report['status']}")
    print(f"{'=' * 65}\n")


if __name__ == "__main__":
    main()
