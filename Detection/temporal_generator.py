import csv
import os
import random
import sys
from collections import defaultdict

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

OUTPUT_DIR = os.path.join(SCRIPT_DIR, "Datasets", "Temporal")
NUM_SNAPSHOTS = 4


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


def generate_temporal_datasets(catalog, seed=42):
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


def write_snapshot_csvs(user_snapshots, labels):
    os.makedirs(OUTPUT_DIR, exist_ok=True)

    fieldnames = [
        "EntityName", "EntityArn", "EntityType",
        "PolicyArn", "PolicyName", "Effect", "Action", "Resource",
    ]

    snapshot_paths = []
    for snap_id in range(1, NUM_SNAPSHOTS + 1):
        path = os.path.join(OUTPUT_DIR, f"snapshot_{snap_id}.csv")
        rows = []
        for user_name, snapshots in user_snapshots.items():
            policies = snapshots[snap_id]
            rows.extend(generate_rows_for_user(user_name, "User", policies))

        with open(path, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(rows)

        snapshot_paths.append(path)
        print(f"    Snapshot {snap_id}: {len(rows):>5} rows, "
              f"{len(user_snapshots)} users → {os.path.basename(path)}")

    labels_path = os.path.join(OUTPUT_DIR, "temporal_labels.csv")
    with open(labels_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["EntityName", "DriftType", "IsDrifting"])
        for name, dtype in labels:
            is_drift = 0 if dtype in ("Stable", "Organic") else 1
            writer.writerow([name, dtype, is_drift])

    return snapshot_paths, labels_path


def print_summary(labels):
    type_counts = defaultdict(int)
    for _, dtype in labels:
        type_counts[dtype] += 1

    total = len(labels)
    normal_count = type_counts.get("Stable", 0) + type_counts.get("Organic", 0)
    drift_count = total - normal_count

    print(f"\n  {C.BOLD}┌──────────────────────────────────────────────────┐{C.RESET}")
    print(f"  {C.BOLD}│  Temporal Dataset Summary                        │{C.RESET}")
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
    print(f"  {C.DIM}  SlowCreep:        +1 policy/snapshot → admin at T4{C.RESET}")
    print(f"  {C.DIM}  RapidEscalation:  Flat T1-T2, burst T3-T4{C.RESET}")
    print(f"  {C.DIM}  SuddenAdmin:      Normal T1-T3, admin at T4{C.RESET}")
    print(f"  {C.DIM}  DataAggregator:   Read→read→read→WRITE across data stores{C.RESET}")


def main():
    print(f"\n{C.BOLD}{C.BLUE}{'=' * 60}{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}  AntiGravity — Temporal Dataset Generator{C.RESET}")
    print(f"{C.BOLD}{C.BLUE}{'=' * 60}{C.RESET}")

    if not os.path.exists(CATALOG_PATH):
        print(f"\n  {C.RED}ERROR: AWS catalog not found at {CATALOG_PATH}{C.RESET}")
        sys.exit(1)

    catalog = load_aws_catalog(CATALOG_PATH)
    print(f"\n  Loaded {len(catalog)} AWS managed policies from catalog")

    print(f"\n  {C.CYAN}── Generating 4 temporal snapshots ──{C.RESET}")
    user_snapshots, labels = generate_temporal_datasets(catalog, seed=42)

    print(f"\n  {C.CYAN}── Writing CSVs ──{C.RESET}")
    snapshot_paths, labels_path = write_snapshot_csvs(user_snapshots, labels)

    print_summary(labels)

    print(f"\n  {C.BOLD}Run temporal analysis:{C.RESET}")
    print(f"    python temporal_detector.py")
    print(f"    python temporal_detector.py --snapshots Datasets/Temporal")
    print()


if __name__ == "__main__":
    main()
