import json
import csv
import os
import random
import sys
from collections import defaultdict

SCRIPT_DIR = os.path.dirname(os.path.abspath(__file__))
RAW_JSON = os.path.join(SCRIPT_DIR, "Datasets", "managed_policies_raw.json")
OUTPUT_DIR = os.path.join(SCRIPT_DIR, "Datasets")


def parse_managed_policies(json_path):
    print(f"  Loading {json_path}...")
    with open(json_path, "r", encoding="utf-8") as f:
        raw = json.load(f)

    policies = {}
    policy_list = raw.get("policies", raw) if isinstance(raw, dict) else raw

    for entry in policy_list:
        arn = entry.get("arn", "") or ""
        if not arn:
            continue
        policy_name = arn.split("/")[-1] if "/" in arn else arn

        actions = entry.get("effective_action_names", []) or []
        if not actions:
            continue

        if entry.get("deprecated", False):
            continue

        is_admin = (
            "Administrator" in policy_name or
            "*" in actions or
            any(a.endswith(":*") for a in actions if "iam" in a.lower())
        )
        is_readonly = "readonly" in policy_name.lower() or "readonlyaccess" in policy_name.lower()
        is_fullaccess = "fullaccess" in policy_name.lower()

        policies[policy_name] = {
            "arn": arn,
            "actions": sorted(actions),
            "is_admin": is_admin,
            "is_readonly": is_readonly,
            "is_fullaccess": is_fullaccess,
            "action_count": len(actions),
        }

    return policies


def build_dataset(policies, n_normal=200, n_anomalies_per_type=5, seed=42):
    random.seed(seed)

    all_rows = []
    labels = []

    readonly_policies = {k: v for k, v in policies.items()
                         if v["is_readonly"] and v["action_count"] <= 30}
    fullaccess_policies = {k: v for k, v in policies.items()
                           if v["is_fullaccess"] and not v["is_admin"]}
    admin_policies = {k: v for k, v in policies.items() if v["is_admin"]}
    moderate_policies = {k: v for k, v in policies.items()
                         if not v["is_readonly"] and not v["is_fullaccess"]
                         and not v["is_admin"] and v["action_count"] <= 20}

    ro_names = list(readonly_policies.keys())
    fa_names = list(fullaccess_policies.keys())
    admin_names = list(admin_policies.keys())
    mod_names = list(moderate_policies.keys())

    print(f"  Policy categories:")
    print(f"    Read-only:    {len(ro_names)}")
    print(f"    Full access:  {len(fa_names)}")
    print(f"    Admin:        {len(admin_names)}")
    print(f"    Moderate:     {len(mod_names)}")

    def add_user(name, entity_type, policy_names_list):
        for pname in policy_names_list:
            if pname not in policies:
                continue
            p = policies[pname]
            actions_to_use = p["actions"][:15]
            for action in actions_to_use:
                all_rows.append({
                    "EntityName": name,
                    "EntityArn": f"arn:aws:iam::123456789012:{entity_type.lower()}/{name}",
                    "EntityType": entity_type,
                    "PolicyArn": p["arn"],
                    "PolicyName": pname,
                    "Effect": "Allow",
                    "Action": action,
                    "Resource": "*",
                })

    print(f"  Generating {n_normal} normal users with real policies...")
    for i in range(n_normal):
        name = f"User_Normal_{i:03d}"
        n_pol = random.choices([1, 2, 3], weights=[30, 45, 25])[0]
        selected = random.sample(ro_names, min(n_pol, len(ro_names)))
        add_user(name, "User", selected)
        labels.append((name, "Normal"))

    print(f"  Injecting {n_anomalies_per_type} SuperAdmin anomalies...")
    for i in range(n_anomalies_per_type):
        name = f"ANOMALY_SuperAdmin_{i:02d}"
        admin_pick = random.sample(admin_names, min(1, len(admin_names)))
        extra = random.sample(ro_names, min(3, len(ro_names)))
        add_user(name, "User", admin_pick + extra)
        labels.append((name, "SuperAdmin"))

    print(f"  Injecting {n_anomalies_per_type} WildcardAbuse anomalies...")
    for i in range(n_anomalies_per_type):
        name = f"ANOMALY_WildcardAbuse_{i:02d}"
        selected = random.sample(fa_names, min(random.randint(2, 3), len(fa_names)))
        add_user(name, "User", selected)
        labels.append((name, "WildcardAbuse"))

    print(f"  Injecting {n_anomalies_per_type} PolicyHoarder anomalies...")
    for i in range(n_anomalies_per_type):
        name = f"ANOMALY_PolicyHoarder_{i:02d}"
        selected = random.sample(ro_names, min(random.randint(8, 12), len(ro_names)))
        add_user(name, "User", selected)
        labels.append((name, "PolicyHoarder"))

    print(f"  Injecting {n_anomalies_per_type} DormantAdmin anomalies...")
    for i in range(n_anomalies_per_type):
        name = f"ANOMALY_DormantAdmin_{i:02d}"
        admin_pick = ["AdministratorAccess"] if "AdministratorAccess" in policies else random.sample(admin_names, 1)
        add_user(name, "User", admin_pick if isinstance(admin_pick, list) else [admin_pick])
        labels.append((name, "DormantAdmin"))

    print(f"  Injecting {n_anomalies_per_type} BridgeUser anomalies...")
    for i in range(n_anomalies_per_type):
        name = f"ANOMALY_BridgeUser_{i:02d}"
        selected = random.sample(ro_names, min(5, len(ro_names)))
        add_user(name, "User", selected)
        labels.append((name, "BridgeUser"))

    n_esc = max(2, n_anomalies_per_type // 2)
    print(f"  Injecting {n_esc} PrivilegeEscalator anomalies...")
    iam_policies = [k for k in policies if "IAM" in k and "Full" in k]
    for i in range(n_esc):
        name = f"ANOMALY_PrivEscalation_{i:02d}"
        iam_pick = random.sample(iam_policies, min(1, len(iam_policies))) if iam_policies else ["IAMFullAccess"]
        extra = random.sample(ro_names, min(2, len(ro_names)))
        add_user(name, "User", iam_pick + extra)
        labels.append((name, "PrivilegeEscalator"))

    return all_rows, labels


def main():
    print("\n" + "=" * 60)
    print("  Real AWS Policy Dataset Transformer")
    print("=" * 60)

    if not os.path.exists(RAW_JSON):
        print(f"\n  ERROR: Raw JSON not found at {RAW_JSON}")
        print(f"  Download it first:")
        print(f"  Invoke-WebRequest -Uri 'https://raw.githubusercontent.com/iann0036/iam-dataset/main/aws/managed_policies.json' -OutFile '{RAW_JSON}'")
        sys.exit(1)

    policies = parse_managed_policies(RAW_JSON)
    print(f"\n  Parsed {len(policies)} real AWS managed policies")
    print(f"  Total unique actions: {sum(p['action_count'] for p in policies.values())}")

    print(f"\n  Sample policies:")
    for name in list(policies.keys())[:5]:
        p = policies[name]
        print(f"    {name}: {p['action_count']} actions (admin={p['is_admin']})")

    print(f"\n{'─' * 60}")
    rows, labels = build_dataset(policies, n_normal=200, n_anomalies_per_type=5, seed=42)

    os.makedirs(OUTPUT_DIR, exist_ok=True)
    dataset_path = os.path.join(OUTPUT_DIR, "real_aws_policies_dataset.csv")
    labels_path = os.path.join(OUTPUT_DIR, "real_aws_policies_labels.csv")

    fieldnames = ["EntityName", "EntityArn", "EntityType", "PolicyArn", "PolicyName", "Effect", "Action", "Resource"]
    with open(dataset_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)

    with open(labels_path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["EntityName", "AnomalyType", "IsAnomaly"])
        for entity_name, atype in labels:
            is_anomaly = 0 if atype == "Normal" else 1
            writer.writerow([entity_name, atype, is_anomaly])

    type_counts = defaultdict(int)
    for _, atype in labels:
        type_counts[atype] += 1
    total = len(labels)
    normal = type_counts.pop("Normal", 0)
    anomaly = total - normal

    print(f"\n  ✓ Dataset written to: {dataset_path}")
    print(f"  ✓ Labels written to:  {labels_path}")
    print(f"\n  Stats:")
    print(f"    Total entities:  {total}")
    print(f"    Normal:          {normal}")
    print(f"    Anomalous:       {anomaly} ({anomaly/total*100:.1f}%)")
    print(f"    Total CSV rows:  {len(rows)}")
    for atype, count in sorted(type_counts.items()):
        print(f"    {atype:>22}: {count}")

    print(f"\n  Run evaluation:")
    print(f"    python evaluate.py --dataset Datasets/real_aws_policies_dataset.csv")
    print()


if __name__ == "__main__":
    main()
