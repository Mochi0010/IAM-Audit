import pandas as pd
import sys, os
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
os.chdir(os.path.dirname(os.path.abspath(__file__)))

from Run import run_audit_from_buffer

df = pd.read_csv("Generated_Dataset.csv")
print(f"Total rows: {len(df)}")
print(f"Unique users: {df['EntityName'].nunique()}")

normal = df[~df["EntityName"].str.startswith("ANOMALY")]
anomaly = df[df["EntityName"].str.startswith("ANOMALY")]
print(f"Normal users: {normal['EntityName'].nunique()}")
print(f"Anomaly users: {anomaly['EntityName'].nunique()}")
print(f"Unique policies: {df['PolicyName'].nunique()}")
print(f"Unique actions: {df['Action'].nunique()}")
print(f"Columns: {list(df.columns)}")
print()

print("=== ANOMALY USER DETAILS ===")
for name in sorted(anomaly["EntityName"].unique()):
    subset = anomaly[anomaly["EntityName"] == name]
    policies = subset["PolicyName"].unique()
    print(f"  {name}: {len(policies)} policies, {len(subset['Action'].unique())} actions")
    for p in policies:
        print(f"    - {p}")
print()

print("=== PIPELINE TEST ===")
with open("Generated_Dataset.csv", "rb") as f:
    results = run_audit_from_buffer(f)

for cat, items in results.items():
    print(f"\n--- {cat.upper()} ({len(items)} flagged) ---")
    for item in items:
        print(f"  {item['name']}: score={item['score']}, level={item['level']}")
        print(f"    driver: {item['driver']}")

print("\nPIPELINE TEST PASSED")
