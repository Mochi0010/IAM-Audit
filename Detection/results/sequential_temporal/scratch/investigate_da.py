"""Quick investigation of DataAggregator regression."""
import sys, os
sys.path.insert(0, '.')
SCRIPT_DIR = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..', '..', '..')
os.chdir(SCRIPT_DIR)
sys.path.insert(0, SCRIPT_DIR)

import numpy as np
import pandas as pd
import temporal_detector
import sequential_temporal_detector as seq_detector

# Suppress print
import contextlib
@contextlib.contextmanager
def suppress():
    with open(os.devnull, 'w') as dn:
        old = sys.stdout
        sys.stdout = dn
        try: yield
        finally: sys.stdout = old

with suppress():
    snapshot_data = temporal_detector.load_and_analyze_snapshots('Datasets/mixed_temporal_benchmark')
    drift_report = temporal_detector.compute_drift_metrics(snapshot_data)

seq_report, params = seq_detector.compute_sequential_drift_metrics(snapshot_data)

labels = pd.read_csv('Datasets/mixed_temporal_benchmark/combined_labels.csv')
subtype_map = {r['EntityName']: r['AnomalySubtype'] for _, r in labels.iterrows()}

# Show DataAggregator feature statistics
da_users = [u for u in seq_report if subtype_map.get(u) == 'DataAggregator']
normal_users = [u for u in seq_report if subtype_map.get(u) in ('Stable', 'Organic')]

features = seq_detector.SEQUENTIAL_FEATURE_NAMES

print(f"DataAggregator (N={len(da_users)}) vs Normal (N={len(normal_users)}) feature comparison:")
header = f"  {'Feature':30s} {'DA mean':>10s} {'DA std':>10s} {'Norm mean':>12s} {'Norm std':>10s}"
print(header)
print("  " + "-" * 72)
for f in features:
    da_vals = [seq_report[u][f] for u in da_users]
    normal_vals = [seq_report[u][f] for u in normal_users]
    print(f"  {f:30s} {np.mean(da_vals):10.4f} {np.std(da_vals):10.4f} {np.mean(normal_vals):12.4f} {np.std(normal_vals):10.4f}")

print()
print("DataAggregator endpoint_drift stats:")
da_ep = [seq_report[u]['endpoint_drift'] for u in da_users]
normal_ep = [seq_report[u]['endpoint_drift'] for u in normal_users]
print(f"  DA endpoint mean: {np.mean(da_ep):.4f}, Normal endpoint mean: {np.mean(normal_ep):.4f}")
print(f"  DA endpoint max:  {np.max(da_ep):.4f}, Normal endpoint max:  {np.max(normal_ep):.4f}")

# Look at what the IF scores say
seq_results, seq_stats = seq_detector.classify_sequential_drift(seq_report, alpha=0.5, random_seed=42)
print()
print("DataAggregator drift_score (from IF):")
da_scores = [seq_results[u]['drift_score'] for u in da_users]
normal_scores = [seq_results[u]['drift_score'] for u in normal_users]
print(f"  DA drift mean: {np.mean(da_scores):.4f}, std: {np.std(da_scores):.4f}")
print(f"  Normal drift mean: {np.mean(normal_scores):.4f}, std: {np.std(normal_scores):.4f}")
print(f"  DA drift levels: ", end="")
da_levels = [seq_results[u]['drift_level'] for u in da_users]
from collections import Counter
print(Counter(da_levels))

# Sample
print()
print("Sample DataAggregator entity transitions:")
for u in da_users[:3]:
    print(f"  {u}: transitions={[round(t,4) for t in seq_report[u]['transitions']]}")
    print(f"       cumulative={seq_report[u]['cumulative_drift']:.4f}, max={seq_report[u]['max_step_drift']:.4f}, elevated={seq_report[u]['elevated_persistence_ratio']:.4f}")
    print(f"       drift_score={seq_results[u]['drift_score']:.2f}, drift_level={seq_results[u]['drift_level']}")
