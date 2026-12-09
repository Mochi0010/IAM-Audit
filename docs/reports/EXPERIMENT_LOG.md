# IAM-AUDIT — EXPERIMENT LOG

> **Purpose:** Persistent research experiment record for the IAM-Audit project.
> This file captures all validated experimental state so that it cannot be
> accidentally lost. Historical entries are preserved; new experiments are
> appended as dated sections.
>
> **Rule:** Never overwrite a previous entry. Mark superseded results as
> `[HISTORICAL / SUPERSEDED]` and add the replacement entry below.

---

## Log Created

- **Date:** 2026-09-27
- **Created by:** Automated experiment-state capture
- **Framework version:** 2.0
- **Output root:** `results/research_v2/`

---

# ============================================================
# PROJECT SCOPE
# ============================================================

IAM-Audit is a graph-based AWS IAM anomaly detection framework combining:

1. Graph-based structural feature extraction
2. Domain-specific heuristic scoring
3. Isolation Forest unsupervised anomaly detection
4. Static score fusion (weighted combination of heuristic + IF)
5. Temporal privilege-drift analysis (Euclidean drift in 5D feature space)
6. Temporal/static score combination controlled by alpha
7. Web dashboard for audit visualisation

The research contribution is the auditing methodology and the combination
of explainable heuristic signals, graph-based unsupervised detection, and
temporal privilege-drift analysis.

---

# ============================================================
# ENTRY 1 — STATIC BENCHMARK (FINAL CLEANED VERSION)
# ============================================================

**Date recorded:** 2026-09-27
**Status:** CURRENT / FINAL

## Dataset

| Property | Value |
|---|---|
| Dataset file | `Datasets/real_catalog_200_dataset.csv` |
| Labels file | `Datasets/real_catalog_200_labels.csv` |
| Total entities | 198 |
| Normal entities | 180 |
| Anomalous entities | 18 |
| Anomaly ratio | 0.0909 |
| Total CSV rows | 1505 |

## Final Static Anomaly Categories

| Category | Count |
|---|---|
| SuperAdmin | 4 |
| WildcardAbuse | 4 |
| PolicyHoarder | 4 |
| BridgeUser | 4 |
| PrivilegeEscalator | 2 |

## Categories REMOVED from Final Benchmark

| Category | Reason |
|---|---|
| DataExfiltrator | Requires behavioural/activity information not adequately represented by the static IAM graph |
| DormantAdmin | Requires behavioural/activity information not adequately represented by the static IAM graph |

The generation logic for these categories was removed from `generate_datasets.py`
and `transform_real_policies.py`. The static dataset was regenerated afterward.

## Validation

```
dataset_validator.py --static Datasets/real_catalog_200_dataset.csv
Result: PASSED (180 normal, 18 anomalous, 198 total)
```

---

# ============================================================
# ENTRY 2 — STATIC MULTI-SEED EVALUATION
# ============================================================

**Date recorded:** 2026-09-27
**Original experiment timestamp:** 2026-09-19
**Status:** CURRENT / FINAL

## Parameters

| Parameter | Value |
|---|---|
| Seeds | 42, 43, 44, 45, 46 |
| Dataset | `Datasets/real_catalog_200_dataset.csv` |
| IF n_estimators | 200 |
| IF contamination | 0.1 |
| Classification threshold | μ+1σ (MEDIUM), μ+2σ (HIGH) |

**Note:** Isolation Forest `random_state` is correctly varied across seeds.

---

### 2a. Heuristic Only (h_weight=1.0, ml_weight=0.0)

**Output directory:** `results/research_v2/static_heuristic/`
**Experiment timestamp:** 2026-09-19T00:17:07

| Metric | Mean | ± Std |
|---|---|---|
| TP | 13.0000 | 0.0000 |
| TN | 180.0000 | 0.0000 |
| FP | 0.0000 | 0.0000 |
| FN | 5.0000 | 0.0000 |
| Accuracy | 0.9747 | 0.0000 |
| Precision | 1.0000 | 0.0000 |
| Recall | 0.7222 | 0.0000 |
| F1 | 0.8387 | 0.0000 |
| Specificity | 1.0000 | 0.0000 |
| FPR | 0.0000 | 0.0000 |
| FNR | 0.2778 | 0.0000 |

**Interpretation:**
The heuristic detector is deterministic (zero variance across seeds) and
produced zero false positives. It detects 13/18 anomalies. It has
extremely high precision but misses 5 anomalies.

---

### 2b. Isolation Forest Only (h_weight=0.0, ml_weight=1.0)

**Output directory:** `results/research_v2/static_if/`
**Experiment timestamp:** 2026-09-19T00:17:07 (same run)

| Metric | Mean | ± Std |
|---|---|---|
| TP | 14.2000 | 0.4000 |
| TN | 170.8000 | 0.7483 |
| FP | 9.2000 | 0.7483 |
| FN | 3.8000 | 0.4000 |
| Accuracy | 0.9343 | 0.0032 |
| Precision | 0.6074 | 0.0172 |
| Recall | 0.7889 | 0.0222 |
| F1 | 0.6860 | 0.0120 |
| Specificity | 0.9489 | 0.0042 |
| FPR | 0.0511 | 0.0042 |
| FNR | 0.2111 | 0.0222 |

**Interpretation:**
Isolation Forest provides broader anomaly coverage (higher recall) but
produces substantially more false positives (mean FP = 9.2).

---

### 2c. Heuristic + Isolation Forest Fusion (h_weight=0.4, ml_weight=0.6)

**Output directory:** `results/research_v2/static_fusion/`
**Experiment timestamp:** 2026-09-19T00:17:20

| Metric | Mean | ± Std |
|---|---|---|
| TP | 14.0000 | 0.0000 |
| TN | 176.8000 | 0.4000 |
| FP | 3.2000 | 0.4000 |
| FN | 4.0000 | 0.0000 |
| Accuracy | 0.9636 | 0.0020 |
| Precision | 0.8144 | 0.0183 |
| Recall | 0.7778 | 0.0000 |
| F1 | 0.7956 | 0.0089 |
| Specificity | 0.9822 | 0.0022 |
| FPR | 0.0178 | 0.0022 |
| FNR | 0.2222 | 0.0000 |

**Interpretation — Fusion vs. Isolation Forest:**

| Metric | IF Only | Fusion | Change |
|---|---|---|---|
| Precision | 0.6074 | 0.8144 | +34.1% |
| F1 | 0.6860 | 0.7956 | +16.0% |
| Mean FP | 9.2 | 3.2 | −65.2% |

**IMPORTANT caveat:**
Heuristic-only F1 (0.8387) > Fusion F1 (0.7956) on this benchmark.
Do NOT claim fusion is universally superior. Correct interpretation:
- Heuristic = very precise, zero false positives, lower coverage
- Isolation Forest = broader coverage, more false positives
- Fusion = intermediate operating point with substantially reduced FP
  compared with IF while retaining high recall

---

# ============================================================
# ENTRY 3 — TEMPORAL BENCHMARK
# ============================================================

**Date recorded:** 2026-09-27
**Status:** CURRENT / FINAL

## Dataset

| Property | Value |
|---|---|
| Dataset root | `Datasets/Temporal_Split/` |
| Train split | `Datasets/Temporal_Split/train/` |
| Validation split | `Datasets/Temporal_Split/val/` |
| Test split | `Datasets/Temporal_Split/test/` |

## Test Split Composition

| Property | Value |
|---|---|
| Total entities | 240 |
| Normal (Stable) entities | 200 |
| Organic-change entities | 20 |
| Anomalous entities | 20 |
| Number of snapshots | 8 |
| Anomaly ratio | 0.0833 |

## Temporal Anomaly Categories (Test)

| Category | Count |
|---|---|
| SlowCreep | 5 |
| RapidEscalation | 5 |
| SuddenAdmin | 5 |
| DataAggregator | 5 |

## Snapshot Row Counts (Test)

| Snapshot | Rows |
|---|---|
| 1 | 1374 |
| 2 | 1394 |
| 3 | 1417 |
| 4 | 1465 |
| 5 | 1528 |
| 6 | 1592 |
| 7 | 1629 |
| 8 | 1640 |

---

# ============================================================
# ENTRY 4 — ALPHA VALIDATION (ON VALIDATION SPLIT)
# ============================================================

**Date recorded:** 2026-09-27
**Original experiment timestamp:** 2026-09-19T00:09:46
**Status:** CURRENT / FINAL

**Output directory:** `results/research_v2/alpha_sweep/`
**Dataset:** `Datasets/Temporal_Split/val/`
**Purpose:** tuning (NOT final test)
**Seed:** 42

| Alpha | Precision | Recall | F1 | Accuracy | FPR | FNR |
|---|---|---|---|---|---|---|
| 0.00 | 0.7895 | 0.7500 | 0.7692 | 0.9625 | 0.0182 | 0.2500 |
| 0.25 | 0.7500 | 0.7500 | 0.7500 | 0.9583 | 0.0227 | 0.2500 |
| 0.50 | 0.6522 | 0.7500 | 0.6977 | 0.9458 | 0.0364 | 0.2500 |
| 0.75 | 0.6154 | 0.8000 | 0.6957 | 0.9417 | 0.0455 | 0.2000 |
| 1.00 | 0.4583 | 0.5500 | 0.5000 | 0.9083 | 0.0591 | 0.4500 |

**Selected alpha:** 0.0
**Selection criterion:** Highest validation F1 (0.7692)
**Best F1 on validation:** 0.7692

**IMPORTANT:** These validation results must NOT be reported as final
test performance. They were used solely for alpha selection.

---

# ============================================================
# ENTRY 5 — HELD-OUT TEMPORAL TEST
# ============================================================

**Date recorded:** 2026-09-27
**Original experiment timestamp:** 2026-09-19T00:10:48
**Status:** CURRENT / FINAL

**Output directory:** `results/research_v2/temporal/`
**Dataset:** `Datasets/Temporal_Split/test/`
**Purpose:** test (held-out, evaluated once)
**Alpha:** 0.0

### Command Used

```bash
python research_evaluation.py temporal \
    --snapshot-dir Datasets/Temporal_Split/test \
    --alpha 0.0 \
    --seeds 42 43 44 45 46 \
    --purpose test
```

### Drift Statistics (from test split)

| Statistic | Value |
|---|---|
| Mean drift (all users) | 0.308681 |
| Std drift | 0.413779 |
| HIGH threshold (μ+2σ) | 1.136239 |
| MEDIUM threshold (μ+1σ) | 0.722460 |

All five seeds produced identical temporal classification metrics
(confirmed in `per_seed_results.csv`).

---

### 5a. Static-Only

| Metric | Mean | ± Std |
|---|---|---|
| TP | 15.0000 | 0.0000 |
| TN | 203.4000 | 0.4899 |
| FP | 16.6000 | 0.4899 |
| FN | 5.0000 | 0.0000 |
| Accuracy | 0.9100 | 0.0020 |
| Precision | 0.4748 | 0.0074 |
| Recall | 0.7500 | 0.0000 |
| F1 | 0.5814 | 0.0055 |
| Specificity | 0.9245 | 0.0022 |
| FPR | 0.0755 | 0.0022 |
| FNR | 0.2500 | 0.0000 |

---

### 5b. Drift-Only

| Metric | Value |
|---|---|
| TP | 15 |
| TN | 214 |
| FP | 6 |
| FN | 5 |
| Accuracy | 0.9542 |
| Precision | 0.7143 |
| Recall | 0.7500 |
| F1 | 0.7317 |
| Specificity | 0.9727 |
| FPR | 0.0273 |
| FNR | 0.2500 |

---

### 5c. Temporal Fusion (alpha = 0.0)

Because `Temporal = alpha × Static + (1−alpha) × Drift` and alpha = 0:

**Temporal = Drift**

Therefore the temporal fusion and drift-only results are **IDENTICAL**.

| Metric | Value |
|---|---|
| TP | 15 |
| TN | 214 |
| FP | 6 |
| FN | 5 |
| Accuracy | 0.9542 |
| Precision | 0.7143 |
| Recall | 0.7500 |
| **F1** | **0.7317** |
| Specificity | 0.9727 |
| FPR | 0.0273 |
| FNR | 0.2500 |

**IMPORTANT:** Do NOT describe this as an independent improvement of
temporal fusion over drift-only. At alpha = 0, they are the same signal.

---

### Final Held-Out Temporal Result (for paper)

| Metric | Value |
|---|---|
| F1 | 0.7317 |
| Precision | 0.7143 |
| Recall | 0.7500 |
| FPR | 0.0273 |

---

# ============================================================
# ENTRY 6 — TEMPORAL PATTERN DETECTION
# ============================================================

**Date recorded:** 2026-09-27
**Status:** CURRENT / FINAL

Results from the held-out test split (alpha = 0.0):

| Pattern | Detected | Total | Detection Rate |
|---|---|---|---|
| SlowCreep | 5 | 5 | 100% |
| RapidEscalation | 5 | 5 | 100% |
| DataAggregator | 5 | 5 | 100% |
| SuddenAdmin | 0 | 5 | 0% |

**IMPORTANT — SuddenAdmin Limitation:**
SuddenAdmin (0% detection) is a known limitation. A single-step admin
grant produces insufficient Euclidean drift in the 5D feature space to
cross the μ+σ threshold when other drift patterns push the mean/std
upward. Do not claim universal detection of sudden administrative
escalation.

---

# ============================================================
# ENTRY 7 — TEMPORAL MULTI-SEED FIX
# ============================================================

**Date recorded:** 2026-09-27
**Status:** APPLIED / PERMANENT

A previous bug caused all temporal seeds to produce identical results
because the hardcoded Isolation Forest `random_state=42` was not being
overridden per seed.

**Fix applied:**
- `run_single_temporal_eval()` now accepts `random_seed` parameter
- `run_multi_seed_temporal()` passes the current seed into it
- The Isolation Forest random state is dynamically patched per seed
- The original function is restored afterward

**Diagnostic output confirms correct seeding:**
```
IF seeded with 42
IF seeded with 43
IF seeded with 44
IF seeded with 45
IF seeded with 46
```

Do not revert this change.

---

# ============================================================
# ENTRY 8 — REPRODUCIBILITY PARAMETERS
# ============================================================

**Date recorded:** 2026-09-27
**Status:** CURRENT

| Parameter | Value |
|---|---|
| Python version | 3.13.7 |
| NumPy version | 2.4.2 |
| Pandas version | 3.0.0 |
| scikit-learn version | 1.8.0 |
| NetworkX version | 3.6.1 |
| Random seed (default) | 42 |
| IF n_estimators | 200 |
| IF contamination | 0.1 |
| Heuristic weight (fusion) | 0.4 |
| ML weight (fusion) | 0.6 |
| Default alpha | 0.5 (overridden to 0.0 for final test) |
| Classification threshold | μ+1σ (MEDIUM), μ+2σ (HIGH) |
| Feature vector | degree_zscore, closeness, betweenness, pagerank, perm_entropy |
| Framework version | 2.0 |

---

# ============================================================
# ENTRY 9 — CURRENT SCIENTIFIC INTERPRETATION
# ============================================================

**Date recorded:** 2026-09-27
**Status:** CURRENT

The current evidence supports:

1. Domain heuristics are useful and highly precise on the cleaned
   structural benchmark (F1 = 0.8387, Precision = 1.0000).
2. Isolation Forest provides complementary anomaly coverage
   (Recall = 0.7889) but with higher false positives.
3. Fusion substantially reduces IF false positives (−65.2%) but does
   NOT beat heuristic-only F1 on this benchmark.
4. Temporal drift information substantially outperforms static-only
   analysis on the held-out temporal benchmark
   (F1: 0.5814 → 0.7317).
5. Alpha should be selected using validation data rather than the
   final test set.
6. Alpha = 0.0 was selected on validation and then evaluated once on
   the held-out test split.
7. SuddenAdmin remains a known detection limitation (0%).
8. The benchmark is controlled/synthetic and should not be presented
   as proof of production-level performance.

---

# ============================================================
# ENTRY 10 — OLD / SUPERSEDED RESULTS
# ============================================================

**Date recorded:** 2026-09-27
**Status:** HISTORICAL / SUPERSEDED — DO NOT USE FOR PAPER

### Superseded Static Results

Historical static results that contained DataExfiltrator and DormantAdmin
categories must not be presented as results for the final cleaned benchmark.

Affected files (old `results/` directory — NOT `results/research_v2/`):
- `results/static_anomaly_types.csv` — contains DataExfil (2, 0 detected)
  and DormantAdmin (4, 0 detected)
- `results/all_metrics.csv`
- `results/static_metrics.csv`
- `results/ablation_results.csv`

### Superseded Temporal Results

Historical temporal results from `Datasets/Temporal_v2` (unsplit dataset)
must not be presented as the final held-out test result.

Affected files:
- `results/temporal_metrics.csv`
- `results/temporal_patterns.csv`
- `results/alpha_sensitivity.csv`

The old temporal result **F1 = 0.7826** belongs to the previous unsplit
Temporal_v2 experiment and is superseded for final reporting by the
held-out test result **F1 = 0.7317**.

Similarly, the old unsplit temporal dataset at `Datasets/Temporal/`
(177 entities, 4 snapshots) is superseded by the properly split
`Datasets/Temporal_Split/` (train/val/test).

### Superseded Scalability Results

- `results/scalability_results.csv` — generated before category cleanup

Historical results should remain archived for traceability but must be
clearly labelled as superseded.

---

# ============================================================
# ENTRY 11 — PENDING / NOT YET VERIFIED
# ============================================================

**Date recorded:** 2026-09-27
**Status:** PENDING

Do NOT invent or update the following until a new experiment is
actually run:

- [ ] large_scale_1000 results after static category cleanup
      (multi-seed, with same cleaned categories)
- [ ] Final static category-level detection table for cleaned
      198-entity benchmark (multi-seed aggregate per category)
- [ ] Statistical significance tests (e.g., paired t-test across seeds)
- [ ] Comparison against external published baselines
- [ ] Real-world AWS production evaluation
- [ ] Additional temporal seeds/datasets
- [ ] Ablation of individual graph features
- [ ] Threshold sensitivity analysis (μ+kσ for varying k)
- [ ] Scalability re-evaluation on cleaned datasets

When new experiments are run, append their exact command, dataset
version, parameters, seeds, metrics, output directory, and
interpretation to this log.

---

# ============================================================
# ENTRY 12 — OUTPUT DIRECTORY MANIFEST
# ============================================================

**Date recorded:** 2026-09-27

All validated experiment outputs are stored under `results/research_v2/`:

```
results/research_v2/
├── EXPERIMENT_LOG.md              ← this file
├── static_heuristic/
│   ├── aggregate_results.csv
│   ├── aggregate_results.json
│   ├── experiment_metadata.json
│   └── per_seed_results.csv
├── static_if/
│   ├── aggregate_results.csv
│   ├── aggregate_results.json
│   ├── experiment_metadata.json
│   └── per_seed_results.csv
├── static_fusion/
│   ├── aggregate_results.csv
│   ├── aggregate_results.json
│   ├── experiment_metadata.json
│   └── per_seed_results.csv
├── temporal/
│   ├── aggregate_drift.csv
│   ├── aggregate_drift.json
│   ├── aggregate_static.csv
│   ├── aggregate_static.json
│   ├── aggregate_temporal.csv
│   ├── aggregate_temporal.json
│   ├── experiment_metadata.json
│   ├── per_seed_results.csv
│   ├── temporal_coverage_report.csv
│   └── temporal_coverage_report.json
├── alpha_sweep/
│   ├── alpha_sweep_results.csv
│   └── experiment_metadata.json
└── static/
    (additional static evaluation outputs)
```

Every final paper number must be traceable to a file in this directory
tree.

---

# ============================================================
# RESEARCH INTEGRITY RULES
# ============================================================

1. Never overwrite a previous experiment result without preserving it
   as historical.
2. Never mix metrics from different dataset versions.
3. Never report validation metrics as test metrics.
4. Never claim a fusion method is superior unless the measured results
   actually support that claim.
5. Never fabricate missing values.
6. Every final paper number must be traceable to an experiment output
   directory.
7. When appending new entries, include: date, command, dataset version,
   parameters, seeds, full metrics, output directory, and interpretation.

---

*End of experiment log — 2026-09-27*
