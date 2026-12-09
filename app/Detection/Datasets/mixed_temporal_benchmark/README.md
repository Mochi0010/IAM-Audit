# Mixed Static-Temporal IAM Evaluation Benchmark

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
- **Total Unique Users/Entities**: 1,500
- **Number of Temporal Snapshots**: 6 (T1 through T6)
- **Total User-Snapshot Records**: 9,000 (exactly 1,500 users × 6 snapshots)
- **Total Policy-Level Event Rows**: 72,852
- **Random Seed**: 7777 (deterministic, fully reproducible)
- **Anomaly Rate**: 30.0% (450 / 1,500)

### Snapshot Breakdown
| Snapshot | Policy Rows | User Count |
|:---|:---:|:---:|
| Snapshot 1 (T1) | 10,575 | 1,500 |
| Snapshot 2 (T2) | 11,097 | 1,500 |
| Snapshot 3 (T3) | 11,802 | 1,500 |
| Snapshot 4 (T4) | 12,359 | 1,500 |
| Snapshot 5 (T5) | 13,178 | 1,500 |
| Snapshot 6 (T6) | 13,841 | 1,500 |
| **Total** | **72,852** | **9,000 user-snaps** |

---

## 3. Class Distribution

| Class | Count | Percentage | Description |
|:---|:---:|:---:|:---|
| **Normal** | 1,050 | 70.0% | Legitimate enterprise IAM users (stable and organic evolution) |
| **Static Anomaly** | 200 | 13.3% | Inherently anomalous IAM configurations present across all snapshots |
| **Temporal Anomaly** | 200 | 13.3% | Normal initial states that exhibit suspicious privilege drift over time |
| **Mixed Anomaly** | 50 | 3.3% | Both statically anomalous baseline AND suspicious temporal escalation |
| **Total** | **1,500** | **100.0%** | Complete evaluation cohort |

---

## 4. Anomaly Category Breakdown

### Static Anomaly Subtypes (200 entities)
- **SuperAdmin** (50 users): Persistent administrative privileges (e.g. `AdministratorAccess`, `iam:*`, `ec2:*`) across all 6 snapshots with minor benign noise.
- **WildcardAbuse** (50 users): Persistent wildcard resource/action statements (`*`) across all 6 snapshots violating least privilege.
- **PolicyHoarder** (50 users): Excessively high policy attachment count (8–12 read-only policies) across all snapshots.
- **BridgeUser** (50 users): Broad multi-service domain access spanning 5 distinct AWS service families simultaneously, violating separation of duty.

### Temporal Anomaly Subtypes (200 entities)
- **SlowCreep** (50 users): Starts as a standard read-only user at T1 and gradually accumulates mixed, full-access, and administrative permissions across snapshots T2–T6.
- **RapidEscalation** (50 users): Remains normal until snapshot T4 or T5, followed by a sudden multi-policy write/admin burst.
- **SuddenAdmin** (50 users): Maintains baseline read-only permissions until snapshot T5 or T6, where a full administrative policy (`AdministratorAccess`) is abruptly granted.
- **DataAggregator** (50 users): Accumulates read and write access across major data stores (S3, RDS, DynamoDB, Redshift) over time, simulating staged data exfiltration preparation.

### Mixed Anomaly Subtypes (50 entities)
- **MixedSuperAdmin_SlowCreep** (15 users): Starts with administrative access at T1 (statically anomalous), then accumulates further full-access service policies across T3–T6 (temporally anomalous).
- **MixedWildcard_RapidEscalation** (15 users): Starts with wildcard permissions (`*`) at T1 (statically anomalous), then undergoes a sudden burst adding IAM admin capabilities at T5 (temporally anomalous).
- **MixedHoarder_DataAggregator** (10 users): Starts with excessive policy attachments (8–11 policies at T1, statically anomalous), then progressively adds write access to critical data stores across T3–T6 (temporally anomalous).
- **MixedBridge_SlowCreep** (10 users): Starts with cross-domain service access (5 distinct services at T1, statically anomalous), then gradually escalates toward write and administrative permissions across T3–T6 (temporally anomalous).

---

## 5. Normal User Generation & Legitimate Evolution
- **Stable Users** (850 users): Standard least-privilege enterprise users with 1–3 read-only policies that remain constant across all snapshots.
- **Organic Users** (200 users): Enterprise users who experience realistic, legitimate IAM changes over time (1–3 change events across T2–T6).
  - Legitimate additions: new read-only policies or occasional non-admin mixed policies.
  - Legitimate churn: policy removals simulating role transitions or project completion.
  - **Critical Guardrail**: Organic changes never include wildcard permissions, never grant administrator access, never exceed 4 policies, and never span more than 3 service domains. This ensures temporal drift detectors do not misidentify benign changes as malicious anomalies.

---

## 6. Files & Data Formats

1. `mixed_temporal_benchmark.csv`: Master consolidated CSV containing all 72,852 policy rows across all 6 snapshots with complete metadata columns:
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
- **Random Seed**: `7777`
- **Execution Command**:
  ```powershell
  python Detection/generate_mixed_benchmark.py
  ```
All records are generated deterministically. Re-running the generator with seed `7777` will reproduce the exact dataset bit-for-bit.
