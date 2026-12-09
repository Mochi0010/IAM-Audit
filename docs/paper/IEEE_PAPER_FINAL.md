# Graph-Based Anomaly Detection for AWS IAM Misconfigurations with Temporal Privilege Drift Tracking

**Soumyajit Bhattacharya**  
Vellore Institute of Technology, Vellore, India  
soumyajitbhattacharya14.2004@gmail.com

**Dr. Nadesh R K**  
Vellore Institute of Technology, Vellore, India  
rknadesh@vit.ac.in

---

## ABSTRACT

Cloud-based resources are heavily reliant on Identity and Access Management (IAM) systems that control access to sensitive data, applications, and services. Current monitoring frameworks rely on rule-based checking, which is precise but misses subtle privilege patterns, or on machine-learning approaches, which can lack interpretability. This paper presents IAM-Audit, a hybrid graph-based framework that combines domain-informed heuristic scoring with an unsupervised Isolation Forest model to detect IAM configuration anomalies, and extends the analysis with temporal privilege drift tracking across multiple configuration snapshots.

IAM configurations are represented as directed graphs connecting entities, policies, and actions. Five structural and permission-related features (PageRank, closeness centrality, betweenness centrality, degree z-score, and permission entropy) are extracted per entity and fused with a heuristic risk score in a 40/60 weighted combination to produce a static anomaly score. A temporal component characterises privilege evolution across consecutive snapshot transitions using nine aggregate drift statistics, combined with the static score through a tunable fusion weight alpha.

Evaluation on a controlled six-snapshot synthetic benchmark containing 1,500 entities and 450 labelled anomalies shows that static score fusion achieves a precision of 87.96%, recall of 37.33%, and F1-score of 52.42%. Sequential full fusion at alpha=0.50 improves the F1-score to 59.80% (recall 47.11%, FPR 4.48%), and the best tested configuration at alpha=0.75 achieves an F1-score of 60.64%. Entity-level threshold calibration via a held-out test partition demonstrates that an operationally constrained threshold (Strategy B, tau=22.00) yields an F1-score of 62.59% with FPR of 5.24%.

**Keywords:** Cloud Identity and Access Management, AWS IAM, anomaly detection, graph-based analysis, Isolation Forest, privilege escalation, temporal privilege drift, cloud security

---

## 1. INTRODUCTION

Organisations of every size now rely on cloud services, with large volumes of sensitive data processed on these platforms. These services depend on Identity and Access Management (IAM) systems to control access to applications, data, and resources. In large-scale deployments, IAM configurations can contain thousands of users, roles, policies, and resources. Over time, permissions accumulate, are reassigned, or are modified, which can create excessive privileges or unsafe permission combinations [4]. These weaknesses can be exploited by an attacker who gains access to the environment.

Traditional IAM security systems rely heavily on rule-based and heuristic detection. These methods work well for configurations that violate known security principles or predefined rules [4]. However, they may fail to identify less obvious cases, such as environments that require a subset of users to hold large but individually unremarkable permission sets, or environments where policies change frequently. Purely machine-learning-based approaches can make anomalies harder to interpret and may require retraining when the underlying environment changes [2]. Comparatively little attention has been paid to explicitly measuring temporal privilege drift across successive IAM configuration snapshots [1], [2], [9].

This paper proposes an unsupervised, graph-based framework for detecting anomalous IAM configurations and tracking privilege drift across multiple snapshots. The IAM configuration is represented as a directed graph connecting entities, policies, and actions. Five graph-based features are extracted to characterise each entity. A domain-informed heuristic score and an Isolation Forest model are fused to produce a static anomaly score. A temporal component characterises entity privilege evolution across consecutive snapshot transitions, and a configurable fusion parameter combines static and temporal signals into a final risk score.

One advantage of the proposed system is that it does not require a large initial training phase or manually labelled security incidents, making it suitable for environments where labelled IAM security data is limited and where configurations change over time.

---

## 2. RELATED WORKS

Recent research has examined IAM security from several perspectives, including policy analysis, machine learning, graph-based modelling, and adaptive access control. Krishna [1] investigated policy-driven IAM using Graph Neural Networks with temporal attention to identify unusual user behaviour in cloud environments. Syed [2] proposed an AI-driven continuous identity-risk assessment framework combining anomaly detection, risk scoring, reinforcement learning, and graph-based analysis for adaptive access control. These studies show how AI and temporal information can be incorporated into IAM security, though their focus is on behavioural monitoring and adaptive access decisions rather than auditing IAM policy configurations.

Graph-based techniques are particularly relevant to IAM because users, roles, policies, and permissions are naturally interrelated. Alexander and Chikwarti [3] applied graph-based AI techniques to role mining and access optimisation, combining graph representations with clustering, graph autoencoders, and Isolation Forest. Van Ede et al. [4] specifically investigated anomalous misconfigurations in AWS IAM policies using graph-based analysis, demonstrating that unusual permission relationships can reveal misconfigurations not detected by rule-based methods. This work is particularly relevant to IAM-Audit, establishing graph-based anomaly detection for AWS IAM as an existing research direction; however, it does not combine graph-derived features with an explainable heuristic score and temporal privilege-drift analysis.

Islam et al. [5] presented a large-scale cloud anomaly-detection dataset and examined challenges in analysing high-dimensional cloud-system data. Diop [8] investigated high-performance big-data analysis for anomaly detection in IAM environments. Madireddy [6] and Nandan et al. [7] explored Graph Neural Networks for cloud IAM and CloudTrail-based anomaly detection. Khanna and Sharma [9] proposed CASSANDRA, a cloud/IAM defence framework combining temporal graph intelligence, active sensing, and policy-verified autonomous response, though the focus is on active cyber defence rather than configuration auditing.

Overall, there is comparatively little work that brings together graph-based IAM structural features, explainable heuristic analysis, unsupervised Isolation Forest detection, and temporal privilege-drift tracking in a single auditing framework. IAM-Audit addresses this gap.

---

## 3. PROPOSED METHODOLOGY

### 3.1 System Overview

The IAM-Audit framework represents a simulated AWS IAM environment as a directed graph connecting entities, policies, and actions, applying a combination of machine learning and heuristic scoring. The framework does not require manual labelling of training data and supports both static snapshot auditing and temporal multi-snapshot analysis.

The framework comprises three main stages with an additional temporal stage:

1. IAM entities, policies, and actions are converted into a directed graph.
2. Structural and permission-related graph features are extracted.
3. A combined heuristic and Isolation Forest anomaly score is produced.
4. *(Temporal audit only)* Individual snapshots are compared for privilege drift.

The overall architecture is illustrated in Fig. 8 (see figures directory).

### 3.2 Graph Construction

The IAM configuration is represented as a directed graph [4] G = (V, E), where vertices represent Entities, Policies, and Actions:

```
Entity -> Policy -> Action
```

An edge from an entity to a policy represents their association; an edge from a policy to an action represents a permitted operation. Policy nodes may be shared across multiple entities.

### 3.3 Graph Feature Extraction

For each IAM entity, a five-dimensional feature vector is constructed:

| Feature | Symbol | Description |
|:---|:---:|:---|
| **Degree Z-score** | d_z | Standardised node degree relative to the degree distribution |
| **Closeness Centrality** | C | Average shortest-path distance to all other nodes |
| **Betweenness Centrality** | B | Frequency with which a node lies on shortest paths between other nodes |
| **PageRank** | P | Structural importance score based on neighbouring nodes |
| **Permission Entropy** | H | Shannon entropy of connected permission categories |

The entity feature vector is: **x**_u = [d_z, C, B, P, H]

### 3.4 Heuristic Scoring

The heuristic scorer assigns risk weights to each IAM action, reflecting the inherent danger of certain permission classes regardless of environmental context. The production implementation (Anomaly_scorer.py) uses:

| Action Type | Weight w |
|:---:|:---:|
| Wildcard (`*`) | 50 |
| Write / Delete / Admin verbs | 5 |
| Read / List / Describe | 1 |

Entities holding policies with administrative or full-access names receive a 5x multiplier:

RawScore(u) = deg(u) x SUM_{a in Actions(u)} w(a) x M_admin

where M_admin = 5.0 if the entity holds an administrative or root-level policy, else 1.0. The raw score is min-max normalised to [0, 100].

### 3.5 Isolation Forest-Based Anomaly Detection

Because labelled IAM anomaly data is difficult to obtain, the framework uses Isolation Forest [10] as an unsupervised outlier detector. Each entity's feature vector is used as input. Isolation Forest constructs 200 randomised decision trees; unusual observations are isolated with fewer random partitions and therefore receive stronger anomaly indications. The resulting scores are normalised to [0, 100].

Configuration: n_estimators=200, contamination=0.10, random_state=42.

### 3.6 Static Score Fusion

The heuristic and Isolation Forest scores are combined as:

S_static = 0.40 * S_heur + 0.60 * S_IF

This configuration was used consistently across all experiments. The heuristic contributes domain-specific security knowledge, while Isolation Forest captures statistical unusualness beyond predefined rules.

### 3.7 Temporal Privilege Drift Detection

The temporal component characterises entity behaviour across six consecutive snapshots (T1 to T2 through T5 to T6). For each consecutive transition, the Euclidean distance between feature vectors is:

d_i(u) = || x_{T_{i+1}}(u) - x_{T_i}(u) ||_2

Nine temporal features are derived (N=5 transitions, M=6 snapshots):

| Feature | Description |
|:---|:---|
| Cumulative drift | Sum of all step distances |
| Maximum step drift | Largest single-step distance |
| Mean step drift | Average step distance |
| Drift std deviation | Standard deviation of step distances |
| Drift trend | Linear slope of step distances over time |
| Mean acceleration | Average change in step distance |
| Max acceleration | Largest change in step distance |
| Change-event count | Steps exceeding mu_d + 0.5*sigma_d |
| Elevated-persistence ratio | Fraction of snapshots with elevated static score |

The nine temporal features are fed into a second Isolation Forest to produce the drift score S_drift in [0, 100].

### 3.8 Full Score Fusion

Static and temporal anomaly scores are combined:

S_full = alpha * S_static + (1 - alpha) * S_drift

The default production value is alpha = 0.50. Alpha can be tuned to control the relative contribution of each modality.

### 3.9 Anomaly Classification

Based on the final score and which components are elevated, each entity is assigned a risk priority (High/Medium/Low) and one or more anomaly type labels:

**Static types:** SuperAdmin, WildcardAbuse, PolicyHoarder, BridgeUser
**Temporal types:** SlowCreep, RapidEscalation, SuddenAdmin, DataAggregator
**Mixed types:** MixedSuperAdmin_SlowCreep, MixedWildcard_RapidEscalation, MixedHoarder_DataAggregator, MixedBridge_SlowCreep

---

## 4. EXPERIMENTAL SETUP

### 4.1 Dataset Construction

The framework is evaluated on a synthetic AWS-IAM-inspired benchmark. Synthetic data was used because real-world IAM datasets contain sensitive information and obtaining sufficiently large, labelled collections is impractical.

The benchmark contains **1,500 unique entities** observed across **six snapshots** (T1-T6), yielding 9,000 entity-snapshot records and 72,852 policy assignment rows.

**Table I â€” Benchmark Dataset Composition**

| Anomaly Class | Subtype | Entities | % |
|:---|:---|:---:|:---:|
| Normal | Stable Enterprise Users | 850 | 56.67% |
| Normal | Organic Churn (Benign Drift) | 200 | 13.33% |
| Static | SuperAdmin | 50 | 3.33% |
| Static | WildcardAbuse | 50 | 3.33% |
| Static | PolicyHoarder | 50 | 3.33% |
| Static | BridgeUser | 50 | 3.33% |
| Temporal | SlowCreep | 50 | 3.33% |
| Temporal | RapidEscalation | 50 | 3.33% |
| Temporal | SuddenAdmin | 50 | 3.33% |
| Temporal | DataAggregator | 50 | 3.33% |
| Mixed | MixedSuperAdmin_SlowCreep | 15 | 1.00% |
| Mixed | MixedWildcard_RapidEscalation | 15 | 1.00% |
| Mixed | MixedHoarder_DataAggregator | 10 | 0.67% |
| Mixed | MixedBridge_SlowCreep | 10 | 0.67% |
| **Total** | -- | **1,500** | **100%** |

The benchmark contains 1,050 normal entities and 450 anomalous entities (30% prevalence). The benchmark was generated with random seed 7777. Structural integrity validation passed with zero errors.

The policy row count grows monotonically across snapshots: T1=10,575; T2=11,097; T3=11,802; T4=12,359; T5=13,178; T6=13,841, reflecting realistic enterprise IAM churn.

### 4.2 Experimental Configuration

**Static experiments** compare: Heuristic, Isolation Forest, and Static Fusion.

**Temporal experiments** (sequential detector) compare: Static-Only, Sequential Drift-Only, and Sequential Full Fusion at alpha in {0.00, 0.25, 0.50, 0.75, 1.00}.

**Multi-seed evaluation**: Isolation Forest random seeds 42-46 are used to assess result stability.

**Threshold calibration**: Entities are partitioned into 60% train (900), 20% validation (300), and 20% held-out test (300), stratified across all 14 subtypes maintaining the 70/30 normal/anomaly ratio. Thresholds are selected using only the validation partition; the test partition is evaluated exactly once.

### 4.3 Evaluation Metrics

Performance is reported using Precision, Recall, F1-score, and False Positive Rate (FPR), computed at the entity level.

### 4.4 Hardware and Software Environment

**Table II â€” Experimental Environment**

| Component | Specification |
|:---|:---|
| OS | Windows 11 (x86-64) |
| Processor | Intel Core i7-13650HX |
| GPU | NVIDIA GeForce RTX 4060 Laptop |
| RAM | 24 GB DDR5 |
| Python | 3.13.7 |
| NetworkX | 3.6.1 |
| NumPy | 2.4.2 |
| Pandas | 3.0.0 |
| Scikit-learn | 1.8.0 |
| Dataset Seed | 7777 |
| Model Seed | 42 |

All pipeline execution was performed on CPU only.

---

## 5. RESULTS

### 5.1 Static Detection Results

Static detection was evaluated on all 1,500 entities at the baseline threshold tau=25.33 (mu + 1*sigma).

**Table III â€” Overall Detector Performance (tau=25.33)**

| Method | Precision | Recall | F1 | FPR | TP | FP | TN | FN |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Heuristic | 0.9928 | 0.3067 | 0.4686 | 0.0010 | 138 | 1 | 1,049 | 312 |
| Isolation Forest | 0.8252 | 0.3778 | 0.5183 | 0.0343 | 170 | 36 | 1,014 | 280 |
| Static Fusion | 0.8796 | 0.3733 | 0.5242 | 0.0219 | 168 | 23 | 1,027 | 282 |
| Sequential Drift | 0.6885 | 0.2800 | 0.3981 | 0.0543 | 126 | 57 | 993 | 324 |
| **Full Fusion (alpha=0.50)** | **0.8185** | **0.4711** | **0.5980** | **0.0448** | **212** | **47** | **1,003** | **238** |

The heuristic achieves the highest precision (0.9928) and lowest FPR (0.0010) but the lowest recall (0.3067). Isolation Forest detects more anomalies but produces more false positives. Static Fusion reduces the FPR of Isolation Forest while slightly improving F1. Sequential Drift-only detection underperforms Static Fusion (F1=0.3981 vs. 0.5242), yet when fused at alpha=0.50, the composite signal achieves the highest F1 (0.5980) and recall (47.11%).

**Figure 1** (fig1_pr_curves.png) â€” Precision-recall curves for all five detectors. Full Fusion achieves the highest area under the curve, reflecting its superior balance of precision and recall.

### 5.2 Category-Level Results

**Table IV â€” F1-Score by Anomaly Category (tau=25.33)**

| Anomaly Category | Heuristic | Isolation Forest | Static Fusion | Drift | Full Fusion |
|:---|:---:|:---:|:---:|:---:|:---:|
| **Static** (N=200) | 0.1810 | 0.6199 | 0.6192 | 0.3526 | **0.6466** |
| **Temporal** (N=200) | 0.5745 | 0.2121 | 0.2441 | 0.3312 | **0.3588** |
| **Mixed** (N=50) | **0.8409** | 0.5902 | 0.6727 | 0.3150 | 0.5839 |

The heuristic excels on Mixed anomalies (0.8409) because mixed entities combine static over-privilege with temporal drift. Full Fusion is the strongest detector for Static anomalies (0.6466) and the best among ML-based detectors for Temporal anomalies (0.3588). The Temporal category remains the most challenging class for all detectors.

**Figure 2** (fig2_category_f1.png) â€” F1 scores by anomaly category across all detectors.

### 5.3 Subtype-Level Results

At alpha=0.50 and tau=25.33, detection varies substantially across the 12 injected anomaly subtypes:

**Table V â€” Full Fusion Subtype Performance**

| Anomaly Subtype | Modality | Total | TP | Recall | Assessment |
|:---|:---:|:---:|:---:|:---:|:---|
| WildcardAbuse | Static | 50 | 50 | **100.0%** | Permission entropy spike |
| MixedBridge_SlowCreep | Mixed | 10 | 10 | **100.0%** | Cross-domain + drift |
| MixedHoarder_DataAggregator | Mixed | 10 | 10 | **100.0%** | Degree + accumulation |
| MixedWildcard_RapidEscalation | Mixed | 15 | 15 | **100.0%** | Wildcard + late burst |
| PolicyHoarder | Static | 50 | 49 | 98.0% | High degree |
| SlowCreep | Temporal | 50 | 27 | 54.0% | Monotonic drift |
| RapidEscalation | Temporal | 50 | 16 | 32.0% | Burst diluted |
| MixedSuperAdmin_SlowCreep | Mixed | 15 | 5 | 33.3% | Diluted by low drift |
| SuddenAdmin | Temporal | 50 | 11 | 22.0% | Low graph shift |
| BridgeUser | Static | 50 | 11 | 22.0% | **Weakness**: read-only weight |
| SuperAdmin | Static | 50 | 8 | 16.0% | **Weakness**: low degree |
| DataAggregator | Temporal | 50 | 0 | **0.0%** | **Weakness**: negligible Euclidean shift |

WildcardAbuse, PolicyHoarder, and all four mixed subtypes achieve high detection rates. SuperAdmin, BridgeUser, SuddenAdmin, and DataAggregator are the weakest categories, reflecting architectural limitations when action semantics are not captured in edge volume.

**Figure 3** (fig3_subtype_recall.png) â€” Per-subtype recall for the Full Fusion detector, colour-coded by detection band.

### 5.4 Fusion Weight Sensitivity (Alpha Analysis)

**Table VI â€” Full Fusion Alpha Sensitivity (tau=25.33)**

| Alpha | Bias | Precision | Recall | F1 | FPR | TP | FP |
|:---:|:---|:---:|:---:|:---:|:---:|:---:|:---:|
| 0.00 | Drift-Only | 0.6885 | 0.2800 | 0.3981 | 0.0543 | 126 | 57 |
| 0.25 | Drift-Heavy | 0.7588 | 0.3356 | 0.4653 | 0.0457 | 151 | 48 |
| **0.50** | **Balanced** | **0.8185** | **0.4711** | **0.5980** | 0.0448 | **212** | 47 |
| **0.75** | Static-Heavy | 0.8814 | 0.4622 | **0.6064** | **0.0267** | 208 | **28** |
| 1.00 | Static-Only | 0.8796 | 0.3733 | 0.5242 | 0.0219 | 168 | 23 |

Among all tested values, alpha=0.75 achieves the highest F1-score (0.6064) with the lowest FPR (0.0267) at the baseline threshold, while alpha=0.50 achieves the highest recall (47.11%) and highest TP count (212). Moving from pure static (alpha=1.00) to balanced fusion (alpha=0.50) yields a relative F1 gain of +14.1%.

**Figure 4** (fig4_alpha_sensitivity.png) â€” F1, Precision, Recall, and FPR across all tested alpha values.

### 5.5 Threshold Calibration and Held-Out Test Evaluation

To eliminate data-snooping bias, entities were partitioned into train (900), validation (300), and held-out test (300) sets.

**Validation Set Threshold Selection (300 Entities, 210 Normal / 90 Anomalous):**

| Strategy | Criterion | Selected tau | Val F1 | Val FPR |
|:---|:---|:---:|:---:|:---:|
| Baseline | Default (mu+1*sigma) | 25.33 | 0.5414 | 3.33% |
| Strategy A | Maximum Validation F1 | 15.50 | 0.7488 | 17.62% |
| **Strategy B** | **Max F1 with FPR <= 5%** | **22.00** | **0.6575** | **3.81%** |

**Table VII â€” Held-Out Test Set Performance (300 Entities, 210 Normal / 90 Anomalous)**

| Configuration | tau | Precision | Recall | F1 | FPR | TP | FP |
|:---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Baseline | 25.33 | 0.8182 | 0.4000 | 0.5373 | 3.81% | 36 | 8 |
| Strategy A (Max F1) | 15.50 | 0.5727 | 0.7000 | 0.6300 | 22.38% | 63 | 47 |
| **Strategy B (FPR<=5%)** | **22.00** | **0.8070** | **0.5111** | **0.6259** | **5.24%** | **46** | **11** |

Strategy B (tau=22.00) achieves the best balance for enterprise use: F1=0.6259, precision=80.70%, recall=51.11%, and FPR=5.24% on completely unseen data. Strategy A (tau=15.50) achieves higher recall (70.00%) and F1 (0.6300) but at the cost of a high FPR (22.38%).

**Figure 5** (fig5_threshold_calibration.png) â€” Validation threshold calibration sweep with operating points marked.

### 5.6 Multi-Seed Stability

The Isolation Forest model was evaluated using five random seeds (42-46). The resulting F1-scores had mean F1=0.6024 and standard deviation=0.0046, confirming that the reported results are not dependent on a single random initialisation.

### 5.7 Pipeline Scalability

**Table VIII â€” Pipeline Scalability Benchmarks**

| Target Scale | Actual Entities | Total (s) | Graph Const. (s) | Feature Ext. (s) | Scoring (s) |
|:---:|:---:|:---:|:---:|:---:|:---:|
| 200 | 224 | 0.41 | 0.09 | 0.04 | 0.28 |
| 500 | 536 | 0.80 | 0.21 | 0.10 | 0.50 |
| 1,000 | 1,060 | 1.64 | 0.41 | 0.29 | 0.94 |
| 2,000 | 2,084 | 5.03 | 0.82 | 1.53 | 2.68 |
| 5,000 | 5,120 | 18.99 | 1.88 | 7.16 | 9.95 |

The complete pipeline processes over 5,000 entities in under 19 seconds. At scales up to 1,000 entities, Isolation Forest scoring dominates runtime; at 5,000 entities, betweenness and closeness centrality computation becomes the primary bottleneck.

**Figure 6** (fig6_scalability.png) â€” Pipeline scalability analysis across graph sizes from 224 to 5,120 entities.

---

## 6. DISCUSSION

The results show that the heuristic and Isolation Forest branches provide complementary signals. The heuristic achieves very high precision (0.9928) and low FPR (0.0010) at the cost of low recall (0.3067). Isolation Forest has higher recall (0.3778) but higher FPR. Their combination through static fusion improves F1 over Isolation Forest alone while reducing FPR.

Temporal information provides additional evidence when combined with static detection. Sequential temporal-only detection underperforms static-only detection (F1=0.3981 vs. 0.5242); however, full fusion at alpha=0.50 improves F1 to 0.5980, capturing 44 more true positives than static-only detection. The best tested configuration (alpha=0.75) further improves F1 to 0.6064 with FPR of only 2.67%.

Detection varies substantially across anomaly subtypes. WildcardAbuse, PolicyHoarder, and all four mixed subtypes achieve high detection rates. However, SuperAdmin (16%), BridgeUser (22%), SuddenAdmin (22%), and DataAggregator (0%) are poorly detected. These failures reflect a graph-semantic mismatch: graph topology measures structural connectivity but not action severity. A single administrative policy produces only 1-2 graph edges, resulting in low degree and average centrality. Horizontal read-only access is similarly underpowered because heuristic weights assign w=1 to read actions versus w=50 for wildcards.

**Figure 7** (fig7_score_distributions.png) â€” Score distributions for normal vs. anomalous entities, showing separation between populations and the effect of threshold placement.

The threshold calibration experiment demonstrates that entity-level calibration is important. Strategy B, selected with a 5% FPR budget on the validation partition, transfers well to the held-out test set (FPR=5.24%) and improves F1 by +0.0886 relative to the baseline threshold.

### 6.2 Limitations

#### 6.2.1 Synthetic Benchmark
The evaluation uses a synthetic benchmark rather than data from production AWS organisations. The framework's performance under real-world conditions remains to be tested.

#### 6.2.2 Constructed Anomaly Classes
The 12 anomaly subtypes are deliberately designed to isolate specific mechanisms. Real incidents may exhibit combinations and dependencies not represented in the benchmark.

#### 6.2.3 Aggregate Temporal Representation
The temporal detector summarises each entity's trajectory using nine aggregate statistics rather than directly modelling the ordered sequence of graph states. Different trajectories may produce similar aggregate representations, limiting temporal discriminability.

#### 6.2.4 Graph-Semantic Mismatch
Graph topology does not perfectly represent privilege severity, most evident in the low detection rates for SuperAdmin, BridgeUser, SuddenAdmin, and DataAggregator.

#### 6.2.5 Read-Only Breadth
Horizontal read-only access across many services (BridgeUser) can represent a genuine security risk but is structurally underweighted relative to administrative permissions in the current heuristic formulation.

#### 6.2.6 Fusion Dilution
Linear fusion with a fixed alpha can suppress a strong anomaly signal when the second modality is weak. Entities that are purely static anomalies receive a diluted composite score when their temporal drift is near zero, and vice versa.

---

## 7. CONCLUSION

This paper presents IAM-Audit, an explainable, graph-based framework for detecting anomalous AWS IAM configurations through the combination of static anomaly scoring and temporal privilege-drift analysis.

The framework represents IAM entities, policies, and actions as a directed graph and extracts five structural and permission-distribution features per entity. A domain-informed heuristic is combined with Isolation Forest (40/60 weight) to produce a static anomaly score. Temporal change is captured by computing Euclidean feature displacement across five consecutive snapshot transitions (T1->T2 through T5->T6) and summarising the resulting trajectory using nine aggregate statistics. Static and temporal signals are combined through a configurable fusion weight.

Evaluation on a controlled six-snapshot benchmark (1,500 entities, 450 anomalies, 30% prevalence) shows:

- **Static Fusion**: Precision=87.96%, Recall=37.33%, F1=52.42%, FPR=2.19%
- **Full Fusion alpha=0.50**: Precision=81.85%, Recall=47.11%, F1=59.80%, FPR=4.48%
- **Full Fusion alpha=0.75**: Precision=88.14%, Recall=46.22%, F1=60.64%, FPR=2.67%
- **Calibrated Strategy B (tau=22.00, held-out test)**: Precision=80.70%, Recall=51.11%, F1=62.59%, FPR=5.24%

Subtype analysis reveals that WildcardAbuse, PolicyHoarder, and mixed subtypes are well-detected, while SuperAdmin (16%), BridgeUser (22%), SuddenAdmin (22%), and DataAggregator (0%) remain challenging due to the mismatch between graph topology and permission severity.

The central finding is not that graph-based fusion completely solves IAM anomaly detection, but that static configuration structure and temporal privilege evolution provide complementary signals for IAM auditing, and that detection performance depends strongly on anomaly type and operating threshold. Threshold calibration with a 5% FPR budget on a held-out test set yielded a +16.5% relative F1 improvement over the uncalibrated baseline.

Future work should investigate privilege-aware graph features, trajectory-aware temporal modelling, adaptive fusion strategies, and evaluation on real-world IAM datasets.

---

## ACKNOWLEDGMENT

The authors thank the Vellore Institute of Technology for providing the computational resources and institutional support that made this research possible. No external funding was received for this work.

---

## REFERENCES

[1] S. Krishna, "Policy-Driven Identity and Access Management: Strengthening Compliance with Security Standards and Emerging Technologies," MSc Research Project, National College of Ireland, 2025.

[2] K. Syed, "Artificial Intelligence-Driven Continuous Identity Risk Assessment and Adaptive Access Control for Automated Cybersecurity," Applied Cybersecurity & Internet Governance, vol. 5, no. 2, pp. 176-200, 2026.

[3] D. Alexander and D. K. Chikwarti, "Graph-Based AI Techniques for Role Mining and Access Optimization in Complex Enterprises," International Journal of Advanced Engineering Technologies and Innovations, vol. 1, no. 3, pp. 519-526, 2023.

[4] T. van Ede, N. Khasuntsev, B. Steen, and A. Continella, "Detecting Anomalous Misconfigurations in AWS Identity and Access Management Policies," in Proc. ACM Cloud Computing Security Workshop, 2022, pp. 63-74. doi: 10.1145/3560810.3564264.

[5] M. S. Islam, M. S. Rakha, W. Pourmajidi, J. Sivaloganathan, J. Steinbacher, and A. Miranskyy, "Anomaly Detection in Large-Scale Cloud Systems: An Industry Case and Dataset," in Proc. IEEE/ACM Int. Conf. Software Engineering: Software Engineering in Practice, 2025.

[6] V. T. Madireddy, "Graph Neural Network-Based Adaptive Threat Detection for Cloud Identity and Access Management Logs," arXiv preprint arXiv:2512.10280, 2025.

[7] M. Nandan, M. Brautbar, T. Jaymes, and E. Raff, "Towards Improved Anomaly Detection for Cloud Cybersecurity via Graph Neural Networks," in Proc. IEEE European Symposium on Security and Privacy Workshops, 2026, pp. 233-241. doi: 10.1109/EuroSPW72509.2026.00034.

[8] M. A. Diop, "High Performance Big Data Analysis: Application to Anomaly Detection in the Context of Identity and Access Management," Doctoral dissertation, Universite Paris-Saclay, 2021. NNT 2021UPASG100.

[9] R. Khanna and M. Sharma, "CASSANDRA: Closed-Loop AI-Native Cyber Defense via Deception-Driven Active Sensing, Temporal Graph Intelligence, and Policy-Verified Autonomy for Cloud/IAM Environments," IEEE Access, vol. 14, 2026. doi: 10.1109/ACCESS.2026.3733882.

[10] F. T. Liu, K. M. Ting, and Z.-H. Zhou, "Isolation Forest," in Proc. IEEE Int. Conf. Data Mining, 2008, pp. 413-422. doi: 10.1109/ICDM.2008.17.
