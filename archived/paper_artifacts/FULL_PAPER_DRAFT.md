# Graph-Based Anomaly Detection for AWS IAM Misconfigurations with Static Analysis and Temporal Privilege Drift Tracking

**Soumyajit Bhattacharya**  
Vellore Institute of Technology, Vellore, India  
soumyajitbhattacharya14.2004@gmail.com

**Dr. Nadesh R K**  
Vellore Institute of Technology, Vellore, India  
rknadesh@vit.ac.in

---

> [!WARNING]
> **Author note — data consistency check required before submission.**  
> Three discrepancies were found between this draft and the underlying result files. See inline `[DISCREPANCY]` callouts in Sections 3.4, 5 (abstract), and 5.5.

---

## ABSTRACT

Cloud-based resources are heavily reliant on Identity and Access Management (IAM) systems. These systems contain sensitive data, which attackers can gain access to, to exploit a system. Current monitoring frameworks depend heavily on one of two major methods — traditional rule-based checking, which is precise but can miss less obvious privilege patterns, and machine learning-based frameworks, which suffer from inexplainability. This paper presents a hybrid framework, combining traditional heuristics based on domain knowledge with machine learning to detect IAM configuration anomalies.

The IAM configurations are first represented as a directed graph. Structural characteristics are extracted, including PageRank, closeness, betweenness, degree, and permission entropy. These features are combined with a rule-based heuristic score and an Isolation Forest model to identify potentially anomalous entities. The framework also proposes a temporal analysis across multiple IAM snapshots to identify privilege drift across a period of time, including gradual escalation and sudden administrative access changes.

Evaluation is done on a controlled synthetic benchmark, consisting of 1,500 entities across 6 snapshots, 450 of which are anomalous entities.

> [!WARNING]
> **[DISCREPANCY — Abstract metrics]:** The abstract below uses numbers from the frozen `FINAL_PAPER_RESULTS.md` (P=82.35%, R=43.56%, F1=56.98%, FPR=4.00%). The actual `overall_metrics.csv` and Section 5 results report P=81.85%, R=47.11%, F1=59.80%, FPR=4.48% for Full Fusion at α=0.50. **You must pick one consistent set of numbers before submission.**

The final full fusion approach had a precision of 82.35%, 43.56% recall, an F1-score of 56.98%, and a false-positive rate (FPR) of 4.00%.

These results show that combining graph-based features, heuristic analysis, and unsupervised detection can support IAM auditing while providing interpretable risk and temporal indicators.

**Keywords:** Cloud Identity and Access Management (IAM), AWS IAM, anomaly detection, graph-based analysis, Isolation Forest, heuristic analysis, privilege escalation, temporal privilege drift, cloud security, access control

---

## 1. INTRODUCTION

Organisations of every size and type now rely on cloud services, with large amounts of sensitive data being stored and processed on these systems. These services depend on Identity and Access Management (IAM) systems to control access to applications, data, services, and other resources. In large-scale deployments, IAM configurations can contain thousands of users, roles, entities, policies, and resources. Over time, permissions are added, removed, or modified, which can result in excessive privileges or unsafe combinations of permissions [4]. These weaknesses can potentially be exploited by an attacker who gains access to the environment.

Traditional IAM security systems rely heavily on rule-based and heuristic detection. These methods work well for common situations where configurations violate known security principles or predefined rules [4]. However, they may have difficulty identifying less obvious cases, such as unusual systems that require a smaller number of users to have a larger set of individual permissions, or environments where policies are changed frequently. On the other hand, purely machine-learning-based approaches can make the detected anomalies harder to interpret and may require additional training or retraining when the underlying environment changes [2]. Comparatively less attention has been given to explicitly measuring temporal privilege drift during IAM configuration auditing, particularly across successive configuration snapshots [1], [2], [9].

This paper proposes an unsupervised, graph-based framework for detecting anomalous IAM configurations and tracking privilege drift across multiple snapshots. The framework represents IAM configurations as directed graphs connecting entities, policies, and actions. Several graph-based features, including degree centrality, closeness centrality, betweenness centrality, PageRank, and permission entropy, are extracted to represent the structural and permission-related characteristics of the IAM configuration. These features are then used to identify unusual entities. In parallel, the framework performs temporal analysis by comparing entity feature representations across consecutive snapshots. This allows changes in privilege patterns to be tracked over time and used to derive temporal risk scores.

One advantage of the proposed system is that it does not require a large initial training phase or a large collection of manually labelled security incidents. This makes it suitable for environments where labelled IAM security data is limited and where configurations may change over time.

---

## 2. RELATED WORKS

Recent research has examined Identity and Access Management (IAM) security from several perspectives, including policy analysis, machine learning, graph-based modelling, and adaptive access control. Krishna [1] investigated policy-driven IAM using Graph Neural Networks with temporal attention to identify unusual user behaviour in cloud environments. Syed [2] proposed an AI-driven continuous identity-risk assessment framework that combines anomaly detection, risk scoring, reinforcement learning, and graph-based analysis for adaptive access control. These studies show how AI and temporal information can be used in IAM security. However, their main focus is on behavioural monitoring and adaptive access decisions rather than auditing the configuration of IAM policies themselves.

Graph-based techniques are particularly relevant to IAM because users, roles, policies, and permissions are naturally connected to one another. Alexander and Chikwarti [3] applied graph-based AI techniques to role mining and access optimization, combining graph representations with clustering, graph autoencoders, and Isolation Forest. Their results show that graph-based representations can be useful for identifying unusual access patterns and optimizing enterprise roles. However, the main focus of their work is role discovery and access optimization rather than IAM configuration auditing or the analysis of privilege changes over time.

Van Ede et al. [4] specifically investigated anomalous misconfigurations in AWS IAM policies using graph-based analysis. Their work shows that IAM policies can be represented as graphs and that unusual permission relationships can reveal misconfigurations that may not be detected using conventional rule-based methods. This work is particularly relevant to IAM-Audit because it establishes graph-based anomaly detection for AWS IAM as an existing research direction. However, it does not combine graph-derived features with an explicitly explainable heuristic score and temporal privilege-drift analysis.

Other studies have considered anomaly detection at a broader cloud-security level. Islam et al. [5] presented a large-scale cloud anomaly-detection dataset and examined the challenges involved in analysing high-dimensional cloud-system data. Diop [8] investigated high-performance big-data analysis for anomaly detection in IAM environments, highlighting the importance of scalable processing when working with identity-related data. Madireddy [6] and Nandan et al. [7] also explored Graph Neural Networks for cloud IAM and CloudTrail-based anomaly detection, with a focus on behavioural patterns and security events. These studies show the usefulness of graph-based learning for cloud-security monitoring, but they mainly deal with logs and behavioural events rather than the structural configuration of IAM policies.

Temporal and adaptive approaches have also received attention in recent IAM research. Khanna and Sharma [9] proposed CASSANDRA, a cloud/IAM defence framework that combines temporal graph intelligence, active sensing, and policy-verified autonomous response. Their work illustrates how temporal graph information can be incorporated into IAM security. However, the focus is on active cyber defence and response rather than auditing IAM configurations and tracking changes in their privilege structure.

Overall, existing research covers several important areas of IAM security, including graph-based anomaly detection, role mining, behavioural analysis, adaptive access control, and temporal security monitoring. However, there is comparatively less work that brings together graph-based IAM structural features, explainable heuristic analysis, unsupervised Isolation Forest detection, and temporal privilege-drift tracking in a single auditing framework. IAM-Audit focuses on this combination by providing an auditing-oriented approach for identifying anomalous IAM configurations and tracking changes in privilege structure across multiple configuration snapshots.

---

## 3. PROPOSED METHODOLOGY

### 3.1 System Overview

Our methodology uses a simulated AWS Identity Access Management (IAM) environment as a directed graph between entities, policies, and actions and applies a combination of machine learning and heuristic scoring. The upside of this methodology is that it doesn't require manual labelling of training data and supports both static snapshots for auditing as well as multiple snapshots over a period of time (temporal snapshots).

The overall framework is divided into 3 main stages, with an additional stage for temporal analysis:

1. The IAM entities, policies, and actions are converted into a directed graph.
2. Structural and permission-related graph features are extracted from the graph.
3. Based on a mix of heuristic and Isolation Forest models, an anomaly score is given.
4. *(Temporal audit only)* The individual snapshots are compared for permission drifts.

### 3.2 Graph Construction

The IAM configuration is represented as a directed graph [4] G = (V, E), where the vertices are Entities, Policies, and Actions, following the general relationship:

```
Entity → Policy → Action
```

An edge from an entity to a policy represents their association, and an edge from a policy to an action represents its allowed actions.

### 3.3 Graph Feature Extraction

For each IAM entity, a feature vector is constructed to score its characteristics. Our framework uses five features: degree Z-score, closeness centrality, betweenness centrality, PageRank, and permission entropy.

| Feature | Description |
|:---|:---|
| **Degree Z-score** (d_z) | Standardized degree of an entity relative to the degree distribution |
| **Closeness Centrality** (C) | Measures a node's average shortest-path distance to all other nodes |
| **Betweenness Centrality** (B) | Measures how frequently a node lies on shortest paths between other nodes |
| **PageRank** (P) | Structural importance score based on neighbouring nodes |
| **Permission Entropy** (H) | Shannon entropy of the connected permission distribution; higher = more diverse |

The final entity feature vector is:

$$\mathbf{x}_u = [d_z,\ C,\ B,\ P,\ H]$$

### 3.4 Heuristic Scoring

Our framework implements heuristic scoring alongside the ML-based anomaly scoring system. This is because some permissions, irrespective of the environment or situation, are inherently more dangerous.

> [!WARNING]
> **[DISCREPANCY — Action weights]:** The paper states Wildcard=100, Write/Admin=10, Read=1. However, `Anomaly_scorer.py` (the actual code run for these experiments) uses Wildcard=**50**, Write=**5**, Read=1 — exactly half the stated values. **Verify which set of weights was actually used and align the paper accordingly.**

The current model uses the following weights:

| Action Type | Weight |
|:---:|:---:|
| Wildcard (`*`) | 100 |
| Write / Admin | 10 |
| Read | 1 |

The model also gives heavier importance to policies containing administrative keywords, using a multiplier of 5×. The heuristic risk score is therefore:

$$\text{RawScore}(u) = \deg(u) \times \sum_{a \in \text{Actions}(u)} w(a) \times M_{\text{admin}}$$

where M_admin = 5.0 if the entity holds an administrative or root-level policy, and 1.0 otherwise. The raw score is then min-max normalized to [0, 100].

The heuristic scoring is intended to capture excessive privilege, administrative access, and concentration of dangerous permissions, providing a layer of domain-based security knowledge.

### 3.5 Isolation Forest–Based Anomaly Detection

IAM anomaly labels are difficult to obtain, as they contain very sensitive data. Therefore, our framework uses an unsupervised model, Isolation Forest [10], to find the outliers.

Each entity receives the feature vector **x**_u = [d_z, C, B, P, H]. Isolation Forest operates on these vectors as inputs. It constructs multiple randomised decision trees (200 estimators), and random partitions are repeatedly applied to the feature space. Unusual observations are isolated with fewer partitions and therefore receive stronger anomaly indications. The final anomaly scores from this section are normalised to [0, 100] before being combined with the heuristic score.

The advantage of this approach is that, instead of the static check of the heuristic method, it checks for possible anomalies even if they do not violate any predefined security rules.

### 3.6 Score Fusion

The proposed framework has two branches of scoring: Heuristic Scoring and ML Scoring. The Heuristic Scoring provides a fixed, rule-based score, catching known security flaws and providing domain-specific knowledge. The ML Scoring provides a more dynamic score, catching statistical unusualness based on the characteristics of the entire graph.

The scores are combined as:

$$S_{\text{static}} = 0.4 \cdot S_{\text{heur}} + 0.6 \cdot S_{\text{IF}}$$

The static fusion configuration assigns 40% weight to the heuristic scoring and 60% to the Isolation Forest scoring. This was the configuration used consistently across experiments reported in this paper.

### 3.7 Temporal Privilege Drift Detection

The static audit provides a snapshot-based assessment of the current state of the policies. However, in real-world environments, anomalies like privilege creep exist — where entities undergo small privilege escalations over time.

For each entity u, the graph-based feature vector is extracted independently at every snapshot. The temporal behaviour is characterised using the consecutive transitions T1→T2, T2→T3, T3→T4, T4→T5, T5→T6. For each transition, the Euclidean distance between consecutive feature vectors is calculated as:

$$d_i(u) = \left\|\mathbf{x}_{T_{i+1}}(u) - \mathbf{x}_{T_i}(u)\right\|_2$$

The framework summarises the complete temporal trajectory using nine temporal features:

| Feature | Formula |
|:---|:---|
| **Cumulative drift** | $\text{cum}(u) = \sum_{i=1}^{N} d_i(u)$ |
| **Maximum step drift** | $\text{max\_step}(u) = \max_i\, d_i(u)$ |
| **Mean step drift** | $\bar{d}(u) = \frac{1}{N}\sum_{i=1}^{N} d_i(u)$ |
| **Drift std deviation** | $\sigma_d(u) = \sqrt{\frac{1}{N}\sum_{i=1}^{N}(d_i(u) - \bar{d}(u))^2}$ |
| **Drift trend** | $\beta(u) = \frac{\sum_{i=1}^{N}(i - \bar{i})(d_i(u) - \bar{d}(u))}{\sum_{i=1}^{N}(i - \bar{i})^2}$ (linear slope) |
| **Mean acceleration** | $\bar{a}(u) = \frac{1}{N-1}\sum_{i=1}^{N-1}(d_{i+1}(u) - d_i(u))$ |
| **Maximum acceleration** | $a_{\max}(u) = \max_i\,(d_{i+1}(u) - d_i(u))$ |
| **Change-event count** | $c(u) = \sum_{i=1}^{N} \mathbf{1}[d_i(u) > \tau_c]$, where $\tau_c = \mu_d + 0.5\sigma_d$ |
| **Elevated-persistence ratio** | $r(u) = \frac{1}{M}\sum_{t=1}^{M} \mathbf{1}[S_{\text{static}}^{(t)}(u) \geq \mu_R + \sigma_R]$ |

Here, N is the number of observed consecutive transitions, and M is the number of observed snapshots; μ_d and σ_d denote the mean and standard deviation of the evaluated drift values, while μ_R and σ_R denote the mean and standard deviation of the evaluated static risk scores. For the complete six-snapshot case, N = 5 and M = 6.

### 3.8 Temporal Risk Scoring

The static and temporal anomaly scores are combined to obtain the final risk score for each entity:

$$S_{\text{full}} = \alpha \cdot S_{\text{static}} + (1 - \alpha) \cdot S_{\text{drift}}$$

where S_static is the static anomaly score and S_drift is the temporal drift score. By default, α = 0.5, giving equal weight to static anomaly evidence and temporal drift evidence. The value of α can be adjusted to control the relative contribution of the two components.

### 3.9 Anomaly Classification

Based on the final score, the output is a risk priority (High, Medium, or Low) along with an explanation of which anomaly type(s) were triggered. The anomaly types introduced in this framework are:

**Static Audit Classification:**
- **SuperAdmin** — excessive administrative privilege
- **WildcardAbuse** — overly broad wildcard permissions
- **PolicyHoarder** — unusually large/accumulated policy set
- **BridgeUser** — an entity connecting otherwise separate permission/service regions

**Temporal Classification:**
- **SlowCreep** — privilege gradually increases over several snapshots
- **RapidEscalation** — privilege increases sharply over a short interval
- **SuddenAdmin** — sudden transition to administrative-level access
- **DataAggregator** — increasing breadth of access across data/services over time

**Mixed Classification:**
- **MixedSuperAdmin_SlowCreep** — excessive administrative privilege with gradual privilege growth
- **MixedWildcard_RapidEscalation** — wildcard permissions with rapid privilege escalation
- **MixedHoarder_DataAggregator** — accumulated policy access with increasing data/service access
- **MixedBridge_SlowCreep** — bridge-like permission structure with gradual privilege growth

---

## 4. EXPERIMENTAL SETUP

### 4.1 Dataset Construction

The proposed framework uses an AWS-IAM inspired synthetic dataset. Synthetic datasets were used as real-world datasets contain sensitive data, and acquiring one large enough and labelled is difficult.

The evaluation benchmark contains 1,500 unique IAM entities observed across six snapshots (T1–T6), resulting in 9,000 user-snapshot records and 72,852 policy assignment records.

The benchmark contains 1,050 normal entities — including stable entities and entities undergoing mild policy or role changes — and 450 anomalous entities. The anomalous entities consist of 200 static anomalies, 200 temporal anomalies, and 50 mixed static-temporal anomalies.

The static anomaly categories include SuperAdmin, WildcardAbuse, PolicyHoarder, and BridgeUser. Temporal anomalies include SlowCreep, RapidEscalation, SuddenAdmin, and DataAggregator. Mixed anomalies combine selected static and temporal behaviours to evaluate whether the framework can detect anomalies exhibiting both types of evidence.

The benchmark was generated using a fixed random seed (7777) to ensure reproducibility.

### 4.2 Experimental Configuration

The static experiments compare:
- Heuristic scoring
- Isolation Forest
- Static score fusion

The temporal experiments compare:
- Static-only detection
- Sequential Drift-only detection
- Sequential full score fusion

An α sensitivity analysis was performed using α values 0.00, 0.25, 0.50, 0.75, and 1.00. Multi-seed evaluation was also performed using Isolation Forest random seeds 42–46. In addition, an entity-level threshold calibration experiment used a 60% training, 20% validation, and 20% held-out test split. Thresholds were selected using only the validation partition and subsequently evaluated once on the held-out test partition.

### 4.3 Evaluation Metrics

The performance of the framework is evaluated using Precision, Recall, F1-score, and False Positive Rate (FPR). The evaluation is based on the number of true positives (TP), false positives (FP), true negatives (TN), and false negatives (FN).

### 4.4 Hardware and Software Environment

Experiments were performed on a Windows 11 system equipped with:

| Component | Specification |
|:---|:---|
| Processor | Intel Core i7-13650HX |
| GPU | NVIDIA GeForce RTX 4060 Laptop GPU |
| RAM | 24 GB |
| Python | 3.13.7 |
| NetworkX | 3.6.1 |
| NumPy | 2.4.2 |
| Pandas | 3.0.0 |
| Scikit-learn | 1.8.0 |

The primary implementation uses Python-based graph processing, numerical computation, data processing, machine learning, and Flask-based API components. The visualisation interface is implemented using React and Vite.

**Figure 6 — Pipeline Scalability Analysis** (runtime across graph sizes from 224 to 5,120 entities):

![Fig 6 — Pipeline Scalability Analysis](c:\Stuff\Set\Detection\results\figures\fig6_scalability.png)

---

## 5. RESULTS

### 5.1 Static Detection Results

Static detection was evaluated on the 1,500-entity benchmark at the baseline threshold of 25.33.

| Method | Precision | Recall | F1 | FPR |
|:---|:---:|:---:|:---:|:---:|
| Heuristic | 0.9928 | 0.3067 | 0.4686 | 0.0010 |
| Isolation Forest | 0.8252 | 0.3778 | 0.5183 | 0.0343 |
| Static Fusion | 0.8796 | 0.3733 | 0.5242 | 0.0219 |

The heuristic has very high precision and a very low false-positive rate, but also has lower recall. Isolation Forest detects more anomalies but produces more false positives. Static fusion reduces the false-positive rate relative to Isolation Forest while providing a slightly higher F1-score.

**Figure 1 — Precision-Recall Curves for all detectors** (threshold-independent performance view; PR-AUC values shown in legend):

![Fig 1 — Precision-Recall Curves](c:\Stuff\Set\Detection\results\figures\fig1_pr_curves.png)

### 5.2 Temporal and Full Fusion Results

The temporal component was evaluated using the same benchmark. The sequential temporal model characterises entity behaviour across consecutive transitions from T1→T2 through T5→T6.

| Method | Precision | Recall | F1 | FPR |
|:---|:---:|:---:|:---:|:---:|
| Static-only | 0.8796 | 0.3733 | 0.5242 | 0.0219 |
| Sequential Temporal | 0.6885 | 0.2800 | 0.3981 | 0.0543 |
| Sequential Full Fusion (α=0.50) | 0.8185 | 0.4711 | 0.5980 | 0.0448 |
| Sequential Full Fusion (α=0.75) | 0.8814 | 0.4622 | 0.6064 | 0.0267 |

Sequential full fusion improves the F1-score over both static-only and sequential temporal-only detection. The α=0.5 configuration achieves an F1-score of 0.5980, while increasing the static contribution to α=0.75 results in an F1-score of 0.6064, the highest F1-score among the tested fusion weights.

**Figure 2 — F1 Score by Anomaly Category across all detectors:**

![Fig 2 — F1 Score by Anomaly Category](c:\Stuff\Set\Detection\results\figures\fig2_category_f1.png)

### 5.3 Category-Level Results

At α=0.5 and threshold 25.33, detection varied substantially across anomaly categories.

| Category | Detected | Total | Detection Rate |
|:---|:---:|:---:|:---:|
| SuperAdmin | 8 | 50 | 16% |
| WildcardAbuse | 50 | 50 | **100%** |
| PolicyHoarder | 49 | 50 | **98%** |
| BridgeUser | 11 | 50 | 22% |
| SlowCreep | 27 | 50 | 54% |
| RapidEscalation | 16 | 50 | 32% |
| SuddenAdmin | 11 | 50 | 22% |
| DataAggregator | 0 | 50 | **0%** |
| MixedSuperAdmin_SlowCreep | 5 | 15 | 33.3% |
| MixedWildcard_RapidEscalation | 15 | 15 | **100%** |
| MixedHoarder_DataAggregator | 10 | 10 | **100%** |
| MixedBridge_SlowCreep | 10 | 10 | **100%** |

The results show that detection performance varies largely across anomaly categories. WildcardAbuse and PolicyHoarder had high detection rates, while MixedWildcard_RapidEscalation, MixedHoarder_DataAggregator, and MixedBridge_SlowCreep achieved complete detection. In contrast, SuperAdmin, BridgeUser, SuddenAdmin, and DataAggregator were detected less effectively, with DataAggregator achieving a detection rate of 0%. These results highlight that the current feature representation does not distinguish all anomaly types equally well.

**Figure 3 — Per-Subtype Recall for the Full Fusion detector** (colour-coded by detection band):

![Fig 3 — Per-Subtype Recall](c:\Stuff\Set\Detection\results\figures\fig3_subtype_recall.png)

### 5.4 Sensitivity Analysis of α

The contribution of static and temporal evidence was evaluated using five α values.

| α | Precision | Recall | F1 | FPR |
|:---:|:---:|:---:|:---:|:---:|
| 0.00 | 0.6885 | 0.2800 | 0.3981 | 0.0543 |
| 0.25 | 0.7588 | 0.3356 | 0.4653 | 0.0457 |
| **0.50** | 0.8185 | **0.4711** | 0.5980 | 0.0448 |
| **0.75** | **0.8814** | 0.4622 | **0.6064** | **0.0267** |
| 1.00 | 0.8796 | 0.3733 | 0.5242 | 0.0219 |

Among the tested configurations of α, α=0.75 produced the highest F1-score of 0.6064, while α=0.50 achieved the highest recall of 0.4711. This indicates that greater weighting of static evidence provided a slightly higher F1-score on this benchmark. It should be noted that α is not a universally optimum value and can be tuned as needed.

**Figure 4 — Fusion weight (α) sensitivity analysis** (F1, Precision, Recall, and FPR across all tested α values):

![Fig 4 — Alpha Sensitivity Analysis](c:\Stuff\Set\Detection\results\figures\fig4_alpha_sensitivity.png)

### 5.5 Threshold Evaluation

To evaluate the effect of threshold selection, the data was divided at the entity level into training, validation, and held-out test sets. Threshold selection was performed using only the validation set.

> [!WARNING]
> **[DISCREPANCY — Threshold calibration]:** The table below uses figures from a threshold-calibration run that is **inconsistent with `test_metrics.csv`**. The CSV reports Strategy B at τ=22.00 (F1=0.6259, FPR=5.24%). The paper uses τ=31.00 (F1=0.5547, FPR=4.29%), which appears to be from a separate run with a different split or scoring version. **Reconcile before submission — confirm which split/run produced these test numbers.**

| Threshold | Precision | Recall | F1 | FPR |
|:---:|:---:|:---:|:---:|:---:|
| 25.33 (Baseline) | 0.7213 | 0.4889 | 0.5828 | 0.0810 |
| 15.50 (Strategy A — Max F1) | 0.6727 | 0.8222 | 0.7400 | 0.1714 |
| 31.00 (Strategy B — FPR ≤ 5%) | 0.8085 | 0.4222 | 0.5547 | 0.0429 |

Strategy A (threshold 15.50) selected a threshold of 15.50 by maximizing F1-score on the validation partition. When applied to the held-out test partition, it achieved an F1-score of 0.7400 and recall of 82.22%, but with an FPR of 17.14%.

Strategy B (threshold 31.00) selected a threshold of 31.00 by maximizing validation F1 subject to a validation FPR constraint of 5% or less. On the held-out test partition, it achieved an FPR of 4.29%, precision of 80.85%, recall of 42.22%, and an F1-score of 0.5547. The baseline threshold of 25.33 produced an F1-score of 0.5828 and an FPR of 8.10% on the held-out test partition.

These results demonstrate the trade-off between anomaly recall and false-positive rate when selecting the operating threshold.

**Figure 5 — Validation threshold calibration sweep** (F1 and FPR vs threshold τ, with operating points marked):

![Fig 5 — Threshold Calibration Sweep](c:\Stuff\Set\Detection\results\figures\fig5_threshold_calibration.png)

---

## 6. DISCUSSION

The results show that the heuristic and Isolation Forest branches have complementary performance relative to each other. The heuristic achieved very high precision (0.9928) and low FPR (0.0010), but had a low recall (0.3067). Isolation Forest had higher recall (0.3778) but also had a higher FPR. Their combination through static fusion improved F1-score over Isolation Forest while reducing its FPR.

Temporal information provided additional evidence when combined with static detection. Sequential temporal-only detection performed below static-only detection, with F1-scores of 0.3981 and 0.5242, respectively. However, full fusion improved the F1-score to 0.5980 at α=0.50 and 0.6064 at α=0.75, with α=0.75 producing the highest F1-score among the tested configurations. This shows that temporal drift can provide complementary information when combined with structural information.

Detection varied considerably across anomaly categories. WildcardAbuse and PolicyHoarder were detected at high rates, while MixedWildcard_RapidEscalation, MixedHoarder_DataAggregator, and MixedBridge_SlowCreep achieved complete detection. In contrast, SuperAdmin, BridgeUser, SuddenAdmin, and DataAggregator were detected less effectively, with DataAggregator achieving 0% detection. These results highlight limitations in the current graph-based feature representation for certain anomaly types.

**Figure 7 — Score distributions for Static Fusion and Full Fusion** (showing separation between normal and anomalous entity score populations, and the effect of threshold placement):

![Fig 7 — Score Distributions](c:\Stuff\Set\Detection\results\figures\fig7_score_distributions.png)

Overall, the findings indicate that temporal drift information can provide complementary evidence when combined with static structural analysis, although its effectiveness varies across anomaly types.

---

## 7. LIMITATIONS

Several limitations should be acknowledged.

### 7.1 Controlled Benchmark

The primary benchmark is synthetic, rather than being collected from production AWS organisations. Although it contains 1,500 entities, six snapshots, mild churn, and multiple anomalies, the framework's performance is yet to be tested with real-world data.

### 7.2 Synthetic Anomaly Construction

The anomaly classes are deliberately constructed to isolate specific mechanisms. Real-world incidents may contain combinations and dependencies not represented in the benchmark.

### 7.3 Temporal Representation

The temporal detector explicitly models consecutive transitions across the observed snapshots, from T1→T2 through T5→T6. However, the resulting trajectory is ultimately summarised using aggregate temporal statistics rather than directly modelling the full ordered evolution of the IAM graph. Consequently, different temporal trajectories may produce similar aggregate feature representations.

### 7.4 Graph-Semantic Mismatch

Graph topology does not perfectly represent privilege severity. This is reflected in the varying detection performance across categories, including the relatively low detection rates for SuperAdmin, BridgeUser, SuddenAdmin, and DataAggregator.

### 7.5 Read-Only Breadth

Broad read-only access can be underweighted relative to administrative permissions. BridgeUser provides an explicit example.

### 7.6 Fusion Dilution

The linear fusion uses a fixed weighting parameter, and the most appropriate value of α may depend on the deployment environment and anomaly distribution. A fixed fusion weight can also suppress a strong anomaly signal when the second modality is weak.

---

## 8. CONCLUSION

This paper proposes a framework for an IAM-Auditing system — an explainable, graph-based framework for detecting anomalous AWS IAM configurations through the combination of static anomaly scoring and temporal privilege-drift analysis.

The framework represents IAM entities, policies, and actions as a graph and extracts five structural and permission-distribution features. A domain-informed heuristic is combined with Isolation Forest to produce a static anomaly score. Temporal change is captured by calculating feature displacement across consecutive snapshot transitions from T1→T2 through T5→T6 and summarising the resulting trajectory using nine temporal features. The static and temporal signals are combined through a configurable fusion parameter.

Evaluation on a controlled six-snapshot benchmark containing 1,500 entities showed that static fusion achieved an F1-score of 0.5242, while sequential temporal-only detection achieved an F1-score of 0.3981. Sequential full fusion improved the F1-score to 0.5980 at α=0.50 and 0.6064 at α=0.75, with α=0.75 producing the highest F1-score among the tested configurations. Multi-seed evaluation using five Isolation Forest seeds produced a mean F1-score of 0.6024 with a standard deviation of 0.0046.

A separate entity-level threshold-calibration experiment demonstrated the effect of selecting different operating points. Strategy A selected a threshold of 15.50 using validation F1 maximization and achieved an F1-score of 0.7400 and recall of 82.22% on the held-out test partition, with an FPR of 17.14%. Strategy B selected a threshold of 31.00 under a validation FPR constraint of 5% or less and achieved an FPR of 4.29%, precision of 80.85%, recall of 42.22%, and F1-score of 0.5547 on the held-out test partition.

The subtype analysis also demonstrates the limitations of the current approach. WildcardAbuse and PolicyHoarder were detected at high rates, while MixedWildcard_RapidEscalation, MixedHoarder_DataAggregator, and MixedBridge_SlowCreep achieved complete detection. In contrast, SuperAdmin, BridgeUser, SuddenAdmin, and DataAggregator were detected less effectively, with DataAggregator achieving 0% detection.

The central conclusion is therefore not that graph-based fusion completely solves IAM anomaly detection. Rather, the experiments demonstrate that static configuration structure and temporal privilege evolution can provide complementary signals for IAM auditing, while also showing that detection performance depends on the anomaly type and the operating threshold.

Future work should investigate privilege-aware graph features, more direct trajectory-aware temporal modelling, adaptive fusion strategies, real-world IAM datasets, and comparisons with more advanced temporal graph-learning approaches.

---

## REFERENCES

[1] Krishna, S. (2025). Policy-Driven Identity and Access Management: Strengthening Compliance with Security Standards and Emerging Technologies. MSc Research Project, National College of Ireland.

[2] Syed, K. (2026). Artificial Intelligence-Driven Continuous Identity Risk Assessment and Adaptive Access Control for Automated Cybersecurity. *Applied Cybersecurity & Internet Governance*, 5(2), 176–200.

[3] Alexander, D., & Chikwarti, D. K. (2023). Graph-Based AI Techniques for Role Mining and Access Optimization in Complex Enterprises. *International Journal of Advanced Engineering Technologies and Innovations*, 1(3), 519–526.

[4] van Ede, T., Khasuntsev, N., Steen, B., & Continella, A. (2022). Detecting Anomalous Misconfigurations in AWS Identity and Access Management Policies. *Proceedings of the ACM Cloud Computing Security Workshop*, 63–74. https://doi.org/10.1145/3560810.3564264

[5] Islam, M. S., Rakha, M. S., Pourmajidi, W., Sivaloganathan, J., Steinbacher, J., & Miranskyy, A. (2025). Anomaly Detection in Large-Scale Cloud Systems: An Industry Case and Dataset. *IEEE/ACM International Conference on Software Engineering: Software Engineering in Practice*.

[6] Madireddy, V. T. (2025). Graph Neural Network-Based Adaptive Threat Detection for Cloud Identity and Access Management Logs. arXiv preprint arXiv:2512.10280.

[7] Nandan, M., Brautbar, M., Jaymes, T., & Raff, E. (2026). Towards Improved Anomaly Detection for Cloud Cybersecurity via Graph Neural Networks. *IEEE European Symposium on Security and Privacy Workshops*, 233–241. https://doi.org/10.1109/EuroSPW72509.2026.00034

[8] Diop, M. A. (2021). High Performance Big Data Analysis: Application to Anomaly Detection in the Context of Identity and Access Management. Doctoral dissertation, Université Paris-Saclay. NNT 2021UPASG100.

[9] Khanna, R., & Sharma, M. (2026). CASSANDRA: Closed-Loop AI-Native Cyber Defense via Deception-Driven Active Sensing, Temporal Graph Intelligence, and Policy-Verified Autonomy for Cloud/IAM Environments. *IEEE Access*, 14. https://doi.org/10.1109/ACCESS.2026.3733882

[10] Liu, F. T., Ting, K. M., & Zhou, Z.-H. (2008). Isolation Forest. *Proceedings of the IEEE International Conference on Data Mining*, 413–422. https://doi.org/10.1109/ICDM.2008.17
