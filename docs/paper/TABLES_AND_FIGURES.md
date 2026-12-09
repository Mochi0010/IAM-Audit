# IAM-Audit — Tables & Figures Reference
*Extracted from `IEEE_PAPER_FINAL.md` · All data authoritative from CSV outputs*

---

## TABLES

---

### Table I — Benchmark Dataset Composition
*Section 4.1 — Dataset Construction*

<table>
  <thead>
    <tr>
      <th>Anomaly Class</th>
      <th>Subtype</th>
      <th align="center">Entities</th>
      <th align="center">%</th>
    </tr>
  </thead>
  <tbody>
    <tr><td>Normal</td><td>Stable Enterprise Users</td><td align="center">850</td><td align="center">56.67%</td></tr>
    <tr><td>Normal</td><td>Organic Churn (Benign Drift)</td><td align="center">200</td><td align="center">13.33%</td></tr>
    <tr><td>Static</td><td>SuperAdmin</td><td align="center">50</td><td align="center">3.33%</td></tr>
    <tr><td>Static</td><td>WildcardAbuse</td><td align="center">50</td><td align="center">3.33%</td></tr>
    <tr><td>Static</td><td>PolicyHoarder</td><td align="center">50</td><td align="center">3.33%</td></tr>
    <tr><td>Static</td><td>BridgeUser</td><td align="center">50</td><td align="center">3.33%</td></tr>
    <tr><td>Temporal</td><td>SlowCreep</td><td align="center">50</td><td align="center">3.33%</td></tr>
    <tr><td>Temporal</td><td>RapidEscalation</td><td align="center">50</td><td align="center">3.33%</td></tr>
    <tr><td>Temporal</td><td>SuddenAdmin</td><td align="center">50</td><td align="center">3.33%</td></tr>
    <tr><td>Temporal</td><td>DataAggregator</td><td align="center">50</td><td align="center">3.33%</td></tr>
    <tr><td>Mixed</td><td>MixedSuperAdmin_SlowCreep</td><td align="center">15</td><td align="center">1.00%</td></tr>
    <tr><td>Mixed</td><td>MixedWildcard_RapidEscalation</td><td align="center">15</td><td align="center">1.00%</td></tr>
    <tr><td>Mixed</td><td>MixedHoarder_DataAggregator</td><td align="center">10</td><td align="center">0.67%</td></tr>
    <tr><td>Mixed</td><td>MixedBridge_SlowCreep</td><td align="center">10</td><td align="center">0.67%</td></tr>
    <tr><td><strong>Total</strong></td><td>—</td><td align="center"><strong>1,500</strong></td><td align="center"><strong>100%</strong></td></tr>
  </tbody>
</table>

> **Notes:** 1,050 normal · 450 anomalous · 30% prevalence · Seed: 7777 · Zero validation errors.
> Policy rows per snapshot: T1=10,575 · T2=11,097 · T3=11,802 · T4=12,359 · T5=13,178 · T6=13,841

---

### Table II — Experimental Environment
*Section 4.4 — Hardware and Software*

<table>
  <thead>
    <tr>
      <th>Component</th>
      <th>Specification</th>
    </tr>
  </thead>
  <tbody>
    <tr><td>OS</td><td>Windows 11 (x86-64)</td></tr>
    <tr><td>Processor</td><td>Intel Core i7-13650HX</td></tr>
    <tr><td>GPU</td><td>NVIDIA GeForce RTX 4060 Laptop</td></tr>
    <tr><td>RAM</td><td>24 GB DDR5</td></tr>
    <tr><td>Python</td><td>3.13.7</td></tr>
    <tr><td>NetworkX</td><td>3.6.1</td></tr>
    <tr><td>NumPy</td><td>2.4.2</td></tr>
    <tr><td>Pandas</td><td>3.0.0</td></tr>
    <tr><td>Scikit-learn</td><td>1.8.0</td></tr>
    <tr><td>Dataset Seed</td><td>7777</td></tr>
    <tr><td>Model Seed</td><td>42</td></tr>
  </tbody>
</table>

> **Note:** All pipeline execution performed on CPU only.

---

### Table III — Overall Detector Performance
*Section 5.1 — Baseline threshold τ = 25.33 (μ + 1σ) · N = 1,500 entities*

<table>
  <thead>
    <tr>
      <th>Method</th>
      <th align="center">Precision</th>
      <th align="center">Recall</th>
      <th align="center">F1</th>
      <th align="center">FPR</th>
      <th align="center">TP</th>
      <th align="center">FP</th>
      <th align="center">TN</th>
      <th align="center">FN</th>
    </tr>
  </thead>
  <tbody>
    <tr><td>Heuristic</td><td align="center">0.9928</td><td align="center">0.3067</td><td align="center">0.4686</td><td align="center">0.0010</td><td align="center">138</td><td align="center">1</td><td align="center">1,049</td><td align="center">312</td></tr>
    <tr><td>Isolation Forest</td><td align="center">0.8252</td><td align="center">0.3778</td><td align="center">0.5183</td><td align="center">0.0343</td><td align="center">170</td><td align="center">36</td><td align="center">1,014</td><td align="center">280</td></tr>
    <tr><td>Static Fusion</td><td align="center">0.8796</td><td align="center">0.3733</td><td align="center">0.5242</td><td align="center">0.0219</td><td align="center">168</td><td align="center">23</td><td align="center">1,027</td><td align="center">282</td></tr>
    <tr><td>Sequential Drift</td><td align="center">0.6885</td><td align="center">0.2800</td><td align="center">0.3981</td><td align="center">0.0543</td><td align="center">126</td><td align="center">57</td><td align="center">993</td><td align="center">324</td></tr>
    <tr><td><strong>Full Fusion (α=0.50)</strong></td><td align="center"><strong>0.8185</strong></td><td align="center"><strong>0.4711</strong></td><td align="center"><strong>0.5980</strong></td><td align="center"><strong>0.0448</strong></td><td align="center"><strong>212</strong></td><td align="center"><strong>47</strong></td><td align="center"><strong>1,003</strong></td><td align="center"><strong>238</strong></td></tr>
  </tbody>
</table>

> **Key finding:** Heuristic = highest precision (0.9928) and lowest FPR (0.0010) but lowest recall. Full Fusion at α=0.50 achieves highest F1 (0.5980) and recall (47.11%).

---

### Table IV — F1-Score by Anomaly Category
*Section 5.2 — τ = 25.33*

<table>
  <thead>
    <tr>
      <th>Anomaly Category</th>
      <th align="center">Heuristic</th>
      <th align="center">Isolation Forest</th>
      <th align="center">Static Fusion</th>
      <th align="center">Drift</th>
      <th align="center">Full Fusion</th>
    </tr>
  </thead>
  <tbody>
    <tr><td><strong>Static</strong> (N=200)</td><td align="center">0.1810</td><td align="center">0.6199</td><td align="center">0.6192</td><td align="center">0.3526</td><td align="center"><strong>0.6466</strong></td></tr>
    <tr><td><strong>Temporal</strong> (N=200)</td><td align="center">0.5745</td><td align="center">0.2121</td><td align="center">0.2441</td><td align="center">0.3312</td><td align="center"><strong>0.3588</strong></td></tr>
    <tr><td><strong>Mixed</strong> (N=50)</td><td align="center"><strong>0.8409</strong></td><td align="center">0.5902</td><td align="center">0.6727</td><td align="center">0.3150</td><td align="center">0.5839</td></tr>
  </tbody>
</table>

> **Key finding:** Full Fusion is strongest for Static. Heuristic excels on Mixed (0.8409). Temporal is the hardest category across all detectors.

---

### Table V — Full Fusion Subtype Performance
*Section 5.3 — α = 0.50 · τ = 25.33*

<table>
  <thead>
    <tr>
      <th>Anomaly Subtype</th>
      <th align="center">Modality</th>
      <th align="center">Total</th>
      <th align="center">TP</th>
      <th align="center">Recall</th>
      <th>Assessment</th>
    </tr>
  </thead>
  <tbody>
    <tr><td>WildcardAbuse</td><td align="center">Static</td><td align="center">50</td><td align="center">50</td><td align="center"><strong>100.0%</strong></td><td>Permission entropy spike</td></tr>
    <tr><td>MixedBridge_SlowCreep</td><td align="center">Mixed</td><td align="center">10</td><td align="center">10</td><td align="center"><strong>100.0%</strong></td><td>Cross-domain + drift</td></tr>
    <tr><td>MixedHoarder_DataAggregator</td><td align="center">Mixed</td><td align="center">10</td><td align="center">10</td><td align="center"><strong>100.0%</strong></td><td>Degree + accumulation</td></tr>
    <tr><td>MixedWildcard_RapidEscalation</td><td align="center">Mixed</td><td align="center">15</td><td align="center">15</td><td align="center"><strong>100.0%</strong></td><td>Wildcard + late burst</td></tr>
    <tr><td>PolicyHoarder</td><td align="center">Static</td><td align="center">50</td><td align="center">49</td><td align="center">98.0%</td><td>High degree</td></tr>
    <tr><td>SlowCreep</td><td align="center">Temporal</td><td align="center">50</td><td align="center">27</td><td align="center">54.0%</td><td>Monotonic drift</td></tr>
    <tr><td>RapidEscalation</td><td align="center">Temporal</td><td align="center">50</td><td align="center">16</td><td align="center">32.0%</td><td>Burst diluted</td></tr>
    <tr><td>MixedSuperAdmin_SlowCreep</td><td align="center">Mixed</td><td align="center">15</td><td align="center">5</td><td align="center">33.3%</td><td>Diluted by low drift</td></tr>
    <tr><td>SuddenAdmin</td><td align="center">Temporal</td><td align="center">50</td><td align="center">11</td><td align="center">22.0%</td><td>Low graph shift</td></tr>
    <tr><td>BridgeUser</td><td align="center">Static</td><td align="center">50</td><td align="center">11</td><td align="center">22.0%</td><td><strong>Weakness:</strong> read-only weight</td></tr>
    <tr><td>SuperAdmin</td><td align="center">Static</td><td align="center">50</td><td align="center">8</td><td align="center">16.0%</td><td><strong>Weakness:</strong> low degree</td></tr>
    <tr><td>DataAggregator</td><td align="center">Temporal</td><td align="center">50</td><td align="center">0</td><td align="center"><strong>0.0%</strong></td><td><strong>Weakness:</strong> negligible Euclidean shift</td></tr>
  </tbody>
</table>

---

### Table VI — Full Fusion Alpha Sensitivity
*Section 5.4 — τ = 25.33*

<table>
  <thead>
    <tr>
      <th align="center">Alpha</th>
      <th>Bias</th>
      <th align="center">Precision</th>
      <th align="center">Recall</th>
      <th align="center">F1</th>
      <th align="center">FPR</th>
      <th align="center">TP</th>
      <th align="center">FP</th>
    </tr>
  </thead>
  <tbody>
    <tr><td align="center">0.00</td><td>Drift-Only</td><td align="center">0.6885</td><td align="center">0.2800</td><td align="center">0.3981</td><td align="center">0.0543</td><td align="center">126</td><td align="center">57</td></tr>
    <tr><td align="center">0.25</td><td>Drift-Heavy</td><td align="center">0.7588</td><td align="center">0.3356</td><td align="center">0.4653</td><td align="center">0.0457</td><td align="center">151</td><td align="center">48</td></tr>
    <tr><td align="center"><strong>0.50</strong></td><td><strong>Balanced</strong></td><td align="center"><strong>0.8185</strong></td><td align="center"><strong>0.4711</strong></td><td align="center"><strong>0.5980</strong></td><td align="center">0.0448</td><td align="center"><strong>212</strong></td><td align="center">47</td></tr>
    <tr><td align="center"><strong>0.75</strong></td><td>Static-Heavy</td><td align="center">0.8814</td><td align="center">0.4622</td><td align="center"><strong>0.6064</strong></td><td align="center"><strong>0.0267</strong></td><td align="center">208</td><td align="center"><strong>28</strong></td></tr>
    <tr><td align="center">1.00</td><td>Static-Only</td><td align="center">0.8796</td><td align="center">0.3733</td><td align="center">0.5242</td><td align="center">0.0219</td><td align="center">168</td><td align="center">23</td></tr>
  </tbody>
</table>

> **Key finding:** α=0.75 → highest F1 (0.6064) and lowest FPR (0.0267). α=0.50 → highest recall and TP. α=1.00→0.50 yields +14.1% relative F1 gain.

---

### Table VII — Held-Out Test Set Performance
*Section 5.5 — Threshold Calibration · 300 entities (210 Normal / 90 Anomalous)*

**Validation Set Threshold Selection:**

<table>
  <thead>
    <tr>
      <th>Strategy</th>
      <th>Criterion</th>
      <th align="center">Selected τ</th>
      <th align="center">Val F1</th>
      <th align="center">Val FPR</th>
    </tr>
  </thead>
  <tbody>
    <tr><td>Baseline</td><td>Default (μ + 1σ)</td><td align="center">25.33</td><td align="center">0.5414</td><td align="center">3.33%</td></tr>
    <tr><td>Strategy A</td><td>Maximum Validation F1</td><td align="center">15.50</td><td align="center">0.7488</td><td align="center">17.62%</td></tr>
    <tr><td><strong>Strategy B</strong></td><td><strong>Max F1 with FPR ≤ 5%</strong></td><td align="center"><strong>22.00</strong></td><td align="center"><strong>0.6575</strong></td><td align="center"><strong>3.81%</strong></td></tr>
  </tbody>
</table>

**Held-Out Test Performance:**

<table>
  <thead>
    <tr>
      <th>Configuration</th>
      <th align="center">τ</th>
      <th align="center">Precision</th>
      <th align="center">Recall</th>
      <th align="center">F1</th>
      <th align="center">FPR</th>
      <th align="center">TP</th>
      <th align="center">FP</th>
    </tr>
  </thead>
  <tbody>
    <tr><td>Baseline</td><td align="center">25.33</td><td align="center">0.8182</td><td align="center">0.4000</td><td align="center">0.5373</td><td align="center">3.81%</td><td align="center">36</td><td align="center">8</td></tr>
    <tr><td>Strategy A (Max F1)</td><td align="center">15.50</td><td align="center">0.5727</td><td align="center">0.7000</td><td align="center">0.6300</td><td align="center">22.38%</td><td align="center">63</td><td align="center">47</td></tr>
    <tr><td><strong>Strategy B (FPR≤5%)</strong></td><td align="center"><strong>22.00</strong></td><td align="center"><strong>0.8070</strong></td><td align="center"><strong>0.5111</strong></td><td align="center"><strong>0.6259</strong></td><td align="center"><strong>5.24%</strong></td><td align="center"><strong>46</strong></td><td align="center"><strong>11</strong></td></tr>
  </tbody>
</table>

> **Key finding:** Strategy B (τ=22.00) → best enterprise balance: F1=0.6259, Precision=80.70%, Recall=51.11%, FPR=5.24% on unseen data. +16.5% relative F1 over uncalibrated baseline.

---

### Table VIII — Pipeline Scalability Benchmarks
*Section 5.7 — Pipeline Scalability*

<table>
  <thead>
    <tr>
      <th align="center">Target Scale</th>
      <th align="center">Actual Entities</th>
      <th align="center">Total (s)</th>
      <th align="center">Graph Const. (s)</th>
      <th align="center">Feature Ext. (s)</th>
      <th align="center">Scoring (s)</th>
    </tr>
  </thead>
  <tbody>
    <tr><td align="center">200</td><td align="center">224</td><td align="center">0.41</td><td align="center">0.09</td><td align="center">0.04</td><td align="center">0.28</td></tr>
    <tr><td align="center">500</td><td align="center">536</td><td align="center">0.80</td><td align="center">0.21</td><td align="center">0.10</td><td align="center">0.50</td></tr>
    <tr><td align="center">1,000</td><td align="center">1,060</td><td align="center">1.64</td><td align="center">0.41</td><td align="center">0.29</td><td align="center">0.94</td></tr>
    <tr><td align="center">2,000</td><td align="center">2,084</td><td align="center">5.03</td><td align="center">0.82</td><td align="center">1.53</td><td align="center">2.68</td></tr>
    <tr><td align="center">5,000</td><td align="center">5,120</td><td align="center">18.99</td><td align="center">1.88</td><td align="center">7.16</td><td align="center">9.95</td></tr>
  </tbody>
</table>

> **Key finding:** 5,000+ entities processed in under 19 seconds. Bottleneck shifts from Isolation Forest scoring (≤1,000 entities) to betweenness/closeness centrality (5,000 entities).

---

## FIGURES

> **Note:** Figures are generated by the evaluation pipeline. File paths are relative to `c:\Stuff\Set\Detection\`.

<table>
  <thead>
    <tr>
      <th align="center">Figure</th>
      <th>Title</th>
      <th>File</th>
      <th align="center">Section</th>
      <th>Description</th>
    </tr>
  </thead>
  <tbody>
    <tr><td align="center"><strong>Fig. 1</strong></td><td>Precision-Recall Curves</td><td><code>fig1_pr_curves.png</code></td><td align="center">5.1</td><td>Precision-recall curves for all five detectors. Full Fusion achieves the highest AUC.</td></tr>
    <tr><td align="center"><strong>Fig. 2</strong></td><td>F1-Score by Anomaly Category</td><td><code>fig2_category_f1.png</code></td><td align="center">5.2</td><td>Bar chart of F1 by category (Static, Temporal, Mixed) across all detectors.</td></tr>
    <tr><td align="center"><strong>Fig. 3</strong></td><td>Per-Subtype Recall</td><td><code>fig3_subtype_recall.png</code></td><td align="center">5.3</td><td>Per-subtype recall for Full Fusion at α=0.50, colour-coded by detection band (100% to 0%).</td></tr>
    <tr><td align="center"><strong>Fig. 4</strong></td><td>Alpha Sensitivity</td><td><code>fig4_alpha_sensitivity.png</code></td><td align="center">5.4</td><td>F1, Precision, Recall, and FPR across alpha values 0.00–1.00.</td></tr>
    <tr><td align="center"><strong>Fig. 5</strong></td><td>Threshold Calibration Sweep</td><td><code>fig5_threshold_calibration.png</code></td><td align="center">5.5</td><td>Validation F1 and FPR vs. threshold τ, with Baseline, Strategy A, and Strategy B marked.</td></tr>
    <tr><td align="center"><strong>Fig. 6</strong></td><td>Pipeline Scalability</td><td><code>fig6_scalability.png</code></td><td align="center">5.7</td><td>Total runtime and per-stage breakdown across entity counts from 224 to 5,120.</td></tr>
    <tr><td align="center"><strong>Fig. 7</strong></td><td>Score Distributions</td><td><code>fig7_score_distributions.png</code></td><td align="center">6</td><td>Score distributions for normal vs. anomalous entities; population separation at τ=25.33 and τ=22.00.</td></tr>
    <tr><td align="center"><strong>Fig. 8</strong></td><td>System Architecture</td><td><code>fig8_architecture.png</code></td><td align="center">3.1</td><td>Overall IAM-Audit architecture: Graph Construction → Feature Extraction → Static Scoring → Temporal Drift → Full Fusion.</td></tr>
  </tbody>
</table>

---

## Quick Reference Index

<table>
  <thead>
    <tr>
      <th>ID</th>
      <th align="center">Type</th>
      <th>Title</th>
      <th align="center">Paper Section</th>
    </tr>
  </thead>
  <tbody>
    <tr><td>Table I</td><td align="center">Table</td><td>Benchmark Dataset Composition</td><td align="center">4.1</td></tr>
    <tr><td>Table II</td><td align="center">Table</td><td>Experimental Environment</td><td align="center">4.4</td></tr>
    <tr><td>Table III</td><td align="center">Table</td><td>Overall Detector Performance (τ=25.33)</td><td align="center">5.1</td></tr>
    <tr><td>Table IV</td><td align="center">Table</td><td>F1-Score by Anomaly Category</td><td align="center">5.2</td></tr>
    <tr><td>Table V</td><td align="center">Table</td><td>Full Fusion Subtype Performance</td><td align="center">5.3</td></tr>
    <tr><td>Table VI</td><td align="center">Table</td><td>Full Fusion Alpha Sensitivity</td><td align="center">5.4</td></tr>
    <tr><td>Table VII</td><td align="center">Table</td><td>Held-Out Test Set Performance</td><td align="center">5.5</td></tr>
    <tr><td>Table VIII</td><td align="center">Table</td><td>Pipeline Scalability Benchmarks</td><td align="center">5.7</td></tr>
    <tr><td>Figure 1</td><td align="center">Figure</td><td>Precision-Recall Curves</td><td align="center">5.1</td></tr>
    <tr><td>Figure 2</td><td align="center">Figure</td><td>F1-Score by Anomaly Category</td><td align="center">5.2</td></tr>
    <tr><td>Figure 3</td><td align="center">Figure</td><td>Per-Subtype Recall (Full Fusion)</td><td align="center">5.3</td></tr>
    <tr><td>Figure 4</td><td align="center">Figure</td><td>Alpha Sensitivity</td><td align="center">5.4</td></tr>
    <tr><td>Figure 5</td><td align="center">Figure</td><td>Threshold Calibration Sweep</td><td align="center">5.5</td></tr>
    <tr><td>Figure 6</td><td align="center">Figure</td><td>Pipeline Scalability</td><td align="center">5.7</td></tr>
    <tr><td>Figure 7</td><td align="center">Figure</td><td>Score Distributions</td><td align="center">6</td></tr>
    <tr><td>Figure 8</td><td align="center">Figure</td><td>System Architecture</td><td align="center">3.1</td></tr>
  </tbody>
</table>
