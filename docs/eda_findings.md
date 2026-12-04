# RT-IoT2022 Dataset & Exploratory Data Analysis (EDA) Findings

> **Project:** Autonomous SecOps Incident Response AI Agent  
> **Dataset:** RT-IoT2022 (UCI Machine Learning Repository ID: 942)  
> **Telemetry Dimensions:** 123,117 network flow records across 83 features and 12 target classes  
> **Primary Objective:** Build an ultra-fast (<2ms) machine learning perception layer and autonomous SOAR response agent for real-time IoT intrusion detection.

---

## 1. The Story Before Ingestion: Where Did This Data Come From?

### 1.1 The Physical IoT Laboratory Testbed
In 2022, cybersecurity researchers constructed a real physical testbed simulating a modern enterprise and smart-home IoT network environment:

```
+-----------------------------------------------------------------------------------------+
|                                THE PHYSICAL IOT TESTBED                                 |
+-----------------------------------------------------------------------------------------+
|                                                                                         |
|   [ Kali Linux Offensive Node ]                 [ Victim Smart IoT Network ]            |
|   • hping3 (SYN Flood Engine)    ==========>    • Wipro Smart Bulb (Cloud connection)    |
|   • nmap (Stealth & Port Scans)                 • ThingSpeak IoT Telemetry Station       |
|   • Metasploit (SSH Brute Force)                • MQTT Sensor Broker (Port 1883)        |
|   • ARP Poisoning Scripts                                                               |
|                                                                                         |
|                                       │                                                 |
|                                       ▼                                                 |
|                         [ Network Tap / Packet Capture ]                                |
|                                       │                                                 |
|                                       ▼                                                 |
|                         [ Flow Extractor (Zeek / CIC) ]                                 |
|                                       │                                                 |
|                                       ▼                                                 |
|                       RT_IOT2022.csv (123,117 Rows × 83 Features)                       |
+-----------------------------------------------------------------------------------------+
```

### 1.2 What is a "Network Flow"?
When two machines communicate over a network, data is split into thousands of individual **packets**.
* A **Packet** is an atomic network datagram with headers and a payload.
* A **Flow** represents the entire bidirectional conversation between two endpoints, uniquely defined by a **5-tuple**:
  $$\text{Flow} = (\text{Source IP}, \text{Source Port}, \text{Destination IP}, \text{Destination Port}, \text{Protocol})$$

Network flow extractors (e.g., Zeek, CICFlowMeter) sniffed raw traffic off the physical wire and converted millions of raw packet bytes into structured statistical telemetry:
* **Duration:** How long the conversation lasted (`flow_duration`).
* **Volume:** How many packets and bytes were transmitted forward vs. backward (`fwd_pkts_tot`, `bwd_pkts_tot`, `payload_bytes_per_second`).
* **TCP Control Flags:** What connection states were toggled (`flow_SYN_flag_count`, `flow_ACK_flag_count`, `fwd_URG_flag_count`, `flow_FIN_flag_count`).
* **Inter-Arrival Times (IAT):** The temporal gaps between successive packets (`flow_iat.avg`, `flow_iat.min`, `flow_iat.max`).

The result is `RT_IOT2022.csv`: **123,117 network flow records** described across **83 numerical and categorical features**.

---

## 2. Threat Taxonomy & Target Breakdown

The dataset contains 12 verified target classes, which map into **5 standardized SecOps Threat Categories**:

| Threat Category | Target Class (`Attack_type`) | Flow Count | Share (%) | Imbalance vs Rarest Class |
| :--- | :--- | :--- | :--- | :--- |
| **1. DoS / DDoS Floods** | `DOS_SYN_Hping` | 94,659 | 76.89% | 3,380.7 : 1 (Majority Class) |
| | `DDOS_Slowloris` | 534 | 0.43% | 19.1 : 1 |
| **2. Normal Smart-Home IoT** | `Thing_Speak` | 8,108 | 6.59% | 289.6 : 1 |
| | `MQTT_Publish` | 4,146 | 3.37% | 148.1 : 1 |
| | `Wipro_bulb` | 253 | 0.21% | 9.0 : 1 |
| **3. MITM & Spoofing** | `ARP_poisioning` | 7,750 | 6.29% | 276.8 : 1 |
| **4. Reconnaissance & Port Scans**| `NMAP_UDP_SCAN` | 2,590 | 2.10% | 92.5 : 1 |
| | `NMAP_XMAS_TREE_SCAN` | 2,010 | 1.63% | 71.8 : 1 |
| | `NMAP_OS_DETECTION` | 2,000 | 1.62% | 71.4 : 1 |
| | `NMAP_TCP_scan` | 1,002 | 0.81% | 35.8 : 1 |
| | `NMAP_FIN_SCAN` | 28 | 0.02% | 1.0 : 1 (Rarest Class) |
| **5. Brute Force Exploitation** | `Metasploit_Brute_Force_SSH` | 37 | 0.03% | 1.3 : 1 |

* **Binary Class Balance:** Attack Traffic = **89.84%** (110,610 flows) | Benign IoT Traffic = **10.16%** (12,507 flows).
* **Extreme Class Imbalance:** A ratio of **3,380 : 1** between `DOS_SYN_Hping` and `NMAP_FIN_SCAN`.

---

## 3. Key Forensic Discoveries from the EDA

### Discovery 1: The Accuracy Paradox
* **Finding:** A naive dummy model that predicts `DOS_SYN_Hping` for every flow without evaluating any features will achieve **76.89% test accuracy**.
* **Risk:** In an enterprise SOC, that dummy model fails to detect 100% of SSH brute-force intrusions, port reconnaissance, and normal smart-device telemetry.
* **Engineering Mandate:** Standard accuracy is strictly forbidden as an optimization metric. We must use **Macro-Averaged F1-Score**, **Balanced Accuracy**, and **Per-Class Precision-Recall curves**.

### Discovery 2: Physical Traffic Footprints (Microseconds vs. Minutes)
Network telemetry mirrors the physical behavior of attacks versus legitimate smart devices:

* **Volumetric SYN Floods (`DOS_SYN_Hping`):**
  * Attackers use raw socket tools (`hping3`) to blast SYN requests without completing handshakes.
  * Duration: **$\sim 3.0$ microseconds** ($0.000003s$).
  * Backward packets (`bwd_pkts_tot`): **Identically 0**. The victim server's SYN-ACK is ignored, resulting in an entirely unidirectional forward flow.
* **Legitimate Smart Devices (`Wipro_bulb`):**
  * Smart light bulbs maintain long-lived TCP keep-alive sessions with their cloud infrastructure.
  * Duration: **median $\sim 0.80$ seconds**, mean 586.8 seconds: a few long-lived sessions pull the mean far above the typical flow.
  * Bidirectional balance: Steady forward and backward packet exchange.
* **Stealth Slowloris DDoS (`DDOS_Slowloris`):**
  * Designed to bypass volumetric rate limits by holding HTTP connections open with slow, periodic headers.
  * Duration: **$\sim 14.7$ seconds** with persistent half-open TCP states on Port 80.

### Discovery 3: The Data Leakage Hazard (`id.orig_p` vs. `id.resp_p`)
* **Client Source Port (`id.orig_p`):** Over **55,274 unique ports** dynamically allocated from the ephemeral port range (49,152–65,535). Retaining source ports causes ML algorithms to memorize arbitrary socket IDs assigned by the operating system on the capture day, introducing **critical target leakage**. **Decision: Drop `id.orig_p`.**
* **Server Destination Port (`id.resp_p`):** Highly predictive service indicator:
  * Port 21 (FTP): Targeted by 100% of `DOS_SYN_Hping` flows.
  * Port 22 (SSH): Targeted by `Metasploit_Brute_Force_SSH`.
  * Port 80 (HTTP): Targeted by `DDOS_Slowloris`.
  * Port 1883 (MQTT): Used by legitimate IoT `MQTT_Publish`.

### Discovery 4: Protocol Dependencies & Missing Sentinels
* **Transport Protocols (`proto`):** TCP represents **89.69%**, UDP represents **10.26%**, and ICMP represents **0.05%**.
* **Hypothesis Testing:** A Chi-Square test of independence confirmed strong statistical correlation between protocol and attack type ($\chi^2 = 83,803.12, p < 10^{-15}$). For instance, `NMAP_UDP_SCAN` exclusively uses UDP, whereas Slowloris and SYN floods exclusively use TCP.
* **Service Sentinel Handling:** 83.55% of rows contain `service = '-'` because SYN floods, port scans, and ARP poisoning operate at L2–L4 and carry no L7 payload. Remapped `'-'` to `'None'`.

### Discovery 5: Mathematical Bloat & The <2ms Latency SLA
In an automated Tier-1 SOC, the intrusion detection model must evaluate each flow in **under 2 milliseconds (<2ms)**.
* **Collinear Pairs:** 30 feature pairs showed Pearson correlations of $|r| \ge 0.98$.
  * `flow_duration` $\leftrightarrow$ `flow_iat.tot` ($r = 1.0000$) and `fwd_iat.tot` ($r = 0.9997$).
  * Directional packet rates (`fwd_pkts_per_sec`, `bwd_pkts_per_sec`, `flow_pkts_per_sec`) were mathematically identical ($r = 1.0000$).
  * (`fwd_subflow_pkts` vs `fwd_pkts_tot` is **not** collinear, $r = 0.325$; the earlier note here was wrong.)
* **Pruning Action:** drop one column per pair, always the later column, for a deterministic, reproducible rule. That removes **15** redundant columns (the earlier "13" count missed `bwd_pkts_payload.tot` and `flow_pkts_payload.tot`), leaving **64 numeric + 2 categorical = 66 base features**, or **77 encoded columns** after one-hot. Fewer columns means shallower tree evaluation per flow.

### Discovery 7: The Real Dataset Is 23.8k Signatures, Not 123k Flows
* **Finding:** after dropping `id.orig_p` (which the model never sees), most rows are identical flows repeated many times:
  * 123,117 raw rows -> 122,782 after dropping contradictory labels -> **23,822 unique model-visible feature vectors**.
  * `DOS_SYN_Hping`: **94,659 rows → 57 unique signatures** (each repeated ~1,660 times).
  * `NMAP_FIN_SCAN`: 28 rows → **5 unique signatures**.
  * Other classes are close to unique (e.g. `Thing_Speak` 8,027 → 7,597).
* **Why:** a SYN flood sends the same single-packet flow over and over; only the ephemeral source port differs, and that is removed as leakage.
* **Consequence:** a random train/test split puts copies of the same flow on both sides and inflates every metric. Any evaluation must either deduplicate on model-visible features or group identical signatures onto one side. This is the single biggest methodological hazard in the dataset.

### Discovery 8: Metadata Almost Defines the Label (Testbed Artifact)
The testbed was built so that a few rules reproduce most labels, without looking at traffic shape:

| Rule | Rows | Label purity |
| :--- | :--- | :--- |
| `id.resp_p == 21` | 94,665 | 99.99% `DOS_SYN_Hping` |
| `service == mqtt` and `id.resp_p == 1883` | 4,132 | 100% `MQTT_Publish` |
| `fwd_URG_flag_count > 0` | 2,006 | 100% `NMAP_XMAS_TREE_SCAN` |

* **Risk:** accuracy and macro-F1 partly measure "did the model memorise port 21", not "does this traffic look like a flood".
* **Decision (recorded in `docs/decisions.md`):** keep `id.resp_p` and `service` because they are legitimate telemetry and make the demo work, but report a without-them robustness number in Phase 3 so the artifact is visible instead of hidden.

### Discovery 6: Top Statistical Discriminators (ANOVA F-Test)
* **`fwd_URG_flag_count` ($F = 5,520,840$):** Flawless mathematical indicator for NMAP XMAS tree scans (which activate URG, FIN, and PSH flags simultaneously).
* **`fwd_pkts_payload.min` ($F = 164,214$):** Separates zero-payload flood packets from payload-carrying data flows.
* **`fwd_last_window_size` & `bwd_init_window_size` ($F > 10,000$):** Captures half-open TCP states and buffer exhaustion.
* **`flow_SYN_flag_count` & `flow_FIN_flag_count` ($F > 6,000$):** Explicit markers for half-open SYN floods and stealth FIN scans.

---

## 4. Production Preprocessing Blueprint (Implemented)

The single source of truth is **`notebooks/03_data_cleaning.ipynb`**. It writes `data/processed/cleaned.parquet`, `train.parquet`, `test.parquet`, and `models/preprocessor.joblib`. Every later notebook and the Streamlit app loads those artifacts, so training and inference cannot drift.

```mermaid
flowchart TD
    A[Raw RT-IoT2022: 123,117 flows x 84 cols] --> B[clean]
    B -->|drop Unnamed index, id.orig_p, bwd_URG_flag_count, 15 collinear cols| C[Sentinel + Target Layer]
    C -->|service '-' -> 'None', add Threat_Category & Is_Attack, drop conflicting labels| D[122,782 rows x 66 features]
    D --> E{Dedup on model-visible features}
    D --> G[All flows, grouped stratified holdout]
    E --> F[23,822 unique signatures, stratified holdout]
    F --> H[SecOpsEncoder: fixed one-hot vocabulary -> 77 columns]
    G --> H
    H --> I[data/processed/*.parquet + models/preprocessor.joblib]
```

### 4.1 Feature Removal Specification
1. **Zero-Variance:** `bwd_URG_flag_count` ($\sigma = 0$).
2. **Data Leakage:** `id.orig_p` (ephemeral client port) and the CSV index column.
3. **Collinear Redundancies ($|r| \ge 0.98$, 15 columns):**
   * `flow_iat.tot`, `fwd_iat.tot`, `flow_iat.max`, `flow_iat.std`
   * `idle.tot`, `idle.max`, `idle.avg`
   * `bwd_pkts_per_sec`, `flow_pkts_per_sec`, `payload_bytes_per_second`
   * `bwd_data_pkts_tot`, `bwd_header_size_tot`, `bwd_bulk_packets`
   * `bwd_pkts_payload.tot`, `flow_pkts_payload.tot`

### 4.2 Encoding & Scaling Specification
* **Categorical Encoding:** fixed-vocabulary one-hot on `proto` (3) and `service` (10, including `'None'`). Unseen values at inference become an all-zero block instead of an error.
* **Scaling:** none. Tree models do not need `log1p` or scaling; add either inside a model pipeline only if a linear or neural model is tried.
* **Validation Strategy:** stratified holdout *with no identical flow on both sides*, cost-sensitive class weights, and per-class precision-recall for `NMAP_FIN_SCAN` (5 signatures) and `Metasploit_Brute_Force_SSH` (35).
