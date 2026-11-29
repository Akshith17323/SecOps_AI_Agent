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
  * Duration: **$\sim 586.8$ seconds ($\sim 10$ minutes)**.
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
  * Directional packet rates (`fwd_pkts_per_sec`, `bwd_pkts_per_sec`, `flow_pkts_per_sec`) were mathematically identical.
  * Subflow packet counts duplicated total packet counts ($r = 1.0000$).
* **Pruning Action:** Pruning 13 redundant mathematical derivatives reduces the feature matrix from **83 to ~42 clean features**, halving tree evaluation depth and matrix FLOPs.

### Discovery 6: Top Statistical Discriminators (ANOVA F-Test)
* **`fwd_URG_flag_count` ($F = 5,520,840$):** Flawless mathematical indicator for NMAP XMAS tree scans (which activate URG, FIN, and PSH flags simultaneously).
* **`fwd_pkts_payload.min` ($F = 164,214$):** Separates zero-payload flood packets from payload-carrying data flows.
* **`fwd_last_window_size` & `bwd_init_window_size` ($F > 10,000$):** Captures half-open TCP states and buffer exhaustion.
* **`flow_SYN_flag_count` & `flow_FIN_flag_count` ($F > 6,000$):** Explicit markers for half-open SYN floods and stealth FIN scans.

---

## 4. Production Preprocessing Blueprint for Phase 3

```mermaid
flowchart TD
    A[Raw RT-IoT2022 Stream: 123,117 Flows x 84 Columns] --> B[Drop Zero-Variance & Leakage]
    B -->|Remove bwd_URG_flag_count, id.orig_p| C[Clean Sentinels & Categoricals]
    C -->|service '-' -> 'None', One-Hot proto & service| D[Prune 13 Collinear Derivatives]
    D -->|Drop |r| >= 0.98 features to satisfy <2ms SLA| E[Log1p Volumetric Scaling]
    E -->|np.log1p on duration, fwd_pkts, bwd_pkts| F[Clean 42-Feature Training Matrix]
```

### 4.1 Feature Removal Specification
1. **Zero-Variance:** `bwd_URG_flag_count` ($\sigma = 0$).
2. **Data Leakage:** `id.orig_p` (ephemeral client port).
3. **Collinear Redundancies ($|r| \ge 0.98$):**
   * `flow_iat.tot`, `fwd_iat.tot`, `flow_iat.max`, `flow_iat.std`
   * `idle.tot`, `idle.max`, `idle.avg`
   * `bwd_pkts_per_sec`, `flow_pkts_per_sec`, `payload_bytes_per_second`
   * `bwd_data_pkts_tot`, `bwd_header_size_tot`, `bwd_bulk_packets`

### 4.2 Encoding & Scaling Specification
* **Categorical Encoding:** One-Hot Encoding on `proto` (3 categories: `tcp`, `udp`, `icmp`) and `service` (top services + `'None'`).
* **Non-Linear Transformations:** Apply `np.log1p(x)` on `flow_duration`, `fwd_pkts_tot`, and `bwd_pkts_tot` to normalize extreme right-skewness spanning 9 orders of magnitude.
* **Validation Strategy:** Stratified 5-Fold Cross-Validation (preserving rare class ratios) with cost-sensitive class weights in XGBoost and Random Forest.
