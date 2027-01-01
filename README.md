# Autonomous SecOps Incident Response Agent

> **An AI-Powered Tier-1 SOC Analyst for Real-Time IoT Intrusion Detection & Automated Threat Mitigation**

---

## Overview

Modern enterprise and IoT networks generate massive volumes of telemetry and security logs daily. Human security analysts frequently face **alert fatigue**—sifting through high-volume alarms while critical threats like DoS/DDoS floods, brute-force attempts, and port reconnaissance unfold in milliseconds.

This system provides an end-to-end autonomous **Security Operations Center (SOC) Incident Response Agent**:

1. **Perception Layer (ML Intrusion Detector):** A high-speed multi-class classifier trained on IoT network flow telemetry (66 base features → 77 encoded columns) to detect attack signatures in under 2ms.
2. **Cognitive Layer (Autonomous SOAR Agent):** An LLM-powered agent that triages alerts, computes threat severity and blast radius, executes automated mitigation tools (`block_ip`, `isolate_port`), and generates audit-ready post-mortem incident reports.
3. **Operations Console (Interactive Dashboard):** A real-time web console for security operators to monitor live traffic streams, simulate attacks, and supervise automated actions.

---

## Dataset Specification

* **Dataset:** RT-IoT2022 (Real-Time Internet of Things 2022)
* **Source:** [UCI Machine Learning Repository (Dataset ID: 942)](https://archive.ics.uci.edu/dataset/942/rt-iot2022)
* **Storage Location:** `data/RT_IOT2022.csv` (automatically fetched via `ucimlrepo` if absent)
* **Dimensions:** 123,117 network flow records across 85 raw columns (66 base features → 77 encoded columns after cleaning).
* **Target Classes (12 Verified Types):**
  * **DoS / DDoS Attacks:** `DOS_SYN_Hping`, `DDOS_Slowloris`
  * **Reconnaissance & Port Scans:** `NMAP_UDP_SCAN`, `NMAP_XMAS_TREE_SCAN`, `NMAP_OS_DETECTION`, `NMAP_TCP_scan`, `NMAP_FIN_SCAN`
  * **Man-In-The-Middle & Brute Force:** `ARP_poisioning`, `Metasploit_Brute_Force_SSH`
  * **Normal Smart-Home Traffic:** `Thing_Speak`, `MQTT_Publish`, `Wipro_bulb`

---

## Quickstart

### 1. Installation
Clone the repository and install required dependencies:
```bash
git clone https://github.com/<your-username>/SecOps_AI_Agent.git
cd SecOps_AI_Agent
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Dataset Setup
No setup step. If `data/RT_IOT2022.csv` is missing it is fetched from UCI (dataset ID 942) on first use.

### 3. Training Data & Preprocessor
Also no setup step. `data/processed/*.parquet` and `models/preprocessor.joblib` are build outputs and are not committed, but any entry point that needs them builds them on first run — the model notebooks do it automatically, and headlessly:

```bash
python -m src.preprocessing    # rebuild data/processed/*.parquet + models/preprocessor.joblib
```

The cleaning contract (feature schema, splits, encoder) lives in `src/preprocessing.py`. `notebooks/03_data_cleaning.ipynb` steps through the same functions one cell at a time if you want to watch each stage.

### 4. Running Notebooks

If you run from a terminal, activate the virtualenv first:

```bash
source venv/bin/activate
jupyter lab    # optional: launch JupyterLab in the browser
```

In an IDE notebook editor, select `venv/bin/python` as the notebook's Python environment/kernel. In **Orca IDE**, the notebook environment picker only auto-detects `.venv` or `.conda` folders — this repo uses `venv/` — so choose **Use another Python** and select:

```text
<repo-root>/venv/bin/python
```

**Orca gotcha:** Orca may create or pick a repo-root `.venv/` that contains only `ipykernel` and not the project packages. If the notebook fails with `ModuleNotFoundError: No module named 'pandas'` (or `sklearn`/`pyarrow`), you are running in that empty `.venv`, not `venv/`. Check the interpreter with:

```python
import sys; print(sys.executable)
```

If it points to `.venv`, either install the project dependencies into it and restart the kernel:

```bash
.venv/bin/python -m pip install -r requirements.txt
```

or switch the notebook to `venv/bin/python`. Then restart the kernel and click **Run All**.

Run each notebook top to bottom. Every notebook finds the repo root on its own and builds `data/processed/*.parquet` + `models/preprocessor.joblib` on first use if they are missing.

| Notebook | Purpose |
| --- | --- |
| `notebooks/01_data_loading.ipynb` | Fetch/load the RT-IoT2022 dataset |
| `notebooks/02_exploratory_data_analysis.ipynb` | Exploratory data analysis |
| `notebooks/03_data_cleaning.ipynb` | Step-by-step cleaning using `src/preprocessing.py` |
| `models/1_logistic_regression_baseline.ipynb` | Logistic regression baselines (12-class, 5-class, binary) |
| `models/2_decision_tree.ipynb` | Single decision tree baseline |
| `models/3_xgboost.ipynb` | XGBoost on the 23-feature intersection vs all 66 features |
| `models/4_random_forest.ipynb` | Random Forest on the same feature sets, plus a 30-tree SLA-fit variant and a bounded grid search |
| `models/5_voting_ensemble.ipynb` | Soft-voting ensemble (XGBoost 23 + RF 23 30-tree), latency and raw-row cost; writes `models/voting_23.joblib` |
| `models/6_cross_validation.ipynb` | Repeated 5-fold CV, rare-class weighting check, port/service ablation, calibration; writes `models/metrics.json` |
| `feature_selection/forward_selection.ipynb` | Forward feature selection (~2 min); writes `feature_selection/results/forward_*.csv/json` |
| `feature_selection/backward_elimination.ipynb` | Backward elimination (~3 min); writes `feature_selection/results/backward_*.csv/json` |
| `feature_selection/benchmark.ipynb` | Held-out test benchmark of the candidate feature sets; writes `feature_selection/results/benchmark.json` |

Run the two feature-selection notebooks one at a time: each uses up to 10 parallel workers.

### 5. Inference Entry Point

The app loads the production model through `src/inference.py` instead of rebuilding preprocessing or voting:

```python
from src.inference import load_predictor

predictor = load_predictor()        # encoder from src.preprocessing + models/voting_23.joblib
labels = predictor.predict(raw_flows)     # raw rows -> 12-class Attack_type labels
proba = predictor.predict_proba(raw_flows)  # rows x 12 aligned to predictor.classes
```

`models/voting_23.joblib` is a build output of `models/5_voting_ensemble.ipynb`. Raw single-row encoding costs ~2.35 ms, while model inference is ~0.94 ms per flow (6.3 µs/flow batched); the app should encode flows in batches to stay under the 2 ms per-flow SLA.

### 6. Operations Console

Run the Streamlit dashboard from the repo root:

```bash
streamlit run app.py
```

The app loads the production model through `src/inference.py` and replays labelled holdout flows from `data/processed/test.parquet` (mixed, attack-only, normal-only, or one class). It shows the predicted class, threat category, severity, response playbook and review flag per flow, an alerts panel, measured latency per flow, and the model metrics from `models/metrics.json`. The severity/playbook mapping lives in `src/triage.py`.

Under **Replayed traffic**, filter by **Severity** and **Status**, then select a row to see its incident summary, blast radius, playbook steps and audit timeline in UTC. Filters apply only to this table. The metrics, alerts, review queue and full audit trail cover the entire replay.

`src/agent.py` builds an audit-ready incident record for each prediction: templated summary, action status, simulated `block_ip`/`isolate_port`/`monitor` actions, a review queue for disruptive actions below the 0.95 confidence gate (`Approve action` / `Reject action`), and an in-memory audit trail. Actions are simulated only — no LLM narrative and no real firewall calls yet.

