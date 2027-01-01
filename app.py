"""Operations Console: replay labelled RT-IoT2022 holdout flows through the production vote.

Run from the repo root:  streamlit run app.py
"""

from __future__ import annotations

import json
import time
from dataclasses import asdict
from datetime import datetime
from pathlib import Path

import numpy as np
import pandas as pd
import streamlit as st

from src.agent import AuditLog, IncidentRecord, open_incident, review
from src.config import MODELS_DIR
from src.inference import load_predictor
from src.preprocessing import BENIGN, TARGET, THREAT_MAP, TEST_PATH
from src.triage import REVIEW_THRESHOLD, SEVERITIES

METRICS_PATH = Path(MODELS_DIR) / "metrics.json"
SOURCES = ["Mixed holdout sample", "Attack traffic only", "Normal traffic only", "Single class"]


@st.cache_resource
def get_predictor():
    return load_predictor()


@st.cache_data
def load_holdout() -> pd.DataFrame:
    return pd.read_parquet(TEST_PATH)


@st.cache_data
def load_metrics() -> dict:
    return json.loads(METRICS_PATH.read_text())


def traffic_pool(holdout: pd.DataFrame, source: str, single_class: str) -> pd.DataFrame:
    categories = holdout[TARGET].map(THREAT_MAP)
    if source == "Attack traffic only":
        return holdout[categories != BENIGN]
    if source == "Normal traffic only":
        return holdout[categories == BENIGN]
    if source == "Single class":
        return holdout[holdout[TARGET] == single_class]
    return holdout


def display_name(value: str) -> str:
    return value.replace("_", " ").capitalize()


@st.fragment
def render_incidents(table: pd.DataFrame, records: list[IncidentRecord], audit: AuditLog) -> None:
    left, right = st.columns(2)
    levels = [level for level in SEVERITIES if level in table["Severity"].values]
    severities = left.multiselect("Severity", levels, placeholder="All severities", key="incident_severity")
    statuses = right.multiselect(
        "Status", sorted(table["Status"].unique()), format_func=display_name,
        placeholder="All statuses", key="incident_status",
    )
    visible = table
    if severities:
        visible = visible[visible["Severity"].isin(severities)]
    if statuses:
        visible = visible[visible["Status"].isin(statuses)]
    if visible.empty:
        st.info("No incidents match these filters. Clear a filter to see more incidents.")
        return

    st.caption(f"Showing {len(visible)} of {len(table)} incidents. Select a row to inspect its playbook and timeline.")
    selection = st.dataframe(
        visible, hide_index=True, width="stretch", on_select="rerun", selection_mode="single-row-required"
    ).selection
    # Streamlit returns a position in the filtered table; its index still points to the original flow.
    rec = records[visible.index[selection.rows[0]]]
    with st.container(border=True):
        details, timeline = st.columns(2)
        details.markdown(f"**{rec.incident_id}** · {display_name(rec.status)} · Blast radius: **{rec.blast_radius}**")
        details.write(rec.summary)
        if rec.steps:
            details.markdown(f"**Playbook** · `{rec.action}`")
            details.markdown("\n".join(f"1. {step}" for step in rec.steps))
        else:
            details.caption("No playbook required.")

        timeline.markdown("**Audit timeline** · UTC")
        for event in audit.events:
            if event.incident_id == rec.incident_id:
                when = datetime.fromisoformat(event.timestamp)
                timeline.markdown(f"`{when:%Y-%m-%d %H:%M:%S}` {display_name(event.event)}")
                if event.detail != rec.summary:
                    timeline.caption(event.detail)


def render_simulator(predictor) -> None:
    holdout = load_holdout()
    classes = sorted(holdout[TARGET].unique())

    c1, c2, c3 = st.columns([2, 2, 2])
    source = c1.selectbox("Traffic source", SOURCES)
    single_class = c2.selectbox(
        "Class (used for 'Single class')", classes, disabled=source != "Single class"
    )
    pool = traffic_pool(holdout, source, single_class)
    max_flows = min(200, len(pool))
    if max_flows <= 1:
        n_flows = len(pool)
        c3.caption(f"{len(pool)} flow available")
    else:
        n_flows = c3.slider("Flows to replay", 1, max_flows, min(25, max_flows))

    if "sample_seed" not in st.session_state:
        st.session_state.sample_seed = 0
    if st.button("Draw new sample"):
        st.session_state.sample_seed += 1
    if len(pool) < n_flows:
        st.caption(f"Only {len(pool)} labelled flows match this filter; replaying all of them.")

    flows = pool.sample(n=min(n_flows, len(pool)), random_state=st.session_state.sample_seed).reset_index(drop=True)

    started = time.perf_counter()
    proba = predictor.predict_proba(flows)
    elapsed = time.perf_counter() - started

    scores = proba.max(axis=1)
    predicted = np.asarray(predictor.classes)[proba.argmax(axis=1)]
    truth = flows[TARGET].to_numpy()

    replay_key = (source, single_class, st.session_state.sample_seed, len(pool), n_flows)
    if st.session_state.get("replay_key") != replay_key:
        audit = AuditLog()
        records = [
            open_incident(
                cls, score, audit, incident_id=f"INC-{st.session_state.sample_seed:04d}-{i:03d}"
            )
            for i, (cls, score) in enumerate(zip(predicted, scores))
        ]
        st.session_state.replay_key = replay_key
        st.session_state.records = records
        st.session_state.audit = audit
    records = st.session_state.records
    audit = st.session_state.audit

    table = pd.DataFrame(
        {
            "Incident": [r.incident_id for r in records],
            "Predicted": predicted,
            "Threat category": [r.category for r in records],
            "Severity": [r.severity for r in records],
            "Playbook": [r.action or "none" for r in records],
            "Status": [r.status for r in records],
            "Needs review": [r.status == "awaiting_review" for r in records],
            "Confidence": scores.round(3),
            "True label": truth,
            "Match": predicted == truth,
        }
    )
    flagged = table["Threat category"] != BENIGN

    m1, m2, m3, m4 = st.columns(4)
    m1.metric("Flows replayed", len(table))
    m2.metric("Flagged as attacks", int(flagged.sum()))
    m3.metric("Attacks in sample", int(sum(THREAT_MAP[t] != BENIGN for t in truth)))
    m4.metric("Latency per flow", f"{elapsed / len(table) * 1000:.2f} ms")
    st.caption(f"Model matched the true label on {int(table['Match'].sum())} of {len(table)} flows. "
               "Flows are encoded and scored in one batch; per-flow time includes the batch encode.")

    st.subheader("Replayed traffic")
    render_incidents(table, records, audit)

    st.subheader("Alerts")
    alerts = table[flagged].sort_values("Confidence", ascending=False)
    if alerts.empty:
        st.success("No attacks flagged in this sample.")
    else:
        st.warning(f"{len(alerts)} flow(s) flagged as attacks.")
        st.dataframe(alerts, hide_index=True, width="stretch")
        counts = alerts["Threat category"].value_counts()
        st.caption("Flagged by threat category: " + ", ".join(f"{k}: {v}" for k, v in counts.items()))

    st.subheader("Review queue")
    pending = [r for r in records if r.status == "awaiting_review"]
    if not pending:
        st.success("No incidents waiting for human review.")
    else:
        st.warning(
            f"{len(pending)} disruptive action(s) held for human approval "
            f"(confidence below {REVIEW_THRESHOLD:.0%})."
        )
        for rec in pending:
            with st.container(border=True):
                st.markdown(
                    f"**{rec.incident_id}** — {rec.predicted_class} · confidence {rec.confidence:.3f} · "
                    f"action `{rec.action}`"
                )
                st.write(rec.summary)
                for step in rec.steps:
                    st.write(f"- {step}")
                c1, c2, _ = st.columns([1, 1, 4])
                decision = None
                if c1.button("Approve action", key=f"approve_{rec.incident_id}"):
                    decision = True
                if c2.button("Reject action", key=f"reject_{rec.incident_id}"):
                    decision = False
                if decision is not None:
                    st.session_state.records[records.index(rec)] = review(rec, decision, audit)
                    st.rerun()

    st.subheader("Audit trail")
    if audit.events:
        st.dataframe(
            pd.DataFrame([asdict(event) for event in audit.events]),
            hide_index=True,
            width="stretch",
        )
    else:
        st.caption("No audit events yet.")


def render_model_health() -> None:
    try:
        metrics = load_metrics()
    except FileNotFoundError:
        st.info("models/metrics.json is missing. Run models/6_cross_validation.ipynb to build it.")
        return

    st.subheader("Production model")
    st.write(
        f"Bundle: `{metrics['production_bundle']}` · "
        f"{len(metrics['features'])} base features → {metrics['encoded_columns']} encoded columns · "
        f"{len(metrics['classes'])} classes · built {metrics['bundle_created_utc']}"
    )

    st.subheader("Repeated 5-fold CV macro-F1 (deduplicated signatures)")
    st.dataframe(pd.DataFrame(metrics["cv_dedup_repeated"]["summary"]), hide_index=True, width="stretch")

    st.subheader("Grouped 5-fold CV macro-F1 (all flows)")
    st.dataframe(pd.DataFrame(metrics["cv_grouped"]["summary"]), hide_index=True, width="stretch")

    st.subheader("Holdout calibration")
    st.dataframe(pd.DataFrame(metrics["calibration_holdout"]), hide_index=True, width="stretch")

    st.subheader("Port/service ablation")
    ablation = metrics["port_service_ablation"]
    st.write(
        f"Vote macro-F1 mean with port/service: {ablation['vote_macro_f1_with_mean']} "
        f"({ablation['encoded_columns_with']} encoded columns) · without: "
        f"{ablation['vote_macro_f1_without_mean']} ({ablation['encoded_columns_without']} encoded columns) · "
        f"delta {ablation['delta_mean']}"
    )

    st.subheader("Rare-class weighting check")
    st.dataframe(pd.DataFrame(metrics["rare_class_experiment"]["summary"]), hide_index=True, width="stretch")


def main() -> None:
    st.set_page_config(page_title="SecOps Operations Console", layout="wide")
    st.title("SecOps Operations Console")
    st.caption("Replay labelled RT-IoT2022 holdout flows through the production soft-voting ensemble.")

    try:
        predictor = get_predictor()
    except Exception as exc:  # missing bundle, stale preprocessor, broken artifact
        st.error(f"Could not load the production model: {exc}")
        st.stop()

    simulator_tab, health_tab = st.tabs(["Traffic simulator", "Model health"])
    with simulator_tab:
        render_simulator(predictor)
    with health_tab:
        render_model_health()


if __name__ == "__main__":
    main()
