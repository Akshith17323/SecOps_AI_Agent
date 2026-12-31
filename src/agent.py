"""Deterministic incident layer: turn a prediction and triage() playbook into an auditable incident.

LLM-written narratives and real mitigation tools are out of scope for now: disruptive
actions are simulated and every transition is appended to an AuditLog.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from itertools import count

from src.triage import DISRUPTIVE_ACTIONS, REVIEW_THRESHOLD, Incident, triage

_ids = count(1)


@dataclass(frozen=True)
class AuditEvent:
    timestamp: str
    incident_id: str
    event: str
    detail: str


class AuditLog:
    """Append-only in-memory audit trail for incidents in one replay session."""

    # shortcut: audit trail lives in browser session state, persist to disk when incidents outlive a replay
    def __init__(self) -> None:
        self.events: list[AuditEvent] = []

    def record(self, incident_id: str, event: str, detail: str) -> AuditEvent:
        entry = AuditEvent(
            timestamp=datetime.now(timezone.utc).isoformat(timespec="seconds"),
            incident_id=incident_id,
            event=event,
            detail=detail,
        )
        self.events.append(entry)
        return entry


@dataclass(frozen=True)
class IncidentRecord:
    incident_id: str
    predicted_class: str
    category: str
    confidence: float
    severity: str
    blast_radius: str
    action: str | None
    action_taken: str | None
    steps: tuple[str, ...]
    needs_review: bool
    status: str
    summary: str


def _summary(incident: Incident, status: str, action_taken: str | None) -> str:
    if incident.action is None:
        return f"Normal traffic ({incident.predicted_class}) predicted at {incident.confidence:.0%} confidence; no action."
    base = (
        f"{incident.predicted_class} predicted at {incident.confidence:.0%} confidence "
        f"({incident.severity} severity, {incident.blast_radius} blast radius)."
    )
    if status == "awaiting_review":
        return f"{base} {incident.action} held for human approval (confidence below {REVIEW_THRESHOLD:.0%})."
    if status == "contained":
        return f"{base} Simulated action: {action_taken}."
    if status == "rejected":
        return f"{base} Human review rejected {incident.action}; no action taken."
    return f"{base} No disruptive action; action: {incident.action}."


def _record(incident: Incident, incident_id: str, status: str, action_taken: str | None) -> IncidentRecord:
    return IncidentRecord(
        incident_id=incident_id,
        predicted_class=incident.predicted_class,
        category=incident.category,
        confidence=incident.confidence,
        severity=incident.severity,
        blast_radius=incident.blast_radius,
        action=incident.action,
        action_taken=action_taken,
        steps=incident.steps,
        needs_review=incident.needs_review,
        status=status,
        summary=_summary(incident, status, action_taken),
    )


def _as_incident(record: IncidentRecord) -> Incident:
    return Incident(
        predicted_class=record.predicted_class,
        category=record.category,
        confidence=record.confidence,
        severity=record.severity,
        blast_radius=record.blast_radius,
        action=record.action,
        steps=record.steps,
        needs_review=record.needs_review,
    )


def open_incident(
    predicted_class: str,
    confidence: float,
    audit: AuditLog,
    incident_id: str | None = None,
) -> IncidentRecord:
    """Triage one prediction, run or hold its action, and log the transitions."""
    incident = triage(predicted_class, confidence)
    if incident_id is None:
        incident_id = f"INC-{next(_ids):04d}"

    if incident.needs_review:
        record = _record(incident, incident_id, "awaiting_review", None)
        audit.record(incident_id, "opened", record.summary)
        audit.record(incident_id, "review_required", f"{incident.action} held for human approval")
    elif incident.action in DISRUPTIVE_ACTIONS:
        action_taken = f"{incident.action} (simulated)"
        record = _record(incident, incident_id, "contained", action_taken)
        audit.record(incident_id, "opened", record.summary)
        audit.record(incident_id, "action_simulated", action_taken)
    else:
        action_taken = incident.action if incident.action == "monitor" else None
        record = _record(incident, incident_id, "logged", action_taken)
        audit.record(incident_id, "opened", record.summary)
    return record


def review(record: IncidentRecord, approve: bool, audit: AuditLog, actor: str = "operator") -> IncidentRecord:
    """Apply a human approve/reject decision to an incident awaiting review."""
    if record.status != "awaiting_review":
        raise ValueError(
            f"Incident {record.incident_id} is not awaiting review (status={record.status!r})"
        )
    incident = _as_incident(record)
    if approve:
        action_taken = f"{record.action} (simulated)"
        updated = _record(incident, record.incident_id, "contained", action_taken)
        audit.record(record.incident_id, "approved", f"{action_taken} approved by {actor}")
        audit.record(record.incident_id, "action_simulated", action_taken)
    else:
        updated = _record(incident, record.incident_id, "rejected", None)
        audit.record(
            record.incident_id,
            "rejected",
            f"{record.action} rejected by {actor}; no action taken",
        )
    return updated
