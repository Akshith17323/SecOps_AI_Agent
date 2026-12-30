"""Rules-based triage: turn one prediction into an incident with a response playbook.

`PLAYBOOKS` maps each of the 12 `Attack_type` classes to its severity, blast radius,
mitigation action and response steps. `triage()` attaches that to a prediction and
flags disruptive actions below the confidence threshold for human review.

Flows carry no IP or host fields, so the incident names the recommended action and
the steps only; the target address has to come from event context.
"""

from __future__ import annotations

from dataclasses import dataclass

from src.preprocessing import THREAT_MAP

SEVERITIES = ("Critical", "High", "Medium", "Low", "None")
BLAST_RADII = ("none", "host", "subnet", "network")
ACTIONS = ("block_ip", "isolate_port", "monitor")
DISRUPTIVE_ACTIONS = frozenset({"block_ip", "isolate_port"})

# Holdout check: flags 3.4% of disruptive predictions and misses 5 wrong disruptive
# actions (10 at 0.90, 3 at 0.99). See docs/decisions.md, 2026-12-30.
REVIEW_THRESHOLD = 0.95


@dataclass(frozen=True)
class Playbook:
    severity: str
    blast_radius: str
    action: str | None
    steps: tuple[str, ...]


@dataclass(frozen=True)
class Incident:
    predicted_class: str
    category: str
    confidence: float
    severity: str
    blast_radius: str
    action: str | None
    steps: tuple[str, ...]
    needs_review: bool


_SCAN_STEPS = (
    "Log the scan source and scanned ports",
    "Watch for follow-up exploitation before blocking the source",
)

PLAYBOOKS: dict[str, Playbook] = {
    "ARP_poisioning": Playbook(
        severity="Critical",
        blast_radius="subnet",
        action="isolate_port",
        steps=(
            "Isolate the offending host's switch port from the network",
            "Verify ARP tables on the gateway and peers",
            "Check captured traffic for intercepted credentials",
        ),
    ),
    "Metasploit_Brute_Force_SSH": Playbook(
        severity="High",
        blast_radius="host",
        action="block_ip",
        steps=(
            "Block the source IP on the SSH service",
            "Check auth logs for a successful login from that source",
            "Rotate credentials for any compromised account",
        ),
    ),
    "DDOS_Slowloris": Playbook(
        severity="High",
        blast_radius="host",
        action="block_ip",
        steps=(
            "Block or rate-limit the source IP",
            "Check server connection pool and worker availability",
        ),
    ),
    "DOS_SYN_Hping": Playbook(
        severity="High",
        blast_radius="network",
        action="block_ip",
        steps=(
            "Block the source IP",
            "Enable SYN cookies or rate-limit the target",
            "Watch link utilization for saturation",
        ),
    ),
    "NMAP_UDP_SCAN": Playbook(severity="Low", blast_radius="host", action="monitor", steps=_SCAN_STEPS),
    "NMAP_TCP_scan": Playbook(severity="Low", blast_radius="host", action="monitor", steps=_SCAN_STEPS),
    "NMAP_FIN_SCAN": Playbook(severity="Low", blast_radius="host", action="monitor", steps=_SCAN_STEPS),
    "NMAP_XMAS_TREE_SCAN": Playbook(severity="Low", blast_radius="host", action="monitor", steps=_SCAN_STEPS),
    "NMAP_OS_DETECTION": Playbook(severity="Low", blast_radius="host", action="monitor", steps=_SCAN_STEPS),
    "Thing_Speak": Playbook(severity="None", blast_radius="none", action=None, steps=()),
    "MQTT_Publish": Playbook(severity="None", blast_radius="none", action=None, steps=()),
    "Wipro_bulb": Playbook(severity="None", blast_radius="none", action=None, steps=()),
}

_missing = sorted(set(THREAT_MAP) - set(PLAYBOOKS))
_extra = sorted(set(PLAYBOOKS) - set(THREAT_MAP))
if _missing or _extra:
    raise RuntimeError(
        f"PLAYBOOKS must cover exactly the THREAT_MAP classes: missing={_missing}, extra={_extra}"
    )


def triage(predicted_class: str, confidence: float) -> Incident:
    """Return the incident record for one predicted class and its confidence."""
    if predicted_class not in PLAYBOOKS:
        raise ValueError(f"Unknown predicted class: {predicted_class!r}")
    if not 0.0 <= confidence <= 1.0:
        raise ValueError(f"confidence must be within [0, 1], got {confidence}")
    playbook = PLAYBOOKS[predicted_class]
    return Incident(
        predicted_class=predicted_class,
        category=THREAT_MAP[predicted_class],
        confidence=float(confidence),
        severity=playbook.severity,
        blast_radius=playbook.blast_radius,
        action=playbook.action,
        steps=playbook.steps,
        needs_review=playbook.action in DISRUPTIVE_ACTIONS and confidence < REVIEW_THRESHOLD,
    )
