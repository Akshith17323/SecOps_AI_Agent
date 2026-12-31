import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.agent import AuditLog, open_incident, review
from src.triage import REVIEW_THRESHOLD


class TestOpenIncident(unittest.TestCase):
    def test_confident_disruptive_action_runs_simulated(self):
        audit = AuditLog()
        record = open_incident("ARP_poisioning", 0.99, audit, incident_id="INC-1")
        self.assertEqual(record.status, "contained")
        self.assertEqual(record.action_taken, "isolate_port (simulated)")
        self.assertFalse(record.needs_review)
        self.assertEqual([e.event for e in audit.events], ["opened", "action_simulated"])
        self.assertEqual(audit.events[1].detail, "isolate_port (simulated)")

    def test_low_confidence_disruptive_action_is_held(self):
        audit = AuditLog()
        record = open_incident("DOS_SYN_Hping", REVIEW_THRESHOLD - 1e-6, audit, incident_id="INC-2")
        self.assertEqual(record.status, "awaiting_review")
        self.assertIsNone(record.action_taken)
        self.assertTrue(record.needs_review)
        self.assertEqual([e.event for e in audit.events], ["opened", "review_required"])

    def test_non_disruptive_incident_is_logged_without_review(self):
        audit = AuditLog()
        record = open_incident("NMAP_TCP_scan", 0.2, audit, incident_id="INC-3")
        self.assertEqual(record.status, "logged")
        self.assertEqual(record.action_taken, "monitor")
        self.assertFalse(record.needs_review)
        self.assertEqual([e.event for e in audit.events], ["opened"])

    def test_normal_traffic_takes_no_action(self):
        audit = AuditLog()
        record = open_incident("Thing_Speak", 0.99, audit, incident_id="INC-4")
        self.assertEqual(record.status, "logged")
        self.assertIsNone(record.action_taken)
        self.assertIn("Normal traffic", record.summary)

    def test_generated_incident_ids_are_unique(self):
        audit = AuditLog()
        first = open_incident("Thing_Speak", 0.99, audit)
        second = open_incident("Thing_Speak", 0.99, audit)
        self.assertNotEqual(first.incident_id, second.incident_id)

    def test_unknown_class_raises(self):
        with self.assertRaises(ValueError):
            open_incident("Not_A_Class", 0.99, AuditLog())


class TestReview(unittest.TestCase):
    def setUp(self):
        self.audit = AuditLog()
        self.record = open_incident("DOS_SYN_Hping", 0.5, self.audit, incident_id="INC-R")
        self.assertEqual(self.record.status, "awaiting_review")

    def test_approve_runs_the_simulated_action(self):
        updated = review(self.record, True, self.audit)
        self.assertEqual(updated.status, "contained")
        self.assertEqual(updated.action_taken, "block_ip (simulated)")
        self.assertEqual([e.event for e in self.audit.events[-2:]], ["approved", "action_simulated"])

    def test_reject_takes_no_action(self):
        updated = review(self.record, False, self.audit)
        self.assertEqual(updated.status, "rejected")
        self.assertIsNone(updated.action_taken)
        self.assertEqual(self.audit.events[-1].event, "rejected")
        self.assertIn("rejected", self.audit.events[-1].detail)

    def test_review_twice_or_non_pending_raises(self):
        decided = review(self.record, True, self.audit)
        with self.assertRaises(ValueError):
            review(decided, True, self.audit)
        logged = open_incident("NMAP_TCP_scan", 0.2, self.audit, incident_id="INC-L")
        with self.assertRaises(ValueError):
            review(logged, True, self.audit)


if __name__ == "__main__":
    unittest.main()
