import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.preprocessing import BENIGN, THREAT_MAP
from src.triage import (
    ACTIONS,
    BLAST_RADII,
    DISRUPTIVE_ACTIONS,
    PLAYBOOKS,
    REVIEW_THRESHOLD,
    SEVERITIES,
    triage,
)


class TestPlaybooks(unittest.TestCase):
    def test_playbooks_cover_every_class(self):
        self.assertEqual(set(PLAYBOOKS), set(THREAT_MAP))

    def test_playbook_values_are_known(self):
        for name, playbook in PLAYBOOKS.items():
            with self.subTest(name):
                self.assertIn(playbook.severity, SEVERITIES)
                self.assertIn(playbook.blast_radius, BLAST_RADII)
                self.assertTrue(playbook.action is None or playbook.action in ACTIONS)

    def test_normal_classes_have_no_action(self):
        for name, category in THREAT_MAP.items():
            if category == BENIGN:
                with self.subTest(name):
                    self.assertIsNone(PLAYBOOKS[name].action)
                    self.assertEqual(PLAYBOOKS[name].severity, "None")

    def test_attack_classes_have_an_action(self):
        for name, category in THREAT_MAP.items():
            if category != BENIGN:
                with self.subTest(name):
                    self.assertIsNotNone(PLAYBOOKS[name].action)
                    self.assertNotEqual(PLAYBOOKS[name].severity, "None")
                    self.assertTrue(PLAYBOOKS[name].steps)


class TestTriage(unittest.TestCase):
    def test_high_confidence_disruptive_action_needs_no_review(self):
        incident = triage("ARP_poisioning", 0.99)
        self.assertEqual(incident.category, "MITM / Spoofing")
        self.assertEqual(incident.severity, "Critical")
        self.assertEqual(incident.blast_radius, "subnet")
        self.assertEqual(incident.action, "isolate_port")
        self.assertFalse(incident.needs_review)

    def test_threshold_boundary(self):
        below = triage("DOS_SYN_Hping", REVIEW_THRESHOLD - 1e-6)
        at = triage("DOS_SYN_Hping", REVIEW_THRESHOLD)
        self.assertTrue(below.needs_review)
        self.assertFalse(at.needs_review)

    def test_non_disruptive_never_needs_review(self):
        self.assertFalse(triage("NMAP_TCP_scan", 0.1).needs_review)
        self.assertFalse(triage("Thing_Speak", 0.1).needs_review)

    def test_every_disruptive_playbook_is_gated(self):
        for name, playbook in PLAYBOOKS.items():
            if playbook.action in DISRUPTIVE_ACTIONS:
                with self.subTest(name):
                    self.assertTrue(triage(name, 0.5).needs_review)

    def test_unknown_class_raises(self):
        with self.assertRaises(ValueError):
            triage("Not_A_Class", 0.99)

    def test_confidence_outside_range_raises(self):
        for bad in (-0.1, 1.1, float("nan")):
            with self.subTest(bad):
                with self.assertRaises(ValueError):
                    triage("ARP_poisioning", bad)


if __name__ == "__main__":
    unittest.main()
