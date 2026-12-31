import sys
import unittest
from pathlib import Path

from streamlit.testing.v1 import AppTest

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

APP_PATH = Path(__file__).resolve().parents[1] / "app.py"


class TestOperationsConsole(unittest.TestCase):
    def _app(self):
        at = AppTest.from_file(str(APP_PATH), default_timeout=180).run()
        self.assertFalse(at.exception, at.exception)
        return at

    def test_default_render(self):
        at = self._app()
        self.assertEqual(at.title[0].value, "SecOps Operations Console")
        self.assertEqual(at.metric[0].label, "Flows replayed")
        self.assertEqual(at.metric[0].value, "25")

    def test_replayed_table_includes_triage_columns(self):
        at = self._app()
        columns = list(at.dataframe[0].value.columns)
        for column in ("Incident", "Severity", "Playbook", "Status", "Needs review"):
            self.assertIn(column, columns)

    def test_review_queue_and_audit_trail_render(self):
        at = self._app()
        subheaders = [s.value for s in at.subheader]
        self.assertIn("Review queue", subheaders)
        self.assertIn("Audit trail", subheaders)
        audits = [df.value for df in at.dataframe if "event" in df.value.columns]
        self.assertEqual(len(audits), 1)
        self.assertIn("opened", set(audits[0]["event"]))

    def test_single_flow_filter_replays_without_error(self):
        at = self._app()
        at.selectbox[0].set_value("Single class").run()
        at.selectbox[1].set_value("NMAP_FIN_SCAN").run()
        self.assertFalse(at.exception, at.exception)
        self.assertEqual(at.metric[0].value, "1")

    def test_normal_traffic_flags_no_alerts(self):
        at = self._app()
        at.selectbox[0].set_value("Normal traffic only").run()
        self.assertFalse(at.exception, at.exception)
        self.assertEqual(len(at.warning), 0)
        self.assertIn("No attacks flagged", at.success[0].value)


if __name__ == "__main__":
    unittest.main()
