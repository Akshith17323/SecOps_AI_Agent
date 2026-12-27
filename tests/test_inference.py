import sys
import unittest
from pathlib import Path

import joblib
import numpy as np

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src.inference import BUNDLE_PATH, load_predictor
from src.preprocessing import load_artifacts


class TestInference(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.artifacts = load_artifacts()
        cls.predictor = load_predictor(cls.artifacts)
        cls.rows = cls.artifacts.test.iloc[:25]

    def test_probabilities_are_valid(self):
        proba = self.predictor.predict_proba(self.rows)
        self.assertEqual(proba.shape, (25, len(self.predictor.classes)))
        np.testing.assert_allclose(proba.sum(axis=1), 1.0, rtol=1e-6, atol=1e-6)
        pred = self.predictor.predict(self.rows)
        expected = np.asarray(self.predictor.classes)[proba.argmax(axis=1)]
        self.assertEqual(list(pred), list(expected))

    def test_single_row_matches_batch(self):
        batch = self.predictor.predict_proba(self.rows)
        single = self.predictor.predict_proba(self.rows.iloc[[0]])
        np.testing.assert_allclose(single[0], batch[0], rtol=1e-6, atol=1e-6)

    def test_matches_saved_bundle_vote(self):
        bundle = joblib.load(BUNDLE_PATH)
        X = self.predictor.encoder.transform(self.rows)
        expected = sum(
            weight * bundle["models"][name]["model"].predict_proba(X[bundle["models"][name]["encoded_columns"]].to_numpy("float32"))
            for name, weight in zip(bundle["models"], bundle["weights"])
        )
        expected = expected / expected.sum(axis=1, keepdims=True)
        np.testing.assert_allclose(self.predictor.predict_proba(self.rows), expected, rtol=1e-6, atol=1e-6)

    def test_missing_feature_raises(self):
        with self.assertRaises(ValueError):
            self.predictor.predict_proba(self.rows.drop(columns=["flow_duration"]))


if __name__ == "__main__":
    unittest.main()
