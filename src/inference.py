"""Production inference path: raw flow rows -> fitted preprocessor -> voting ensemble.

The app calls `load_predictor()` instead of re-implementing preprocessing, column
slicing or vote averaging, so training and serving cannot drift.
"""

from __future__ import annotations

import warnings
from pathlib import Path

import joblib
import numpy as np
import pandas as pd

from src.config import MODELS_DIR
from src.preprocessing import load_artifacts

BUNDLE_PATH = Path(MODELS_DIR) / "voting_23.joblib"


class VotingPredictor:
    """Equal-weight soft vote over the saved base models, fed by the saved encoder."""

    def __init__(self, encoder, bundle: dict):
        self.encoder = encoder
        self.classes = list(bundle["classes"])
        self.features = list(bundle["features"])
        self.weights = np.asarray(bundle["weights"], dtype="float64")
        if len(self.weights) != len(bundle["models"]):
            raise ValueError("voting bundle weights do not match its models")

        columns = list(encoder.columns_)
        self._voters = []
        for (name, model_bundle), weight in zip(bundle["models"].items(), self.weights):
            cols = list(model_bundle["encoded_columns"])
            missing = [c for c in cols if c not in columns]
            if missing:
                raise ValueError(f"{name} expects columns the preprocessor does not produce: {missing}")
            if list(model_bundle["classes"]) != self.classes:
                raise ValueError(f"{name} class order does not match the voting bundle")
            self._voters.append((model_bundle["model"], [columns.index(c) for c in cols], float(weight)))

    def predict_proba(self, frame: pd.DataFrame) -> np.ndarray:
        """Return class probabilities (rows x classes) for raw or contract-cleaned rows."""
        X = self.encoder.transform(frame).to_numpy("float32")
        probs = np.zeros((len(X), len(self.classes)), dtype="float64")
        with warnings.catch_warnings():
            # Tree models were fitted on named columns; numpy slicing is faster and the
            # names were already validated against encoded_columns above.
            warnings.filterwarnings("ignore", message="X does not have valid feature names", category=UserWarning)
            for model, idx, weight in self._voters:
                probs += weight * model.predict_proba(X[:, idx])
        return probs / probs.sum(axis=1, keepdims=True)

    def predict(self, frame: pd.DataFrame) -> np.ndarray:
        return np.asarray(self.classes)[self.predict_proba(frame).argmax(axis=1)]


def load_predictor(artifacts=None) -> VotingPredictor:
    artifacts = artifacts or load_artifacts()
    if not BUNDLE_PATH.exists():
        raise FileNotFoundError(f"Missing {BUNDLE_PATH}. Run models/5_voting_ensemble.ipynb to build it.")
    return VotingPredictor(artifacts.encoder, joblib.load(BUNDLE_PATH))
