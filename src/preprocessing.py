"""The single home for the cleaning contract: feature schema, splits, encoder, artifacts.

`notebooks/03_data_cleaning.ipynb` steps through these functions one at a time and
displays the tables they return. The model notebooks and the Streamlit app import
them instead of re-implementing or re-declaring anything, so training and inference
cannot drift.

Artifacts written by `build_artifacts()`:

    data/processed/cleaned.parquet   all cleaned flows + all three targets
    data/processed/train.parquet     deduplicated, stratified holdout
    data/processed/test.parquet
    models/preprocessor.joblib       fitted encoder + feature contract
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

import joblib
import numpy as np
import pandas as pd
from sklearn.model_selection import StratifiedGroupKFold, train_test_split

from src.config import DATASET_PATH, MODELS_DIR, PROCESSED_DIR, ensure_dataset, logger

TARGET = "Attack_type"
THREAT_CATEGORY = "Threat_Category"
IS_ATTACK = "Is_Attack"
TARGETS = [TARGET, THREAT_CATEGORY, IS_ATTACK]
BENIGN = "Normal IoT"

THREAT_MAP = {
    "DOS_SYN_Hping": "DoS / DDoS",
    "DDOS_Slowloris": "DoS / DDoS",
    "NMAP_UDP_SCAN": "Reconnaissance",
    "NMAP_XMAS_TREE_SCAN": "Reconnaissance",
    "NMAP_OS_DETECTION": "Reconnaissance",
    "NMAP_TCP_scan": "Reconnaissance",
    "NMAP_FIN_SCAN": "Reconnaissance",
    "ARP_poisioning": "MITM / Spoofing",
    "Metasploit_Brute_Force_SSH": "Brute Force",
    "Thing_Speak": "Normal IoT",
    "MQTT_Publish": "Normal IoT",
    "Wipro_bulb": "Normal IoT",
}

# Leakage: 55k+ unique ephemeral ports, i.e. the OS-assigned socket id of capture day.
LEAKAGE_COLS = ["id.orig_p"]
# Constant 0 in all 123,117 rows.
ZERO_VARIANCE_COLS = ["bwd_URG_flag_count"]
# Each correlates >= 0.98 with a column we keep; dropping the later column of each pair.
COLLINEAR_COLS = [
    "flow_iat.tot", "fwd_iat.tot", "flow_iat.max", "flow_iat.std",
    "idle.tot", "idle.max", "idle.avg",
    "bwd_pkts_per_sec", "flow_pkts_per_sec", "payload_bytes_per_second",
    "bwd_data_pkts_tot", "bwd_header_size_tot", "bwd_bulk_packets",
    "bwd_pkts_payload.tot", "flow_pkts_payload.tot",
]
DROP_COLS = LEAKAGE_COLS + ZERO_VARIANCE_COLS + COLLINEAR_COLS

CATEGORICAL_COLS = ["proto", "service"]
SERVICE_SENTINEL, SERVICE_NONE = "-", "None"
# Applied inside the encoder as well as at cleaning time, so a raw inference row with
# service == "-" encodes the same way a training row did.
VALUE_ALIASES = {"service": {SERVICE_SENTINEL: SERVICE_NONE}}

TEST_SIZE, SEED = 0.2, 42
EXPECTED_ENCODED_COLUMNS = 77

CLEANED_PATH = Path(PROCESSED_DIR) / "cleaned.parquet"
TRAIN_PATH = Path(PROCESSED_DIR) / "train.parquet"
TEST_PATH = Path(PROCESSED_DIR) / "test.parquet"
PREPROCESSOR_PATH = Path(MODELS_DIR) / "preprocessor.joblib"


# --- Step helpers: one per notebook 03 cell, each returns what that cell displayed ---


def signature(frame: pd.DataFrame) -> pd.Series:
    """Stable hash of one flow's model-visible features."""
    return pd.util.hash_pandas_object(frame[model_features(frame)], index=False)


def model_features(frame: pd.DataFrame) -> list[str]:
    """Everything except the three derived targets, in column order."""
    return [c for c in frame.columns if c not in TARGETS]


def load_raw(path: Path | None = None) -> pd.DataFrame:
    """Read the raw telemetry, fetching it from UCI first if the CSV is absent."""
    path = Path(path) if path is not None else Path(ensure_dataset())
    raw = pd.read_csv(path)
    # The exported CSV carries its row index; it is never a flow feature.
    return raw.drop(columns=[c for c in raw.columns if c.startswith("Unnamed")])


def audit_table(raw: pd.DataFrame) -> pd.DataFrame:
    """Integrity baseline, so a later regression is visible."""
    numeric = raw.select_dtypes(include=[np.number]).columns
    return pd.DataFrame(
        {
            "check": [
                "rows",
                "missing values",
                "infinite values",
                "exact duplicate rows",
                "zero-variance columns",
                "rows with service dash",
                "rows with id.resp_p == 0",
            ],
            "value": [
                f"{len(raw):,}",
                f"{raw.isna().sum().sum():,}",
                f"{np.isinf(raw[numeric]).sum().sum():,}",
                f"{raw.duplicated().sum():,}",
                ", ".join(c for c in numeric if raw[c].nunique() <= 1),
                f"{(raw['service'] == SERVICE_SENTINEL).sum():,}",
                f"{(raw['id.resp_p'] == 0).sum():,}",
            ],
        }
    )


def apply_contract(raw: pd.DataFrame) -> pd.DataFrame:
    """Drop the 17 contract columns and derive all three targets from one label."""
    missing = [c for c in DROP_COLS if c not in raw.columns]
    if missing:
        raise ValueError(f"Schema drift, expected columns are missing: {missing}")
    if any(c.startswith("Unnamed") for c in raw.columns):
        raise ValueError("CSV index column should be dropped at load")

    df = raw.drop(columns=DROP_COLS)
    for col, aliases in VALUE_ALIASES.items():
        df[col] = df[col].replace(aliases)

    df[THREAT_CATEGORY] = df[TARGET].map(THREAT_MAP)
    unknown = sorted(df.loc[df[THREAT_CATEGORY].isna(), TARGET].unique())
    if unknown:
        raise ValueError(f"Update THREAT_MAP for new classes: {unknown}")
    df[IS_ATTACK] = (df[THREAT_CATEGORY] != BENIGN).astype("int8")

    if "id.orig_p" in df.columns or "flow_iat.tot" in df.columns:
        raise ValueError("A dropped column survived the contract")
    return df


def drop_contradictory(frame: pd.DataFrame) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Drop feature vectors that appear under two or more different labels.

    Identical rows with different labels make the loss fight itself, and relabelling
    would need to know which capture was right, so the honest move is to drop them.

    Returns the surviving rows and a table of what was dropped.
    """
    hashes = signature(frame)
    labels_per_vector = frame.groupby(hashes.values)[TARGET].nunique()
    contradictory = set(labels_per_vector[labels_per_vector > 1].index)
    conflict_mask = hashes.isin(contradictory)

    conflicting = frame.loc[conflict_mask].assign(sig=hashes[conflict_mask].to_numpy())
    combos = conflicting.groupby("sig")[TARGET].agg(lambda s: " / ".join(sorted(s.unique())))
    report = (
        combos.value_counts()
        .rename_axis("labels")
        .reset_index(name="signatures")
        .sort_values("signatures", ascending=False, ignore_index=True)
    )
    return frame.loc[~conflict_mask].reset_index(drop=True), report


def deduplicate(flows: pd.DataFrame) -> pd.DataFrame:
    """Collapse repeated flows to one row per distinct signature.

    A SYN flood is the same single-packet flow sent over and over, and the only field
    that differed was the ephemeral source port we dropped as leakage. Keeping every
    copy and splitting randomly would put copies of training flows in the test set.
    """
    return flows.drop_duplicates(subset=model_features(flows), keep="first").reset_index(drop=True)


def shape_by_class(flows: pd.DataFrame, signatures: pd.DataFrame) -> pd.DataFrame:
    """How hard dedup hits each class: flows vs unique signatures vs repeats."""
    table = pd.DataFrame(
        {"flows": flows[TARGET].value_counts(), "unique signatures": signatures[TARGET].value_counts()}
    ).fillna(0).astype(int)
    table["repeats per signature"] = (table["flows"] / table["unique signatures"]).round(1)
    return table.sort_values("unique signatures", ascending=False)


def dedup_split(
    frame: pd.DataFrame, test_size: float = TEST_SIZE, seed: int = SEED
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """One row per signature, stratified so every class keeps its share. The default."""
    unique = frame.drop_duplicates(subset=model_features(frame), keep="first").reset_index(drop=True)
    train_idx, test_idx = train_test_split(
        unique.index, test_size=test_size, stratify=unique[TARGET], random_state=seed
    )
    train, test = unique.loc[train_idx].reset_index(drop=True), unique.loc[test_idx].reset_index(drop=True)
    _assert_no_signature_leak(train, test)
    return train, test


def grouped_split(
    frame: pd.DataFrame, test_size: float = TEST_SIZE, seed: int = SEED
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """All rows, but every copy of a signature lands on one side only."""
    folds = StratifiedGroupKFold(n_splits=round(1 / test_size), shuffle=True, random_state=seed)
    train_idx, test_idx = next(folds.split(frame, frame[TARGET], signature(frame)))
    train, test = frame.iloc[train_idx].reset_index(drop=True), frame.iloc[test_idx].reset_index(drop=True)
    _assert_no_signature_leak(train, test)
    if len(train) + len(test) != len(frame):
        raise AssertionError("grouped_split lost or duplicated rows")
    return train, test


def _assert_no_signature_leak(train: pd.DataFrame, test: pd.DataFrame) -> None:
    shared = set(signature(train)) & set(signature(test))
    if shared:
        raise AssertionError(f"{len(shared)} flow signatures leaked across the split")


class SecOpsEncoder:
    """Fixed-vocabulary one-hot encoder: unknown values at inference become an all-zero block.

    Lives here, not in a notebook, so pickling it records an importable path and any
    process can `joblib.load` the bundle without re-declaring the class.
    """

    def fit(self, frame: pd.DataFrame) -> "SecOpsEncoder":
        self.numeric_ = [c for c in model_features(frame) if c not in CATEGORICAL_COLS]
        self.categories_ = {c: sorted(frame[c].dropna().unique()) for c in CATEGORICAL_COLS}
        self.columns_ = self.numeric_ + [f"{c}_{v}" for c in CATEGORICAL_COLS for v in self.categories_[c]]
        return self

    def transform(self, frame: pd.DataFrame) -> pd.DataFrame:
        missing = [c for c in self.numeric_ if c not in frame.columns]
        if missing:
            raise ValueError(f"Missing feature columns at inference: {missing}")

        # Detach from the caller's index: a duplicate index label must not multiply rows.
        X = frame[self.numeric_].astype("float32").reset_index(drop=True)
        bad = [c for c in self.numeric_ if not np.isfinite(X[c]).all()]
        if bad:
            raise ValueError(f"Non-finite values (NaN/inf) in numeric features: {bad}")

        for col in CATEGORICAL_COLS:
            values = frame[col].replace(VALUE_ALIASES.get(col, {})).reset_index(drop=True)
            known = values.isin(self.categories_[col])
            block = pd.get_dummies(values.where(known), prefix=col, dtype="int8")
            X = pd.concat(
                [X, block.reindex(columns=[f"{col}_{v}" for v in self.categories_[col]], fill_value=0)],
                axis=1,
            )
        return X[self.columns_].astype("float32")


# --- Artifacts ---


@dataclass
class Artifacts:
    """Everything downstream needs: the feature contract, the encoder, the split."""

    bundle: dict
    encoder: SecOpsEncoder
    train: pd.DataFrame
    test: pd.DataFrame

    @property
    def created_utc(self) -> str:
        return self.bundle["created_utc"]

    @property
    def split(self) -> dict:
        return self.bundle["split"]

    def encode(self) -> tuple[pd.DataFrame, pd.DataFrame]:
        return self.encoder.transform(self.train), self.encoder.transform(self.test)


def validate_encoding(encoder: SecOpsEncoder, train: pd.DataFrame, X_train: pd.DataFrame, X_test: pd.DataFrame) -> None:
    """Fail loudly if the encoded matrices break the contract the app depends on."""
    if TARGET in encoder.columns_:
        raise AssertionError("target leaked into the feature matrix")
    if len(encoder.columns_) != EXPECTED_ENCODED_COLUMNS:
        raise AssertionError(f"expected {EXPECTED_ENCODED_COLUMNS} model columns, got {len(encoder.columns_)}")
    if list(X_train.columns) != encoder.columns_ or list(X_test.columns) != list(X_train.columns):
        raise AssertionError("encoded column order diverged from the encoder contract")
    if X_train.isna().any().any() or X_test.isna().any().any():
        raise AssertionError("NaN in encoded matrix")
    if train[TARGET].nunique() != 12:
        raise AssertionError("a class vanished from the training split")
    if encoder.transform(train.iloc[[0]]).shape != (1, len(encoder.columns_)):
        raise AssertionError("batch of one (live alert) has the wrong shape")


def save_artifacts(
    flows: pd.DataFrame,
    train: pd.DataFrame,
    test: pd.DataFrame,
    encoder: SecOpsEncoder,
    raw_rows: int | None = None,
    signatures: pd.DataFrame | None = None,
) -> dict:
    """Write the parquet files and the encoder bundle, and return the bundle."""
    if type(encoder).__module__ == "__main__":
        raise RuntimeError(
            "This encoder was created in __main__, so the bundle could only be unpickled by "
            "the process that wrote it. Import src.preprocessing instead of executing it."
        )
    validate_encoding(encoder, train, encoder.transform(train), encoder.transform(test))
    CLEANED_PATH.parent.mkdir(parents=True, exist_ok=True)
    PREPROCESSOR_PATH.parent.mkdir(parents=True, exist_ok=True)
    flows.to_parquet(CLEANED_PATH, index=False)
    train.to_parquet(TRAIN_PATH, index=False)
    test.to_parquet(TEST_PATH, index=False)
    sig_count = len(signatures) if signatures is not None else len(deduplicate(flows))
    bundle = {
        "encoder": encoder,
        "features": model_features(flows),
        "targets": TARGETS,
        "dropped_columns": DROP_COLS,
        "categorical_columns": CATEGORICAL_COLS,
        "split": {"mode": "deduplicated_stratified_holdout", "test_size": TEST_SIZE, "seed": SEED},
        "created_utc": datetime.now(timezone.utc).isoformat(timespec="seconds"),
        "source_rows": {
            "raw": raw_rows,
            "flows": len(flows),
            "signatures": sig_count,
            "train": len(train),
            "test": len(test),
        },
    }
    joblib.dump(bundle, PREPROCESSOR_PATH)
    return bundle


def build_artifacts(verbose: bool = True) -> Artifacts:
    """Run the whole cleaning pipeline and write parquet + encoder. Idempotent.

    This is what a fresh clone runs, and what notebook 03 steps through cell by cell.
    """
    raw = load_raw()
    flows = apply_contract(raw)
    flows, contradictions = drop_contradictory(flows)
    signatures = deduplicate(flows)
    train, test = dedup_split(signatures)

    encoder = SecOpsEncoder().fit(flows)
    bundle = save_artifacts(flows, train, test, encoder, raw_rows=len(raw), signatures=signatures)

    if verbose:
        logger.info(
            "Built %s flows -> %s signatures, train %s / test %s, %s encoded columns",
            f"{len(flows):,}", f"{len(signatures):,}", f"{len(train):,}", f"{len(test):,}", len(encoder.columns_),
        )
        if not contradictions.empty:
            logger.info(
                "Dropped %s contradictory signatures across %s label combinations",
                int(contradictions["signatures"].sum()), len(contradictions),
            )
    return Artifacts(bundle=bundle, encoder=encoder, train=train, test=test)


def staleness_reason(bundle: dict | None = None) -> str | None:
    """Why the on-disk artifacts might not match the code, or None if they look current."""
    if not all(p.exists() for p in (CLEANED_PATH, TRAIN_PATH, TEST_PATH, PREPROCESSOR_PATH)):
        return "artifacts missing"
    try:
        if bundle is None:
            bundle = joblib.load(PREPROCESSOR_PATH)
        created = datetime.fromisoformat(bundle["created_utc"]).timestamp()
    except (OSError, KeyError, ValueError) as exc:
        return f"unreadable preprocessor bundle ({exc})"
    newer = [p.name for p in (Path(__file__), Path(DATASET_PATH)) if p.exists() and p.stat().st_mtime > created]
    return f"cleaning code or dataset is newer than the artifacts: {', '.join(newer)}" if newer else None


def load_artifacts(auto_build: bool = True) -> Artifacts:
    """Load the split and fitted encoder, building them first if this is a fresh clone."""
    if not all(p.exists() for p in (CLEANED_PATH, TRAIN_PATH, TEST_PATH, PREPROCESSOR_PATH)):
        if not auto_build:
            raise FileNotFoundError(
                f"Missing {PREPROCESSOR_PATH.name} or the processed parquet files. "
                "Run `python -m src.preprocessing` or notebook 03 first."
            )
        logger.info("Artifacts not found, building them from %s", DATASET_PATH)
        return build_artifacts()

    try:
        bundle = joblib.load(PREPROCESSOR_PATH)
    except (OSError, ValueError) as exc:
        raise RuntimeError(
            f"Unreadable preprocessor bundle ({exc}); rebuild with `python -m src.preprocessing`"
        ) from exc
    reason = staleness_reason(bundle)
    if reason is not None:
        logger.warning("Artifacts may be stale: %s", reason)

    encoder = bundle["encoder"]
    if not isinstance(encoder, SecOpsEncoder):
        raise TypeError(
            f"preprocessor.joblib holds a {type(encoder).__name__} from an older build; "
            "rebuild with `python -m src.preprocessing`"
        )
    return Artifacts(
        bundle=bundle,
        encoder=encoder,
        train=pd.read_parquet(TRAIN_PATH),
        test=pd.read_parquet(TEST_PATH),
    )


if __name__ == "__main__":
    # Re-enter through the imported module: running this file as __main__ would define
    # SecOpsEncoder under __main__ and write an unpicklable bundle.
    from src import preprocessing

    preprocessing.build_artifacts()
