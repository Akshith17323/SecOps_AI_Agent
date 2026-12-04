"""Single source of truth for RT-IoT2022 cleaning, targets and splitting.

Notebooks and the future inference path must import from here, so training and
serving see the same feature space. Tree models do not need log1p/scaling;
add those inside a model pipeline if a linear or neural model is tried.
"""

from __future__ import annotations

import os

import pandas as pd
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold, train_test_split

TARGET_COL = "Attack_type"
DERIVED_COLS = ["Threat_Category", "Is_Attack"]

# Unnamed: 0 is the exported CSV index, not telemetry.
RAW_DROP_COLS = ["Unnamed: 0"]

# id.orig_p: ephemeral client port, memorised as socket id (target leakage).
LEAKAGE_COLS = ["id.orig_p"]

# bwd_URG_flag_count: constant 0 across every row (zero variance).
ZERO_VARIANCE_COLS = ["bwd_URG_flag_count"]

# 15 columns with |Pearson r| >= 0.98 against a surviving column.
COLLINEAR_COLS = [
    "flow_iat.tot",
    "fwd_iat.tot",
    "flow_iat.max",
    "flow_iat.std",
    "idle.tot",
    "idle.max",
    "idle.avg",
    "bwd_pkts_per_sec",
    "flow_pkts_per_sec",
    "payload_bytes_per_second",
    "bwd_data_pkts_tot",
    "bwd_header_size_tot",
    "bwd_bulk_packets",
    "bwd_pkts_payload.tot",
    "flow_pkts_payload.tot",
]

COLUMNS_TO_DROP = LEAKAGE_COLS + ZERO_VARIANCE_COLS + COLLINEAR_COLS
CATEGORICAL_COLS = ["proto", "service"]
SERVICE_SENTINEL = "-"
SERVICE_NONE = "None"

# 12 dataset classes -> 5 SOC threat categories for agent severity routing.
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
BENIGN_CATEGORY = "Normal IoT"


def default_data_path() -> str:
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    return os.path.join(root, "data", "RT_IOT2022.csv")


def load_raw(path: str | None = None) -> pd.DataFrame:
    return pd.read_csv(path or default_data_path())


def model_features(df: pd.DataFrame) -> list[str]:
    """Feature columns visible to the model after `clean`."""
    return [c for c in df.columns if c != TARGET_COL and c not in DERIVED_COLS]


def add_targets(df: pd.DataFrame) -> pd.DataFrame:
    """Attach the 5-category and binary targets the agent branches on."""
    df = df.copy()
    df["Threat_Category"] = df[TARGET_COL].map(THREAT_MAP)
    if df["Threat_Category"].isna().any():
        unknown = sorted(df.loc[df["Threat_Category"].isna(), TARGET_COL].unique())
        raise ValueError(f"Unknown {TARGET_COL} values, update THREAT_MAP: {unknown}")
    df["Is_Attack"] = (df["Threat_Category"] != BENIGN_CATEGORY).astype("int8")
    return df


def _vector_hash(df: pd.DataFrame) -> pd.Series:
    return pd.util.hash_pandas_object(df[model_features(df)], index=False)


def clean(raw: pd.DataFrame) -> tuple[pd.DataFrame, dict]:
    """Schema hygiene: drop leaky/redundant columns, fix sentinels, add targets.

    Rows whose model-visible features are identical but labelled differently
    are dropped: no model can learn a contradictory mapping.
    """
    df = raw.drop(columns=[c for c in RAW_DROP_COLS if c in raw.columns])

    missing = [c for c in COLUMNS_TO_DROP if c not in df.columns]
    if missing:
        raise ValueError(f"Schema drift: expected columns missing from raw data: {missing}")
    if TARGET_COL not in df.columns:
        raise ValueError(f"Schema drift: missing target column {TARGET_COL!r}")

    df = df.drop(columns=COLUMNS_TO_DROP)
    df = df.replace({c: {SERVICE_SENTINEL: SERVICE_NONE} for c in CATEGORICAL_COLS})
    df = add_targets(df)

    hashes = _vector_hash(df)
    labels_per_vector = df.groupby(hashes.values)[TARGET_COL].nunique()
    conflicting = set(labels_per_vector[labels_per_vector > 1].index)
    conflict_mask = hashes.isin(conflicting)

    df = df[~conflict_mask].reset_index(drop=True)
    report = {
        "rows_in": len(raw),
        "conflicting_vectors": len(conflicting),
        "conflicting_rows_dropped": int(conflict_mask.sum()),
        "rows_out": len(df),
        "features": len(model_features(df)),
    }
    return df, report


def deduplicate(df: pd.DataFrame) -> tuple[pd.DataFrame, int]:
    """Collapse rows the model cannot tell apart (same visible features)."""
    before = len(df)
    df = df.drop_duplicates(subset=model_features(df), keep="first").reset_index(drop=True)
    return df, before - len(df)


class SecOpsDataPreprocessor:
    """Fixed-vocabulary encoder: unseen inference values map to an all-zero block."""

    def __init__(self) -> None:
        self.categories_: dict[str, list[str]] = {}
        self.feature_columns_: list[str] = []
        self.input_columns_: list[str] = []

    def fit(self, df: pd.DataFrame) -> "SecOpsDataPreprocessor":
        self.input_columns_ = model_features(df)
        self.categories_ = {c: sorted(df[c].unique()) for c in CATEGORICAL_COLS}
        self.feature_columns_ = self._output_columns()
        return self

    def _output_columns(self) -> list[str]:
        numeric = [c for c in self.input_columns_ if c not in CATEGORICAL_COLS]
        encoded = [f"{c}_{v}" for c in CATEGORICAL_COLS for v in self.categories_[c]]
        return numeric + encoded

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        missing = [c for c in self.input_columns_ if c not in df.columns]
        if missing:
            raise ValueError(f"Missing feature columns at transform: {missing}")

        X = df[[c for c in self.input_columns_ if c not in CATEGORICAL_COLS]].copy()
        for col in CATEGORICAL_COLS:
            values = df[col]
            known = values.isin(self.categories_[col])
            encoded = pd.get_dummies(values.where(known), prefix=col, dtype="int8")
            encoded = encoded.reindex(
                columns=[f"{col}_{v}" for v in self.categories_[col]], fill_value=0
            )
            X = pd.concat([X, encoded], axis=1)
        return X[self.feature_columns_]

    def fit_transform(self, df: pd.DataFrame) -> pd.DataFrame:
        return self.fit(df).transform(df)


def split(
    df: pd.DataFrame, test_size: float = 0.2, seed: int = 42, dedupe: bool = True
) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Stratified train/test split with no identical flow on both sides.

    dedupe=True: one row per visible signature (~23.8k rows), the strict view.
    dedupe=False: keep all flow rows (~123k) but put every copy of a signature
        on one side only, via grouped stratified folds.
    """
    if dedupe:
        df, _ = deduplicate(df)
        train_idx, test_idx = train_test_split(
            df.index, test_size=test_size, stratify=df[TARGET_COL], random_state=seed
        )
        return df.loc[train_idx], df.loc[test_idx]

    groups = _vector_hash(df)
    folds = StratifiedGroupKFold(n_splits=round(1 / test_size), shuffle=True, random_state=seed)
    train_idx, test_idx = next(folds.split(df, df[TARGET_COL], groups))
    return df.iloc[train_idx], df.iloc[test_idx]


def summarize(df: pd.DataFrame) -> pd.Series:
    return df[TARGET_COL].value_counts()


if __name__ == "__main__":
    raw = load_raw()
    cleaned, report = clean(raw)
    print("clean report:", report)
    print("\nclass counts after clean:")
    print(summarize(cleaned).to_string())

    deduped, removed = deduplicate(cleaned)
    print(f"\ndedup removed {removed} rows -> {len(deduped)} unique flow signatures")
    print(summarize(deduped).to_string())

    # self-checks
    assert not set(COLUMNS_TO_DROP) & set(model_features(cleaned)), "leaky columns in features"
    assert cleaned["Threat_Category"].nunique() == 5
    assert set(cleaned["Is_Attack"].unique()) == {0, 1}
    assert not deduped.duplicated(subset=model_features(deduped)).any()

    train, test = split(cleaned, dedupe=True)
    assert not set(train.index) & set(test.index), "train/test index overlap"
    assert len(train) + len(test) == len(deduped)

    prep = SecOpsDataPreprocessor().fit(train)
    X_train, X_test = prep.transform(train), prep.transform(test)
    assert list(X_train.columns) == list(X_test.columns) == prep.feature_columns_
    assert not X_train.isna().any().any() and not X_test.isna().any().any()
    assert len(set(train[TARGET_COL])) == 12, "a class vanished from train"

    single = train.iloc[[0]].copy()
    assert list(prep.transform(single).columns) == prep.feature_columns_

    unseen = single.copy()
    unseen["service"] = "brand-new-service"
    assert not prep.transform(unseen).isna().any().any(), "unseen category broke encoding"

    grouped_train, grouped_test = split(cleaned, dedupe=False)
    seen = set(_vector_hash(grouped_train))
    assert not (set(_vector_hash(grouped_test)) & seen), "signature leaked across grouped split"
    print(f"\nself-check OK | holdout {len(X_train)}/{len(X_test)} | grouped {len(grouped_train)}/{len(grouped_test)}")
