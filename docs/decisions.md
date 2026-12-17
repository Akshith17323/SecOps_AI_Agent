# Decisions

Short log of agreed decisions. Newest last. Keep the latest 10-15 entries here and move older ones to `docs/decisions-archive.md`.

---

## 2026-12-04 — Three label views, 12-class primary

**Options:** (a) 12-class `Attack_type` only; (b) 5 threat categories only; (c) binary attack/benign only; (d) all three, derived from one another.

**Decision:** (d). `Attack_type` (12) is the model target; `Threat_Category` (5) and `Is_Attack` (binary) are derived columns used by the agent for severity routing and reporting.

**Why:** the SOAR agent needs a specific attack name for its playbook, a category for severity/blast radius, and a fast binary gate; one model output can serve all three.

**My reasoning:** "we need to get all kind of target right if we want to build an agent and give a report".

**Revisit if:** the agent only ever routes on category, or per-class precision on the rare classes stays unusable after weighting.

---

## 2026-12-04 — Keep `id.resp_p` and `service`, disclose the artifact

**Options:** (a) keep destination port and service as legitimate telemetry, document that they nearly define the label, and add a without-them robustness number; (b) drop them to force behavioural learning; (c) keep them silently.

**Decision:** (a).

**Why:** they are real flow features an operator would have, and removing them guts attack-type separability. Keeping them is honest only if the report also shows how much accuracy is port/service memorisation.

**My reasoning:** approved via "proceed with your suggestion".

**Revisit if:** the without-them score collapses, which would mean the model is mostly memorising the testbed rather than detecting behaviour; then training should exclude port/service.

---

## 2026-12-04 — Deduplicate before splitting

**Options:** (a) deduplicate on model-visible features, then stratified split; (b) keep all rows and put identical flow signatures on one side only (grouped stratified split).

**Decision:** (a) is the default; (b) is implemented behind `split(dedupe=False)`.

**Why:** identical feature vectors on both sides of a random split inflate every metric. Dedup is the strictest, simplest guarantee.

**Known consequence (verified):** dedup collapses 123,117 rows to 23,822 unique signatures (122,782 after dropping contradictory labels). `DOS_SYN_Hping` drops from 94,659 to 57 signatures, `NMAP_FIN_SCAN` to 5, `Metasploit_Brute_Force_SSH` to 35. A 20% holdout then has 11 DOS and 1 FIN test signatures, so rare-class scores will be very noisy.

**My reasoning:** "dedup".

**Revisit if:** the rare-class holdout is too small to report on, in which case switch the default to the grouped split, which keeps all 122k rows and still prevents leakage.

---

## 2026-12-04 — Cleaning lives in a notebook, artifacts on disk

> **Superseded 2026-12-15** — see the entry at the end of this file. The notebook is still the place to step through the stages, but the logic moved to `src/preprocessing.py` because the pickled encoder could not be loaded outside a notebook.

**Options:** (a) a reusable `src/preprocessing.py` module imported by every notebook; (b) a dedicated notebook that writes parquet + a joblib encoder, which everything else loads.

**Decision:** (b). `notebooks/03_data_cleaning.ipynb` is the only place cleaning is implemented; `data/processed/*.parquet` and `models/preprocessor.joblib` are its outputs. A module was written first and removed.

**Why:** the owner wants to step through and run each stage by hand, and a module hides the intermediate tables. Persisting the fitted encoder keeps the no-drift benefit that a shared module would have given: the app loads the same encoder instead of re-implementing it.

**My reasoning:** "no on python files but I need ipynb notebooks".

**Revisit if:** the Streamlit app needs the cleaning logic at inference time (not just the encoder), because then the notebook cannot be imported and either the logic gets duplicated in the app or a module comes back.

---

## 2026-12-04 — Encoder vocabulary fitted on all cleaned flows

**Options:** (a) fit `proto`/`service` categories on the training split only; (b) fit them on all cleaned flows.

**Decision:** (b), while the split itself stays train-only.

**Why:** the category list is schema, not a statistic. `radius` appears in only 2 rows and landed entirely in the test split, so (a) gave 76 columns on one seed and 77 on another. The app's column order must not depend on a split seed.

**My reasoning:** approved via "proceed with your suggestion".

**Revisit if:** a future feature needs real statistics fitted on train (scaling, target encoding), which must stay train-only even though the vocabulary does not.

---

## 2026-12-05 — Logistic Regression baseline benchmark (Option B)

**Options:** (a) single `class_weight="balanced"` 12-class model; (b) compare unweighted vs `class_weight="balanced"` on 12-class `Attack_type`, plus derived 5-class/binary views and a dedicated binary `Is_Attack` model; (c) add `log1p` feature transforms.

**Decision:** (b), inside `models/1_logistic_regression_baseline.ipynb`, using `StandardScaler` + `LogisticRegression` in a scikit-learn `Pipeline`, saved to `models/baseline_logreg.joblib`.

**Why:** establishes a linear floor before tree models, quantifies the precision/recall trade-off of `class_weight="balanced"` on rare classes, and tests whether deriving `Is_Attack` from 12-class predictions matches a dedicated binary model.

**My reasoning:** "plus a 12 class and is attack, the classes are unbalanced, if all the classes are like TP or FP it was messed up" and scaling "so the feature number does not affect the model importance for that feature".

**Revisit if:** we move straight to XGBoost/Random Forest and retire the linear baseline.

---

## 2026-12-09 — Single decision tree baseline (Option A)

**Options:** (a) one untuned decision tree; (b) Random Forest.

**Decision:** (a), in `models/2_decision_tree.ipynb`, separate from logistic regression. Use the same 12-class split and compare macro-F1, per-class precision and recall with support, and single-row prediction latency.

**Why:** measure what a single nonlinear model adds before testing an ensemble.

**My reasoning:** "lets try withbaseline decision trees"; compare "precison, recal" per class and "split the each model int seprate notebooks".

**Revisit if:** the tree improves macro-F1 but misses more rare attacks, or it relies too heavily on port and service.

---

## 2026-12-15 — Cleaning logic moves to `src/preprocessing.py`, notebook 03 steps through it

**Trigger:** the 2026-12-04 entry above named its own revisit condition — *"the Streamlit app needs to load the encoder, because then the notebook cannot be imported."* That is now true, and it was verified failing: `joblib.load("models/preprocessor.joblib")` from a plain `venv/bin/python` raises `AttributeError: module '__main__' has no attribute 'SecOpsEncoder'`.

**Options:** (a) move the whole cleaning contract (schema, steps, encoder, artifact writer) to `src/preprocessing.py`, keep notebook 03 as a step-by-step view of it; (b) move only `SecOpsEncoder` to a module and leave the rest in the notebook, with training notebooks failing with an instruction to run notebook 03; (c) commit the parquet/joblib artifacts to git.

**Decision:** (a). Notebook 03 keeps every markdown cell and every displayed table; each code cell calls one `src.preprocessing` function. `build_artifacts()` / `python -m src.preprocessing` runs the same steps end to end, and `load_artifacts()` builds them on first use if they are missing, so a fresh clone needs no manual step. `src/config.py` is no longer dead code — it owns the paths and the UCI fetch.

**Why:** (b) leaves a fresh clone unable to train without a manual run, which is the friction being removed; (c) puts stale binaries in git and does not fix the unpicklable class.

**Verified before/after:** rebuilt artifacts are byte-identical to the pre-refactor ones (`cleaned`/`train`/`test` parquet `.equals()` → True, encoded matrices `np.array_equal` → True, same 77 columns and dtype). `models/baseline_logreg.joblib` still loads against the new matrix.

**Also fixed while moving the encoder** (both already in `docs/issues.md`): `service == "-"` is now normalised inside `transform()` instead of only at cleaning time, the one-hot block is aligned without an index join, and non-finite values are rejected instead of silently trained on.

**My reasoning:** "option A", with a fresh clone that "auto-builds" the artifacts rather than failing.

**Revisit if:** the notebook and the module drift because someone edits cleaning logic in the notebook — the rule is that no logic lives in notebook 03, only calls and display.
