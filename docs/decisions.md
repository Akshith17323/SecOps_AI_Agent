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

**Known consequence (verified):** dedup collapses 123,117 rows to 23,822 unique signatures. `DOS_SYN_Hping` drops from 94,659 to 57 signatures, `NMAP_FIN_SCAN` to 5, `Metasploit_Brute_Force_SSH` to 35. A 20% holdout then has 11 DOS and 1 FIN test signatures, so rare-class scores will be very noisy.

**My reasoning:** "dedup".

**Revisit if:** the rare-class holdout is too small to report on, in which case switch the default to the grouped split, which keeps all 123k rows and still prevents leakage.
