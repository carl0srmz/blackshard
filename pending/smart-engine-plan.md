# blackshard Smart Engine: learned scanning and model-triggered restore

## Context
The owner wants blackshard to be the smartest, most adaptive AV (as blackshard.dev promises), inspired by Owlyshield (a Rust minifilter plus ML ransomware engine, EUPL-1.2, 2021–23, kills processes but restores nothing). Speed and lightness stay the primary objective. **No new component may worsen existing detection or repair.**

Research says (EMBER2024 KDD 2025, SOREL-20M, ShieldFS, CryptoDrop, Redemption, the Microsoft Defender client design, 2024–26 adversarial work):
- **Best per cost:** gradient-boosted trees on parsed-file features, with microsecond inference and a few MB of model.
- **Also strong:** per-process behavioural scoring over minifilter events, plus copy-before-write rollback.
- **Not worth it on-device:** raw-byte deep nets, transformers and Mamba, and LLMs in the hot path (hundreds of ms to seconds, GBs of RAM).

blackshard today:
- **Static scan:** a strict evidence ladder (`src/detection.rs` `EvidenceCascade::resolve` ~948) and heuristic points (`src/engine.rs` `analyze_internal` ~460, threshold 55). Features are computed and then discarded as strings.
- **Behaviour:** threshold rules in `src/behavior.rs` `RansomwareMonitor` (10 s window, entropy class from the driver).
- **Restore:** `src/rollback.rs` `RollbackVault` (copy before first change), `src/repair.rs` (pause baseline) and `src/persistence.rs`.
- **ML:** no crates, and no behavioural evaluation harness.

## Guardrails (apply to every phase)
1. **Additive only.** A model score can raise a file or process to **Suspicious** or speed up a behaviour block. It never lowers or overrides a signature, hash, YARA, AMSI or rule verdict. It never triggers automatic quarantine alone (the existing ladder `detection.rs:960-968` stays the only route).
2. **Shadow first.** Each model ships logging-only. It is promoted only after 0 new false positives on every clean corpus (fpcorpus, fpcorpus2, htmlcorpus, mailcorpus, pdfcorpus, realpdf, vbadocs, bigcorpus, zipcorpus) and validation FPR ≤ 0.1%, with signed/trusted publishers exempt.
3. **Kill switch:** model files ship as signed definition assets (same path as the ClamAV and YARA updates). A setting or definition flag turns each model off, and with no model the engine behaves exactly as today.
4. **Budgets:** static model under 1 ms per PE (reuse goblin's parse), under 8 MB RAM for all models, no native DLLs. Hand-rolled tree evaluator (`src/model/`), no ort, no tract.
5. **Verdict A/B on every merge**, as today. Behaviour changes also need replayed traces (see Phase 2).
6. No code copied from Owlyshield (EUPL); ideas only. No comments or docs in code, per the owner.

## Data (all feature- or trace-only; no malware binaries downloaded)

**Static**
- **EMBER2024** (KDD 2025, Apache-2.0). It is the newest and best public PE feature set: 3.2M files from Sep 2023 to Dec 2024, a time split, and an evasive challenge set. Use the Win32, Win64 and .NET subsets and skip the raw-bytes supplement.
- **SOREL-20M features** (2020, EMBER v2 schema) for extra volume.
- **BODMAS features**, if they come without samples.
- **Benign side:** features extracted locally from this PC's and the VM's Program Files and System32. Assemblage (NeurIPS 2024, benign PE built from GitHub) is optional extra.

**Behaviour.** No public dataset has per-process minifilter I/O for both ransomware and benign heavy-I/O tools, so our own recordings are the core.
- **(1) Record mode.** Run it in a separate `record` checkpoint, never `ready`, with dedicated sessions apart from the gauntlet battles.
- **(2) SitinCloud/malwares-ml.** GPL-3.0, so use it for training only and never vendor it into the repo. Its format is unknown: inspect it first and map it to our features.
- **(3) MLRan** (2025, 4.8k ransomware across 64 families, file and directory op features). Verify its licence first.
- **(4) RanSAP** (2022, block-level write entropy and timing; CC BY-ND, so train only).
- **(5) RADAR** (2025). Check its contents first. CLEAR (NeurIPS 2025) is block-level only, so it's a low priority.

**Scripts:** deferred (raw malicious text; the owner decides later).

**Static sets also used:** original EMBER 2017/2018 features, EMBERSim labels, and Assemblage benign PEs (features extracted by us).
**Not downloaded by default:** sets that ship only malware binaries. The owner may add them through the sealed extraction step below.

## Optional: using datasets that contain malware (only the owner starts this)
The rule is that malware stays inside a sealed box and only numbers come out. The agent never downloads, unpacks or runs malware, and never enters VirusShare or MalwareBazaar credentials.
1. A dedicated extraction VM on the main PC, separate from the filming VM. Linux is preferred, since Windows malware can't run there normally; the Rust feature extractor must build for it.
2. The owner downloads the archives inside that VM and keeps them password-protected.
3. Take a clean snapshot, then cut the network before unpacking. No shared folders, clipboard or drag-and-drop.
4. The extractor reads each file as data (ideally from the archive into memory) and never executes it. It writes features, SHA-256 and label only.
5. Only that feature file leaves, through a one-way disk the host reads read-only while the VM is off.
6. Revert the snapshot.

Never add antivirus exclusions or unzip samples on the host. Treat "disarmed" files as live.

| Dataset | Verdict |
|---|---|
| MOTIF | Worth it: about 3,000 disarmed files with high-quality family labels, good for unseen-family tests |
| VirusShare | Fresh volume, but registration and weak labels that need checking |
| SOREL-20M binaries | Skip: about 8 TB, and features are published without them |
| Binary-30K | Low priority: malware overlaps SOREL and MalwareBazaar; its clean Windows files may help |

Raw files matter because they let us compute blackshard's own extra features. Merge them into the unified corpus by SHA-256. Check each dataset's terms first, and confirm the figures above on the dataset pages (several come from memory).

## Unified raw-data corpus (no repeats, no conflicting signals)
`tools/ml/corpus/` builds one local Parquet store with two tables. Nothing from it is shipped or committed.

**`static_samples`**
- Columns: `sha256` as the primary key, `first_seen`, `label`, `family`, `sources[]`, `schema` (`v3`, `v2` or `ours`), `features`.
- **Exact duplicates:** the same SHA-256 across EMBER2024, SOREL, BODMAS, EMBER 2017/2018 and our clean files is kept once. Its sources are merged, and the richest schema is kept (ours, then v3, then v2).
- **Label conflicts:**
  - If all sources agree, keep the label.
  - If they disagree, drop the row from training and keep it only in a "disputed" audit set.
  - Our own clean files win: a signed file we hold that another source calls malicious is checked before use.
- **Near-duplicates:** identical feature vectors, or the same imphash plus section-hash set within one family, are capped per cluster (for example 20), so huge families and repacks don't dominate or leak between train and test.
- **Schema harmonization:** v2 rows fill only the features they share with v3, and the rest are marked missing. LightGBM handles missing values natively, and a `schema` indicator feature is kept. The model is never trained on two copies of the same file in different schemas.
- **Leakage control:** split by `first_seen` time and by family cluster, so test families and newer files are never seen in training. The EMBER2024 challenge set stays a held-out evaluation set only.

**`behaviour_windows`**
- Columns: `trace_id`, `sample_sha256`, `source`, `granularity` (`process`, `api` or `block`), a unified window schema, and `label`.
- **One sample, one trace:** the same sample recorded in several sources keeps the richest trace. Our minifilter recordings beat MLRan, malwares-ml and RADAR, which beat RanSAP and CLEAR.
- **Feature mapping:** each source is mapped into the shared per-process window schema. Features a source can't provide stay missing, never invented. Block-level sets (RanSAP, CLEAR) have no process or file names, so they feed only the entropy and timing features and are labelled by granularity.
- **Duplicate windows:** consecutive identical windows and replays are collapsed.
- **Leakage control:** the split is by sample and by family.

A corpus report lists counts per source, the duplicates and conflicts removed, and the class and family balance. It's reviewed before any training run.

## Phase 0: our own engine foundation
- `src/model/gbdt.rs`: a flat-array forest evaluator with quantized thresholds (u16 bins), f32 leaves and a sigmoid. A binary format with a header, version and feature-schema hash; a mismatch disables the model. Tests and a fuzz target for the loader.
- `src/features/pe.rs`: a numeric feature vector built from the PE that `analyze_pe` already parses (refactor `engine.rs:813-1026` to return a struct as well as evidence). Byte and entropy histograms, header, section, import, export, string and overlay statistics. Implement the EMBER v3 schema exactly, so EMBER2024 data trains it, plus **blackshard-only extras** (Authenticode result, import-cluster flags, packer names, ClamAV partial-hit counts).
- `tools/ml/` (Python, offline only, never shipped): data loading, LightGBM training, threshold tuning, export to our format, and a parity test comparing Rust features to the reference extractor on our clean corpora.

## Phase 1: static file model ("own model")
- **Train** on EMBER2024 features (feature-only download, tens of GB; Win32, Win64 and .NET tasks), time-split validation, and its challenge set. Size it for speed (for example ≤ 600 trees, depth ≤ 8; measure the curve).
- **Our own tech on top:**
  - (a) Distill a large teacher (big LightGBM ensemble) into the small student with soft labels.
  - (b) Adversarial hardening: train with GAMMA-style section and overlay perturbations of features, plus monotonic constraints on overlay and section padding.
  - (c) Add our extras from the clean side we hold (about 20k clean binaries on this PC and the VM) to cut false positives on what users actually run.
- **Plug in** like the similarity score: compute at `detection.rs:409`, store it in `EvidenceCascade`, fuse it only in the Suspicious branch (`resolve` ~1062-1102). Shadow mode logs the score per scan in `--evaluate-corpus` JSON.
- **Real time:** run only on PE images at execute or process-create (already parsed), never on plain opens.

## Phase 2: behaviour model (ransomware and wipers)
- **Telemetry upgrade:**
  - Driver: also report truncate, delete and rename distinctly (today they are all `FileAction::Rename`), plus write byte counts and the type change of the first-write magic. Enable the existing `FileAction::Delete`.
  - `behavior.rs`: multi-timescale per-process features (ShieldFS style: 1 s, 10 s and 60 s windows of writes, reads, directories traversed, extension changes, entropy mix, delete and rename ratios, files per directory, lineage).
- **Record mode:** `blackshard-service --record-behaviour <out>` writes per-process feature windows to the VM's OUTBOX. Samples come in by the owner's hand only, and so do benign heavy-I/O sessions (7-Zip, backups, git, compilers, Office, photo tools, VeraCrypt/BitLocker-style encryptors). Public datasets (see Data) pre-train and validate.
- **Model:** a small GBDT over window features, run every N events per process (microseconds). It is fused with the existing thresholds as OR at an early-warning level, never AND that delays them.
- **Evaluation harness:** replay recorded traces through `RansomwareMonitor` in tests, and measure files lost before detection and false blocks on benign traces.

## Phase 3: smarter restore ("AI-powered fixing")
The fix itself stays deterministic and reversible. The model decides *when* and *how much* to protect.
- **Early-warning copy-on-write:** when a process's behaviour score passes a low tier, `RollbackVault` preserves every file that process touches (not just documents in user folders), with the vault limits raised for that process. Convicted: roll back everything. Cleared: drop the copies.
- **Provenance journal:** per process tree, record files created or changed, autostarts, services, tasks, WMI, IFEO and registry values written (hooks already exist in the driver's registry callback and in `persistence.rs`). On conviction, undo exactly that tree's changes, extending `persistence::sweep_autostarts` and `repair::repair_after_pause` from "since pause" to "since this tree started".
- **Shadow-copy guard:** block untrusted `vssadmin`/`wmic shadowcopy delete`/`wbadmin`, raise behaviour score on attempts, and optionally snapshot before a hunt.
- **Restore ranking:** restore the most valuable files first (documents, recent, small) so the UI reports progress quickly.

## Phase 4: catching never-seen malware, then shardnet
The goal is that the first machine to meet a new threat catches it by intelligence, and every other machine rejects it by lookup, which is faster than any model.

**Generalization is the training target, not a side effect.**
- **Evaluation:** models are judged only on future weeks (time split), on families held out entirely, and on EMBER2024's evasive challenge set, never on random splits. Promotion needs a measured detection rate on unseen families at the fixed false-positive budget.
- **A novelty signal beside the classifier:** "unlike anything known-good". Compare a file's MinHash (`src/similarity.rs`) and feature-space distance to the clean-software corpus. An unsigned, new, unlike-anything-clean file that the model also scores high is a strong zero-day signal. Novelty alone stays a low-weight hint.
- **Several views must agree to convict an unknown:** static model, behaviour model or rules, and provenance (new, unsigned, downloaded, odd parent). One view raises Suspicious; two independent views, or behaviour convicting with rollback available, convict. Existing signatures stay authoritative.

**Shard v2: what a conviction teaches** (extends `src/shards.rs`, which today stores SHA-256 → name only)
- **Keys:** exact SHA-256, plus variant keys (imphash with section-hash set, MinHash sketch, and a locality-sensitive hash of the model's feature vector), so repacks and small variants of the same threat match too.
- **Evidence summary**, with no file content, paths or user data: which views convicted, model scores, behaviour window summary, and first-seen time.
- **Ladder position:** exact shard sits as today (block plus quarantine, before any scan cost). A variant-key match means Suspicious and execution blocked pending the local model. Lookups are O(1) hash maps, microseconds, so network-known threats skip model scanning entirely.
- **Hard exclusions:** never shard files signed by trusted publishers, Windows system files, or anything on the clean-digest list.

**Shardnet hardening.** Peer-to-peer propagation is an attack surface: a poisoned shard for a Windows DLL would hit every machine.
- **Every shard is signed by its node's key.** It blocks on receipt only when it is exact-SHA-256, carries an evidence summary, and reaches a quorum of independent nodes (Sybil-resistant: node keys with an age and history requirement, rate limits per node) or a backbone endorsement.
- **Below quorum, or variant-key shards:** "watch". The local model and behaviour checks run first, and the shard only prioritizes them.
- **Any node can revoke** a shard it sees contradicted (a file with a valid trusted signature, a clean-digest hit). Revocations spread like shards, and a shard is quarantined from the network on contradiction.
- **Privacy:** only hashes, sketches and evidence summaries leave the machine. Opt-out in settings.
- **Transport, staged:**
  - (a) Shard v2 locally plus export and import of signed shard bundles.
  - (b) Distribute through the existing signed-definitions channel, so the network effect starts now.
  - (c) True P2P gossip (for example a slim QUIC gossip, or libp2p only if its footprint measures acceptable), with the same signatures and quorum rules.

## Phase 5 (optional, later)
- A hashed-token linear model for AMSI scripts and VBA source (needs a text dataset choice).
- Opt-in async small-LM explanations of detections, off the hot path. Not planned now.

## Order and checkpoints
0. Done: the ZIP and YARA-X upgrades are merged. This plan was held until the owner is on the main PC (RX 9070 XT; training is mostly CPU and RAM bound).
1. Phase 0, then Phase 1 in shadow. Measure, then promote.
2. Phase 3 early-warning copy-on-write and the provenance journal (benefits even without a model).
3. Phase 2 telemetry plus record mode, then data collection with the owner, then model in shadow, then promote.
4. Phase 4: shard v2 and multi-view conviction locally, then the signed bundle feed, then P2P gossip.
Each step: separate commits, gates (fmt, clippy -D warnings, 0 failed/0 ignored tests), verdict A/B on all corpora, timing A/B, then merge.

## Verification
- `cargo test --workspace` including evaluator, feature-parity, loader-fuzz and trace-replay tests.
- `--evaluate-corpus` A/B: with the model on, no verdict change except new Suspicious with logged score; 0 false positives on all clean corpora.
- Timing: whole-service bigcorpus and fpcorpus within noise; model eval p99 under 1 ms per PE.
- Unseen-malware rate: measured on held-out families, future weeks and the EMBER2024 challenge set, at the promoted threshold.
- Shardnet: tests for signature checks, quorum, revocation, a poisoned shard for a signed or system file being refused, variant-key matches, and lookup latency in microseconds.
- Behaviour: trace replay shows files lost ≤ current rules on every ransomware trace and 0 false blocks on benign traces. VM end-to-end run in the `record` checkpoint, not `ready`.
