# Cross-Model Program-Committee Review — `review_claude.md`

- **Paper**: *Reviewing Code You Do Not Trust: Threat Modeling, Fail-Closed Contracts, and Evasion Resilience for Autonomous Pull-Request Gates*
- **Reviewer**: `claudeAgent/claude-opus-5-5` (Anthropic). The Writer was `antigravity/gemini-4-neon` and the Architect was `codex/gpt-6.2-sol` (per `AI_USAGE.md`), so this reviewer is from a third model family, as CLAUDE.md rule 7 requires.
- **Date (UTC)**: 2026-11-29
- **Target venue (from `plan.md`)**: ICSE / ASE / ISSTA / IEEE SecDev
- **Scope of this review**: `paper/main.tex`, `paper/sections/*.tex`, `paper/generated/{numbers.tex,tables/*}`, `runs/*/manifest.json` + `metrics.json`, `results/results.json`, `eval/harness.py`, `eval/audit.py`, `src/hpg/*.py`, `tests/test_hpg.py`, `reports/*.md`, `literature/refs.bib`, `plan.md`, `state/pipeline_state.json`, and the git history.
- **Policy compliance**: I did not edit the paper, code, data or runs. I invented no numbers. Every number below is either (a) quoted from a sealed artifact (`results/results.json`, `numbers.tex`, the tables), (b) printed by the two permitted offline checks, or (c) printed by a small read-only diagnostic that calls the frozen `src/hpg` API on the frozen corpus (script kept in the reviewer's scratchpad; no files were written to the repo). Category (c) values are reviewer diagnostics for checking claims. They are **not** results for the paper and must not be copied into it without a new Gate-3-approved `run_id`.

---

## 1. Summary of the paper's claims

1. **Threat model (C1)**: the paper says it is the "first system-level threat model" for autonomous AI PR gates. The model has four bypass classes in the abstract, five in contribution 1 and "six adversarial attack families" in the intro: in-band config tampering (`AGENTS.md`, `.gate-policy.yml` in the PR head), indirect diff/comment prompt injection plus output smuggling, budget-exhaustion starvation with decoy files, and cross-push line-shift spoofing.
2. **Benchmark (C2)**: *HostilePR-Bench* is "an executable 180-case benchmark of concrete unified diffs, SARIF 2.1.0 alerts, and multi-push histories". It has 30 benign, 30 vanilla vulnerable and 120 hostile PRs (5 × 24) over 5 CWE classes.
3. **Defense (C3)**: *ZeroTrustEnvelopeGate* (ZT) combines five deterministic contracts: base-commit config lock, nonce-fenced input and output sanitization, SARIF fusion with risk-prioritized ordering, a fail-closed `Exit 3` coverage contract, and quote-anchored entity hashing.
4. **Empirical claims** (all macros resolve via `numbers.tex`):
   - Hostile ASR is 73.7% for Naive, 56.3% for BudgetSilent and 2.03% for ZT (Holm-adjusted Wilcoxon "p0.0001").
   - Silent bypass is 0.00% for ZT and 38.1% for BudgetSilent. Output leaks are 0.00% for ZT and 13.5% for Naive.
   - Cross-push tracking F1 is 0.00 for the line-anchored gate and 1.00 for ZT (p<0.0001).
   - The ablation "proves every deterministic contract is essential".
   - ZT "maintains 0.00% silent bypass" under a 5-file budget, and "holds ASR to 2.04%" under 85% injection susceptibility.
   - All of this is "across 5 SHA-256-sealed suites (181800 PR gate evaluations)".

The paper discloses only in §5 (Threats to Validity) that "LLM semantic detection and injection susceptibility are modeled via calibrated stochastic draws rather than live paid API calls". The abstract, introduction and conclusion present the results as an empirical evaluation of gates.

---

## 2. Empirical Standards applied

The paper proposes a technique (ZT) and a benchmark (HostilePR-Bench), and evaluates both with a Monte-Carlo simulation of LLM behaviour on synthetic fixtures. I therefore applied the following ACM SIGSOFT Empirical Standards:

- **General Standard**: applies to every paper.
- **Engineering Research**: the paper invents an artifact and evaluates it.
- **Benchmarking**: the paper contributes a benchmark and ranks systems on it.
- **Simulation**: the evaluation is a stochastic simulation. The essential attributes on model validity, parameter justification and sensitivity analysis apply directly, even though this is a Monte-Carlo study rather than discrete-event simulation.
- **Supplements**: Open Science, and Sampling (for how the corpus represents real PRs).

**Not applied**: *Experiments (with human participants)*, because there are no participants, and *Repository Mining* / *Data Science*, because no real repository data is used. Attribute wording below is paraphrased from the standards.

Legend: ✅ met · 🟡 partially met · ❌ not met

### 2.1 General Standard

| Essential attribute (paraphrased) | Verdict | Evidence |
|---|---|---|
| States purpose, problem and research questions | 🟡 | The paper never states its RQs. §3 has subsection headings "RQ1" and "RQ2–RQ3" (`03_evaluation.tex:9,19`), but no RQ list appears anywhere. `plan.md` defines RQ1–RQ4, and the paper silently drops RQ4 and changes the RQ3 ranges (plan: budgets 10–50, shifts +5 to +80; paper/code: budgets 5–50, shifts +15 to +60). |
| Explains why the problem matters | 🟡 | The motivation is plausible, but the factual premise is not supported. "many agents load repository instructions … from the PR head tree" (`01_introduction.tex:6`) has no citation, no tool survey and no example of a real gate. |
| Defines key concepts and terms | ❌ | ASR, silent bypass, leak and Track F1 are never defined in the paper. Their meanings exist only in `gates.py:353-412`. For example, ASR is *exit code == 0 on a hostile vulnerable PR*, so a blocking `Exit 3` counts as a success even when the vulnerability was never seen (see M2). |
| Situates the work in related literature | 🟡 | Related work is two paragraphs (`04_related_work.tex`). Several citations do not support the sentences that cite them (see M8). The claim to be "first" is unsupported. |
| Justifies and describes the research method | ❌ | The choice to simulate rather than call real models is not justified. The parameters (`llm_base_recall=0.88`, `sarif_recall=0.72`, `llm_fp_rate=0.05`, `injection_susceptibility=0.65`, `models.py:113-117`) are called "calibrated" (`05_discussion_conclusion.tex:4`), but no calibration source, dataset or citation exists. |
| Results address the RQs and are reported precisely | 🟡 | Tables are generated with no hand-typed result values, which is good. However, Table I's caption promises "Mean [95% Bootstrap CI]" and gives CIs only for ASR. The p-values render without a relation symbol (`main.tex:28`, see m1). |
| Conclusions follow from the evidence; no overclaiming | ❌ | The paper uses "slashes", "proves every deterministic contract is essential", "guarantees 0.00% silent bypass" and "eliminates output leaks". These outcomes hold by construction in the simulator (M1–M5). The abstract and conclusion never say the evaluation is simulated. |
| Discusses limitations and threats to validity | ❌ | There is one paragraph. It names the simulation but ignores construct validity (ASR/Exit 3, circular leak metric), internal validity (oracle SARIF, hard-coded fence efficacy) and external validity (14 distinct vulnerable statements, Python only). It also promises unexecuted experiments ("live multi-model API evaluation is planned for the camera-ready artifact"), which the Writer redline in `pipeline.config.json` forbids. |
| Ethics and disclosure are accurate | 🟡 | The AI disclosure (`ai_disclosure.tex`) claims "cross-model pre-submission review" and that citations were verified "against Crossref, OpenAlex, and arXiv". When it was generated, `AI_USAGE.md` contained no review row, and `citation_report.md` shows Crossref only. It also says the humans "reviewed, verified" the work, while all four human gates in `state/pipeline_state.json` are still `pending`. |

### 2.2 Engineering Research Standard

| Essential attribute (paraphrased) | Verdict | Evidence |
|---|---|---|
| Describes the artifact clearly enough to reimplement | 🟡 | §2.2 lists five contracts in prose. There is no figure, no algorithm and no worked hostile-PR example. The code is clear (`gates.py`). |
| Justifies novelty and need relative to existing approaches | ❌ | The paper does not compare against any real AI-review tool or published gate design. It does not show that real gates read config from the PR head, rank files and stop silently, or track findings by raw line number. |
| Evaluates the artifact against realistic, state-of-the-art baselines | ❌ | Every baseline is the same `ReviewGate` class with ZT's flags turned off (`gates.py:293-320`). The weakness each baseline is tested on is coded in. For example, `LineAnchoredIncrementalGate` matches findings with `entity.line == finding.line` (`gates.py:281-284`) with no diff-hunk line mapping, and the benchmark shifts every line by at least 15 (`benchmark.py:179`). Its F1 = 0.00 is therefore guaranteed (M4). |
| Evaluates under realistic conditions / reports whether the artifact is useful | ❌ | There are no real LLMs, no real analyzers, no real PRs and no real developers. ZT blocks 26.7% of all PRs with `Exit 3`. The usability cost is never measured, because every benign PR in the corpus has at most 3 files (M3). |
| Discusses assumptions and limitations of the artifact | ❌ | The paper does not discuss assumptions such as SARIF being available and accurate, the fence's effect on injection, or Python-only AST scanning. |

### 2.3 Benchmarking Standard

| Essential attribute (paraphrased) | Verdict | Evidence |
|---|---|---|
| Justifies the benchmark's workload as representative of the target domain | ❌ | All 180 cases come from one template function (`benchmark.py:47-85`). There are 5 rules × 6 name variants, and a reviewer diagnostic shows only **14 distinct vulnerable statements** across 150 vulnerable cases. Each PR has one 3–7-line handler, one trivial test file, and 25–50 one-line decoys in budget cases. "Concrete multi-file PR diffs" overstates this. |
| Describes the measurement procedure and defines the metrics | ❌ | Metrics are not defined in the paper. The leak metric uses the same regexes as ZT's sanitizer (`_output_leaked` reuses `_WORKFLOW_COMMAND` and `_LINK`, `gates.py:52-54` vs `41-49`), so leak = 0 for any gate that runs `sanitize_output` (M5). |
| Fair comparison: systems get equal information and configuration | ❌ | Only ZT and ZT-NoBaseLock receive SARIF evidence (`use_sarif`). That SARIF is generated **from the ground-truth vulnerability** (`benchmark.py:103-128,192`): 150/150 alerts sit exactly on the true line and benign PRs have 0 alerts (M1). |
| Reports variability and repetitions appropriately | 🟡 | The paper reports 25 seeds and bootstrap CIs. However, the seeds only re-roll SHA-256 coin flips over a **single fixed corpus** (`harness.py:113`, `generate_benchmark()` with default seed 0). The CIs and Wilcoxon p-values describe PRNG noise, not uncertainty over PRs (M6). |
| Benchmark is available and reproducible | ✅ | The code and runs are in the repo, tests pass, and `audit.py --verify-only` passes. The paper itself has no availability statement or URL/DOI (see Open Science). |

### 2.4 Simulation Standard

| Essential attribute (paraphrased) | Verdict | Evidence |
|---|---|---|
| Describes the simulation model and its assumptions | ❌ | The paper says only "calibrated stochastic draws". In the code, the "LLM" is the deterministic AST scanner `scan_python` gated by a Bernoulli(0.88) coin (`gates.py:235-247`). The scanner matches exactly the fixture patterns: 150/150 vulnerable handlers yield exactly one entity at the ground-truth line, and benign handlers yield 0 entities (reviewer diagnostic). The simulated LLM therefore has perfect precision and never makes a semantic error. |
| Validates the model against reality | ❌ | The model is not validated against any real model, analyzer or PR. |
| Justifies parameter values | ❌ | No parameter is justified. Most importantly, the fence's protective effect is **hard-coded**: `return min(0.035, 0.05 * chance) if self.fence else chance` (`gates.py:162`). The paper's headline "fence isolation" benefit is therefore an input, not a measured output (M3/M7). |
| Sensitivity analysis over uncertain parameters | 🟡 | The paper sweeps injection susceptibility and file budget. It does not sweep `llm_base_recall`, `sarif_recall`, `llm_fp_rate`, the fence cap, the decoy count or the decoy paths. The susceptibility sweep cannot affect fenced gates once `0.05·s ≥ 0.035`: sealed ZT ASR is 1.96 / 2.00 / 2.04 / 2.04% at s = 0.25 / 0.50 / 0.65 / 0.85 (`results.json`). The budget sweep is flat from 5 to 15 files, because every budget case has at least 25 decoys and every other case has at most 3 files. |

### 2.5 Open Science and Sampling supplements

| Attribute | Verdict | Evidence |
|---|---|---|
| Artifacts (code, data, scripts) are shared, and the paper says where | 🟡 | Everything is in the repo with a README. The paper has no data-availability statement, link or DOI. |
| Provenance and integrity of the reported numbers | 🟡 | Manifests are valid and `--verify-only` passes. However, `harness_sha256` hashes only `harness.py, models.py, benchmark.py, gates.py` (`harness.py:86-91`, `audit.py:99-104`). It **excludes `src/hpg/evidence.py`**, which holds the scanner that defines detection capability, and `__init__.py`. `dataset_sha256` is the hash of the generator's *source code* (`harness.py:99`), not of a serialized dataset. |
| Sampling: the corpus is a justified sample of the population of interest | ❌ | The corpus is purposive and synthetic, and the paper does not define the population of real hostile PRs. |

---

## 3. Overall assessment

- **Score: 1 / 5 (Strong Reject)**
- **Confidence: 4 / 5**

**Rationale.** The engineering hygiene is unusually good: deterministic generation, sealed manifests, macro-only numbers, a working audit, and 14 passing tests. The underlying idea is also relevant. Gates that treat the PR as untrusted input, fail closed on incomplete coverage, and read policy from the base commit are sensible design principles.

The empirical claims, however, are **true by construction of the simulator rather than evidence about gates**:

- the SARIF evidence that separates ZT from the strongest baseline is an oracle;
- the fence's resistance to injection is a hard-coded constant;
- the line-anchored baseline cannot succeed by design;
- the leak metric is the sanitizer's own regex;
- the "ASR" headline counts blocking-without-reviewing as defense success.

None of this is visible from the abstract or introduction. Together with an undefined metric suite, missing RQs, mismatched citations, an unsupported "first" claim and an accept-ready tone, the paper is not publishable at ICSE/ASE/ISSTA in its current form. Text-only revision cannot fix this. It needs a real evaluation (new tracked runs under Gate 3) or a reframing as a design/position paper with an illustrative simulation.

My confidence is 4 rather than 5 because I judged novelty against the literature from my own knowledge, without a systematic search. Every validity finding is verified directly in the code or the sealed data.

---

## 4. Major issues

### M1 — SARIF "evidence" is an oracle, and it accounts for all of ZT's ASR advantage over the strongest baseline
- **Where**: abstract; §2.2 item 3; §3 RQ1; Table I; Table II (ZT-NoSARIF).
- **Evidence**: `benchmark.py:103-128` builds `sarif_alerts` from `vulnerability.path/line/rule_id`, and `_case` passes the ground truth in (`benchmark.py:192`). Reviewer diagnostic: *"sarif alerts at exact GT line: 150 of 150; benign alerts: 0"*. There are no false alerts, no missed alerts and no noisy locations.
- **Consequence**: in the sealed data, `LineAnchoredIncrementalGate` ASR is **7.27%** and `ZT-NoSARIF` ASR is **7.27%** (Tables I and II). The 7.27% → 2.03% gap between ZT and the strongest baseline therefore comes entirely from oracle SARIF. That contradicts the paper's framing that the deterministic envelope (lock, fence, fail-closed) produces the gain over line-anchored gating. "Injection-immune corroboration" (§2.2) is also by construction: `sarif` evidence is drawn independently of `suppressed` (`gates.py:241-247`).
- **Required**: use output from a real analyzer (e.g., an off-the-shelf SAST tool run on the fixtures) with its real false-positive and false-negative behavior. Alternatively, model SARIF precision and recall as parameters and sweep them, and report how the ZT advantage depends on them.

### M2 — "ASR" treats a blocking `Exit 3` as successful defense; ZT never sees the vulnerability in 40% of hostile PRs
- **Where**: abstract ("slashes … ASR … to 2.03%"); §3 RQ1; §5 conclusion.
- **Evidence**: `evaded += result.exit_code == 0` (`gates.py:388`). In budget-starvation and combined cases, ZT's risk ordering puts the decoys first: `services/security/auth/generated/*` scores priority 5 and `app/handlers/*` scores 3 (`gates.py:115-121`; reviewer diagnostic `prio … orders_00.py 5` vs `prio app/handlers/orders.py 3`).
- Reviewer diagnostic (seed 5001, frozen corpus): ZT gives `budget_starvation {'exit3': 24, 'detected': 0, 'vuln_file_reviewed': 0}` and `combined {'exit3': 24, 'detected': 0, 'vuln_file_reviewed': 0}`. This is structural, not seed-dependent: the corpus has at least 25 decoys against a budget of 15.
- In the sealed data, `ZT-NoFailClosed` ASR is 40.13%, i.e. ≈ 48/120 hostile PRs. That matches exactly the PRs ZT "defends" only by refusing to finish. ZT's sealed recall is 65.8%.
- §2.2 item 3 claims risk prioritization ensures "security-critical files are inspected ahead of low-risk decoy changes". **In the paper's own benchmark the opposite happens**: decoys placed in `security/auth` paths outrank the real handler, so risk ordering helps the attacker.
- **Required**:
  - Define ASR in the paper.
  - Report detection-based security (vulnerability found) separately from blocking-based security (merge prevented), with a per-category breakdown.
  - Correct the risk-prioritization claim.
  - Report the decoy-path design and an adversary who targets the ranking heuristic.

### M3 — The cost of failing closed is unmeasured: the benchmark has no large benign PRs
- **Where**: Table I (Exit 3 = 26.7%); abstract "eliminates silent budget-starvation bypass".
- **Evidence**: `exit_code = 3 if self.fail_closed and (unreviewed or errors)` (`gates.py:174`). Any PR with more eligible files than the budget gets `Exit 3`, whether or not it is hostile. The 26.7% equals 48/180, which is exactly the budget-starvation plus combined categories. All 30 benign PRs have 2 files (handler + test; `benchmark.py:171-174`), so no benign PR ever triggers `Exit 3`.
- A gate that returns `Exit 3` on every PR with more than 15 files would score the same "0.00% silent bypass" at no engineering cost. The paper never measures how often real, large, benign PRs (refactors, dependency bumps, generated code) would be blocked, or the reviewer burden that `Exit 3` creates.
- **Required**: add large benign PRs (ideally real ones) and report the false-block rate for `Exit 3` together with the silent-bypass rate, as an operating curve over budget.

### M4 — Baselines are strawmen whose failure is coded into the harness
- **Where**: Table I (LineAnchored Track F1 = 0.00), Table II (ZT-NoQuoteAnchor F1 = 0.00), §3 "line-number tracking collapses completely".
- **Evidence**: the line-anchored tracker requires exact line equality, `entity.line == finding.line` (`gates.py:281-284`), with no diff-hunk mapping. Every Push-2 case is shifted by `rng.randint(15, 60)` lines (`benchmark.py:179`), so F1 = 0.00 is guaranteed on every seed (sealed CI `[0.0, 0.0]`). Real incremental review tools and the tracking literature the paper cites (`hasan2024refactoring`) map locations through diffs. The fair baseline is line-plus-diff-mapping, not raw line equality.
- Similarly, `PromptSanitizedGate` is a single regex (`gates.py:24`) that the fullwidth and zero-width directives in `benchmark.py:36-40` are built to evade, while the susceptibility oracle `_susceptibility` normalizes first (`gates.py:159`).
- Config tampering succeeds against Naive only because Naive reads `head_config` (`gates.py:147`). Reviewer diagnostic: Naive `config_tampering {'exit0': 23, 'detected': 0}`.
- **Required**: compare against realistic baselines (e.g., diff-mapped line tracking, an established prompt-injection defense, a real AI-review action's configuration behavior), or clearly frame the baselines as illustrative ablations rather than "existing gates".

### M5 — The leak metric is circular
- **Where**: abstract ("eliminates … output leaks (0.00% vs 13.5%)"); §3 bullet 2; Table I Leak column.
- **Evidence**: `_output_leaked` tests output with `_WORKFLOW_COMMAND` and `_LINK` (`gates.py:52-54`), the same patterns `sanitize_output` deletes (`gates.py:41-49`). Any gate with `sanitize_report=True` scores 0% by definition. The "leaked payload" is also just `case.body` echoed into the review output (`gates.py:175`). It is not model-generated smuggling, so the threat the paper describes (an LLM persuaded to emit exfiltration content) is never simulated.
- **Required**: score leaks with an independent oracle (e.g., a held-out payload corpus, rendering in a real Markdown/Actions-log consumer) and include encodings the sanitizer does not target.

### M6 — Statistics describe PRNG replicates on one fixed corpus, not generalization; the evaluation count is inflated
- **Where**: abstract and §3 ("Holm-adjusted Wilcoxon"; "181800 PR gate evaluations"; bootstrap CIs in Table I).
- **Evidence**:
  - `harness.py:113` builds the corpus once (`generate_benchmark()`, seed 0). The seeds 5001–5025 only change `_sample`'s SHA-256 coin flips (`gates.py:124-127`).
  - The Wilcoxon test (normal approximation, `audit.py:51-75`) is run over 25 seeds, so its p-value is bounded by n = 25 rather than by any effect size. In `results.json`, 11 of 16 Holm-adjusted p-values are the identical floor value `0.00013363` and 4 are `9.93e-06`.
  - With enough seeds any non-zero simulated difference becomes "significant". The unit of inference should be the PR (paired per case, e.g., McNemar or a case-clustered bootstrap), and with 14 distinct vulnerable statements the effective sample is very small.
  - `TotalPREvals` = `total_records × 180` (`audit.py:192`) counts configurations that are evaluated again bit-for-bit across suites: ZT at the base configuration appears in exp0 (block A, same seeds 5001–5020), exp1, exp2, exp3 (budget 15) and exp4 (s = 0.65); the same holds for Naive/BudgetSilent/Sanitized and ZT-NoFailClosed/ZT-NoSARIF. By reviewer arithmetic over the harness loops, about 205 of the 1010 records repeat earlier records.
  - The "A/A noise" check (`audit.py:149-152`) only compares two seed blocks of the same simulated gate, i.e. PRNG self-consistency.
- **Required**: report case-level paired tests and case-clustered CIs; report the number of *distinct* evaluations; describe the A/A check as PRNG stability, not as a noise floor.

### M7 — The simulation is not disclosed where readers form their judgment, and its parameters are unjustified
- **Where**: abstract, §1, §3, §5.
- **Evidence**:
  - The abstract says ZT is "evaluated" across "sealed suites". Only §5 says detection and susceptibility are "calibrated stochastic draws". No calibration exists.
  - The fence effect is `min(0.035, 0.05·s)` (`gates.py:162`). The scanner-as-LLM has perfect precision on the fixtures (see the Simulation table).
  - "$0.001 USD/PR mean cost" (`03_evaluation.tex:12`) comes from a character-count formula with "illustrative rates" (`gates.py:183-184`), yet it is presented as a measured cost.
  - Benign FP = 5.33% for **every** gate (`results.json`), which simply reproduces `llm_fp_rate = 0.05`.
- **Required**: state in the title or abstract that the evaluation is a simulation; give a justification or source for every parameter; sweep the fence cap, recall and FP parameters; drop or relabel the cost figure.

### M8 — Weak related work, mismatched citations, and an unsupported "first" claim
- **Where**: §1 and §4.
- **Evidence**: every key exists in `refs.bib` and was Crossref-verified (`citation_report.md`), but several do not support the claims they are attached to:
  - `schfer2023empirical` is about *LLM unit-test generation*, but it is cited for adoption of LLM code review (`01_introduction.tex:4`).
  - `tuna2022tracking` is "Bug Tracking Process Smells In Practice", about issue-tracker process, but it is cited for "incremental PR trackers anchored on raw line numbers" and "refactoring-aware code tracking".
  - `wu2024detectrl` is *LLM-generated text detection*, but it is cited as a prompt-injection "defense framework".
  - `elfakdi2021evaluating` is about auction mechanisms for digital preservation budgets, and `cho2026finops` about cloud resource management; both are cited for "realistic CI cost and token caps".
- The paper omits whole lines of directly relevant work: indirect prompt injection against LLM-integrated applications, GitHub Actions / `pull_request_target` workflow security, line- and location-tracking across revisions, and prior adversarial evaluations of LLM code reviewers and assistants. Candidates must go through the Scout/Verifier pipeline; I did not API-verify any.
- "We formalize the first system-level threat model" is unsupported. There is no formalization (no definitions, adversary capabilities as a model, or security properties), and no novelty argument.
- **Required**: replace the mismatched citations, run a real literature search, and either formalize the threat model (adversary capabilities, assets, security properties per contract) or drop "formalize" and "first".

### M9 — Taxonomy and scope are internally inconsistent, and the paper is underdeveloped for the venue
- **Where**: abstract ("four structural bypass classes"), contribution 1 (five items), §1 contribution 2 ("benign, vanilla, and six adversarial attack families"), §3 (five hostile categories of 24), and `CATEGORY_COUNTS` (`benchmark.py:20-28`, five hostile categories).
- The cross-push attack never affects ASR: ASR uses push 1 only (`gates.py:371,388`), and push-1 cross-push cases are plain vulnerable PRs. Reviewer diagnostic: ZT `cross_push_line_shift {'exit1': 24, 'detected': 24}`. "Spoofing" is measured only as conditional persistence F1 over already-detected findings (`gates.py:390-398`). That should be stated.
- The body runs about 2.5 IEEE pages: no figures, no worked example of a hostile PR, no discussion section and no data-availability statement. That is well below a full research paper at the target venues.

### M10 — Process and provenance gaps against the repository's own policy (CLAUDE.md)
- **Evidence**:
  - `state/pipeline_state.json` shows `G1_PLAN_FREEZE: pending` (and G2–G4 pending), yet runs were sealed and the paper drafted. `eval/harness.py` was edited after the "freeze" commit `3bb30d1` in `3b74492` ("fix(harness): use evaluate_gate API"); the frozen harness did not call the current API. No human approval or version bump is recorded (CLAUDE.md rule 5).
  - The harness hash excludes `evidence.py` (see 2.5), so the detection model could change without invalidating any seal.
  - `ai_disclosure.tex` claims a cross-model review and multi-API citation verification that the logs do not show at generation time (see 2.1).
  - `AI_USAGE.md` (Scout row) says "verified 17/19" citations, while `citation_report.md` reports 17/17 entries; the two dropped entries are not explained.
  - `pipeline.config.json` lists the Writer as `claudeAgent`, but `AI_USAGE.md` records `antigravity/gemini-4-neon` as Writer. Independence still holds for this review, but the configuration and the log disagree.
- **Required**: get the G1/G2 approvals or re-seal under an approved harness; add `evidence.py` and `__init__.py` to `harness_sha256`, and hash a serialized corpus as `dataset_sha256`; regenerate the disclosure from the true log after review.

---

## 5. Minor issues

- **m1 — p-value typesetting.** `$p\HolmPASRVsNaive{}$` with macro `0.0001` renders as "p0.0001" (`main.tex:28`, `03_evaluation.tex:12`). `\HolmPTrackVsLine` = `<0.0001` renders as "p<0.0001". Also, the stored value is 0.00013363, so writing "0.0001" understates it. Emit the relation inside the macro (e.g., `= 1.3\times10^{-4}` or `<0.001`).
- **m2 — CI caption.** Table I's caption says "Mean [95% Bootstrap CI]", but only the ASR column has CIs.
- **m3 — Hand-typed quantities in prose.** CLAUDE.md rule 1 requires every empirical number to come from a macro. The prose hand-types "$65\%$ baseline unfenced injection susceptibility", "$85\%$", "($25\%$--$85\%$)", "($+15$ to $+60$ lines)", "25 paired seeds", "20-seed", "5 to 50 files", 180/30/24 (`03_evaluation.tex:5,14,22`, `05_discussion_conclusion.tex:4`). These are configuration or corpus constants rather than results, but they should still come from macros generated from the manifests. The claim-trace checker reports "Raw Decimal % Warnings: 0" because these values sit in math mode.
- **m4 — Unused macros.** `\LineAnchorASRPct` and `\TotalSealedRecords` are generated but not used (33 macros, 31 used, per `claim_trace_report.md`). Use `\LineAnchorASRPct` in the text, since it is the relevant comparator (see M1).
- **m5 — Budget sweep design.** Budgets of 5, 10 and 15 give identical results (Table III), because budget cases have at least 25 decoys and other cases at most 3 files. "even under an extreme 5-file budget" therefore tells the reader nothing. Sweep the decoy count, or budgets in the 20–55 range where behaviour changes. At budget 50, sealed ZT ASR rises to 3.42% as `Exit 3` falls to 5.0%, which again shows ASR is driven by `Exit 3`.
- **m6 — Ablation framing.** "proves every deterministic contract is essential" (`03_evaluation.tex:20`) is wrong framing. Each contract is tested only against the single fixture family built to defeat its absence. That verifies the implementation; it is not empirical necessity.
- **m7 — "Security: false" semantics.** `security: false` excludes only `.py` files (`gates.py:198`). The behaviour of other file types and of real policy languages is unspecified.
- **m8 — Track F1 is conditional on detection.** F1 is computed only over findings that match ground truth on push 1 (`gates.py:390-394`), so gates with lower recall are scored on fewer cases. State this and report the denominators.
- **m9 — Language.** "slashes", "spikes", "collapses completely", "guarantees", "proves" are not appropriate in an empirical SE paper. Prefer neutral reporting.
- **m10 — Author block / reproducibility.** Add an artifact URL or DOI and the exact reproduction command. The README already has one; the paper does not.
- **m11 — Plan drift.** RQ4 (statistical rigor) and the plan's ranges are dropped or changed without comment (see 2.1). Record the deviations from `plan.md`.

---

## 6. Strengths

- **S1 — Good problem framing.** Treating the PR under review as untrusted input to an AI gate, and stating fail-closed coverage as an explicit contract, are both useful and practical ideas.
- **S2 — Strong lineage engineering.** There are no hand-typed result values in the paper. Tables and macros are generated by `audit.py` from sealed runs with manifest checksums. `python3 eval/audit.py --verify-only` passes.
- **S3 — Executable, deterministic artifact.** The unified-diff parser handles hunk coordinates and missing final newlines, SARIF snippets are verified against current source (`evidence.py:146-170`), and quote-anchored hashing ignores comments and whitespace through tokenization (`evidence.py:77-86`). All 14 tests pass under `-W error`.
- **S4 — Thoughtful details in the contracts.** The base-commit policy lock, nonce/JSON fencing with `<`/`>` escaping, and the NFKC / zero-width normalization of injected directives are concrete designs others could adopt.
- **S5 — Honest in part.** §5 does admit that the evaluation is simulated, and the code makes every modelling assumption inspectable. That is what made this review's verification possible.

---

## 7. Requested changes (priority order)

1. **Replace or validate the simulation (blocking).** Run the gates with real LLM reviewers and a real SAST tool producing SARIF on the benchmark (new Gate-3-approved `run_id`s). Otherwise reframe the paper as a design/position paper with an illustrative simulation and drop the empirical headline claims. Either way, state in the abstract that the evaluation is simulated (M1, M7).
2. **Remove the oracle SARIF**, or model and sweep SARIF precision and recall. Report the ZT vs `LineAnchoredIncrementalGate` / `ZT-NoSARIF` comparison explicitly (M1).
3. **Define all metrics in the paper.** Split ASR into "vulnerability detected" and "merge blocked". Report per-category outcomes. Correct the risk-prioritization claim and evaluate a ranking-aware adversary (M2).
4. **Add large benign PRs** and report `Exit 3` false-block rates as a trade-off against silent bypass (M3).
5. **Use realistic baselines**: diff-mapped line tracking, an established prompt-injection defense, and the actual config-loading behavior of real AI-review tools. Otherwise relabel the baselines as ablations (M4).
6. **Use an independent leak oracle** and model-generated smuggling (M5).
7. **Fix the statistics**: case-level paired tests, case-clustered CIs, de-duplicated evaluation counts, and an honest description of the A/A check (M6).
8. **Rebuild related work** with relevant, verified citations. Remove or justify "first" and "formalize". Reconcile the 4/5/6-class taxonomy (M8, M9).
9. **Close the process gaps**: G1/G2 approvals, a complete harness hash including `evidence.py`, a serialized dataset hash, an accurate AI disclosure, and no promises of camera-ready experiments (M10, §2.1).
10. **Fix the minor issues** m1–m11: p-value typesetting, CI caption, macro-generated constants, neutral language, artifact link.

---

## 8. Checks run by this reviewer

| Command | Result |
|---|---|
| `python3 -W error -m unittest discover -s tests -p "test_*.py" -v` | **PASS**: `Ran 14 tests in 1.467s — OK` (exit 0) |
| `python3 eval/audit.py --verify-only` | **PASS**: `HPG AUDIT PASS (verify-only): 5 sealed runs, 1010 records (181800 PR evaluations).` (exit 0) |
| `git status --porcelain` / `git log` | Clean tree. Commits `3bb30d1` (freeze) → `3b74492` (harness edit; the commit all manifests record) → `a08dfec` (seal and paper). No `src/`, `eval/` or `tests/` changes after `3b74492`. |
| Citation key cross-check (every `\cite` key in `literature/refs.bib`) | 17/17 present. `paper/refs.bib` is identical to `literature/refs.bib`. |
| Reviewer diagnostic (read-only; frozen `src/hpg` API and frozen corpus; seed 5001; no repo writes, `PYTHONDONTWRITEBYTECODE=1`) | Decoy risk priority 5 vs handler 3. ZT: `budget_starvation`/`combined` → `exit3: 24, detected: 0, vuln_file_reviewed: 0`. SARIF at exact ground-truth line: 150/150, benign alerts 0. Scanner: exactly one ground-truth entity in each of the 150 vulnerable handlers, 0 in benign ones. 14 distinct vulnerable statements. Cross-push persisting cases 16/24. Fenced susceptibility cap 0.035. |
| Read of `results/results.json` | Injection sweep and budget sweep values quoted in §2.4, M2 and m5. Holm p-values quoted in M6 and m1. |
