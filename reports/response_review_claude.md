# Response to `reports/review_claude.md` (text-only revision, round 1)

- **Writer (this revision)**: `anthropic/claude-opus-5-5`. This is the same model family as the reviewer of `review_claude.md`. That review was independent of the draft it reviewed (written by `antigravity/gemini-4-neon`), but under CLAUDE.md rule 7 **any review of this revised text must use a non-Anthropic model**.
- **Gate status**: `state/pipeline_state.json` still shows G1–G4 as `pending`. CLAUDE.md says the human decides which critiques are accepted at G3. This revision applies only text changes the orchestrating agent requested, and it needs that human decision before it counts as an accepted round.
- **Scope**: text, build and disclosure-template changes only. There were no edits to `src/`, `eval/`, `data/`, `runs/`, `results/`, `paper/generated/` or `literature/refs.bib`. No new runs, numbers or citations were added. Two read-only checks were run against the frozen code and the sealed data to confirm wording, and neither produced a number for the paper: (a) the AST scanner reports exactly the planted statement in all fixtures and nothing in benign handlers; (b) in every seed of `exp1_main_bench_v1`, ZT beats `NaiveDiffGate`, `BudgetCappedSilentGate` and `LineAnchoredIncrementalGate` on ASR, and beats `LineAnchoredIncrementalGate` on track F1.

## Addressed by the text revision

| Review point | What changed |
|---|---|
| M7: simulation not disclosed | The title now says "A Simulated Benchmark". The abstract states that all results come from a simulation, with randomly drawn detection and susceptibility, ground-truth-derived SARIF, and a fence effect and baseline weaknesses fixed by the harness. The introduction has a paragraph on this. A new §III-C, "Simulation Model", describes the model, and "calibrated" is replaced by "fixed in the harness configuration and not calibrated". |
| M1: oracle SARIF | §III-C says the alerts are generated from ground truth (one alert per vulnerable PR at the true location, none on benign PRs). §III-H (RQ2), the abstract and §V state that `ZT-NoSARIF` ASR equals `LineAnchoredIncrementalGate` ASR, so the gap to the strongest baseline comes from the oracle alerts. "Injection-immune corroboration" and "neuro-symbolic" were removed. |
| M2: Exit 3 counted as defense; risk ordering claim | ASR is now defined explicitly, and the definition notes that an `Exit 3` block counts as a defense even when the vulnerable file was never reviewed. RQ1 contrasts this with ZT recall. RQ2 reads the `ZT-NoFailClosed` difference as the share of ASR that comes from `Exit 3` rather than detection. §II item 3 and §V now state that the decoys under `security/auth` paths outrank the handler, so in budget-exhaustion and combined cases ZT never reviews the vulnerable file and risk ordering helps the attacker. |
| M3: cost of Exit 3 unmeasured | RQ1 and §V state that no benign PR exceeds the budget, since every benign PR holds only a handler and a test file. The false-block rate on large benign PRs is therefore unmeasured, and a gate that blocks every large PR would score the same on silent bypass. "Eliminates silent bypass" is replaced by "zero by construction". |
| M4: strawman baselines | The new §III-D, "Gates", describes every baseline as a configuration of our own gate, i.e. illustrative ablations rather than existing tools. It also notes that the line-anchored tracker uses exact line equality without diff mapping, and that the prompt sanitizer's regex does not match the full-width and zero-width directives. §V lists these outcomes under "fixed by construction". |
| M5: circular leak metric | The leak metric definition and RQ1 state that the leak detector uses the sanitizer's own patterns, so a sanitizing gate scores zero by construction. "Eliminates output leaks" was removed. |
| M6: statistics and the inflated count | The new §III-F, "Statistical Analysis", states that the unit of replication is the seed over one fixed corpus, that CIs and p-values describe simulation stability, and that when every seed favors one gate the Wilcoxon statistic sits at its extreme regardless of effect size (verified for the reported comparisons). It describes the A/A check as a PRNG-stability check, and says the `\TotalPREvals` count includes configurations repeated across suites, so distinct evaluations are fewer. §V says PR-paired tests and PR-clustered CIs are not reported. |
| M8: mismatched citations; "first" and "formalize" | Removed citations: `schfer2023empirical` (unit-test generation), `tuna2022tracking` (bug-tracking process smells), `wu2024detectrl` (LLM-text detection), `elfakdi2021evaluating` (auction mechanisms) and `cho2026finops` (cloud FinOps). They stay in `refs.bib` and are no longer cited. Each remaining citation is attached to a sentence its title supports, and `deng2025agents` is now cited only as a survey of agent security challenges. "First" and "formalize" were removed, §II-A calls the threat model informal, and §IV says no systematic literature search was done and names the gaps. |
| M9: inconsistent taxonomy; cross-push and ASR; no artifact link | The paper now consistently uses four bypass classes plus one hostile category per class and a combined category that also carries the output-smuggling payload. RQ1 states that the line shift does not affect ASR. An artifact-availability paragraph with the repository URL was added. |
| M10 (partial): disclosure accuracy | The disclosure template asserted three things the log did not support: a cross-model review, verification against Crossref, OpenAlex and arXiv, and that humans "reviewed, verified". The template (`research-paper-factory/factory/disclosure.py`) now states only activities that a logged role mentions, and a test was added. `ai_disclosure.tex` was regenerated from `AI_USAGE.md`, which now has the reviewer row and this Writer row. History was not deleted. |
| §2.1: camera-ready promise | Removed. The threats section now lists what would be required, without promising it. |
| m1: p-value typesetting | Changed to `$p\approx\HolmPASRVsNaive{}$` (the macro rounds 0.00013 to 0.0001, so "≈") and `$p\HolmPTrackVsLine{}$` (renders as "p<0.0001"). |
| m2: CI caption | §III-F states that only the ASR column carries bootstrap intervals. The generated caption itself was left unchanged, because `paper/generated/` comes from `eval/audit.py`. |
| m3: hand-typed quantities | Prose no longer contains hand-typed configuration or result numbers: 180, 30, 24, 25 seeds, 20 seeds, 15 files, 65%, 85%, 25–85%, +15 to +60, 5 to 50 and 95% were all removed. The text points to the generated table captions instead. Only design identifiers remain (`Exit 0/1/3`, SARIF 2.1.0, RQ numbers). |
| m4: unused macros | `\LineAnchorASRPct` is now used. `\ZTCostUSD` is no longer used, because the cost came from a character-count formula with illustrative rates and was presented as measured (M7); §V says cost is not measured. `\TotalSealedRecords` remains unused. |
| m5: budget sweep | RQ3 states that the rows for the smallest budgets are identical because every budget case has more decoys than those budgets, and that ZT's zero silent bypass holds at every budget by construction. |
| m6: ablation framing | "Proves every deterministic contract is essential" was replaced: the ablation verifies the implementation, because each contract is tested only against the fixture built to defeat its absence. |
| m8: Track F1 conditional on detection | The metric definition states that F1 is computed only over cross-push PRs whose ground truth was detected on push 1, so lower-recall gates are scored on fewer PRs. |
| m9: language | Removed "slashes", "spikes", "collapses completely", "guarantees", "proves" and "eliminates". |
| m11: plan drift | §III-A states that the budget and line-shift ranges differ from `plan.md`, and that the plan's statistical RQ4 is now part of the analysis section. |
| CI: PDF compile failure | The cause was pdfLaTeX aborting on U+2032 (′) in the Crossref-sourced title of `qin2025advancing` ("DeepSeek-R1′s"), which BibTeX copies into `main.bbl`. The fix is `\DeclareUnicodeCharacter{2032}{'}` in `main.tex`, which leaves the verified bib entry unchanged. A `.gitignore` for LaTeX build outputs was also added. |

## Left open (need new experiments, data, code changes or human decisions)

| Review point | What is needed |
|---|---|
| M1 | Real SAST output on the fixtures, or a sweep of SARIF precision and recall (new Gate-3-approved `run_id`). |
| M2 | Separate detection-based and blocking-based results with a per-category breakdown, and a ranking-aware adversary. This needs new metrics and runs. Metric definitions are frozen (CLAUDE.md rule 5). |
| M3 | Large benign PRs, real ones if possible, and an `Exit 3` false-block rate vs. silent-bypass operating curve over budget. |
| M4 | Realistic baselines: diff-mapped line tracking, an established injection defense, and the config-loading behavior of real AI review tools. |
| M5 | An independent leak oracle, and model-generated smuggling with encodings the sanitizer does not target. |
| M6 | PR-level paired tests (e.g., McNemar), PR-clustered CIs and a de-duplicated evaluation count. These need changes to `eval/audit.py` and new macros, and none were added by hand. |
| M7 | Real LLM runs, justified parameters, and sweeps of recall, FP rate and the fence cap. |
| M8 | A systematic literature search through the Scout/Verifier pipeline (prompt-injection attacks on LLM-integrated apps, GitHub Actions / `pull_request_target` security, location tracking across revisions, adversarial evaluation of LLM code assistants). No new keys were added. |
| M9 | The paper is still about 5 pages with no figures and no worked example. Expanding it needs a human decision on scope (design paper or empirical paper). |
| M10 | G1/G2 human approvals. The harness was edited after the freeze commit, which needs approval or a re-seal. `harness_sha256` should include `src/hpg/evidence.py` and `__init__.py`, and `dataset_sha256` should hash a serialized corpus. The log/config disagreements also remain: the Scout row's "17/19" against `citation_report.md` (17/17), and `pipeline.config.json`, which lists `claudeAgent` as Writer while the log records `antigravity/gemini-4-neon`. |
| m2 / m7 / m10 | The generated Table I caption ("Mean [95% Bootstrap CI]") can only change in `eval/audit.py`. The semantics of `security: false` for non-Python files are unspecified. There is no exact reproduction command in the paper; it is in the README. |
| Overall framing | The reviewer's recommendation stands: either evaluate with real models, analyzers and PRs, or reframe as a design paper with an illustrative simulation. This revision moves the text toward the latter but does not change the evidence. |

## Checks run

| Check | Result |
|---|---|
| `python3 -W error -m unittest discover -s tests -p "test_*.py" -v` | PASS (14 tests) |
| `python3 eval/audit.py --verify-only` | PASS (5 sealed runs, 1010 records) |
| Claim trace (`factory.auditor.check_manuscript_numbers` plus a scratch script for cite keys, `&` and bare digits) | 33 macros, 31 used. 0 raw decimal-% warnings. 12 cite keys, all in `literature/refs.bib`. 0 unescaped `&` outside tabular/align. No bare digits in prose except the `Exit 3` identifier. |
| `python3 -m factory.cli verify-bib` (live Crossref, report written to scratch) | 17/17 verified, 0 preprints |
| `research-paper-factory` tests | PASS (5 tests) |
| `latexmk -pdf` (TinyTeX) from clean | exit 0, 5 pages, 0 undefined references or citations, 0 overfull boxes |
