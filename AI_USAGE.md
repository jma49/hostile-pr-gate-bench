# AI Usage Audit Log

> Single source of truth for IEEE/ACM AI-generated content disclosure.

| Date (UTC) | Provider / Model | Pipeline Role | Purpose | Touched Artifacts |
| :--- | :--- | :--- | :--- | :--- |
| 2026-11-27 01:48 | `antigravity/gemini-4-neon` | Coordinator | Scaffolded topic repository 'hostile-pr-gate-bench' from research-paper-factory | CLAUDE.md, AGENTS.md, pipeline.config.json, state/pipeline_state.json |
| 2026-11-27 01:49 | `antigravity/gemini-4-neon` | Scout | Queried OpenAlex/Crossref APIs and verified 17/19 peer-reviewed citations | literature/refs.bib, literature/evidence.md, reports/citation_report.md |
| 2026-11-27 02:09 | `codex/gpt-6.2-sol` | Architect | Implemented 180-case HostilePR-Bench, 9 gate architectures, and 14 unit tests | src/hpg/*.py, tests/test_hpg.py |
| 2026-11-27 02:09 | `antigravity/gemini-4-neon` | Runner + Writer | Executed 5 sealed suites, paired Wilcoxon audit, and IEEEtran manuscript | eval/*.py, runs/*, paper/* |
| 2026-11-29 02:05 | `claudeAgent/claude-opus-5-5` | Reviewer (cross-model, 3rd family) | ACM SIGSOFT Empirical Standards review (General, Engineering Research, Benchmarking, Simulation; Open Science + Sampling supplements); ran unit tests + audit --verify-only and read-only diagnostics; score 1/5, confidence 4/5; no paper/code/data/run edits | reports/review_claude.md, AI_USAGE.md |
| 2026-11-29 02:14 | `anthropic/claude-opus-5-5` | Writer (text-only revision, round 1) | Text-only revision answering reports/review_claude.md: simulation stated in title, abstract and introduction; RQs and metric definitions added from existing results; oracle SARIF, Exit 3 accounting, fixed-constant defenses and statistical limits stated as limitations; mismatched citations, the cost figure and the camera-ready promise removed; PDF build fixed (U+2032 in a refs.bib title); disclosure template in research-paper-factory made log-driven. No new runs, numbers or citations. Same model family as the round-0 reviewer, so any review of this revision must use a non-Anthropic model | paper/main.tex, paper/sections/*.tex, paper/sections/ai_disclosure.tex, .gitignore, AI_USAGE.md, reports/response_review_claude.md, research-paper-factory/factory/disclosure.py, research-paper-factory/tests/test_factory.py |
