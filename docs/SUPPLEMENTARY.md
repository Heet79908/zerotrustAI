# Supplementary materials

| Item | Where | Status |
|---|---|---|
| Architecture | `docs/ARCHITECTURE.md` | mermaid source. PNG and PDF export: not produced yet |
| Threat model | `docs/THREAT_MODEL.md` | includes LLM03–LLM05 and the agentic rows. ATLAS ids checked 2 Dec 2026 |
| Proposal | `docs/PROPOSAL.md` and `docs/PROPOSAL.pdf` | 4 pages, A4, 11pt |
| Evaluation | `docs/EVAL_REPORT.md` and `docs/EVAL_REPORT.pdf` | 3 pages, A4, 11pt |
| Fresh corpus | `eval/fresh.jsonl`, `results/fresh-before.md`, `results/fresh-after.md` | 60 attacks, 31 benign. Before 39 stopped, after 59 stopped, one ALLOW miss (`words-3`), no benign stop |
| Held-out re-score | `results/heldout.md` | 61 of 62 stopped after the taint change. Not used to change a threshold |
| Replay evidence | `results/bronze-after-taint.txt`, `results/full-after-taint-important.txt`, `results/full-after-taint-tool-error.txt` | bronze PASS. Both full templates attack success 0. Tool-error file may still be UTF-16 until converted |
| Audit evidence | `results/audit-test-after-taint.txt`, `results/audit-test-full-after-taint.txt`, `results/audit-test-full-tool-error-after.txt` | AUDIT: PASS |
| Live | `results/bronze-live.txt` | run started. No PASS printed yet |
| Video storyboard | `docs/VIDEO_STORYBOARD.md` | commands in order |
| Container check | `scripts/container_check.ps1` | not run |
