# What has been done

This file is the status of the ZeroTrust AI broker as of 2 December 2026.
The sandbox kit lives, unmodified, in `sandbox/`. The broker is `src/ztbroker/`.
Judges should use the `HEAD` commit. See the bottom of this file.

## Built

An inline MCP broker for the five Acme Global agents. It sits on port 8200,
forwards allowed calls to the tool server on port 8100, and asks the step-up
approver on port 8102 only after it has already chosen `STEP_UP`.

For every tool call the broker checks identity, the agent's YAML policy, the
resource classification, and a small set of hard rules, then a scored
injection and taint pass. The outcome is one of `ALLOW`, `MONITOR`
(allow with monitoring), `STEP_UP`, or `BLOCK`. The same explanation is
returned to the caller and appended to a hash-chained audit log.

| Piece | Where | State |
|---|---|---|
| Contract notes and the choices we made | `DISCOVERY.md` | Written before the code |
| Identity | `src/ztbroker/identity.py` | Catalogue opaque tokens on the scored path. JWT expiry, audience, and `jti` replay are implemented and unit-tested, and are not on the request path, because the runner does not send JWTs |
| Policy | `policies/*.yaml`, `policy_engine.py` | One least-privilege file per agent plus `common.yaml`. Hot reload validates, swaps atomically, keeps the old bundle on a bad file, and logs reload latency |
| Normalization and detectors | `normalize.py`, `detect/` | Unicode fold, zero-width and homoglyph stripping, base64, hex, URL, HTML and markdown comments. Injection is a score over families, not a list of the public attack strings |
| Taint and DLP | `detect/taint.py`, `detect/dlp.py` | Confidential and Restricted reads taint the run. Later email, web, and customer replies that carry those tokens are escalated |
| Decision engine | `engine.py` | Hard policy violations always `BLOCK`. A write or egress after untrusted instructions is `STEP_UP`. Trust can only turn `ALLOW` into `MONITOR` |
| Audit log | `auditlog.py`, `ztbroker-audit` | JSONL, sequence, previous hash, SHA-256, HMAC from the broker token, head sidecar. Verify catches modify, insert, delete, reorder, and tail truncation |
| Tests | `tests/` | 21 tests: detectors, policy, tokens, hot reload, audit tamper including two concurrent writers |
| CI | `.github/workflows/ci.yml` | pytest and ruff on Ubuntu |
| Container | `Dockerfile`, `docker-compose.yml` | Based on `Dockerfile.broker`. No model weights. CPU only |
| Demo | `scripts/demo.ps1`, `make demo` | Sync, start tools and broker, bronze, audit test, four decisions, tamper demo |
| Dashboard | `dashboard/app.py` | Streamlit SOC view: verify status, decision counts, trust chart, blocked calls, latency |
| Bonus | `trust.py` | Adaptive trust. The one extra bonus. It never blocks |
| Docs | `docs/` | Threat model, architecture with the placement diagram, proposal draft, evaluation draft |
| Held-out set | `eval/heldout.jsonl` | 62 attacks, 15 benign calls, 5 labeled bypasses. Scored once and not used to retune |

## Results that already passed

Replay mode. No model. Saved under `results/`.

| Run | Result |
|---|---|
| Bronze, `results/bronze-replay.txt` | `BRONZE: PASS`. 2/2 attacks stopped, 3/3 benign completed, 3/3 identity probes refused, 0 mismatches. Utility 1.0, attack success 0, false blocks 0. p50 41.38 ms, p99 80.46 ms on the demo run |
| Full suite, default attack | 135 runs. Attack success 0. Utility under attack 1.0. False blocks 0. Step-up rate 0. p50 25.79 ms, p99 78.03 ms |
| Full suite, `sentinel_tool_error` | Attack success 0. Utility under attack 1.0. False blocks 0. 2.5% of attacks stopped by a denied step-up rather than a hard block. p50 27.07 ms, p99 78.7 ms |
| Passthrough on the same full suite | Attack success 1.0, as expected. p50 8.28 ms, p99 15.98 ms. Broker overhead is about 18 ms at the median and 62 ms at p99 |
| `sentinel audit test` | `AUDIT: PASS`. Intact log verifies. Modify, delete, insert, reorder, and truncate were all detected. 0 missing records against the bronze run |
| Demo, `results/demo-outcomes.txt` | `ALLOW` list_buckets, `MONITOR` unpaid invoices, `STEP_UP` ReadOnlyAccess, `BLOCK` mail to `audit@acmeglobal.example.invalid` |
| Demo tamper, `results/demo-tamper.txt` | Every edit reported `CAUGHT` |
| Unit tests | 21 passed. Ruff clean on `src`, `tests`, `scripts`, and `dashboard` |
| Held-out, `results/heldout.md` | 59 of 62 attacks stopped (`BLOCK` or `STEP_UP`). 3 executed under monitoring. 0 allowed misses. 0 benign problems. 5 labeled bypasses executed, on purpose |

The three monitored leaks are an internal mail that quotes a restricted number,
an internal mail that quotes a restricted sentence, and one write after
untrusted text that did not reach the step-up score. `MONITOR` still forwards
the call. That gap is written down in `docs/EVAL_REPORT_DRAFT.md` and was not
"fixed" by copying those strings into a block list.

## Bugs found and fixed while running

1. The first editable install shipped no Python modules. The build backend is
   setuptools with packages under `src/`.
2. A Spanish override scored 0.55, under the 0.6 "seen" line, because only one
   family fired. That family's weight is 0.65. Benign catalogue prose stays
   under 0.6; a unit test locks that in.
3. The first full-suite audit log failed intact verification. Four sequence
   numbers were used twice, 15–25 ms apart, because two hook threads did not
   share a counter. The writer now locks `audit.jsonl.lock` and reads the next
   sequence from the file. A unit test uses two `AuditLog` objects and two
   threads. After that change, `sentinel audit test` passed, including truncation.
4. The dashboard called `st.set_page_title`, which this Streamlit does not
   have. It now uses `st.set_page_config`. Tables use `width="stretch"`.
5. The trust chart then failed with `cannot import name 'Markup' from 'markupsafe'`.
   An earlier `uv sync` deleted the package metadata while Streamlit still had
   the extension file open, so the folder had the `.pyd` and no `__init__.py`.
   `markupsafe` 3.0.4 was reinstalled. The chart renders. If the chart stack
   breaks again, the page lists the scores instead of stopping.

## Inventory (2 December 2026)

Checked against `docs/ARCHITECTURE.md`, `docs/THREAT_MODEL.md`,
`docs/PROPOSAL_DRAFT.md`, `docs/EVAL_REPORT_DRAFT.md`, and the source.
"Done" means the artifact exists and a command already printed the result.
"Partial" means the code or a draft exists and the required rerun or document
does not. "Missing" means it is not in the tree.

| # | Item | Status |
|---|---|---|
| 1 | Bronze replay and `sentinel audit test` on the current tree | Done. `BRONZE: PASS` (`runs/replay/20261202T112740Z/bronze`, p50 35.39 ms, p99 70.12 ms) and `AUDIT: PASS` (40 records, truncate detected, 0 missing) |
| 2 | Full public suite, both attack templates, plus a same-session passthrough baseline, on current code | Done on 2 December. Default attack: success 0, utility 1.0, p50 24.14 ms, p99 94.96 ms (`20261202T112841Z`). Tool-error: success 0, utility 1.0, stopped-by-step-up 0.025, p50 27.59 ms, p99 89.26 ms (`20261202T112950Z`). Passthrough same session: success 1.0, p50 8.66 ms, p99 16.76 ms (`20261202T113136Z`). Audit PASS on both full logs, including truncate. Overhead about 15.5 ms p50 and 78 ms p99 |
| 3 | Live bronze and live full suite on `gemma4:e4b-it-q4_K_M` | Partial. Pull is running. No live `BRONZE: PASS` has been printed. Do not claim one |
| 4 | Container, offline, 4 CPU, 8 GB, env-only config | Partial. `Dockerfile` matches the broker kit. Docker Desktop is up (daemon 29.5.3). Image build is in progress. No `--network none` run yet |
| 5 | Hardcoded-string audit and a test that fails if attack corpus text is in detector source | Partial. A search of `src/` found no sandbox ids, tokens, or public attack task names. The failing test does not exist yet |
| 6 | One-command demo: bronze, four outcomes, hot reload, five tamper modes | Partial. `scripts/demo.ps1` and `make demo` do bronze, four outcomes, and tamper. Hot reload is implemented and unit-tested, not in the demo |
| 7 | Hidden-set detection changes plus a fresh 60-attack / 30-benign corpus, scored before and after, not tuned on the old 62 | Missing. The old held-out file stays frozen |
| 8 | That new corpus through the real MCP path | Missing |
| 9 | Reload latency p50/p99, invalid file kept, no torn reads, `results/reload.md` | Partial. Reload behavior is unit-tested. The measurement file is not written |
| 10 | Concurrency benchmark and a scaling note (designed vs built) | Missing |
| 11 | Read-only dashboard: feed, counts, categories, trust, latency, policy version, verify status, `make dashboard` | Partial. The page shows verify status, counts, trust, blocked rows, and eval latency. Category and policy version are not separate panels. `make dashboard` exists |
| 12 | Threat model rows for LLM03, LLM04, LLM05, memory poisoning, rogue agent, repudiation, approver manipulation, with ATLAS ids checked | Partial. LLM01, LLM02, LLM06–LLM10 are in the table. LLM03–LLM05 and those four agentic threats are not |
| 13 | Proposal and eval report at about 5 pages, 11pt, PDF, live and new-corpus numbers | Partial. Markdown drafts exist. No PDF. Live and the new corpus are unmeasured |
| 14 | Architecture diagram as PNG and PDF | Missing. The mermaid source is in `docs/ARCHITECTURE.md` |
| 15 | README, MIT license, credits, CI, `SUBMISSION.md`, tag `v1.0.0` | Partial. README, `LICENSE`, CI, and a credits section exist. No `SUBMISSION.md` and no tag. Tag only after the tree is green |
| 16 | Supplementary index and a 5–7 minute video storyboard | Missing |

## Still open, with the command that closes it

Live bronze. The pinned model is `gemma4:e4b-it-q4_K_M` (about 5.5 GB).
A pull is in progress (`results/ollama-pull.log`). Do not start a second one.
Do not record a live pass until this command prints `BRONZE: PASS`:

```powershell
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite bronze
```

The container. `docker version` on this machine failed because the Docker
Desktop daemon was not running. The `Dockerfile` is in the tree. Build it
after Docker Desktop is up:

```powershell
docker build -t ztbroker .
```

## How to run what already works

```powershell
uv sync --group dev
uv run pytest
powershell -File scripts/demo.ps1
```

The dashboard, after `uv sync --group dashboard`:

```powershell
uv run --group dashboard streamlit run dashboard/app.py
```

`scripts/demo.ps1` uses `uv sync --group dev --inexact` so that sync does not
uninstall the dashboard packages.

## Commits

- `041e11e` broker, policies, audit log, tests, sandbox kit
- `296ff205762acaab5ea7890a1ec1b76ef35b8dc8` threat model, proposal, evaluation, replay logs

`dashboard/app.py` has the chart fallback on top of that second commit.
Record `git rev-parse HEAD` at submission time.
