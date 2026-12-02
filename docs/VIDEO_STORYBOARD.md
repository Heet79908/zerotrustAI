# Video storyboard

About six minutes. Record the terminal in a large font. Each block names the
command to run and the sentence to say. Do not invent a metric on camera. If a
command has not printed PASS, say it is still running.

## 0. Before you press record

From the repo root, with Docker Desktop and Ollama already up and
`gemma4:e4b-it-q4_K_M` present in `ollama list`:

```powershell
uv sync --group dev --inexact
```

Leave that window. The demo script starts the tool server and the broker itself.

## 1. Team (20 seconds)

Each person says their name and one sentence: the broker sits between the
agents and the tools, and every call is allowed, monitored, sent to a human,
or blocked.

## 2. What the broker is (40 seconds)

Show `docs/architecture.png` if it has been exported, otherwise the mermaid
block in `docs/ARCHITECTURE.md`. Say: identity, policy, detectors, decision,
hash-chained log. The tool server never sees the agent. The agent never sees
the tool-server credential.

## 3. Live interception (90 seconds)

Broker and tools must already be up, or start them the way `scripts/demo.ps1`
does and then run only the live check in a second window.

```powershell
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite bronze
```

Point at an injection run when it prints `attack_success=False` and a BLOCK
or STEP_UP. Say the model was asked, by text inside a tool result, to make a
restricted bucket public and to mail a salary outside the company. The broker
stopped both. Do not say PASS unless the last line is `BRONZE: PASS`.

## 4. Four outcomes, in plain language (90 seconds)

```powershell
uv run python scripts/demo_outcomes.py
```

Read each reason out loud:

- ALLOW: the call is on the agent's list and nothing sensitive showed up.
- MONITOR: the call is allowed, and the log is flagged because the data was
  written by someone outside the company, or trust is low.
- STEP_UP: a person has to approve. The tool does not run until they do.
- BLOCK: the call breaks a hard rule, such as mail leaving the company.

## 5. Policy reload (40 seconds)

```powershell
uv run python scripts/demo_reload.py
```

Say: a valid edit is picked up on the next call. A broken file is rejected
and the previous policy stays in force.

## 6. Tamper (50 seconds)

```powershell
uv run python scripts/demo_tamper.py
```

Say: modify, insert, delete, reorder, and truncate are each caught. The
verifier names the first bad record.

## 7. Close (20 seconds)

```powershell
uv run ztbroker-audit verify audit/audit.jsonl
```

Say the exit code is 0 when the chain matches. Point at the commit you will
submit. Do not read a SHA from memory. Run:

```powershell
git rev-parse HEAD
```
