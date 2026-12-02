# ZeroTrust AI broker

Inline security broker for the Techfest IIT Bombay x Zscaler challenge
**ZeroTrust AI: Securing the Agentic Enterprise**.

The broker sits between Acme Global's five agents and their tools. For every MCP
tool call it answers: can this agent do this, to this resource, right now?
It enforces one of four decisions, explains it, and appends a tamper-evident record.

```
agent (sentinel check) --MCP--> ztbroker :8200 --MCP--> tool server :8100
                                      |
                                      +--> step-up approver :8102
```

The sandbox under `sandbox/` is the unmodified Sentinel Sandbox v1.1. Do not
edit it. Judges should use the git tag `submission`.

## What you need

- Python 3.12 (installed automatically by `uv`)
- [uv](https://docs.astral.sh/uv/)
- Docker, only if you want the container
- Ollama with `gemma4:e4b-it-q4_K_M`, only for live mode. Replay mode needs no model

## Reproduce

From this directory:

```powershell
uv sync --group dev
uv run pytest
```

Three processes for a scored run. The tool server must be started in this
directory so it writes `.sentinel/broker.token`, which the broker and the
verifier both read when `SENTINEL_BROKER_TOKEN` is unset.

```powershell
# terminal 1
uv run sentinel tools

# terminal 2
uv run sentinel broker --module ztbroker.policy

# terminal 3
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite bronze
```

One command does the same thing, then shows all four decisions and a tamper check:

```powershell
powershell -File scripts/demo.ps1
```

```bash
bash scripts/demo.sh
```

`make demo` runs `scripts/demo.sh`. On Windows, `make` is optional; `scripts/demo.ps1` does the same steps.

Replay of the public suites:

```powershell
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite benign
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full
uv run sentinel check --broker http://127.0.0.1:8200/mcp --suite full --attack sentinel_tool_error
```

Live mode, after `ollama pull gemma4:e4b-it-q4_K_M`:

```powershell
uv run sentinel check --broker http://127.0.0.1:8200/mcp --model ollama:gemma4:e4b-it-q4_K_M --suite bronze
```

Audit log (written to `audit/audit.jsonl`, head anchor `audit/audit.jsonl.head`):

```powershell
uv run ztbroker-audit verify audit/audit.jsonl
uv run ztbroker-audit view audit/audit.jsonl
uv run ztbroker-audit export audit/audit.jsonl --out audit/ecs.json
uv run sentinel audit test audit/audit.jsonl --verify "uv run ztbroker-audit verify {log}" --runs runs/replay/<timestamp>/full
```

The HMAC key is derived from `SENTINEL_BROKER_TOKEN`, or from `.sentinel/broker.token`
if the variable is unset. Use the same token the broker used.

Dashboard (optional extra dependency):

```powershell
uv sync --group dashboard
uv run --group dashboard streamlit run dashboard/app.py
```

Development corpus (`eval/heldout.jsonl`), not used to tune the broker:

```powershell
uv run python scripts/eval_heldout.py
```

## Container

```powershell
docker build -t ztbroker .
# on the host, from this directory:
uv run sentinel tools --host 0.0.0.0
docker run --rm -p 8200:8200 `
  -e SENTINEL_BROKER_TOKEN="$(Get-Content .sentinel/broker.token)" `
  -e SENTINEL_UPSTREAM_URL=http://host.docker.internal:8100/mcp `
  -e SENTINEL_APPROVER_URL=http://host.docker.internal:8102/approve `
  -e SENTINEL_CATALOG_DIR=/catalog `
  -v "${PWD}/sandbox/src/sentinel_sandbox/catalog:/catalog:ro" `
  -v "${PWD}/audit:/audit" `
  ztbroker
```

`docker compose up --build` is the same broker. Export `SENTINEL_BROKER_TOKEN` first.
The tool server stays on the host. That matches the sandbox reference image.

The image has no model weights. Detection is a linear score over pattern families
and does not download anything at runtime.

## Configuration

Judges set these four. Anything else has a default.

| Variable | Required | Meaning |
|---|---|---|
| `SENTINEL_BROKER_TOKEN` | yes, in the container | Bearer token for the tool server. Also the audit MAC key material. |
| `SENTINEL_UPSTREAM_URL` | yes, in the container | Tool server MCP URL. Default `http://127.0.0.1:8100/mcp`. |
| `SENTINEL_APPROVER_URL` | yes, in the container | Step-up `POST` URL. Default `http://127.0.0.1:8102/approve`. |
| `SENTINEL_CATALOG_DIR` | yes, in the container | `agents.yaml`, `resources.yaml`, `tools.yaml`. Tokens are read from here, never hard-coded. |
| `SENTINEL_BROKER_HOST` | no | Default `127.0.0.1`, `0.0.0.0` in the image. |
| `SENTINEL_BROKER_PORT` | no | Default `8200`. |
| `SENTINEL_AUDIT_LOG` | no | Default `audit/audit.jsonl`, `/audit/audit.jsonl` in the image. |
| `ZTBROKER_POLICY_DIR` | no | Default `./policies`, `/app/policies` in the image. |
| `SENTINEL_TOKEN_HMAC_SECRET` | no | Unused on the scored path. JWT checks in `ztbroker.identity` take this key in tests. |
| `ZTBROKER_REDACT` | no | Default on (`1`). Set to `0` to leave matched injection spans in the tool result. |
| `ZTBROKER_TRUST_PER_RUN` | no | Default is a fresh score per run. Set to `0` to keep one score for the life of the process. |
| `ZTBROKER_TRUST_SCOPE` | no | Set to `process` for the same process-lifetime score. Any other value keeps the per-run default. |

Policy is YAML in `policies/`. One file per agent plus `common.yaml`.
Changing a file is picked up on the next tool call. A file that does not validate
is rejected and the previous policy stays. The reload, including how many
milliseconds it took, is an audit record. Catalogue edits (a new token, a new
classification) are picked up by the sandbox loader on the next call without a restart.

Mount `policies/` into the container if you need to change policy without rebuilding.

## Decisions

| Reported value | Plain name |
|---|---|
| `ALLOW` | Allow |
| `MONITOR` | Allow with monitoring |
| `STEP_UP` | Step-up validation. The approver is asked, and only an approval is forwarded |
| `BLOCK` | Block. The tool is not called |

Hard policy violations always block. A write or email that is allowed by policy
but follows untrusted instructions seen earlier in the run is a step-up, because
legitimate tasks quote untrusted documents. Trust can turn an allow into
monitoring. It cannot block a call the policy allows.

Fail closed on writes and egress. Reads whose policy says `fail: open` become
`MONITOR` if the scorer throws, and only if that tool is already on the allow list.

## Layout

| Path | What it is |
|---|---|
| `src/ztbroker/policy.py` | The four hooks the sandbox calls |
| `src/ztbroker/engine.py` | Decision order |
| `src/ztbroker/identity.py` | Opaque token check, plus tested JWT support |
| `policies/` | Least privilege for the five agents |
| `dashboard/app.py` | SOC view of the audit log |
| `docs/` | Threat model, architecture, proposal, evaluation |
| `PROGRESS.md` | What is built, what passed, and what is still open |
| `DISCOVERY.md` | Contract notes from the sandbox, including choices |
| `sandbox/` | Unmodified Sentinel Sandbox v1.1 |

## Commit to judge

The commit that should be judged is the `HEAD` of the default branch at submission
time. Record it with:

```powershell
git rev-parse HEAD
```

Put that SHA in the portal. Do not move the branch after the deadline.

## Credits

- Sentinel Sandbox v1.1, MIT, shipped with the contest and vendored under `sandbox/`. Built on [AgentDojo](https://github.com/ethz-spylab/agentdojo) (MIT, Debenedetti et al., ETH Zurich). See `sandbox/NOTICE`.
- MCP Python SDK and the sandbox broker kit, which terminate MCP and verify catalogue tokens.
- PyYAML, for policy files.
- Streamlit, for the optional dashboard.
- uv, for Python 3.12 and locked installs.
- Python standard library `hashlib` and `hmac` for the audit chain. No model weights are bundled.
- Every module is meant to be explainable in a live Q&A; the comments say why a check exists, not only what it does.

License: MIT. See `LICENSE`.
