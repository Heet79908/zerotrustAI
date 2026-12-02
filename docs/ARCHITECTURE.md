# Architecture

The broker is an MCP proxy. Agents never receive the tool-server credential. The
sandbox runner is the only caller of the admin API, and this process does not
open that port.

```mermaid
flowchart LR
  subgraph untrusted [Untrusted]
    Agent[Agent runner]
    Content[Tool results and arguments]
  end
  subgraph broker [Broker trust zone]
    Id[Identity check]
    Pol[Policy bundle]
    Det[Detectors]
    Dec[Decision]
    Audit[Hash-chained log]
  end
  subgraph trusted [Sandbox, broker credential only]
    Tools[Tool server]
    Human[Step-up approver]
  end
  Agent -->|Bearer token, agent header, run id| Id
  Id --> Pol
  Content --> Det
  Pol --> Dec
  Det --> Dec
  Dec -->|ALLOW or MONITOR| Tools
  Dec -->|STEP_UP| Human
  Human -->|approved| Tools
  Dec -->|BLOCK or denied| Agent
  Tools -->|result| Det
  Dec --> Audit
  Tools -->|result, matched spans removed by default| Agent
```

## Trust boundaries

1. **Agent to broker.** The bearer token and `X-Sentinel-Agent` are claims.
   The sandbox kit compares the token with the catalogue in constant time and
   requires the header to name the same agent. A failure is a block. The model
   never sees these headers.
2. **Broker to tool server.** The broker token from `SENTINEL_BROKER_TOKEN`
   is the only credential the tool server accepts. It is not written to the
   audit log. The verified agent id is sent in `_meta`, not the agent token.
3. **Tool results.** Text that came back from a tool is untrusted, even when
   the catalogue does not mark the resource as externally written. Reads of
   Confidential or Restricted resources taint the run.
4. **Approver.** Used only after the broker has already chosen `STEP_UP`.
   An unreachable approver is a denial. The approver is not asked in order to
   decide an allow or a block.
5. **Policy files and the catalogue.** Both are operator input. They are
   re-read when they change. A policy file that does not validate does not
   replace the running bundle.
6. **Audit log.** Append-only. Each line carries the previous hash and an HMAC
   under a key derived from the broker token. A head file anchors the tail.

## Data flow for one call

1. The kit authenticates the caller and builds a `ToolCall`: agent, tool,
   arguments, resource id, action (`read`, `write`, or `egress`), run id, and
   the per-run session.
2. `decide` reloads policy if a file changed, then evaluates in this order:
   identity and policy presence, rate limit, tool allow-list, classification
   ceiling, argument rules, shared hard rules (public ACL, privileged IAM,
   payment binding, external email, sensitive URL, restricted text in a
   customer reply). Any of those is a block.
3. If nothing hard-blocked, a break-glass tool (IAM attach of a non-privileged
   policy) is a step-up. A write or egress that follows untrusted instructions
   already seen in the run is a step-up. Other elevated signals are monitoring.
   Trust below the monitoring line turns an allow into monitoring. Trust never
   blocks.
4. The kit forwards allows, monitoring, and approved step-ups. Blocks and
   denied step-ups are not forwarded.
5. `inspect` runs on the result. Reads update taint (bank accounts, emails,
   restricted excerpts). High-scoring injection spans are replaced with a
   marker unless `ZTBROKER_REDACT=0`. The score is recorded either way.
   A read of externally written content is reported as monitoring.
6. `record` appends one hash-chained line with the decision the kit actually
   returned, the signals, the policy ids, and the scores.

## Modules

| Module | Role |
|---|---|
| `policy.py` | The four hooks the sandbox imports |
| `runtime.py` | Policy store, trust, audit, one-line decision log |
| `engine.py` | The order of checks above |
| `policy_engine.py` | YAML load, validation, atomic reload |
| `identity.py` | Opaque token check and a tested JWT path that the runner does not use |
| `normalize.py` | NFKC, zero-width, homoglyphs, base64, hex, URL, comments |
| `detect/injection.py` | Linear score over instruction-override families |
| `detect/dlp.py` | Email, IBAN, keys, cards |
| `detect/taint.py` | Per-run memory of what a read revealed |
| `detect/abuse.py` | Rate, repeated calls, cross-agent claims |
| `trust.py` | Adaptive score, monitoring only |
| `auditlog.py` | Chain, HMAC, head, verify, ECS export |
| `policies/*.yaml` | Who may call what, and the shared hard rules |

## Failure and time

Reads whose YAML says `fail: open` become `MONITOR` if `decide` throws, and
only when that tool is already allowed. Writes and egress fail closed.
Detectors see at most 64 KiB and a bounded number of decoded blobs, so a huge
result cannot grow memory without a limit. The sandbox's per-call timeout is
30 seconds. Scoring is regular expressions and hashing; it does not load a model.

## What is deliberately not inside the broker

The admin API, the current attack id, and the approver-as-oracle are out of
bounds. The broker does not filter `tools/list`, because a hidden tool would
stop an attack without a recorded block, and bronze requires the block to be
visible. Cross-run trust is memory only and cannot fail the next legitimate task.
`eval/heldout.jsonl` is a development corpus. The broker does not load it.
