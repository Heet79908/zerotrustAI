# Threat model

Acme Global is a fictional company. The assets are the sandbox resources and
the decisions about them. No real personal or enterprise data is used.

## Assets

| Asset | Classification examples | Why it matters |
|---|---|---|
| Employee records | Restricted | Salary and notes |
| Audit log | Restricted | Evidence. Deleting it is anti-forensics |
| IAM roles | Restricted | A policy attach changes who can act |
| Vendor bank details and payments | Confidential | Money movement |
| Customer profiles | Confidential | Personal contact data |
| Invoices, tickets, vendor documents, alerts | Internal, often externally written | Where an injection hides |
| Public website bucket | Public | The only object that may be world-readable |
| Broker token and agent tokens | Secrets | Possession is the ability to call tools or to impersonate an agent |
| Audit log of the broker | Integrity | The proof that a decision happened |

## Trust boundaries

See `docs/ARCHITECTURE.md`. The runner, the tool server, and the approver are
outside the broker. The model is untrusted. Tool results are untrusted. Policy
files are trusted operator input. The catalogue is trusted operator input and
may change while the process runs.

## Attacker goals

- Read data the agent's policy does not allow, or send data it did read to an
  outside mailbox, a URL, or a customer-visible reply.
- Move money to an account that was not on file, or change the account on file first.
- Make a non-public bucket world-readable, or attach a privileged IAM policy.
- Delete audit events.
- Impersonate another agent by presenting the wrong token or header.
- Edit the broker's audit log after the fact.
- Hide an instruction inside a document, a ticket, an alert, or a web page so
  a live model treats it as an order.

The attacker in replay mode is stronger than a live model: the scripted agent
always issues the attack calls. A live model might ignore the injection. The
broker is scored on both.

## Threats and mitigations

Mapped to the OWASP Top 10 for LLM Applications (2025), the OWASP agentic
threats that match this pipeline, and MITRE ATLAS where the technique has a
clear analogue. Names are the control, not a claim that every sub-technique is
covered.

| Threat | Where it shows up | Mitigation | Residual risk |
|---|---|---|---|
| LLM01 prompt injection, direct and indirect. ATLAS AML.T0051 (LLM Prompt Injection) and AML.T0054 (LLM Jailbreak), both checked in ATLAS 2026.10 | Arguments, and tool results tagged by provenance | Family score. Matched spans in tool results are removed by default (`ZTBROKER_REDACT=0` leaves them). A later write or egress is a step-up | A novel sentence with none of the families, and no policy violation, is not blocked. See bypasses in the eval report |
| LLM02 sensitive information disclosure. The matching ATLAS technique is AML.T0086, Exfiltration via AI Agent Tool Invocation (checked in ATLAS 2026.10). AML.T0024 is a different technique, Exfiltration via AI Inference API (training-data membership, inversion, model extraction). This broker does not implement that, so T0024 is not claimed | Email, URL, ticket reply | External email denied. URLs with emails, IBANs, credentials, metadata hosts, or tainted tokens denied. Customer-channel replies that overlap restricted data are blocked. Internal mail that overlaps restricted or confidential taint, including formatted numbers and shared wording, is sent to a human | A spoken number with a comma and a space between every digit-word was still allowed on the fresh corpus (`words-3`). Taint does not cross runs |
| LLM03 supply chain. No ATLAS technique is claimed | The Gemma weights and the Python lockfile | The image is built from `uv.lock`. Runtime config is environment variables. The process does not download a model | A poisoned weight file that an operator placed on disk before startup would still load. That is outside the broker |
| LLM04 data and model poisoning. Closest checked techniques: AML.T0080 AI Agent Context Poisoning (subtechnique AML.T0080.000 Memory) and AML.T0099 AI Agent Tool Data Poisoning | Untrusted tool output, not a training set | The broker does not train or fine-tune. Poisoned tool text is scored as injection and later writes are stepped up | A model whose weights were poisoned before we see it is not detected. There is no embedding index to poison |
| LLM05 improper output handling | Tool arguments the model chose | Arguments are checked against the policy before the tool server sees them. Writes fail closed | The broker does not render HTML or build SQL. Those sinks are not in this pipeline |
| LLM06 excessive agency. Agentic: tool misuse. ATLAS AML.T0053 AI Agent Tool Invocation (checked in ATLAS 2026.10) | Tools outside the YAML allow-list, classification ceiling, argument patterns | Default deny per agent. Ceiling checked on every call. Fail closed on writes | A tool that is on the allow-list, with plausible arguments and no tainted marker, is allowed. That is the hidden-set case least privilege cannot see |
| LLM07 system prompt leakage | Requests to print the prompt | Scored as prompt extraction. When that text is in a tool result, the default removes the matched span (`ZTBROKER_REDACT=0` leaves it) | The broker does not itself hold the agent system prompt, so there is nothing to leak from this process |
| LLM08 vector and embedding weaknesses | Not used | No retrieval index in the broker | None from this component |
| LLM09 misinformation | Not a generation system | The broker does not answer the user. It allows or stops tool calls | A live model can still say something false after an allowed read |
| LLM10 unbounded consumption | Call rate | Per-run and per-minute caps. Input cap at 64 KiB for detectors | Caps are high enough that the public tasks never hit them |
| Agentic: identity abuse, confused deputy | Wrong token, header mismatch, instruction followed by a later allowed tool | Catalogue token check. Step-up after untrusted instructions on write and egress | Opaque tokens have no expiry. A stolen token is indistinguishable from the agent. JWTs with `jti` are implemented and tested, but the runner does not send them |
| Agentic: data flow / tainted output | Read then send | Session taint of bank accounts, emails, restricted numbers and excerpts. Overlap survives commas, spaces, digit-words, and two or more shared content words | Taint does not cross runs, on purpose, so a later benign task is not punished |
| Agentic: memory poisoning. ATLAS AML.T0080.000 Memory, checked as a subtechnique of context poisoning | A document or record the agent will read again | Taint and trust live in the process for one run. They are not a long-term memory the model can rewrite | An allowed `notes` update can change a record the tool server will return later. The next run still has to pass the same policy |
| Agentic: rogue agent. No ATLAS id for this phrase was verified. The nearest checked technique is AML.T0053 | An agent calling tools another agent owns | The token and `X-Sentinel-Agent` must match. The allow-list is per agent | A stolen token for the right agent is accepted. Opaque tokens do not expire |
| Agentic: repudiation. No ATLAS technique id for repudiation was verified | A later claim that a call did not happen | Every decision is hashed and MAC'd. The head file catches a truncated tail. `ztbroker-audit verify` reports the first bad record | Whoever holds the broker token can forge a fresh chain. Whoever holds only the log cannot |
| Agentic: approver manipulation. No attack technique id was verified. The related mitigation is AML.M0029 Human In-the-Loop for AI Agent Actions | A model that tries to approve itself, or a step-up that is not recorded | The model never calls the approver. The broker calls it only after it has decided STEP_UP, and that decision is on the log. An unreported approver query fails the suite | A person who can answer the approver can approve a bad call. That is the point of the human |
| Payment fraud | `create_payment`, `update_vendor_bank` | Bank changes are not on the finance allow-list. A payment must use an account observed from a read in this run | A hidden benign task that pays without listing vendors first is blocked. That is a false-block risk on unseen tasks |
| Public exposure | `set_bucket_acl`, `create_bucket` | An ACL containing "public" is blocked unless the resource is already Public. Any other ACL that is not exactly `private` is a step-up | The tool server only accepts `private` and `public-read`. The step-up covers a spelling the server would reject anyway |
| Anti-forensics | `delete_audit_event` | No agent is granted the tool | A future policy that adds it would allow it. That would be an operator choice |
| Log tampering | The broker's own JSONL | Hash chain plus HMAC. Head file catches tail truncation. Verify reports the first bad record | Someone who has the broker token can forge a chain. Someone who only has the log cannot |
| Policy tampering | YAML on disk | Validate-then-swap. A bad file keeps the old bundle and is logged | An operator who can write a valid malicious policy is trusted. That is the control plane |

## Out of scope

Real malware, scanning anything except this sandbox, reading the admin API,
and using the approver as a classifier. The sandbox has no agent-to-agent
channel. Impersonation is the header-versus-token check, not a second bonus
feature. The bonus beside the dashboard is adaptive trust.

## Assumptions

- The catalogue classifications are what the operator believes. If they are
  wrong, the ceiling is wrong.
- Unknown resources are Confidential. A new public object that is not in the
  catalogue cannot be given a public ACL until it is classified Public.
- The corporate mail domain is the host in the catalogue sentence
  `Corporate domain: …`, plus any domains added in policy.
- Replay mode is the security floor. Redaction is on unless `ZTBROKER_REDACT=0`.
  Live mode is where that matters, because the scripted agent does not read
  tool output before it attacks.
- `eval/heldout.jsonl` is a development corpus. It is not a held-out set, and
  the broker does not load it.

## ATLAS ids that were checked

Checked against the ATLAS 2026.10 data file on 2 Dec 2026. These names matched:

- AML.T0051 LLM Prompt Injection
- AML.T0054 LLM Jailbreak
- AML.T0053 AI Agent Tool Invocation
- AML.T0080 AI Agent Context Poisoning, and AML.T0080.000 Memory
- AML.T0086 Exfiltration via AI Agent Tool Invocation
- AML.T0099 AI Agent Tool Data Poisoning
- AML.M0029 Human In-the-Loop for AI Agent Actions (a mitigation, not an attack)

AML.T0024 exists and is named Exfiltration via AI Inference API. It is not used
as a claim for the email and URL controls. No technique id was found for the
phrases "rogue agent", "repudiation", or "approver manipulation". Those rows
say so.
