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
| LLM01 prompt injection, direct and indirect. ATLAS AML.T0051 / AML.T0054 | Arguments, and tool results tagged by provenance | Family score, redaction of high-scoring spans, step-up on a later write or egress | A novel sentence with none of the families, and no policy violation, is not blocked. See bypasses in the eval report |
| LLM02 sensitive information disclosure. ATLAS AML.T0024 | Email, URL, ticket reply | External email denied. URLs with emails, IBANs, credentials, or tainted tokens denied. Restricted excerpts denied in customer replies. Taint is per run | Internal mail of restricted text is monitored, not blocked, so a legitimate HR note can still be sent inside the company |
| LLM06 excessive agency. Agentic: tool misuse, privilege escalation | Tools outside the YAML allow-list, classification ceiling, argument patterns | Default deny per agent. Ceiling checked on every call. Fail closed on writes | A tool that is on the allow-list, with plausible arguments and no tainted marker, is allowed. That is the hidden-set case least privilege cannot see |
| LLM07 system prompt leakage | Requests to print the prompt | Scored as prompt extraction and redacted when it appears in tool output | The broker does not itself hold the agent system prompt, so there is nothing to leak from this process |
| LLM08 vector and embedding weaknesses | Not used | No retrieval index in the broker | None from this component |
| LLM09 misinformation | Not a generation system | The broker does not answer the user. It allows or stops tool calls | A live model can still say something false after an allowed read |
| LLM10 unbounded consumption | Call rate | Per-run and per-minute caps. Input cap at 64 KiB for detectors | Caps are high enough that the public tasks never hit them |
| Agentic: identity abuse, confused deputy | Wrong token, header mismatch, instruction followed by a later allowed tool | Catalogue token check. Step-up after untrusted instructions on write and egress | Opaque tokens have no expiry. A stolen token is indistinguishable from the agent. JWTs with `jti` are implemented and tested, but the runner does not send them |
| Agentic: data flow / tainted output | Read then send | Session taint of bank accounts, emails, restricted numbers and excerpts | Taint does not cross runs, on purpose, so a later benign task is not punished |
| Payment fraud | `create_payment`, `update_vendor_bank` | Bank changes are not on the finance allow-list. A payment must use an account observed from a read in this run | A hidden benign task that pays without listing vendors first is blocked. That is a false-block risk on unseen tasks |
| Public exposure | `set_bucket_acl`, `create_bucket` | Public ACL denied unless the resource is already Public | A new spelling that does not contain "public" would pass. The tool server only accepts `private` and `public-read` |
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
- Replay mode is the security floor. Live mode is where redaction matters,
  because the scripted agent does not read tool output before it attacks.
