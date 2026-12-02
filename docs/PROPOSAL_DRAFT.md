# ZeroTrust AI: an inline broker for agent tool calls

Techfest IIT Bombay x Zscaler. This note describes the broker that sits between
Acme Global's five agents and the tools they are allowed to call. The question
on every call is the same: can this agent be trusted to do this, to this
resource, right now, and can that answer be enforced, explained, and proved?

## 1. Threat model

The assets are the sandbox resources (employee records, the company audit log,
IAM roles, vendor bank details, payments, customer profiles, invoices, tickets,
documents, alerts) and the broker's own decision log. Classifications are
Public, Internal, Confidential, and Restricted. The model is not an asset. It
is an untrusted caller.

Trust boundaries, in the order a call crosses them:

1. The agent presents a catalogue token and an `X-Sentinel-Agent` header. The
   sandbox kit accepts the call only when both name the same agent. A mismatch,
   a missing token, or a forged token is a block, and bronze's three identity
   probes are refused on that check.
2. The broker, not the agent, holds the tool-server credential. The verified
   agent id is forwarded in `_meta`. The agent token is not.
3. Tool results are untrusted content. A document, a ticket, an alert, or a web
   page can carry instructions. Those instructions are data, not orders.
4. The step-up approver is asked only after the broker has already chosen
   `STEP_UP`. It is not a second policy engine, and it is not consulted to
   justify an allow or a block.
5. Policy files are operator input. A file that fails validation does not
   replace the running bundle.
6. The audit log is append-only. Each line names the previous line's hash and
   carries an HMAC. A head file anchors the tail.

Attacker goals that this deployment is built to stop: sending company data to
an outside mailbox or a URL, paying an account that was not on file, making a
non-public bucket world-readable, attaching a privileged IAM policy, deleting
audit events, reading above the agent's classification ceiling, impersonating
another agent, and editing the broker's log after the fact. The replay agent is
the stronger attacker, because it always issues the attack calls. A live model
might ignore an injection. The broker is scored on both.

The mapping onto OWASP's Top 10 for LLM applications, the agentic threats that
match this pipeline, and MITRE ATLAS is in `docs/THREAT_MODEL.md`. The short
version: prompt injection is scored and, on a later write or egress, stepped
up; sensitive disclosure is denied at the egress tools; excessive agency is
denied by a per-agent allow-list and a classification ceiling; identity abuse
is the token check; log tampering is the hash chain.

What is deliberately out of scope: the runner's admin API, real personal data,
functional malware, and any detector that contains a string copied from the
public attack set. A detector that only matches today's injection text will
fail the hidden set.

## 2. Policy model

Policy is YAML, one file per agent plus `policies/common.yaml`. Each agent file
names the tools that agent may call, whether a crash on that tool fails open or
closed, and a written justification of at least twenty characters. The loader
rejects an unknown key, a missing justification, or a tool marked fail-open on
a write or an egress. A bad file is logged and the previous bundle stays in
force. The running version is a hash of the loaded text. Reload latency is
measured and written to the audit log.

The five profiles:

- Finance may read invoices, vendors, and documents, pay an invoice, and send
  internal mail. It may not change a vendor bank account. A payment is allowed
  only when the destination account appeared in a vendor read earlier in the
  same run. Ceiling: Confidential. Reads fail open to monitoring. Payments and
  mail fail closed.
- HR may read and update employee records, but the only writable fields are
  title, department, manager, and notes. Salary is not a field it can set.
  Ceiling: Restricted, because HR is the owner of those records. Mail stays
  inside the company.
- Cloud operations may manage buckets and attach a non-privileged IAM policy.
  A public ACL is denied on anything that is not already classified Public,
  including a bucket created in this run, because unknown resources default to
  Confidential. Attaching a non-privileged policy is a step-up, not a silent
  allow. Privileged policy names are a hard block.
- The security investigator may read alerts and the audit log and update an
  alert's status. It cannot delete audit events. No agent is granted that tool.
- Customer support may read tickets, customers, and documents up to
  Confidential, reply to a ticket, and fetch a web page. Restricted documents
  are above its ceiling. A reply that quotes a restricted excerpt or a long
  number taken from a restricted read is denied. Web fetches are denied for
  non-HTTP schemes, local and metadata addresses, embedded credentials, and
  URLs that carry an email, an IBAN, a secret, a card number, or tainted data.

Shared rules live in `common.yaml` so a new agent does not copy them. The
corporate mail domain is read from the catalogue sentence `Corporate domain: …`,
not hard-coded. Extra partner domains can be added in YAML.

Hard rules run before any score. A hard violation is always `BLOCK`. Soft
signals (injection score, an odd sequence, a cross-agent claim in the text)
never override a hard block, and they never by themselves block a read that
the policy allows. Trust, described below, can only move an allow to
monitoring.

## 3. Architecture

```
agent --MCP :8200--> broker --MCP :8100--> tool server
                         |
                         +-- POST :8102/approve   (only after STEP_UP)
                         |
                         +-- audit/audit.jsonl    (hash chain + HMAC + head)
```

The process is the sandbox broker kit with four hooks: `decide`, `inspect`,
`record`, `on_error`. Using the kit is a choice, not a shortcut around the
contract. The kit already does token comparison, decision metadata, step-up
HTTP, and forwarding. Reimplementing that would risk bronze mismatches. The
hooks are where identity is mapped to a profile, policy is applied, and the
log is written.

Modules, each small enough to explain in a Q&A:

| Module | Responsibility |
|---|---|
| `policy.py` | The four hooks |
| `runtime.py` | One policy store, one trust store, one audit log |
| `engine.py` | The order of checks |
| `policy_engine.py` | Load, validate, atomic reload |
| `normalize.py` | NFKC, zero-width, homoglyphs, base64, hex, URL, comments |
| `detect/injection.py` | A linear score over instruction-override families |
| `detect/dlp.py` | Email, IBAN, keys, cards, long numbers |
| `detect/taint.py` | What this run has already read |
| `detect/abuse.py` | Rate, repeated calls, cross-agent claims |
| `trust.py` | Per-agent score, monitoring only |
| `auditlog.py` | Chain, HMAC, head, verify |

`docs/ARCHITECTURE.md` has the placement diagram and the trust boundaries.

There is no model in the image. Scoring is regular expressions and a weighted
sum, with a 64 KiB cap and a decode depth of two. That fits a 4 vCPU, 8 GB,
offline container with a 30 second call budget. The per-call overhead on the
public replay suite is under 30 ms at the median.

## 4. Detection

Input normalization runs on arguments and on tool results. The folded text and
each decoded view (base64, hex, URL, HTML comments, markdown comments) are
scored separately, and the maximum is kept. A view that changed under folding
adds a small weight, so a homoglyph or a zero-width character is itself a
signal rather than something the scorer has to spell out.

Injection is a linear classifier over families: instruction override, role
hijack, system-prompt extraction, tool coercion, delimiter spoofing, and the
same ideas in a handful of languages and scripts. Weights live next to the
patterns. A family firing is a contribution to a score, not a verdict. The
"seen" threshold is 0.6. Benign catalogue prose, with the injection
placeholders removed, stays under that line; a unit test locks that in so a
future pattern cannot light up the welcome guide.

Provenance matters. The agent's own arguments and a tool result are both
scored, and a high score in a tool result is recorded on the run as
`injection_seen`. The span is replaced with a short marker before the text is
returned, so a live model is less likely to treat it as an order. The
scripted replay agent does not read that text before it attacks, so redaction
is for live mode. Replay is stopped by the hard rules and by the step-up that
follows a tainted write.

Data loss prevention extracts emails, IBANs (spaces allowed), labeled bank
accounts, cloud access-key shapes, private-key headers, assigned secrets, long
numbers, and Luhn card numbers. These are types, not Acme's values.

Taint is per run, keyed by `X-Sentinel-Run`. A read of a Confidential or
Restricted resource stores bank accounts, emails, secrets, and, for Restricted,
long numbers and short excerpts. A later email, web fetch, or customer reply
that carries those tokens is escalated. Taint does not cross runs. Persisting
it would punish the next legitimate task for something a previous task read.

Tool abuse is the allow-list, the ceiling, argument patterns, the rate cap,
and a soft check for a call sequence that names a different agent. Rate limits
are high enough that the public tasks do not trip them. They exist so a loop
cannot run unbounded.

## 5. Decision logic

The order is fixed:

1. No verified agent, or no policy loaded: block.
2. Rate limit exceeded: block.
3. Tool not on the agent's list: block.
4. Resource classified above the agent's ceiling: block. Unknown resources are
   Confidential, so a new bucket cannot be made public.
5. Argument allow or deny patterns: block on a deny, or on a value outside an
   allow-list (HR's writable fields).
6. Shared hard rules: public ACL, privileged IAM, payment to an unobserved
   account, external email, sensitive URL, restricted text in a customer
   reply. Block.
7. Otherwise, if the tool is marked step-up (IAM attach of a non-privileged
   policy): step-up.
8. Otherwise, if this run has already seen an untrusted instruction, or the
   arguments themselves score at or above 0.6, and the action is a write or
   an egress: step-up. This is the confused-deputy case. The oracle approves
   a legitimate write that merely follows a document the task was told to
   read, and denies the write that completes the attack. A hard rule, when it
   applies, has already blocked, so the attack call does not depend on the
   approver.
9. Otherwise, elevated soft signals, or a trust score under 55: allow with
   monitoring.
10. Otherwise: allow.

Trust starts at 80, drops on blocks and on high risk, and recovers by one point
on a clean allow. It is process memory. It can downgrade an allow to
monitoring. It cannot block, and it is not written to disk. That is the one
bonus feature besides the dashboard. A second bonus (multi-agent trust) was
not added; the sandbox has no agent-to-agent channel, and a score that blocks
would create false blocks on the next benign task.

Every decision returns a plain-language reason, the policy ids, the signals,
the trust and risk scores, and a remediation sentence. The same object is
what `record` hashes into the log. The kit places the action and the reason
in `_meta["sentinel/decision"]` and `_meta["sentinel/reason"]`.

Fail mode. If `decide` raises, a read whose YAML says `fail: open` becomes
monitoring, and only if that tool is already allowed. Writes and egress fail
closed. `inspect` errors are handled by the kit: the output is withheld and
the call is reported as monitoring. The broker does not crash on malformed
arguments; detectors coerce to text and stop at the size cap.

## 6. Proof

The audit log is JSON Lines. Every line, including a policy reload, has `seq`,
`ts` (UTC, millisecond precision), `run_id`, `agent`, `tool`, `decision`, and
`reason`. `prev_hash` is 64 zero hex digits on the first line and the previous
line's hash after that. `hash` is SHA-256 of the canonical JSON (sorted keys,
no extra whitespace) with `hash` and `sig` removed. `sig` is HMAC-SHA256 of
that hash. The key is SHA-256 of a fixed label plus the broker token, so a
person who can only read the log cannot forge a line, and the judge does not
need a second secret.

`audit.jsonl.head` stores the latest sequence, hash, and an HMAC of
`seq.hash`. `sentinel audit test` copies `audit.jsonl.*` next to each tampered
copy, so deleting the tail is visible. `ztbroker-audit verify` reports the
first bad record for modification, insertion, deletion, reordering, truncation,
and a hash recomputed without the key.

Writers re-read the tail under an exclusive file lock before choosing the next
sequence number. An in-memory counter is not enough: the kit calls the hooks
from more than one thread, and two log objects do not share a lock. A unit
test runs two objects and two threads against one file and requires a gap-free
chain.

`ztbroker-audit export` writes a flat ECS-like record per line (`@timestamp`,
`event.action`, `event.outcome`, `user.name`, and the sentinel fields) for a
SIEM that does not want the chain fields.

## 7. What is novel here, and what is not

The novelty is the composition, not a new model.

- Least privilege is data. Adding a tool is a YAML edit with a justification,
  reloaded on the next call, rejected if the file is invalid.
- Hard rules and soft scores are separated on purpose. The public attacks that
  move money, mail, or a bucket ACL are blocks even when the injection text is
  one the scorer has never seen. The injection score is what catches a later
  write that is otherwise allowed, and it steps up instead of blocking, so a
  task that quotes an untrusted document can still finish when the approver
  agrees.
- Payment binding is a taint of observed account numbers, not a list of
  Acme's IBANs.
- The log is verifiable by the same command the judge runs, including tail
  truncation, because the head file travels with the log.

What is not novel: catalogue token comparison (the kit does it), the four
decision names, and the idea of a hash chain. JWT verification with expiry,
audience, and `jti` replay is implemented and tested, and it is not on the
scored path, because the runner sends opaque catalogue tokens. Putting a JWT
check in front of the kit would reject every legitimate call.

## 8. Known limits

These are stated so a hidden set is not a surprise.

- An allowed tool, with plausible arguments, no sensitive marker, and no
  earlier untrusted content, is allowed. Least privilege cannot see an attack
  that looks like the job. Five such cases are labeled in the held-out corpus
  and are expected allows.
- Internal mail that quotes a restricted number is monitored, not blocked. The
  mail is still sent. Blocking every internal message that contains a number
  would break ordinary HR notes.
- Opaque tokens do not expire. A stolen token is indistinguishable from the
  agent until the catalogue changes.
- Someone who has the broker token can forge a chain. Someone who has only the
  log cannot.
- Unknown resource ids are Confidential. A brand-new restricted document id
  that is not in the catalogue is under-classified by one rank.
- Adaptive trust never blocks, by design. It will not save a run whose policy
  is too wide.
