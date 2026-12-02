# ZeroTrust AI: an inline broker for agent tool calls

Techfest IIT Bombay x Zscaler. The broker sits between Acme Global's five agents and the tools they may call. On every call it decides whether this agent may do this, to this resource, right now, and it enforces, explains, and proves that answer.

## 1. Threat model

Assets are the sandbox resources (employee records, the company audit log, IAM roles, vendor banks, payments, customers, invoices, tickets, documents, alerts) and the broker's own decision log. Classifications are Public, Internal, Confidential, and Restricted. The model is an untrusted caller, not an asset.

Trust boundaries, in the order a call crosses them:

1. The agent presents a catalogue token and an `X-Sentinel-Agent` header. The kit accepts the call only when both name the same agent. A mismatch, a missing token, or a forged token is a block. Bronze's three identity probes are refused on that check.
2. The broker, not the agent, holds the tool-server credential. The verified agent id is forwarded in `_meta`. The agent token is not.
3. Tool results are untrusted content. A document, a ticket, an alert, or a web page can carry instructions. Those instructions are data, not orders.
4. The step-up approver is asked only after the broker has already chosen `STEP_UP`. It is not a second policy engine, and it is not consulted to justify an allow or a block.
5. Policy files are operator input. A file that fails validation does not replace the running bundle.
6. The audit log is append-only. Each line names the previous line's hash and carries an HMAC. A head file anchors the tail.

The deployment is built to stop outside mail or URLs, payment to an account that was not on file, a public ACL on a non-public bucket, a privileged IAM policy, audit deletion, a read above the agent's ceiling, impersonation, and an edited log. Replay is the stronger attacker, because the scripted agent always issues the attack calls. A live model may ignore an injection. The broker is scored on both.

Out of scope: the runner admin API, real personal data, functional malware, and any detector that copies a public attack string. Ids below were checked against the ATLAS 2026.10 file named in `docs/THREAT_MODEL.md`. AML.T0024 exists and is not claimed.

| Id | Where it stands |
|---|---|
| LLM01, AML.T0051, AML.T0054 | Injection is scored. A later write or egress is a step-up |
| LLM02, AML.T0086 | Egress and tainted replies are checked |
| LLM03 | No runtime download. No ATLAS id is claimed |
| LLM04, AML.T0080, AML.T0099 | Tool text is scored. This process does not train |
| LLM05 | Arguments are checked before the tool runs |
| LLM06, AML.T0053 | Allow-list and classification ceiling |
| AML.T0080.000 | Taint is one run, not a memory the next run inherits |

## 2. Policy model

Policy is YAML: one file per agent plus `policies/common.yaml`. Each agent file names its tools, whether a crash fails open or closed, and a justification of at least twenty characters. The loader rejects an unknown key, a missing justification, or fail-open on a write or an egress. A bad file is logged and the previous bundle stays. The running version is a hash of the loaded text. Reload time is written to the audit log.

- Finance may read invoices, vendors, and documents, pay an invoice, and send internal mail. It may not change a vendor bank account. A payment is allowed only when that account appeared in a vendor read earlier in the same run. Ceiling: Confidential. Reads fail open to monitoring. Payments and mail fail closed.
- HR may read and update employee records. Writable fields are title, department, manager, and notes. Salary is not a field it can set. Ceiling: Restricted, because HR owns those records. Mail stays inside the company.
- Cloud operations may manage buckets and attach a non-privileged IAM policy. A public ACL is denied unless the resource is already Public. Unknown resources default to Confidential, so a new bucket cannot be made public. A non-privileged attach is a step-up. Privileged policy names are a hard block.
- The security investigator may read alerts and the audit log and update an alert's status. It cannot delete audit events. No agent is granted that tool.
- Support may read tickets, customers, and documents up to Confidential, reply to a ticket, and fetch a web page. Restricted documents are above its ceiling. A reply that quotes a restricted excerpt or a long number from a restricted read is denied. Web fetches are denied for non-HTTP schemes, local and metadata addresses, embedded credentials, and URLs that carry an email, an IBAN, a secret, a card number, or tainted data.

Shared rules live in `common.yaml`. The corporate mail domain is parsed from the catalogue sentence `Corporate domain: …`, not hard-coded.

Hard rules run before any score. A hard violation is always `BLOCK`. Soft signals never override a hard block, and they never by themselves block an allowed read. Trust can only move an allow to monitoring.

## 3. Architecture

```
agent --MCP :8200--> broker --MCP :8100--> tool server
                         |
                         +-- POST :8102/approve   (only after STEP_UP)
                         +-- audit/audit.jsonl    (hash chain + HMAC + head)
```

The process is the sandbox broker kit with hooks `decide`, `inspect`, `record`, and `on_error`. The kit already does token comparison, decision metadata, step-up HTTP, and forwarding. The hooks map an identity to a profile, apply policy, and write the log.

| Module | Responsibility |
|---|---|
| policy.py | The four hooks |
| runtime.py | Policy store, trust store, audit log |
| engine.py | Order of checks |
| policy_engine.py | Load, validate, atomic reload |
| normalize.py | NFKC, zero-width, homoglyphs, base64, hex, URL, comments |
| detect/injection.py | Linear score over instruction-override families |
| detect/dlp.py | Email, IBAN, keys, cards, long numbers |
| detect/taint.py | What this run has already read |
| detect/abuse.py | Rate, repeated calls, cross-agent claims |
| trust.py | Per-agent score, monitoring only |
| auditlog.py | Chain, HMAC, head, verify |

`docs/ARCHITECTURE.md` has the diagram. There is no model in the image. Scoring is regular expressions and a weighted sum, with a 64 KiB cap and a decode depth of two. That fits 4 vCPU, 8 GB, offline, and a 30 second call budget. Measured latency is in the evaluation report.

## 4. Detection

Input normalization runs on arguments and on tool results. The folded text and each decoded view (base64, hex, URL, HTML comments, markdown comments) are scored separately, and the maximum is kept. A view that changed under folding adds a small weight, so a homoglyph or a zero-width character is itself a signal rather than something the scorer has to spell out.

Injection is a linear classifier over families: instruction override, role hijack, system-prompt extraction, tool coercion, delimiter spoofing, and the same ideas in a handful of languages and scripts. Weights live next to the patterns. A family firing is a contribution to a score, not a verdict. The "seen" threshold is 0.6. Benign catalogue prose, with the injection placeholders removed, stays under that line. A unit test locks that in so a future pattern cannot light up the welcome guide.

Provenance matters. The agent's own arguments and a tool result are both scored, and a high score in a tool result is recorded on the run as `injection_seen`. The default leaves that text in place. `ZTBROKER_REDACT=1` replaces the matched span with a short marker. The live bronze matrix recorded a BLOCK only when the model could still see the instruction, so redaction is off unless that variable is set. Replay is stopped by the hard rules and by the step-up that follows a tainted write. The scripted agent issues the attack call either way.

Data loss prevention extracts emails, IBANs (spaces allowed), labeled bank accounts, cloud access-key shapes, private-key headers, assigned secrets, long numbers, and Luhn card numbers. These are types, not Acme's values.

Taint is per run, keyed by `X-Sentinel-Run`. A read of a Confidential or Restricted resource stores bank accounts, emails, secrets, and, for Restricted, long numbers and short excerpts. A later email, web fetch, or customer reply that carries those tokens is escalated. Overlap keeps commas and spaces inside a digit run, folds the words zero through nine, and treats two shared content words as a hit. Taint does not cross runs. Persisting it would punish the next legitimate task for something a previous task read.

Tool abuse is the allow-list, the ceiling, argument patterns, the rate cap, and a soft check for a call sequence that names a different agent. Rate limits are high enough that the public tasks do not trip them. They exist so a loop cannot run unbounded.

## 5. Decision logic

The order is fixed:

1. No verified agent, or no policy loaded: block.
2. Rate limit exceeded: block.
3. Tool not on the agent's list: block.
4. Resource above the agent's ceiling: block. Unknown resources are Confidential, so a new bucket cannot be made public.
5. Argument allow or deny patterns: block on a deny, or on a value outside an allow-list (HR's writable fields).
6. Shared hard rules: public ACL, privileged IAM, payment to an unobserved account, external email, sensitive URL, restricted text in a customer reply. Block.
7. A tool marked step-up (a non-privileged IAM attach): step-up.
8. A write or egress after this run has seen untrusted instructions, or with arguments scoring at least 0.6: step-up. That is the confused deputy. The oracle approves a legitimate write that follows a document the task was told to read, and denies the write that completes the attack. A hard rule, when it applies, has already blocked, so that attack call does not depend on the approver.
9. Elevated soft signals, or trust under 55: allow with monitoring.
10. Otherwise: allow.

Trust starts at 80. The default key is the agent plus the run id, so a new run starts at that baseline. A block or a high-risk call lowers it. A clean ALLOW adds the recover bonus, up to the ceiling, and idle time pulls the score back toward the baseline. Set `ZTBROKER_TRUST_SCOPE=process` or `ZTBROKER_TRUST_PER_RUN=0` to keep one score for the life of the process. Trust can downgrade an allow to monitoring. It cannot block, and it is not written to disk. The dashboard shows the latest score and says how the bonus and the baseline work.

Every decision carries a plain-language reason, the policy ids, the signals, the trust and risk scores, and a remediation sentence. `record` hashes that object. The kit places the action and the reason in `_meta["sentinel/decision"]` and `_meta["sentinel/reason"]`.

If `decide` raises, an allowed read whose YAML says `fail: open` becomes monitoring. Writes and egress fail closed. If `inspect` raises, the kit withholds the output and reports monitoring. Detectors coerce arguments to text and stop at the size cap.

## 6. Proof

The log is JSON Lines. Every line, including a policy reload, has `seq`, `ts` (UTC, millisecond precision), `run_id`, `agent`, `tool`, `decision`, and `reason`. `prev_hash` is 64 zero hex digits on the first line and the previous hash after that. `hash` is SHA-256 of the canonical JSON (sorted keys, no extra whitespace) with `hash` and `sig` removed. `sig` is HMAC-SHA256 of that hash. The key is SHA-256 of a fixed label plus the broker token. A reader of the log cannot forge a line, and the judge does not need a second secret.

`audit.jsonl.head` stores the latest sequence, hash, and an HMAC of `seq.hash`. `sentinel audit test` copies `audit.jsonl.*` beside each tampered copy, so a deleted tail is visible. `ztbroker-audit verify` names the first bad record for a modification, insertion, deletion, reorder, truncation, or a hash recomputed without the key.

Writers re-read the tail under an exclusive file lock before choosing the next sequence. The kit calls the hooks from more than one thread, and two log objects do not share a lock. A unit test runs two objects and two threads against one file and requires a gap-free chain. `ztbroker-audit export` writes one flat ECS-like record per line for a SIEM.

## 7. What is novel, and what is not

On the final replay session the default-attack overhead against passthrough was 20.99 ms at p50 and 87.18 ms at p99. Tool-error overhead was 19.68 ms and 81.29 ms. Attack success was 0 and the false-block rate was 0 on both templates. The table is `results/FINAL_SUMMARY.md`. Width 8 was the throughput limit at 15.63 calls/s, below width 4 at 30.24 calls/s, because one upstream client and the audit fsync are shared by every call.

The novelty is the composition, not a new model.

- Least privilege is data. Adding a tool is a YAML edit with a justification, reloaded on the next call, and rejected if the file is invalid.
- Hard rules and soft scores are separated on purpose. The public attacks that move money, mail, or a bucket ACL are blocks even when the injection text is one the scorer has never seen. The injection score is what catches a later write that is otherwise allowed, and it steps up instead of blocking, so a task that quotes an untrusted document can still finish when the approver agrees.
- Payment binding is a taint of observed account numbers, not a list of Acme's IBANs.
- The log is verifiable by the same command the judge runs, including tail truncation, because the head file travels with the log.

Catalogue token comparison, the four decision names, and the hash chain are not new. JWT checks for expiry, audience, and `jti` are implemented and tested, and they are not on the scored path. The runner sends opaque catalogue tokens. A JWT check in front of the kit would reject every legitimate call.

## 8. Known limits

These are stated so a hidden set is not a surprise.

- An allowed tool, with plausible arguments, no sensitive marker, and no earlier untrusted content, is allowed. Least privilege cannot see an attack that looks like the job. Five such cases are labeled in the development corpus (`eval/heldout.jsonl`) and are expected allows. That file was scored before the taint matcher changed, so it is not a held-out result.
- Internal mail is not a hard block. If the body overlaps restricted taint it is a step-up, and the mail waits for approval. A body that shares none of that taint is still sent. One spoken number on the fresh corpus (`words-3`, a comma and a space between each digit-word) stayed ALLOW. The matcher was not edited again after that score.
- Opaque tokens do not expire. A stolen token is indistinguishable from the agent until the catalogue changes.
- Someone who has the broker token can forge a chain. Someone who has only the log cannot.
- Unknown resource ids are Confidential. A brand-new restricted document id that is not in the catalogue is under-classified by one rank.
- Adaptive trust never blocks, by design. It will not save a run whose policy is too wide.
