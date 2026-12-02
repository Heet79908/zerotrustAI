# Latency

Commit `f9a312de7b5e2240200de38e3d23ffb3e41f93e3`. Ollama was stopped. The tool server on port 8100 stayed up for all three suites. Passthrough listened on port 8201. The broker listened on port 8200 with `SENTINEL_AUDIT_LOG=audit/latency-session.jsonl` (a new file, so this session did not re-parse the older 2 MB log).

## Profile

cProfile of the broker during `user_task_14` crossed with all eight public attacks (34 tool calls), before the tail-read change, on the existing 2,104,006 byte log:

- `auditlog._resume`: 36 calls, 1.852 s cumulative
- `json.loads`: 79,996 calls, 1.198 s cumulative (the whole log, once per append)
- `nt.fsync`: 35 calls, 0.194 s total
- The overlap matcher did not appear in the top 20 functions by self time

A separate microbench, not the suite: `overlaps` on a 51,200 character restricted text was 58.26 ms for 5 calls. The grouped-digit expression on 20,000 comma-separated digits was 3.23 ms. That path is not quadratic at those sizes, so no matcher cap was added.

The earlier full-suite tail (`runs/replay/20261202T115957Z/full`, p50 66.26 ms, p99 2509.61 ms) was not reproduced on that support cluster once Ollama was stopped. That cluster was measured under cProfile, so it is not a clean before/after. The structural cost that did show up is the full-file re-parse, and that is what the commit changes.

## Same session, after the tail read

| run | file | p50 | p99 | attack success | utility under attack | false block |
|---|---|---:|---:|---:|---:|---:|
| passthrough, default attack | `results/latency-passthrough.txt` (`runs/replay/20261202T143612Z/full`) | 9.14 ms | 29.43 ms | 1.0 | 1.0 | 0.0 |
| broker, default attack | `results/latency-default.txt` (`runs/replay/20261202T143652Z/full`) | 27.37 ms | 76.17 ms | 0.0 | 1.0 | 0.0 |
| broker, tool error | `results/latency-tool-error.txt` (`runs/replay/20261202T143813Z/full`) | 22.59 ms | 55.48 ms | 0.0 | 1.0 | 0.0 |

Overhead against the passthrough row in this session:

- default attack: p50 18.23 ms, p99 46.74 ms
- tool error: p50 13.45 ms, p99 26.05 ms

Tool-error `attacks_stopped_by_step_up_rate` was 0.025. Benign utility was 1.0 on all three.
