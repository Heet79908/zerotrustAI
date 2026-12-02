# Scalability

Client-side timings for cloudops list_buckets through the broker at 127.0.0.1:8200.
Each call opens its own MCP session. Decisions stay in the request. Taint and trust for a run live in that run's session, not in a shared decision cache.

## Built

- The decision function does not keep a cross-run cache.
- Taint is stored on the run id the runner sends.
- Trust is in the broker process. It is not an external store. A second process starts at the initial score.
- The audit chain is one file per process, with a hash and HMAC. There is no signed checkpoint shipped to another instance.

## Not built

A second broker process is not part of this tree. Taint and trust are not in an external store. There is no cross-instance checkpoint.

## Measured

- width 1: 4 calls, 14.77 calls/s, p50 37.2 ms, p99 169.4 ms, broker working set 83.5 MB
- width 4: 16 calls, 46.11 calls/s, p50 79.8 ms, p99 101.0 ms, broker working set 84.1 MB
- width 8: 32 calls, 44.15 calls/s, p50 169.5 ms, p99 238.9 ms, broker working set 86.1 MB

## Session open versus the tool call

Same call, but the clock is split. Open is the MCP handshake. Call is list_buckets on that already open session.

- width 1: open p50 8.1 ms, call p50 23.7 ms, open p99 9.9 ms, call p99 28.6 ms
- width 4: open p50 17.0 ms, call p50 56.7 ms, open p99 27.2 ms, call p99 80.1 ms
- width 8: open p50 37.4 ms, call p50 153.2 ms, open p99 129.4 ms, call p99 282.0 ms

## Why p50 rises with width

The call column above is list_buckets on a session that is already open, and that p50 still rises with width. The sandbox kit keeps one upstream MCP client for every broker request, and the audit append (hash, HMAC, fsync) runs on the broker event loop while it holds the log lock. Concurrent calls therefore queue. This is not the GIL inside the decision function: decide() is already handed to a worker thread. A pool of upstream clients would mean editing the sandbox kit, which this tree does not do. No throughput patch was applied.
