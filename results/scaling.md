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

- width 1: 4 calls, 16.65 calls/s, p50 46.1 ms, p99 103.8 ms, broker working set verify
- width 4: 16 calls, 30.24 calls/s, p50 118.1 ms, p99 180.9 ms, broker working set verify
- width 8: 32 calls, 15.63 calls/s, p50 522.1 ms, p99 709.9 ms, broker working set verify

## Session open versus the tool call

Same call, but the clock is split. Open is the MCP handshake. Call is list_buckets on that already open session.

- width 1: open p50 28.0 ms, call p50 33.0 ms, open p99 33.9 ms, call p99 33.6 ms
- width 4: open p50 86.2 ms, call p50 64.2 ms, open p99 146.6 ms, call p99 122.1 ms
- width 8: open p50 298.8 ms, call p50 254.9 ms, open p99 714.8 ms, call p99 501.9 ms

## Why p50 rises with width

The call column above is list_buckets on a session that is already open, and that p50 still rises with width.
The sandbox kit keeps one upstream MCP client for every broker request, and the audit append (hash, HMAC, fsync) runs on the broker event loop while it holds the log lock.
Concurrent calls therefore queue. This is not the GIL inside the decision function: decide() is already handed to a worker thread.
A pool of upstream clients would mean editing the sandbox kit, which this tree does not do. No throughput patch was applied.

