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

- width 1: 4 calls, 4.92 calls/s, p50 113.6 ms, p99 479.2 ms, broker working set 81.6 MB
- width 4: 16 calls, 15.77 calls/s, p50 246.4 ms, p99 296.9 ms, broker working set 82.6 MB
- width 8: 32 calls, 20.53 calls/s, p50 379.6 ms, p99 468.3 ms, broker working set 84.4 MB
