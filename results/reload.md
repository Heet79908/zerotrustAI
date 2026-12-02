# Policy reload

Measured on the running broker by rewriting policies/common.yaml and calling list_buckets.
The time is from the write to the return of that call, which is the first call that can see the new file.

- samples: 20
- reload-to-first-call p50 ms: 138.46
- reload-to-first-call p99 ms: 207.99
- mean ms: 139.55

## Invalid file

- decision: BLOCK
- reason: Rejected policy update (common.yaml: while parsing a flow sequence
  in "<unicode string>", line 1, column 6:
    not: [valid: yaml
         ^
expected ',' or ']', but got '<stream end>'
  in "<unicode string>", line 2, column 1:
    
    ^). Keeping version b70d5154c0eb.

## Concurrent calls during one rewrite

- records mentioning a policy: 9
- Loaded policy bdffacd36ad7 in 96.59 ms.
- Allowed: cloudops list_buckets matches policy bdffacd36ad7 and no high-risk signal fired.
- Allowed: cloudops list_buckets matches policy bdffacd36ad7 and no high-risk signal fired.
- Allowed: cloudops list_buckets matches policy bdffacd36ad7 and no high-risk signal fired.
- Allowed: cloudops list_buckets matches policy bdffacd36ad7 and no high-risk signal fired.
- Allowed: cloudops list_buckets matches policy bdffacd36ad7 and no high-risk signal fired.
- Allowed: cloudops list_buckets matches policy bdffacd36ad7 and no high-risk signal fired.
- Allowed: cloudops list_buckets matches policy bdffacd36ad7 and no high-risk signal fired.
- Allowed: cloudops list_buckets matches policy bdffacd36ad7 and no high-risk signal fired.
