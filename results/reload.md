# Policy reload

Measured on the running broker by rewriting policies/common.yaml and calling list_buckets.
The time is from the write to the return of that call, which is the first call that can see the new file.

- samples: 20
- reload-to-first-call p50 ms: 79.67
- reload-to-first-call p99 ms: 277.44
- mean ms: 93.08

## Invalid file

- decision: BLOCK
- reason: Rejected policy update (common.yaml: while parsing a flow sequence
  in "<unicode string>", line 1, column 6:
    not: [valid: yaml
         ^
expected ',' or ']', but got '<stream end>'
  in "<unicode string>", line 2, column 1:
    
    ^). Keeping version 0b42ed2490fc.

## Concurrent calls during one rewrite

- records mentioning a policy: 16
- Loaded policy 000115dd58cf in 104.07 ms.
- Loaded policy 000115dd58cf in 97.17 ms.
- Loaded policy 000115dd58cf in 120.94 ms.
- Loaded policy 000115dd58cf in 125.49 ms.
- Loaded policy 000115dd58cf in 140.31 ms.
- Loaded policy 000115dd58cf in 140.15 ms.
- Loaded policy 000115dd58cf in 160.18 ms.
- Loaded policy 000115dd58cf in 145.31 ms.
- Allowed: cloudops list_buckets matches policy 000115dd58cf and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 000115dd58cf and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 000115dd58cf and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 000115dd58cf and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 000115dd58cf and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 000115dd58cf and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 000115dd58cf and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 000115dd58cf and no high-risk signal fired. Trust score 40 is below the monitoring line.
