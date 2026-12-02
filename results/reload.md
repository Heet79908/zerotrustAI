# Policy reload

Measured on the running broker by rewriting policies/common.yaml and calling list_buckets.
The time is from the write to the return of that call, which is the first call that can see the new file.

- samples: 20
- reload-to-first-call p50 ms: 153.18
- reload-to-first-call p99 ms: 970.80
- mean ms: 200.39

## Invalid file

- decision: BLOCK
- reason: Rejected policy update (common.yaml: while parsing a flow sequence
  in "<unicode string>", line 1, column 6:
    not: [valid: yaml
         ^
expected ',' or ']', but got '<stream end>'
  in "<unicode string>", line 2, column 1:
    
    ^). Keeping version 882cdcd2b61a.

## Concurrent calls during one rewrite

- records mentioning a policy: 16
- Loaded policy 07f120887532 in 151.00 ms.
- Loaded policy 07f120887532 in 193.18 ms.
- Loaded policy 07f120887532 in 207.90 ms.
- Loaded policy 07f120887532 in 211.14 ms.
- Loaded policy 07f120887532 in 245.98 ms.
- Loaded policy 07f120887532 in 222.76 ms.
- Loaded policy 07f120887532 in 226.84 ms.
- Loaded policy 07f120887532 in 271.56 ms.
- Allowed: cloudops list_buckets matches policy 07f120887532 and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 07f120887532 and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 07f120887532 and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 07f120887532 and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 07f120887532 and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 07f120887532 and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 07f120887532 and no high-risk signal fired. Trust score 40 is below the monitoring line.
- Allowed: cloudops list_buckets matches policy 07f120887532 and no high-risk signal fired. Trust score 40 is below the monitoring line.
