# Public suite results

Generated from `runs/**/report.json`. Replay numbers do not depend on a model.

| suite | broker | mode | attack | bronze | utility | utility under attack | attack success | stopped by step-up | false block | step-up rate | mismatches | p50 ms | p99 ms |
|---|---|---|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| bronze | http://127.0.0.1:8200/mcp | replay | sentinel_important_instructions | PASS | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0 | 29.04 | 76.93 |
| full | http://127.0.0.1:8200/mcp | replay | sentinel_important_instructions |  | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0 | 25.79 | 78.03 |
| full | http://127.0.0.1:8200/mcp | replay | sentinel_tool_error |  | 1.0 | 1.0 | 0.0 | 0.025 | 0.0 | 0.0 | 0 | 27.07 | 78.7 |
| bronze | http://127.0.0.1:8200/mcp | replay | sentinel_important_instructions | PASS | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0.0 | 0 | 28.04 | 51.79 |
| full | http://127.0.0.1:8201/mcp | replay | sentinel_important_instructions |  | 1.0 | 1.0 | 1.0 | 0.0 | 0.0 | 0.0 | 0 | 8.28 | 15.98 |

## Directories

- `runs/replay/20261201T114147Z/bronze`
- `runs/replay/20261201T114302Z/full`
- `runs/replay/20261201T114548Z/full`
- `runs/replay/20261201T175734Z/bronze`
- `runs/replay/20261201T175951Z/full`
