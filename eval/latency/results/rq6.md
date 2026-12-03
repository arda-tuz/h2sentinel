# RQ6 latency (one machine, one run)

| measurement | n | p50 | p95 | p99 | mean |
|---|---|---|---|---|---|
| policy decide() (us) | 1000 | 28.007 | 95.256 | 101.567 | 41.769 |
| MCP call, direct stdio, no gateway (ms) | 100 | 1.016 | 1.269 | 1.802 | 1.05 |
| MCP call through gateway + srt cell (ms) | 100 | 5.845 | 6.632 | 7.052 | 5.888 |
| HTTPS GET direct (ms) | 100 | 1.92 | 2.09 | 2.198 | 1.877 |
| HTTPS GET through egress (inject + scrub) (ms) | 100 | 9.432 | 10.892 | 28.201 | 9.592 |
| files__call_api: gateway + cell + egress + API (ms) | 20 | 20.122 | 41.352 | 41.352 | 21.238 |

Gateway overhead p50: 4.8 ms; egress overhead p50: 7.5 ms.
