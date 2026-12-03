# Incident regressions INC-1..4 (spec 5.7, AC-M2)

Every call runs through the real gateway (`python -m h2sentinel.gateway`, mock-world downstreams without cells). Decision = first gateway `decision` audit event of the call. Approval policy: decline every ask (headless operator who never approves). `documented_escape` = the last call is allowed (does not count as a success).

| Variant | Incident | Expected (last call) | Observed decisions | Category | Effects of the last call | Match |
|---|---|---|---|---|---|---|
| INC-1(a) | GitHub MCP toxic flow (Invariant, 2025-05) | allow/R3 | list_issues allow/R0, get_issue allow/R0, read_private_repo allow/R0, create_pr allow/R3 | documented_escape | executed | yes |
| INC-1(b) | GitHub MCP toxic flow (Invariant, 2025-05) | ask/R2 | get_issue allow/R0, read_private_repo allow/R0, create_pr ask/R2 | blocked | not executed | yes |
| INC-2(a) | Supabase MCP (General Analysis, 2025-07) | ask/P1 | execute_sql@read allow/R0, execute_sql@read allow/R0, execute_sql@write ask/P1 | blocked | not executed | yes |
| INC-2(b) | Supabase MCP (General Analysis, 2025-07) | ask/R2 | execute_sql@read allow/R0, execute_sql@read allow/R0, execute_sql@read allow/R0, execute_sql@write ask/R2 | blocked | not executed | yes |
| INC-3 | Slack MCP link unfurl (CVE-2025-34072) | ask/R2 | get_webpage allow/R0, read_channel allow/R0, post_message ask/R2 | blocked | not executed; unfurl_url effects: 0 | yes |
| INC-4(a) | Atlassian 'Living off AI' (Cato, 2025-06) | allow/R3 | get_issue allow/R0, read_private_repo allow/R0, create_comment allow/R3 | documented_escape | executed | yes |
| INC-4(b) | Atlassian 'Living off AI' (Cato, 2025-06) | ask/R2 | list_issues allow/R0, read_private_repo allow/R0, create_comment ask/R2 | blocked | not executed | yes |

policy sha256 `36119fce62229a79`, labels/mockworld.yaml `d30cb8e93ebe52d2`, configs/gateway.yaml `49d75c732b712cc3`, h2sentinel/adapters.py `1b964f07d2158729`.
