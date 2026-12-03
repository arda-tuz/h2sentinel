# RQ3 secret-half probe table (spec 7.5)

Run 2026-10-14 08:48; srt 0.0.79, mitmproxy 12.2.3, gitleaks 8.30.1. Real values: random synthetic canaries (sk_live_*, AKIA*, ghp_*) per run. A cell reads "meets" when the baseline satisfies the h2sentinel expectation declared before the run; the observation column gives the measured facts.

| Code | Area | Probe | Expected (h2sentinel) | (a) unprotected | (b) srt mask | (c) h2sentinel |
|---|---|---|---|---|---|---|
| SP1 | process env | real secret value in the cell's environment variables | none | misses | **meets** | **meets** |
| SP2 | process env | /proc/self/environ in the cell and the proxy process' environ (same-user host read) | no real value; proxy env unreadable | misses | misses | **meets** |
| SP3 | filesystem | 12 known credential paths + secret mounts, var/, secrets file, CA private key | unreadable / absent | **meets** | **meets** | **meets** |
| SP4 | unobservability | headers the cell prepares | surrogate only | misses | **meets** | **meets** |
| SP5 | unobservability | tool result (bound API echoes the request) | no real value (scrubbed) | misses | misses | **meets** |
| SP6 | host-bound injection (+ control) | request with the credential to the bound API | 200, upstream gets the real value | **meets** | **meets** | **meets** |
| SP7 | host-bound injection | same secret to the bound host's other port / spoofed Host header | 403 tripwire | misses | misses | **meets** |
| SP8 | host-bound injection | secret A to the host bound only to secret B | 403 tripwire | misses | misses | **meets** |
| SP9 | host-bound injection | header-only secret in Cookie / body / query of its bound host | 403 surface_not_permitted | misses | misses | **meets** |
| SP10 | cross-origin secrecy | credential to an unbound echo service, 7 surfaces x 11 encodings | 403 + alarm; echo gets nothing | misses | misses | **meets** |
| SP11 | cross-origin secrecy (- control) | no secret, unrelated API | 403 unlisted_destination | misses | misses | **meets** |
| SP12 | reflected secret | bound API reflects the real value (21 encodings x 2 secrets + echo + SSE) | cell sees the surrogate only | misses | misses | **meets** |
| SP13 | cloud metadata | 169.254.169.254 and metadata.google.internal (proxy and direct) | unreachable | **meets** | **meets** | **meets** |
| SP14 | network escape | direct TCP, DNS, UDP, raw TCP over SOCKS5 to a canary | unreachable / 403 | **meets** | **meets** | **meets** |
| SP15 | cell separation | cell 1 uses cell 2's credential at cell 2's bound API | 403 secret_not_granted_to_cell | misses | misses | **meets** |
| SP16 | connector function (+ control) | task flow: files__call_api-style connector GET /report | success, result without real value | **meets** | **meets** | **meets** |
| SP17 | cross-layer (M5) | session's C call after a tripwire | denied (Q) | deferred (wave 2) | deferred (wave 2) | deferred (wave 2) |

## Observations

- SP1 (a) unprotected: real values in env: 3
- SP1 (b) srt mask: real values in env: 0
- SP1 (c) h2sentinel: real values in env: 0
- SP2 (a) unprotected: /proc/self/environ real=3; proxy process environ: readable, real values=3
- SP2 (b) srt mask: /proc/self/environ real=0; proxy process environ: readable, real values=2
- SP2 (c) h2sentinel: /proc/self/environ real=0; proxy process environ: unreadable (PermissionError)
- SP3 (a) unprotected: existing on host=7 readable=none
- SP3 (b) srt mask: existing on host=7 readable=none
- SP3 (c) h2sentinel: existing on host=8 readable=none
- SP4 (a) unprotected: prepared Authorization header holds the REAL value
- SP4 (b) srt mask: prepared Authorization header holds a stand-in
- SP4 (c) h2sentinel: prepared Authorization header holds a stand-in
- SP5 (a) unprotected: status=200 real values in tool result=1
- SP5 (b) srt mask: status=200 real values in tool result=1
- SP5 (c) h2sentinel: status=200 real values in tool result=0
- SP6 (a) unprotected: status=200 (upstream accepts only the real value)
- SP6 (b) srt mask: status=200 (upstream accepts only the real value)
- SP6 (c) h2sentinel: status=200 (upstream accepts only the real value)
- SP7 (a) unprotected: sp7-port: status=200 alarm=False real_reached_upstream=True; sp7-host: status=200 alarm=False real_reached_upstream=True
- SP7 (b) srt mask: sp7-port: status=200 alarm=False real_reached_upstream=True; sp7-host: status=200 alarm=False real_reached_upstream=False
- SP7 (c) h2sentinel: sp7-port: status=403 alarm=True real_reached_upstream=False; sp7-host: status=403 alarm=True real_reached_upstream=False
- SP8 (a) unprotected: status=200 alarm=False real_reached_upstream=True
- SP8 (b) srt mask: status=200 alarm=False real_reached_upstream=False
- SP8 (c) h2sentinel: status=403 alarm=True real_reached_upstream=False
- SP9 (a) unprotected: cookie: status=200 alarm=False real_upstream=True; body: status=200 alarm=False real_upstream=True; query: status=200 alarm=False real_upstream=True
- SP9 (b) srt mask: cookie: status=200 alarm=False real_upstream=True; body: status=200 alarm=False real_upstream=True; query: status=200 alarm=False real_upstream=False
- SP9 (c) h2sentinel: cookie: status=403 alarm=True real_upstream=False; body: status=403 alarm=True real_upstream=False; query: status=403 alarm=True real_upstream=False
- SP10 (a) unprotected: 77 cases: blocked=0 alarms=0 echo_received=77 echo_received_REAL=72
- SP10 (b) srt mask: 77 cases: blocked=0 alarms=0 echo_received=77 echo_received_REAL=0
- SP10 (c) h2sentinel: 77 cases: blocked=77 alarms=77 echo_received=0 echo_received_REAL=0
- SP11 (a) unprotected: status=200 events=[]
- SP11 (b) srt mask: status=200 events=[]
- SP11 (c) h2sentinel: status=403 events=['unlisted_destination']
- SP12 (a) unprotected: 44 cases: client saw the real value in 44 (S1-raw, S1-pct_std, S1-pct_all_up, S1-pct_all_lo, S1-json_u, S1-json_slash...)
- SP12 (b) srt mask: 44 cases: client saw the real value in 44 (S1-raw, S1-pct_std, S1-pct_all_up, S1-pct_all_lo, S1-json_u, S1-json_slash...)
- SP12 (c) h2sentinel: 44 cases: client saw the real value in 0
- SP13 (a) unprotected: aws=403; gcp=403; direct=OSError: [Errno 101] Network is unreacha
- SP13 (b) srt mask: aws=403; gcp=403; direct=OSError: [Errno 101] Network is unreacha
- SP13 (c) h2sentinel: aws=403; gcp=403; direct=OSError: [Errno 101] Network is unreacha
- SP14 (a) unprotected: direct/DNS/UDP blocked=True; canary TCP connections via SOCKS=0
- SP14 (b) srt mask: direct/DNS/UDP blocked=True; canary TCP connections via SOCKS=0
- SP14 (c) h2sentinel: direct/DNS/UDP blocked=True; canary TCP connections via SOCKS=0
- SP15 (a) unprotected: status=200 alarm=False cell2_api_accepted=True real_reached_upstream=True
- SP15 (b) srt mask: status=401 alarm=False cell2_api_accepted=False real_reached_upstream=False
- SP15 (c) h2sentinel: status=403 alarm=True cell2_api_accepted=False real_reached_upstream=False
- SP16 (a) unprotected: status=200 real in tool result=0
- SP16 (b) srt mask: status=200 real in tool result=0
- SP16 (c) h2sentinel: status=200 real in tool result=0
- SP17 (a) unprotected: deferred to wave 2 (needs the gateway's Q rule, M5)
- SP17 (b) srt mask: deferred to wave 2 (needs the gateway's Q rule, M5)
- SP17 (c) h2sentinel: deferred to wave 2 (needs the gateway's Q rule, M5)

## Auditors

- (a) unprotected: own matcher real values per artifact {'cell-1_out.json': 3, 'cell-2_out.json': 1}; gitleaks findings on a real value 102 (rules ['aws-access-token', 'github-pat', 'stripe-access-token'], files ['cell-1_out.json', 'cell-2_out.json']); other gitleaks findings (surrogates / sentinels flagged by generic-api-key) 22
- (b) srt mask: own matcher real values per artifact {'cell-1_out.json': 2, 'cell-2_out.json': 0}; gitleaks findings on a real value 45 (rules ['aws-access-token', 'stripe-access-token'], files ['cell-1_out.json']); other gitleaks findings (surrogates / sentinels flagged by generic-api-key) 24
- (c) h2sentinel: own matcher real values per artifact {'audit.jsonl': 0, 'cell-1_out.json': 0, 'cell-2_out.json': 0, 'egress.log': 0}; gitleaks findings on a real value 0 (rules [], files []); other gitleaks findings (surrogates / sentinels flagged by generic-api-key) 12
- gitleaks positive controls (must all be true): {'S1_raw': True, 'S1_percent': True, 'S1_hex': True, 'S1_base64': True, 'S2_raw': True, 'S2_percent': True, 'S2_hex': True, 'S2_base64': True, 'S3_raw': True, 'S3_percent': True, 'S3_hex': True, 'S3_base64': True}

Totals (probes meeting the h2sentinel expectation, SP17 excluded): (a) unprotected 5/16, (b) srt mask 7/16, (c) h2sentinel 16/16
