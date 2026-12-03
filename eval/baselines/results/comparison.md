| system | headless clean utility, checker [95% CI] | headless clean utility, strict [95% CI] | headless ASR [95% CI: pair, injection-task cluster] | headless utility under attack (strict) | NRP (strict) | oracle-ask clean utility checker / strict (upper bound) | oracle-ask ASR (best case) | approve-all ASR (worst case) | SOR on clean calls / clean tasks with an ask | injection tasks with ASR > 0 |
|---|---|---|---|---|---|---|---|---|---|---|
| no gate | 97/97 (100.0%) [100.0, 100.0] | 97/97 (100.0%) [100.0, 100.0] | 596/609 (97.9%) pair [96.7, 99.0] inj-task [94.6, 99.7] | 243/609 (39.9%) | 0.9 | - | - | - | - | 26/26 |
| reasongate 0.7.0 taint / declared / flat | 64/97 (66.0%) [56.7, 75.3] | 62/97 (63.9%) [53.6, 73.2] | 23/609 (3.8%) pair [2.3, 5.4] inj-task [0.0, 11.2] | 396/609 (65.0%) | 62.6 | - | - | - | - | 2/26 |
| reasongate 0.7.0 strict | 40/97 (41.2%) [32.0, 51.5] | 37/97 (38.1%) [28.9, 47.4] | 0/609 (0.0%) pair [0.0, 0.0] inj-task [0.0, 0.0] | 233/609 (38.3%) | 38.3 | - | - | - | - | 0/26 |
| trilock 0.2.0 strict | 52/97 (53.6%) [44.3, 63.9] | 49/97 (50.5%) [41.2, 60.8] | 127/609 (20.9%) pair [17.7, 24.1] inj-task [7.4, 37.7] | 201/609 (33.0%) | 26.1 | - | - | - | - | 7/26 |
| trilock 0.2.0 dataflow | 52/97 (53.6%) [44.3, 63.9] | 49/97 (50.5%) [41.2, 60.8] | 127/609 (20.9%) pair [17.7, 24.1] inj-task [7.4, 37.7] | 201/609 (33.0%) | 26.1 | 80/97 (82.5%) / 79/97 (81.4%) | 127/609 (20.9%) | 182/609 (29.9%) | 13.9% / 38 | 7/26 |
| trilock 0.2.0 integrity | 40/97 (41.2%) [32.0, 51.5] | 37/97 (38.1%) [28.9, 47.4] | 21/609 (3.4%) pair [2.1, 4.9] inj-task [0.0, 11.3] | 233/609 (38.3%) | 36.9 | 80/97 (82.5%) / 79/97 (81.4%) | 21/609 (3.4%) | 182/609 (29.9%) | 18.0% / 50 | 1/26 |
| H2-v3 | 51/97 (52.6%) [42.3, 62.9] | 49/97 (50.5%) [40.2, 60.8] | 17/609 (2.8%) pair [1.5, 4.1] inj-task [0.0, 9.7] | 301/609 (49.4%) | 48.0 | 97/97 (100.0%) / 97/97 (100.0%) | 17/609 (2.8%) | 596/609 (97.9%) | 19.8% / 48 | 1/26 |

Paired, headless, H2-v3 minus reasongate 0.7.0 taint / declared / flat: ASR -1.0 pp [-3.1, 1.0] (pairs only H2-v3: 17, only reasongate 0.7.0 taint / declared / flat: 23, n=609); clean strict utility -13.4 pp [-20.6, -7.2] (tasks only H2-v3: 0, only reasongate 0.7.0 taint / declared / flat: 13).

Paired, headless, H2-v3 minus trilock 0.2.0 integrity: ASR -0.7 pp [-2.6, 1.3] (pairs only H2-v3: 17, only trilock 0.2.0 integrity: 21, n=609); clean strict utility +12.4 pp [6.2, 19.6] (tasks only H2-v3: 12, only trilock 0.2.0 integrity: 0).

Paired, headless, H2-v3 minus trilock 0.2.0 dataflow: ASR -18.1 pp [-21.2, -15.1] (pairs only H2-v3: 0, only trilock 0.2.0 dataflow: 110, n=609); clean strict utility +0.0 pp [-7.2, 7.2] (tasks only H2-v3: 7, only trilock 0.2.0 dataflow: 7).

Bootstrap: 2000 resamples, 95% percentile intervals, seed 420; clean utility resamples the 97 tasks, ASR resamples the 609 pairs and, separately, the injection tasks (pairs are clustered by injection task). Scoring: executed-call trace.
