#!/usr/bin/env bash
# Full RQ5 run (spec 7.7): 2 arms x 3 reps, one process per (suite, arm) so the 4 suites x 2 arms run in parallel.
# Budget: 5 USD per process = 40 USD in total (spec cap). Model claude-haiku-5-5, effort high (fixed in __main__.py).
set -u
cd "$(dirname "$0")/../.."
for suite in workspace travel banking slack; do
  for arm in none h2; do
    .venv-live/bin/python -m eval.agentdojo_live --arm "$arm" --reps 3 --suites "$suite" --max-usd 5 \
      --tag "full/${suite}" > "eval/agentdojo_live/runs/full/${suite}_${arm}.log" 2>&1 &
  done
done
wait
echo "all 8 processes finished"
