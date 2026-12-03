#!/usr/bin/env bash
# Stop the demo stack; verifies the audit chain and prints its head hash (spec 6.8).
cd "$(dirname "$0")/.." && exec .venv/bin/h2ctl down
