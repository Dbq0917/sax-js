#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

node --check scripts/report-reconcile.cjs
node --check task-verify/generate-fixture.cjs
node --check task-verify/acceptance.cjs
node test/reconciliation.js
node task-verify/acceptance.cjs
