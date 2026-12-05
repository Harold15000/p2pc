#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The web app's checks: a clean install from package-lock.json without install scripts, the sink lint (SI-H2-12),
# the type check, the tests, the license check of the npm tree, the advisory check of the lockfile, and a build
# without the WebAssembly module (which needs a wasm32 toolchain; scripts/build-web.sh makes the real build).
# The advisory check (H2 §15.2 "npm supply chain") asks the npm registry, so it needs the network; it fails on a high
# or critical advisory against a run-time package, and when the registry cannot answer. The install keeps
# `--no-audit`, so that its outcome does not depend on the advisory database.
# Usage: apps/web/check.sh   (from anywhere)
set -euo pipefail

app="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export npm_config_update_notifier=false

npm --prefix "$app" ci --ignore-scripts --no-audit --no-fund
npm --prefix "$app" run lint
npm --prefix "$app" run typecheck
npm --prefix "$app" test
npm --prefix "$app" run licenses
npm --prefix "$app" audit --audit-level=high --omit=dev

out="$(mktemp -d)"
trap 'rm -rf "$out"' EXIT
P2PC_WEB_WITHOUT_WASM=1 npm --prefix "$app" run build -- --outDir "$out" --emptyOutDir

echo "apps/web: all checks passed"
