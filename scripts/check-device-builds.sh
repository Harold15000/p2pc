#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# H2 spec §4.1 and §9.1: `p2pc-device` is one code base, compiled natively (desktop app) and to WebAssembly (web
# app). This builds it for both targets and lints the WebAssembly build, which the workspace's clippy and test jobs
# never compile. CI runs it; run it before pushing a change to crates/p2pc-device.
#   scripts/check-device-builds.sh
# Needs:
#   rustup target add wasm32-unknown-unknown
#   a C compiler that targets wasm32, for `ring` (iroh's crypto provider): clang on the PATH, or the one named in
#   CC_wasm32_unknown_unknown (cc-rs's variable).
set -euo pipefail

cd "$(dirname "$0")/.."

wasm=wasm32-unknown-unknown

if command -v rustup >/dev/null 2>&1; then
    installed="$(rustup target list --installed)"
    if ! grep -qx "$wasm" <<<"$installed"; then
        echo "check-device-builds: the $wasm target is not installed; run: rustup target add $wasm" >&2
        exit 1
    fi
fi
if [[ -z "${CC_wasm32_unknown_unknown:-}" ]] && ! command -v clang >/dev/null 2>&1; then
    echo "check-device-builds: no C compiler for $wasm: install clang, or set CC_wasm32_unknown_unknown" >&2
    exit 1
fi

# Spec §4.1: iroh with `default-features = false`. Its default features are for native endpoints only.
tree="$(cargo tree --locked --package p2pc-device --all-features --edges features --invert iroh)"
if ! grep -q 'iroh feature' <<<"$tree"; then
    echo "check-device-builds: cargo tree printed no iroh features; the check would be vacuous" >&2
    exit 1
fi
if grep -q 'iroh feature "default"' <<<"$tree"; then
    echo "check-device-builds: p2pc-device enables iroh's default features; it must not (spec §4.1)" >&2
    exit 1
fi

echo "== native"
cargo build --locked --package p2pc-device
cargo build --locked --package p2pc-device --all-features

echo "== $wasm"
# tokio refuses to compile for this target with `net` or `fs`, so this build is also the check for "no tokio
# networking, no filesystem" (spec §4.1).
cargo build --locked --package p2pc-device --target "$wasm"
cargo clippy --locked --package p2pc-device --target "$wasm" -- -D warnings

echo "check-device-builds: p2pc-device builds natively and for $wasm"
