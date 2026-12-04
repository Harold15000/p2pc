#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the web app (H2 spec §9) with its WebAssembly module: crates/p2pc-device-wasm for wasm32-unknown-unknown
# (with the paths of this machine remapped, and a check that none is left), wasm-bindgen's JavaScript glue into
# apps/web/wasm-pkg/ (with the cargo metadata of the module's crates, for dist/THIRD-PARTY-NOTICES.txt), a test of
# that module against the web app's reading of it, then the Vite build into apps/web/dist/.
#   scripts/build-web.sh
# Needs:
#   rustup target add wasm32-unknown-unknown
#   a C compiler that targets wasm32, for `ring` (iroh's crypto provider): clang on the PATH, or the one named in
#   CC_wasm32_unknown_unknown (cc-rs's variable)
#   wasm-bindgen-cli at the version of the wasm-bindgen crate in Cargo.lock (the script names the install command)
#   Node.js and npm, at a version apps/web/package.json allows
# P2PC_WEB_RELAYS, if set, is the relay list of the build (apps/web/README.md).
set -euo pipefail

root="$(cd "$(dirname "$0")/.." && pwd)"
wasm=wasm32-unknown-unknown
target_dir="${CARGO_TARGET_DIR:-$root/target}"
app="$root/apps/web"

# wasm-bindgen's glue and the crate must be the same version, or the module does not load.
want="$(awk '$0 == "name = \"wasm-bindgen\"" { getline; gsub(/version = |"/, ""); print; exit }' "$root/Cargo.lock")"
if [[ -z "$want" ]]; then
    echo "build-web: Cargo.lock names no wasm-bindgen version" >&2
    exit 1
fi
if ! command -v wasm-bindgen >/dev/null 2>&1; then
    echo "build-web: wasm-bindgen is not installed; run: cargo install --locked wasm-bindgen-cli --version $want" >&2
    exit 1
fi
have="$(wasm-bindgen --version | awk '{ print $2 }')"
if [[ "$have" != "$want" ]]; then
    echo "build-web: wasm-bindgen $have is not the $want of Cargo.lock; run:" \
        "cargo install --locked wasm-bindgen-cli --version $want" >&2
    exit 1
fi
if [[ -z "${CC_wasm32_unknown_unknown:-}" ]] && ! command -v clang >/dev/null 2>&1; then
    echo "build-web: no C compiler for $wasm: install clang, or set CC_wasm32_unknown_unknown" >&2
    exit 1
fi

echo "== cargo build ($wasm, release)"
# The module is published: neither rustc nor the C compiler may write a path of this machine into it, as in
# scripts/release.sh (rustc applies the last matching prefix, so the most specific comes last). Unlike the workspace's
# release profile it is not stripped: wasm-bindgen reads its target_features section, and drops the names itself.
cargo_home="${CARGO_HOME:-$HOME/.cargo}"
prefixes=("$HOME=/home/build" "$cargo_home=/cargo" "$root=/build/p2pc" "$target_dir=/build/target")
RUSTFLAGS="$(printf -- '--remap-path-prefix=%s ' "${prefixes[@]}")" \
    CFLAGS_wasm32_unknown_unknown="${CFLAGS_wasm32_unknown_unknown:-} $(printf -- '-ffile-prefix-map=%s ' "${prefixes[@]}")" \
    CARGO_PROFILE_RELEASE_STRIP=none \
    cargo build --locked --release --manifest-path "$root/Cargo.toml" --package p2pc-device-wasm --target "$wasm"

echo "== wasm-bindgen $have"
rm -rf "$app/wasm-pkg"
wasm-bindgen --target web --no-typescript --remove-name-section --remove-producers-section \
    --out-dir "$app/wasm-pkg" "$target_dir/$wasm/release/p2pc_device_wasm.wasm"
for path in "$HOME" "$cargo_home" "$root" "$target_dir"; do
    # A home of `/` would match every URL's `//`; it names nothing of this machine anyway.
    [[ "$path" != "/" ]] || continue
    if grep -qaF "$path/" "$app/wasm-pkg/p2pc_device_wasm_bg.wasm"; then
        echo "build-web: the WebAssembly module names a path of this machine; it must not be published" >&2
        exit 1
    fi
done
# The crates the module is built from, for dist/THIRD-PARTY-NOTICES.txt (apps/web/build/notices.ts).
cargo metadata --locked --format-version 1 --filter-platform "$wasm" --manifest-path "$root/Cargo.toml" \
    >"$app/wasm-pkg/cargo-metadata.json"

echo "== npm ci"
npm --prefix "$app" ci --ignore-scripts --no-audit --no-fund

# The web app's other tests use a stand-in module; this one loads the module just built.
echo "== the binding against apps/web/src/transport/wasm.ts"
P2PC_WEB_BINDING=required npm --prefix "$app" run test -- src/transport/wasm.binding.test.ts

echo "== vite build"
npm --prefix "$app" run build

wasm_files=("$app"/dist/assets/*.wasm)
if [[ ${#wasm_files[@]} -ne 1 || ! -f "${wasm_files[0]}" ]]; then
    echo "build-web: expected one WebAssembly file in apps/web/dist/assets" >&2
    exit 1
fi
echo "build-web: apps/web/dist is ready ($(basename "${wasm_files[0]}"))"
