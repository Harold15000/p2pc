#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Builds the web app (H2 spec §9) with its WebAssembly module: crates/p2pc-device-wasm for wasm32-unknown-unknown
# (with the paths of this machine remapped, and a check that none is left), wasm-bindgen's JavaScript glue into
# apps/web/wasm-pkg/ (with the cargo metadata of the module's crates, for dist/THIRD-PARTY-NOTICES.txt), a test of
# that module against the web app's reading of it, the Vite build into apps/web/dist/, and the build's
# web-manifest.json (§9.6: every file with its SHA-256, and the versions of apps/web/package.json; scripts/web-manifest).
# Signing that manifest with the release key is a separate step, on the release manager's machine (deploy/web/README.md).
#
#   scripts/build-web.sh [--check-reproducible]
#
# --check-reproducible builds everything a second time, from a clean second target dir, and compares the two
# apps/web/dist trees byte for byte: the same commit must give the same files (T2-34).
# --wasm-bindgen-version prints the version of wasm-bindgen-cli the build needs (that of the wasm-bindgen crate in
# Cargo.lock), for `cargo install --locked wasm-bindgen-cli --version "$(scripts/build-web.sh --wasm-bindgen-version)"`.
#
# Needs:
#   rustup target add wasm32-unknown-unknown
#   a C compiler that targets wasm32, for `ring` (iroh's crypto provider): clang on the PATH, or the one named in
#   CC_wasm32_unknown_unknown (cc-rs's variable; CI names clang-18, and its archiver in AR_wasm32_unknown_unknown)
#   wasm-bindgen-cli at the version of the wasm-bindgen crate in Cargo.lock (the script names the install command)
#   Node.js and npm, at a version apps/web/package.json allows. CI uses the one in apps/web/.node-version: another one
#   draws a warning, and stops --check-reproducible
# P2PC_WEB_RELAYS, if set, is the relay list of the build (apps/web/README.md).
#
# Sourcing this file only defines functions (deploy/tests/test-build-web.sh unit-tests them).

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APP_DIR="$ROOT_DIR/apps/web"
WASM_TARGET=wasm32-unknown-unknown

note() { printf 'build-web: %s\n' "$*" >&2; }

# wasm_bindgen_version <Cargo.lock>: the version of the wasm-bindgen crate it locks; nothing if it has none.
wasm_bindgen_version() {
  awk '$0 == "name = \"wasm-bindgen\"" { getline; gsub(/version = |"/, ""); print; exit }' "$1"
}

# check_tools <version>: wasm-bindgen-cli at that version (its glue and the crate must match, or the module does not
# load), and a C compiler for wasm32.
check_tools() {
  local want="$1" have
  if ! command -v wasm-bindgen >/dev/null 2>&1; then
    note "wasm-bindgen is not installed; run: cargo install --locked wasm-bindgen-cli --version $want"
    return 1
  fi
  have="$(wasm-bindgen --version | awk '{ print $2 }')"
  if [[ "$have" != "$want" ]]; then
    note "wasm-bindgen $have is not the $want of Cargo.lock; run: cargo install --locked wasm-bindgen-cli --version $want"
    return 1
  fi
  if [[ -z "${CC_wasm32_unknown_unknown:-}" ]] && ! command -v clang >/dev/null 2>&1; then
    note "no C compiler for $WASM_TARGET: install clang, or set CC_wasm32_unknown_unknown"
    return 1
  fi
}

# node_version_is <.node-version file>: whether `node` is the version that file names, the one CI builds with
# (another Node.js may build other bytes). Says so when it is not.
node_version_is() {
  local want have
  want="$(tr -d '[:space:]' <"$1")"
  have="$(node --version 2>/dev/null || true)"
  if [[ "$have" != "v$want" ]]; then
    note "node ${have:-(not installed)} is not the v$want of ${1#"$ROOT_DIR"/}: this build may differ from CI's"
    return 1
  fi
}

# toolchain: the versions the build uses, to compare with another machine's build.
toolchain() {
  echo "rustc         $(rustc --version)"
  echo "cargo         $(cargo --version)"
  echo "wasm-bindgen  $(wasm-bindgen --version)"
  echo "node          $(node --version)"
  echo "npm           $(npm --version)"
  if [[ -n "${CC_wasm32_unknown_unknown:-}" ]]; then
    echo "C compiler    CC_wasm32_unknown_unknown=$CC_wasm32_unknown_unknown: $("$CC_wasm32_unknown_unknown" --version | sed -n 1p)"
  else
    echo "C compiler    $(clang --version | sed -n 1p)"
  fi
}

# names_machine_path <file> <path>...: whether the file names one of the paths (as a directory: `<path>/`).
names_machine_path() {
  local file="$1" path
  shift
  for path in "$@"; do
    # A home of `/` would match every URL's `//`; it names nothing of this machine anyway.
    [[ "$path" != "/" ]] || continue
    if grep -qaF "$path/" "$file"; then
      return 0
    fi
  done
  return 1
}

# same_builds <dir> <dir>: whether two builds hold the same files with the same bytes. Names the files that differ.
same_builds() {
  diff -rq "$1" "$2"
}

# build_into <target dir>: one build of apps/web/dist, with the WebAssembly module built in that cargo target dir.
build_into() {
  local target_dir="$1" cargo_home have
  local -a prefixes wasm_files
  have="$(wasm-bindgen --version | awk '{ print $2 }')"

  echo "== cargo build ($WASM_TARGET, release)"
  # The module is published: neither rustc nor the C compiler may write a path of this machine into it, as in
  # scripts/release.sh (rustc applies the last matching prefix, so the most specific comes last). Unlike the
  # workspace's release profile it is not stripped: wasm-bindgen reads its target_features section, and drops the
  # names itself.
  cargo_home="${CARGO_HOME:-$HOME/.cargo}"
  prefixes=("$HOME=/home/build" "$cargo_home=/cargo" "$ROOT_DIR=/build/p2pc" "$target_dir=/build/target")
  RUSTFLAGS="$(printf -- '--remap-path-prefix=%s ' "${prefixes[@]}")" \
    CFLAGS_wasm32_unknown_unknown="${CFLAGS_wasm32_unknown_unknown:-} $(printf -- '-ffile-prefix-map=%s ' "${prefixes[@]}")" \
    CARGO_PROFILE_RELEASE_STRIP=none \
    cargo build --locked --release --manifest-path "$ROOT_DIR/Cargo.toml" --target-dir "$target_dir" \
    --package p2pc-device-wasm --target "$WASM_TARGET"

  echo "== wasm-bindgen $have"
  rm -rf "$APP_DIR/wasm-pkg"
  wasm-bindgen --target web --no-typescript --remove-name-section --remove-producers-section \
    --out-dir "$APP_DIR/wasm-pkg" "$target_dir/$WASM_TARGET/release/p2pc_device_wasm.wasm"
  if names_machine_path "$APP_DIR/wasm-pkg/p2pc_device_wasm_bg.wasm" "$HOME" "$cargo_home" "$ROOT_DIR" "$target_dir"; then
    note "the WebAssembly module names a path of this machine; it must not be published"
    return 1
  fi
  # The crates the module is built from, for dist/THIRD-PARTY-NOTICES.txt (apps/web/build/notices.ts).
  cargo metadata --locked --format-version 1 --filter-platform "$WASM_TARGET" --manifest-path "$ROOT_DIR/Cargo.toml" \
    >"$APP_DIR/wasm-pkg/cargo-metadata.json"

  echo "== npm ci"
  npm --prefix "$APP_DIR" ci --ignore-scripts --no-audit --no-fund

  # The web app's other tests use a stand-in module; this one loads the module just built.
  echo "== the binding against apps/web/src/transport/wasm.ts"
  P2PC_WEB_BINDING=required npm --prefix "$APP_DIR" run test -- src/transport/wasm.binding.test.ts

  echo "== vite build"
  npm --prefix "$APP_DIR" run build
  wasm_files=("$APP_DIR"/dist/assets/*.wasm)
  if [[ ${#wasm_files[@]} -ne 1 || ! -f "${wasm_files[0]}" ]]; then
    note "expected one WebAssembly file in apps/web/dist/assets"
    return 1
  fi
  echo "   assets/$(basename "${wasm_files[0]}")"

  echo "== web-manifest.json"
  cargo run --locked --quiet --manifest-path "$ROOT_DIR/Cargo.toml" --package web-manifest -- \
    write --dist "$APP_DIR/dist" --package "$APP_DIR/package.json"
}

usage() {
  cat <<'USAGE'
Usage: scripts/build-web.sh [--check-reproducible]
  --check-reproducible    build a second time in a clean target dir and compare the two apps/web/dist trees
  --wasm-bindgen-version  print the wasm-bindgen-cli version the build needs, and exit
Environment: P2PC_WEB_RELAYS, the relay list of the build (apps/web/README.md).
USAGE
}

main() {
  set -euo pipefail
  local repro=0 want
  while (($# > 0)); do
    case "$1" in
      --check-reproducible) repro=1 ;;
      --wasm-bindgen-version)
        wasm_bindgen_version "$ROOT_DIR/Cargo.lock"
        return 0
        ;;
      -h | --help)
        usage
        return 0
        ;;
      *)
        usage >&2
        return 2
        ;;
    esac
    shift
  done
  # rustup takes the toolchain of rust-toolchain.toml from the working directory.
  cd "$ROOT_DIR"
  want="$(wasm_bindgen_version "$ROOT_DIR/Cargo.lock")"
  if [[ -z "$want" ]]; then
    note "Cargo.lock names no wasm-bindgen version"
    return 1
  fi
  check_tools "$want"
  # A local build only warns; the reproducible one (CI's, and a release's) uses CI's Node.js or stops.
  if ! node_version_is "$APP_DIR/.node-version" && ((repro)); then
    note "--check-reproducible builds with the Node.js of apps/web/.node-version, as CI does"
    return 1
  fi
  echo "== toolchain"
  toolchain

  build_into "${CARGO_TARGET_DIR:-$ROOT_DIR/target}"
  if ((repro)); then
    local first="$ROOT_DIR/target/build-web-a" second="$ROOT_DIR/target/build-web-b"
    rm -rf "$first" "$second"
    mkdir -p "$first"
    cp -a "$APP_DIR/dist/." "$first/"
    echo "== the same build again, in a clean target dir"
    build_into "$second"
    if same_builds "$first" "$APP_DIR/dist"; then
      rm -rf "$first" "$second"
      echo "REPRODUCIBLE: two builds gave the same apps/web/dist"
    else
      note "NOT REPRODUCIBLE: the first build is in target/build-web-a, the second in apps/web/dist"
      return 1
    fi
  fi
  echo "build-web: apps/web/dist is ready"
}

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  main "$@"
  exit $?
fi
