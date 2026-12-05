#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# Tests for scripts/build-web.sh that run without a wasm32 toolchain: the wasm-bindgen version it reads from
# Cargo.lock, the tools it requires before it builds anything, its check for paths of this machine in the module, its
# comparison of two builds and its options. The real build (and its reproducibility check) runs with:
#   scripts/build-web.sh --check-reproducible
set -uo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=deploy/tests/lib.sh
source "$here/lib.sh"
# shellcheck source=scripts/build-web.sh
source "$here/../../scripts/build-web.sh"
make_scratch
script="$here/../../scripts/build-web.sh"
unset CC_wasm32_unknown_unknown

# in_path <dir> <command...>: runs the command with <dir> as the whole of PATH.
in_path() {
  local dir="$1"
  shift
  (
    PATH="$dir"
    hash -r
    "$@"
  )
}

# --- the wasm-bindgen version of Cargo.lock -----------------------------------------------------------------------------
cat >"$SCRATCH/Cargo.lock" <<'LOCK'
[[package]]
name = "wasm-bindgen-macro"
version = "0.2.99"

[[package]]
name = "wasm-bindgen"
version = "0.2.100"
dependencies = [
 "cfg-if",
]
LOCK
assert_eq "0.2.100" "$(wasm_bindgen_version "$SCRATCH/Cargo.lock")" "the version of the wasm-bindgen crate, not of a namesake"
printf '[[package]]\nname = "serde"\nversion = "1.0.0"\n' >"$SCRATCH/other.lock"
assert_eq "" "$(wasm_bindgen_version "$SCRATCH/other.lock")" "no version from a Cargo.lock without wasm-bindgen"
ours="$(wasm_bindgen_version "$ROOT_DIR/Cargo.lock")"
assert_true "the repository's Cargo.lock locks one [$ours]" grep -qE '^[0-9]+\.[0-9]+\.[0-9]+$' <<<"$ours"
assert_eq "$ours" "$(bash "$script" --wasm-bindgen-version)" "--wasm-bindgen-version prints it, for the install command"

# --- the tools, checked before anything is built --------------------------------------------------------------------------
fake="$SCRATCH/fake"
mkdir -p "$fake"
cat >"$fake/wasm-bindgen" <<'FAKE'
#!/usr/bin/env bash
echo "wasm-bindgen 0.2.100"
FAKE
printf '#!/usr/bin/env bash\necho "clang version 99.0.0"\n' >"$fake/clang"
chmod +x "$fake/wasm-bindgen" "$fake/clang"
all="$(path_without "$fake")"
no_bindgen="$(path_without "$fake" wasm-bindgen)"
no_clang="$(path_without "$fake" clang)"

assert_true "wasm-bindgen at the version of Cargo.lock, and clang" in_path "$all" check_tools 0.2.100
assert_false "wasm-bindgen is missing" in_path "$no_bindgen" check_tools 0.2.100
assert_contains "$(in_path "$no_bindgen" check_tools 0.2.100 2>&1)" \
  "run: cargo install --locked wasm-bindgen-cli --version 0.2.100" "names the install command"
assert_false "wasm-bindgen is another version" in_path "$all" check_tools 0.2.101
assert_contains "$(in_path "$all" check_tools 0.2.101 2>&1)" "wasm-bindgen 0.2.100 is not the 0.2.101 of Cargo.lock" \
  "names both versions"
assert_false "no C compiler for wasm32" in_path "$no_clang" check_tools 0.2.100
assert_contains "$(in_path "$no_clang" check_tools 0.2.100 2>&1)" "install clang, or set CC_wasm32_unknown_unknown" \
  "says how to get one"
assert_true "CC_wasm32_unknown_unknown instead of clang" \
  env CC_wasm32_unknown_unknown=/opt/zig-cc PATH="$no_clang" bash -c "source '$script' && check_tools 0.2.100"
# The script itself stops there, before cargo, npm or anything else runs.
assert_false "the build stops when a tool is missing" in_path "$no_bindgen" bash "$script"
assert_contains "$(in_path "$no_bindgen" bash "$script" 2>&1)" "wasm-bindgen is not installed" "and says why"

# --- Node.js at the version of apps/web/.node-version, the one CI builds with -----------------------------------------
printf '26.7.0\n' >"$SCRATCH/node-version"
# fake_node <dir> <answer>: a `node` in <dir> whose --version prints <answer>.
fake_node() {
  mkdir -p "$1"
  printf '#!/usr/bin/env bash\necho "%s"\n' "$2" >"$1/node"
  chmod +x "$1/node"
}
fake_node "$SCRATCH/node-same" v26.7.0
fake_node "$SCRATCH/node-other" v22.12.0
same_node="$(path_without "$SCRATCH/node-same")"
other_node="$(path_without "$SCRATCH/node-other")"
no_node="$(path_without "$fake" node)"
assert_true "the Node.js of .node-version" in_path "$same_node" node_version_is "$SCRATCH/node-version"
assert_false "another Node.js" in_path "$other_node" node_version_is "$SCRATCH/node-version"
assert_contains "$(in_path "$other_node" node_version_is "$SCRATCH/node-version" 2>&1)" \
  "node v22.12.0 is not the v26.7.0 of" "names both versions"
assert_false "no Node.js" in_path "$no_node" node_version_is "$SCRATCH/node-version"
# The reproducible build (CI's, and a release's) stops on another Node.js before it builds anything.
repro_fake="$SCRATCH/repro-fake"
mkdir -p "$repro_fake"
printf '#!/usr/bin/env bash\necho "wasm-bindgen %s"\n' "$ours" >"$repro_fake/wasm-bindgen"
printf '#!/usr/bin/env bash\necho "clang version 99.0.0"\n' >"$repro_fake/clang"
chmod +x "$repro_fake/wasm-bindgen" "$repro_fake/clang"
fake_node "$repro_fake" v1.0.0
old_node="$(path_without "$repro_fake")"
assert_false "--check-reproducible with another Node.js" in_path "$old_node" bash "$script" --check-reproducible
assert_contains "$(in_path "$old_node" bash "$script" --check-reproducible 2>&1)" \
  "node v1.0.0 is not the v$(tr -d '[:space:]' <"$ROOT_DIR/apps/web/.node-version") of apps/web/.node-version" \
  "says which one CI uses"

# --- the toolchain report names the C compiler's version, not only its name ------------------------------------------
tc="$SCRATCH/toolchain"
mkdir -p "$tc"
for tool in rustc cargo wasm-bindgen node npm; do
  printf '#!/usr/bin/env bash\necho "%s 1.0.0"\n' "$tool" >"$tc/$tool"
done
printf '#!/usr/bin/env bash\necho "Ubuntu clang version 18.1.3"\n' >"$tc/clang-18"
chmod +x "$tc"/*
assert_contains "$(in_path "$(path_without "$tc")" env CC_wasm32_unknown_unknown=clang-18 bash -c "source '$script' && toolchain")" \
  "CC_wasm32_unknown_unknown=clang-18: Ubuntu clang version 18.1.3" "the named compiler's version"

# --- no path of this machine in the module ----------------------------------------------------------------------------
printf 'wasm\0/home/builder/src/lib.rs\0' >"$SCRATCH/module.wasm"
assert_true "a path of this machine is found" names_machine_path "$SCRATCH/module.wasm" /nowhere /home/builder
assert_false "nor any other" names_machine_path "$SCRATCH/module.wasm" /home/other /build
printf 'see https://example.invalid/x\n' >"$SCRATCH/url.wasm"
assert_false "a home of / would match every URL: it is skipped" names_machine_path "$SCRATCH/url.wasm" /

# --- two builds: the same files with the same bytes --------------------------------------------------------------------
mkdir -p "$SCRATCH/a/assets" "$SCRATCH/b/assets"
printf 'console.log(1)\n' >"$SCRATCH/a/assets/index-1a2b.js"
printf '{}\n' >"$SCRATCH/a/web-manifest.json"
cp -a "$SCRATCH/a/." "$SCRATCH/b/"
assert_true "the same build twice" same_builds "$SCRATCH/a" "$SCRATCH/b"
printf 'console.log(2)\n' >"$SCRATCH/b/assets/index-1a2b.js"
assert_false "a file with other bytes" same_builds "$SCRATCH/a" "$SCRATCH/b"
assert_contains "$(same_builds "$SCRATCH/a" "$SCRATCH/b")" "index-1a2b.js" "names the file that differs"
cp -a "$SCRATCH/a/assets/index-1a2b.js" "$SCRATCH/b/assets/"
printf 'x' >"$SCRATCH/b/assets/extra.js"
assert_false "a file in one build only" same_builds "$SCRATCH/a" "$SCRATCH/b"

# --- options -----------------------------------------------------------------------------------------------------------
bash "$script" --no-such-option >/dev/null 2>&1
assert_eq "2" "$?" "an unknown option is a usage error"
assert_contains "$(bash "$script" --help)" "--check-reproducible" "--help names --check-reproducible"

finish_tests "test-build-web"
