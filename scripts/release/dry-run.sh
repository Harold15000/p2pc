#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The release pipeline's dry run (H2 spec §14, T2-52): every step of a release with a throwaway release key, into a
# local directory. Nothing is signed with the real key and nothing leaves the machine: the release pages and the web
# app's origin are directories of the dry run's world (`<out>/world/releases/<tag>/`, `<out>/world/web/`).
#
#   scripts/release/dry-run.sh --out target/release-dry-run
#   scripts/release/dry-run.sh --out <dir> [--version <version>] [--authenticode]
#                              [--installer <file>] [--image <file>] [--linux-dist <dir>] [--web-dist <dir>]
#                              [--templates <file>]
#
# The builds this machine cannot make (the Windows installer, the node image, the Linux release, the web build) are
# stand-ins unless given; the template bundle is the repository's own, compiled with the release rules. The version
# is the next patch release's `-dryrun.1` pre-release unless given, so the dry run takes the beta channel. A stable
# version needs `--authenticode` and an Authenticode-signed `--installer`, as a real one does.
#
# RELEASE_PIPELINE names a built `release-pipeline` binary; without it the script builds one with cargo first.
# SOURCE_DATE_EPOCH, when set, is the release commit's time; otherwise it is the time of the checkout's HEAD.

set -euo pipefail

die() {
  echo "dry-run: $*" >&2
  exit 1
}

step() {
  echo "dry-run: $*" >&2
}

usage() {
  sed -n '8,11p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

repo=$(realpath "$(dirname "${BASH_SOURCE[0]}")/../..")
out="" version="" authenticode="" installer="" image="" linux_dist="" web_dist="" templates=""
while [ $# -gt 0 ]; do
  case $1 in
    --out | --version | --installer | --image | --linux-dist | --web-dist | --templates)
      [ $# -ge 2 ] || die "$1 needs a value"
      ;;
  esac
  case $1 in
    --out) out=${2:-}; shift 2 ;;
    --version) version=${2:-}; shift 2 ;;
    --authenticode) authenticode=1; shift ;;
    --installer) installer=${2:-}; shift 2 ;;
    --image) image=${2:-}; shift 2 ;;
    --linux-dist) linux_dist=${2:-}; shift 2 ;;
    --web-dist) web_dist=${2:-}; shift 2 ;;
    --templates) templates=${2:-}; shift 2 ;;
    -h | --help) usage ;;
    *) echo "dry-run: unknown argument $1" >&2; usage ;;
  esac
done
[ -n "$out" ] || usage
[ ! -e "$out" ] && [ ! -L "$out" ] || die "$out exists: give a new directory"
out=$(realpath -m "$out")
case $out/ in
  "$repo"/*)
    git -C "$repo" check-ignore -q "$out" \
      || die "$out is inside the repository and not ignored by git: use target/... or a directory outside it"
    ;;
esac

# The version: by default the next patch release's dry-run pre-release, above every version the repository names.
current=$(sed -nE 's/^version = "([^"]+)"$/\1/p' "$repo/Cargo.toml" | head -n 1)
[[ $current =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]] || die "cannot read the workspace version in Cargo.toml"
next="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))"
version=${version:-$next-dryrun.1}
tag="v$version"
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct)}

# What a real release takes from the repository settings: here, names that resolve nowhere.
download_base="https://releases.example.invalid/p2pc/releases/download"
web_origin="https://web.example.invalid"

if [ -n "${RELEASE_PIPELINE:-}" ]; then
  bin=$RELEASE_PIPELINE
else
  step "building release-pipeline"
  cargo build --locked --quiet --manifest-path "$repo/Cargo.toml" -p release-pipeline
  bin="${CARGO_TARGET_DIR:-$repo/target}/debug/release-pipeline"
fi
[ -x "$bin" ] || die "no release-pipeline binary at $bin"

mkdir -p "$out"
key="$out/key"
pub="$key/release.pub"

step "1. a throwaway release key, $key (its password lives in this shell only)"
password=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
RELEASE_KEY_PASSWORD=$password "$bin" throwaway-key --out "$key" --password-env RELEASE_KEY_PASSWORD

step "2. the repository's version files at $version (a real release tags the version they carry)"
mkdir -p "$out/repo/apps/desktop/src-tauri" "$out/repo/deploy/wsl"
set_version() {
  sed -E "s/^version = \"[^\"]*\"\$/version = \"$version\"/" "$1"
}
set_version "$repo/Cargo.toml" > "$out/repo/Cargo.toml"
set_version "$repo/apps/desktop/src-tauri/Cargo.toml" > "$out/repo/apps/desktop/src-tauri/Cargo.toml"
cp "$repo/apps/desktop/src-tauri/tauri.conf.json" "$out/repo/apps/desktop/src-tauri/"
cp "$repo/deploy/wsl/image-version" "$out/repo/deploy/wsl/"

step "3. the builds: stand-ins for those not given (the node image at the version the repository tracks)"
"$bin" stand-ins --version "$version" --image-version "$(cat "$out/repo/deploy/wsl/image-version")" \
  --web-version "$next" --web-min-hub "$current" --templates "$repo/templates" --out "$out/builds" > "$out/builds.txt"
stand_in() {
  sed -n "s/^$1=//p" "$out/builds.txt"
}
installer=${installer:-$(stand_in installer)}
image=${image:-$(stand_in image)}
linux_dist=${linux_dist:-$(stand_in linux_dist)}
web_dist=${web_dist:-$(stand_in web_dist)}
templates=${templates:-$(stand_in templates)}

step "4. the plan: what the app compiles in"
"$bin" plan --tag "$tag" --repo-root "$out/repo" --download-base "$download_base" --public-key "$pub" \
  --web-origin "$web_origin" --web-manifest "$web_dist/web-manifest.json" --image "$image" \
  --source-date-epoch "$epoch" ${authenticode:+--authenticode} --out "$out/plan.json"

step "5. the app's build environment (a real release builds the installer with it, on Windows)"
"$bin" app-env --plan "$out/plan.json" > "$out/app.env"

step "6. staging"
"$bin" stage --plan "$out/plan.json" --app-env "$out/app.env" --installer "$installer" --image "$image" \
  --linux-dist "$linux_dist" --web-dist "$web_dist" --templates "$templates" --out "$out/release"

step "7. signing with the (throwaway) release key, offline; it verifies the signed release too"
RELEASE_KEY_PASSWORD=$password "$bin" sign --release "$out/release" --secret-key "$key/release.key" \
  --password-env RELEASE_KEY_PASSWORD
unset password

step "8. verifying with the public key alone"
"$bin" verify --release "$out/release" --public-key "$pub"

step "9. the deploy order: publishing before the web build is deployed is refused"
if "$bin" publish --release "$out/release" --public-key "$pub" --world "$out/world" \
  2> "$out/publish-before-deploy.log"; then
  die "publish did not wait for the web deploy"
fi
grep -q "deploy this release's web build first" "$out/publish-before-deploy.log" \
  || die "publish failed for another reason: $(cat "$out/publish-before-deploy.log")"
[ ! -e "$out/world/releases" ] || die "publish wrote release pages before the web deploy"

step "10. deploying the web build to the world's origin, and checking it as the app will"
"$bin" deploy-web --release "$out/release" --public-key "$pub" --to "$out/world/web"
"$bin" check-web --release "$out/release" --public-key "$pub" --world "$out/world"

step "11. publishing: the release page, then the channel"
"$bin" publish --release "$out/release" --public-key "$pub" --world "$out/world"

step "12. reading the published release back as the app will"
"$bin" check-published --release "$out/release" --public-key "$pub" --world "$out/world"

step "13. publishing again changes nothing"
world_sums() {
  find "$out/world" -type f -print0 | sort -z | xargs -0 sha256sum
}
before=$(world_sums)
"$bin" publish --release "$out/release" --public-key "$pub" --world "$out/world" 2> "$out/publish-again.log"
grep -q "was already published" "$out/publish-again.log" \
  || die "publishing again did something: $(cat "$out/publish-again.log")"
[ "$(world_sums)" = "$before" ] || die "publishing again changed the world"

step "ok: $tag published into $out/world with a throwaway key"
