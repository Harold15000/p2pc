#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
#
# The release pipeline's dry run (H2 spec §14, T2-52): every step of a release with a throwaway release key, into a
# local directory, then of the next release into the same channel. Nothing is signed with the real key and nothing
# leaves the machine: the release pages and the web app's origin are directories of the dry run's world.
#
#   scripts/release/dry-run.sh --out target/release-dry-run
#   scripts/release/dry-run.sh --out <dir> [--version <version>] [--authenticode]
#                              [--installer <file>] [--image <file>] [--linux-dist <dir>] [--web-dist <dir>]
#                              [--templates <file>]
#
# The world: `<out>/world/releases/<tag>/` (the release pages, and the channels' pointer releases) and
# `<out>/world/web/` (the web app's origin).
#
# The builds this machine cannot make (the Windows installer, the node image, the Linux release, the web build) are
# stand-ins unless given; the template bundle is the repository's own, compiled with the release rules. The version
# is the next patch release's `-dryrun.1` pre-release unless given, so the dry run takes the beta channel. A stable
# version needs `--authenticode` and an Authenticode-signed `--installer`, as a real one does.
#
# The next release is the first one's next pre-release (`-dryrun.2`), with stand-ins and the first release's web
# build and template bundle. As for a real release, the gate refuses it until the node image version the repository
# tracks (deploy/wsl/image-version) is raised. A version without a numbered pre-release makes one release only.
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

# The version: by default the next patch release's dry-run pre-release, above every version the repository names,
# and at least 0.2.0's: `plan` refuses a web build that accepts an H1 hub (0.1.x), and a release below its web build's
# floor, so a release is an H2 version.
current=$(sed -nE 's/^version = "([^"]+)"$/\1/p' "$repo/Cargo.toml" | head -n 1)
[[ $current =~ ^([0-9]+)\.([0-9]+)\.([0-9]+) ]] || die "cannot read the workspace version in Cargo.toml"
next="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((BASH_REMATCH[3] + 1))"
if [ "${BASH_REMATCH[1]}" -eq 0 ] && [ "${BASH_REMATCH[2]}" -lt 2 ]; then
  next=0.2.0
fi
version=${version:-$next-dryrun.1}
# The stand-in web build's min_hub_version: the floor of the repository's web app (apps/web/package.json).
web_min_hub=$(sed -nE 's/^ *"minHubVersion": *"([^"]+)",?$/\1/p' "$repo/apps/web/package.json" | head -n 1)
[ -n "$web_min_hub" ] || die "cannot read p2pc.minHubVersion in apps/web/package.json"
tag="v$version"
# The next release: the first one's next pre-release, when its pre-release ends in a number.
second=""
if [[ $version =~ ^([0-9]+\.[0-9]+\.[0-9]+-([0-9A-Za-z-]+\.)*)([0-9]+)$ ]]; then
  second="${BASH_REMATCH[1]}$((10#${BASH_REMATCH[3]} + 1))"
fi
epoch=${SOURCE_DATE_EPOCH:-$(git -C "$repo" log -1 --format=%ct)}
image_version=$(cat "$repo/deploy/wsl/image-version")
[[ $image_version =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)$ ]] || die "deploy/wsl/image-version is not MAJOR.MINOR.PATCH"
raised="${BASH_REMATCH[1]}.${BASH_REMATCH[2]}.$((10#${BASH_REMATCH[3]} + 1))"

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

# The dry run's repository: the files a release's versions are read from, in a git repository of their own whose
# tags are the releases' (`sign` checks that a release's tag is the commit it was built from).
mkdir -p "$out/repo/apps/desktop/src-tauri" "$out/repo/deploy/wsl"
cp "$repo/apps/desktop/src-tauri/tauri.conf.json" "$out/repo/apps/desktop/src-tauri/"
repo_git() {
  GIT_CONFIG_GLOBAL=/dev/null GIT_CONFIG_NOSYSTEM=1 git -C "$out/repo" -c init.defaultBranch=main \
    -c user.name=dry-run -c user.email=dry-run@example.invalid "$@"
}
repo_git init -q
set_version() {
  sed -E "s/^version = \"[^\"]*\"\$/version = \"$2\"/" "$1"
}

# The repository at a release: the version files at <version> and the node image at <image version>, committed and
# tagged v<version>. Tagging the same version again moves its tag, as a maintainer does when the gate refuses a tag.
#   repo_at <version> <image version>
repo_at() {
  set_version "$repo/Cargo.toml" "$1" > "$out/repo/Cargo.toml"
  set_version "$repo/apps/desktop/src-tauri/Cargo.toml" "$1" > "$out/repo/apps/desktop/src-tauri/Cargo.toml"
  printf '%s\n' "$2" > "$out/repo/deploy/wsl/image-version"
  repo_git add Cargo.toml apps/desktop/src-tauri/Cargo.toml apps/desktop/src-tauri/tauri.conf.json \
    deploy/wsl/image-version
  repo_git commit -q -m "v$1, node image $2"
  repo_git tag -f "v$1" > /dev/null
}

# The release workflow's gate: the release and its node image are above the channels' releases.
#   gate <tag>
gate() {
  "$bin" preflight --tag "$1" --repo-root "$out/repo" --download-base "$download_base" --world "$out/world"
}

# Stand-ins for the builds of a release, into <dir>; prints their paths, `<name>=<path>` per line.
#   stand_ins <version> <image version> <dir>
stand_ins() {
  "$bin" stand-ins --version "$1" --image-version "$2" --web-version "$next" --web-min-hub "$web_min_hub" \
    --templates "$repo/templates" --out "$3"
}
stand_in() {
  sed -n "s/^$2=//p" "$1"
}

# CI's part of a release, into <dir>: the plan, the app's build environment and staging, with the web build and the
# template bundle of the first release; then the release manager's, offline: signing and verifying.
#   make_release <tag> <dir> <installer> <image> <linux dist> [--authenticode]
make_release() {
  local tag=$1 dir=$2 installer=$3 image=$4 linux_dist=$5
  shift 5
  step "$tag: the plan: what the app compiles in, and the commit it is built from"
  "$bin" plan --tag "$tag" --repo-root "$out/repo" --download-base "$download_base" --public-key "$pub" \
    --web-origin "$web_origin" --web-manifest "$web_dist/web-manifest.json" --image "$image" \
    --source-date-epoch "$epoch" --commit "$(repo_git rev-parse HEAD)" "$@" --out "$dir/plan.json"

  step "$tag: the app's build environment (a real release builds the installer with it, on Windows)"
  "$bin" app-env --plan "$dir/plan.json" > "$dir/app.env"

  step "$tag: staging"
  "$bin" stage --plan "$dir/plan.json" --app-env "$dir/app.env" --installer "$installer" --image "$image" \
    --linux-dist "$linux_dist" --web-dist "$web_dist" --templates "$templates" --out "$dir/release"

  step "$tag: signing with the (throwaway) release key, offline, where $tag is the plan's commit; it verifies too"
  RELEASE_KEY_PASSWORD=$password "$bin" sign --release "$dir/release" --secret-key "$key/release.key" \
    --password-env RELEASE_KEY_PASSWORD --repo-root "$out/repo"

  step "$tag: verifying with the public key alone"
  "$bin" verify --release "$dir/release" --public-key "$pub"
}

step "a throwaway release key, $key (its password lives in this shell only)"
password=$(head -c 32 /dev/urandom | base64 | tr -d '\n')
RELEASE_KEY_PASSWORD=$password "$bin" throwaway-key --out "$key" --password-env RELEASE_KEY_PASSWORD

step "$tag: the repository at $version, with node image $image_version"
repo_at "$version" "$image_version"

step "$tag: the gate: the release and its node image are above the channels' releases"
gate "$tag"

step "$tag: the builds: stand-ins for those not given"
stand_ins "$version" "$image_version" "$out/builds" > "$out/builds.txt"
installer=${installer:-$(stand_in "$out/builds.txt" installer)}
image=${image:-$(stand_in "$out/builds.txt" image)}
linux_dist=${linux_dist:-$(stand_in "$out/builds.txt" linux_dist)}
web_dist=${web_dist:-$(stand_in "$out/builds.txt" web_dist)}
templates=${templates:-$(stand_in "$out/builds.txt" templates)}

make_release "$tag" "$out" "$installer" "$image" "$linux_dist" ${authenticode:+--authenticode}

step "$tag: the deploy order: publishing before the web build is deployed is refused"
if "$bin" publish --release "$out/release" --public-key "$pub" --world "$out/world" \
  2> "$out/publish-before-deploy.log"; then
  die "publish did not wait for the web deploy"
fi
grep -q "deploy this release's web build first" "$out/publish-before-deploy.log" \
  || die "publish failed for another reason: $(cat "$out/publish-before-deploy.log")"
[ ! -e "$out/world/releases" ] || die "publish wrote release pages before the web deploy"

step "$tag: deploying the web build to the world's origin, and checking it as the app will"
"$bin" deploy-web --release "$out/release" --public-key "$pub" --to "$out/world/web"
"$bin" check-web --release "$out/release" --public-key "$pub" --world "$out/world"

step "$tag: publishing: the release page, then the channel"
"$bin" publish --release "$out/release" --public-key "$pub" --world "$out/world"

step "$tag: reading the published release back as the app will"
"$bin" check-published --release "$out/release" --public-key "$pub" --world "$out/world"

step "$tag: publishing again changes nothing"
world_sums() {
  find "$out/world" -type f -print0 | sort -z | xargs -0 sha256sum
}
before=$(world_sums)
"$bin" publish --release "$out/release" --public-key "$pub" --world "$out/world" 2> "$out/publish-again.log"
grep -q "was already published" "$out/publish-again.log" \
  || die "publishing again did something: $(cat "$out/publish-again.log")"
[ "$(world_sums)" = "$before" ] || die "publishing again changed the world"

if [ -z "$second" ]; then
  unset password
  step "ok: $tag published into $out/world with a throwaway key ($version has no numbered pre-release to follow)"
  exit 0
fi

# The next release into the same channel, as the release after this one will be made.
second_tag="v$second"
step "$second_tag: the next release, while the repository still tracks node image $image_version: the gate refuses it"
repo_at "$second" "$image_version"
if gate "$second_tag" 2> "$out/second-gate.log"; then
  die "the gate let $second_tag build its node image at $image_version again"
fi
grep -q "Raise deploy/wsl/image-version above $image_version" "$out/second-gate.log" \
  || die "the gate refused $second_tag for another reason: $(cat "$out/second-gate.log")"
sed -n '1s/^/dry-run:   /p' "$out/second-gate.log" >&2

step "$second_tag: with deploy/wsl/image-version raised to $raised, the gate lets it through"
repo_at "$second" "$raised"
gate "$second_tag"

step "$second_tag: the builds: stand-ins, with the first release's web build and template bundle"
mkdir -p "$out/second"
stand_ins "$second" "$raised" "$out/second/builds" > "$out/second/builds.txt"
make_release "$second_tag" "$out/second" "$(stand_in "$out/second/builds.txt" installer)" \
  "$(stand_in "$out/second/builds.txt" image)" "$(stand_in "$out/second/builds.txt" linux_dist)"
unset password

step "$second_tag: its web build is the one the origin serves; publishing, then reading the channel back"
"$bin" check-web --release "$out/second/release" --public-key "$pub" --world "$out/world"
"$bin" publish --release "$out/second/release" --public-key "$pub" --world "$out/world"
"$bin" check-published --release "$out/second/release" --public-key "$pub" --world "$out/world"

step "ok: $tag, then $second_tag, published into one channel of $out/world with a throwaway key"
