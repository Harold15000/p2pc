# scripts/release: the desktop app's release pipeline

`release-pipeline` makes a release of the desktop app (H2 spec §14, T2-52) out of the builds of one tagged commit, and
publishes it in the order the app needs (§9.6, §14.1, §14.2, §7.6). `dry-run.sh` runs every step with a throwaway key
into a local directory. A release is:

- **the update**: the Windows installer, and the channel's `latest.json` in the format of Tauri's updater, which names
  the installer and carries its signature by the release key, with the version in the signed comment (§14.1);
- **the node image** the app installs, pinned: the app is built with the image's URL and SHA-256 (§14.2);
- **the web build**, signed (`web-manifest.json` and its `.minisig`, §9.6 item 1), deployed at the web origin
  **before** the app update is published (§9.6 item 2);
- **the template bundle**, signed (`templates.json` and its `.minisig`), and the channel's `templates-latest.json`
  that names it (§7.6);
- the Linux release of `scripts/release.sh` (hub, agent, CLI, shim, installers, SBOMs), and `SHA256SUMS` of every file.

## Who runs what, where

The release key's private half stays offline with the release manager (§5.1). CI builds and stages; it holds no
secret and publishes nothing. The release manager signs, deploys the web build, and publishes.

| Step | Where | What it does |
| --- | --- | --- |
| tag | the release manager, with the founder's OK | push `v<version>` (a pre-release, `v0.2.0-beta.1`, goes to the beta channel; a release, `v1.0.0`, to stable) on a commit that carries the version and a raised `deploy/wsl/image-version` |
| `preflight` | CI, the workflow's gate, before any build | reads the channels' `release.json`: the release must be above its channel's release, and the node image version it builds above the image of every channel's release |
| `plan` | CI, `.github/workflows/release.yml` | decides what the app compiles in: both encodings of the release key, the channel's endpoints, the web origin and the web build's version, the node image's URL, SHA-256, version and `min_server_version`; records the commit and the CI run. It refuses a web build whose `min_hub_version` lets in an H1 hub (below 0.2.0, its pre-releases aside: H1 hubs have no `p2pc/device/1`) or is above the release's own hub |
| `app-env` | CI | prints the plan's values as the environment of the app's build |
| build | CI | the Linux release, the web build (twice, compared), the template bundle (`--release`), the node image (at `deploy/wsl/image-version`), the installer (Windows, with the plan's values) |
| `stage` | CI | checks every build against the plan and collects them into a release directory, every file hashed: the artifact `release-unsigned` |
| `sign` | the release manager's machine | checks that the release's tag is the plan's commit in the release manager's checkout, signs the installer (Tauri's format), the web build and the template bundle, writes the channel's files, and verifies the result with the key the app compiles in |
| `deploy-web` | the release manager's machine | writes the signed web build to deploy at the origin (`deploy/web/README.md`) |
| `check-web` | the release manager's machine | reads the origin as the desktop app does: it must serve this web build, or a newer signed one |
| `publish` | the release manager's machine | refuses until the origin serves the web build; then the release page `v<version>` (a draft until every file is there), then the channel |
| `check-published` | the release manager's machine | reads the published channel and release page as the app does |

The channel is the pointer release `channel-beta` or `channel-stable`: its `latest.json` is the app's update endpoint,
its `templates-latest.json` the template endpoint, and its `release.json` records the channel's current release, so
that `publish` never moves a channel back (an older version, or an older node image, web build or template bundle).
Publishing changes the pointer's files last: until then no app sees the update.

### The node image's version

Every release builds its node image with its own agent and hub, so every release raises the image's version in
`deploy/wsl/image-version` (one line, `MAJOR.MINOR.PATCH`), in the commit it tags. The app keeps a distro whose version
is the one it pins and upgrades it only to a higher one (§14.2, `update/distro.rs`): an image that kept its version
would never reach a PC. The workflow builds the image with `build-rootfs.sh --version` of that file, `plan` refuses an
image of another version, and the gate refuses a version that is not above the image of every channel's release (one
image version names one build, whichever channel a PC follows).

If the gate refuses a tag, nothing was built from it: delete the tag (`git push --delete origin v<version>`, then
`git tag -d v<version>`), raise what it names, commit, and tag again.

### A release, step by step

From a checkout of the tag, on the release manager's machine (with the `gh` CLI logged in to the repository):

```sh
git fetch --tags --force
cargo build --locked --release -p release-pipeline
gh run download <run id> --repo <owner>/<name> --name release-unsigned --dir <release dir>
read -rs pw
RELEASE_KEY_PASSWORD="$pw" target/release/release-pipeline sign --release <release dir> \
    --secret-key <release key file> --password-env RELEASE_KEY_PASSWORD
unset pw
target/release/release-pipeline deploy-web --release <release dir> --public-key <release.pub> --to <web dir>
# deploy <web dir> to the static host as it is (deploy/web/README.md), then:
target/release/release-pipeline check-web --release <release dir> --public-key <release.pub>
target/release/release-pipeline publish --release <release dir> --public-key <release.pub> --github <owner>/<name>
target/release/release-pipeline check-published --release <release dir> --public-key <release.pub>
```

- The tool is built before the password is read, so no build script runs with the password in its environment; the
  password is set for the one `sign` command, never on a command line.
- `sign` first checks where the release comes from: `plan.json` records the commit CI built (`commit`) and its run
  (`ci_run_id`), and `sign` refuses the release unless the tag is that commit in this checkout (`--repo-root`, `.` by
  default). A download of another run's artifact, or of a run from before the tag moved, stops here; `--force` above
  moves a tag that moved on GitHub here too.
- `sign` then checks the staged release: every file against the SHA-256 that `stage` recorded, and nothing else in
  the directory. It signs only with the key whose public half the plan names, the one the app compiles in.
- Before signing, the web build and the Linux release can be compared with a build of your own of the tag: both are
  reproducible (`scripts/build-web.sh --check-reproducible` prints the manifest's SHA-256, `scripts/release.sh` its
  `SHA256SUMS`).
- `publish` can be run again after a failure: it skips what is already published as it should be, and refuses a
  published file that differs. A published release is never replaced.

## The GitHub settings the workflow needs

- An environment `release`: required reviewers (the founder), and "Deployment branches and tags" limited to tags `v*`.
  The workflow's first job runs in it, and every other job waits for that one.
- In it, two variables (no secret): `P2PC_RELEASE_PUBLIC_KEY`, the base64 line of the release key's minisign `.pub`
  file, and `P2PC_WEB_ORIGIN`, the web app's origin (`https://<host>`).
- If tag creation is restricted by a ruleset, the release manager must be able to create `channel-beta` and
  `channel-stable` (pushing them does not start the workflow: it runs on `v*` only).

## The dry run

```sh
scripts/release/dry-run.sh --out target/release-dry-run
```

It runs every step above with a throwaway key (encrypted, its password generated and never written down) into the
directory given, which must not exist (and, inside the repository, must be ignored by git, as `target/` is):

- `key/`: the throwaway key; `plan.json`, `app.env`; `release/`: the release directory, staged then signed;
- `repo/`: the dry run's repository, a git repository of the version files and `deploy/wsl/image-version`, whose
  tags are the releases' (the gate reads it, and `sign` checks the tags there);
- `second/`: the next release's `plan.json`, `app.env` and `release/`;
- `world/`: what would be published: `world/web/` the origin, `world/releases/<tag>/` the release pages and
  `world/releases/channel-beta/` the channel. Its URLs are those of the plan (`https://releases.example.invalid/...`,
  `https://web.example.invalid`), read from these directories by the same code that reads HTTPS.

The builds a development machine cannot make are stand-ins (`release-pipeline stand-ins`): an installer, a node
image, a Linux release and a web build of a few bytes each, with the names and the shape of the real ones (the image's
bytes are its release's, as the real image carries its release's agent and hub; the web build's `min_hub_version` is
the one `apps/web/package.json` gives the real build). The default version is the next patch release's `-dryrun.1`,
and at least `0.2.0-dryrun.1`: `plan` refuses a release below its web build's floor. The template bundle is the
repository's own, compiled with the release rules. The dry run checks that publishing before the web build is deployed
is refused, and that publishing again changes nothing. Then it makes the next release into the same channel
(`-dryrun.2`): its gate must refuse it while `deploy/wsl/image-version` is unchanged; with that version raised, it is
built (stand-ins, with the first release's web build and template bundle), signed and published, and the channel
serves it. `scripts/release/tests/dry_run.rs` runs it in `cargo test` and checks the published world again with the
code the app and the hub verify with.

`--version`, `--installer`, `--image`, `--linux-dist`, `--web-dist` and `--templates` replace the defaults of the
first release, and a stable `--version` needs `--authenticode` with an Authenticode-signed `--installer`, as a real
release does (`--help`). The next release is the first one's next pre-release: a version without a numbered
pre-release (`v1.0.0`, `v1.0.0-beta`) makes one release only.
A dry-run release cannot be published: its download base is not a GitHub repository's, and its key is not the
release key.

## What it needs

- On the release manager's machine: the Rust toolchain of `rust-toolchain.toml`, `tar` and `gzip`, coreutils
  `timeout` (each `gh` call is bounded), the `gh` CLI, and git with a checkout of the repository (`sign` checks the
  release's tag there). HTTPS to the web origin and to GitHub.
- For `stage` and the dry run: GNU tar 1.28 or newer (`--sort=name`, for an archive of the web build that is the same
  from the same files). The dry run needs git too: its repository's tags are the releases'.

## Authenticode

§14.4: the beta's installer is unsigned (Windows SmartScreen warns, and the release page publishes the installer's
SHA-256); **a public release requires the installer, the app and the uninstaller Authenticode-signed**. Which entity
signs, with what kind of certificate or signing service, and its cost are owner decisions (O-1), not taken yet. Until
then:

- the workflow's `AUTHENTICODE` is `disabled`: the steps "Authenticode: set up the code-signing service" and
  "Authenticode: check the installer's signature" of the `app` job are skipped, and the gate refuses a stable tag;
- `plan` refuses a stable release without `--authenticode`, and `stage` refuses an installer without an Authenticode
  signature when the plan has it.

Turning it on needs:

1. **The decision (O-1)**: the signing entity (the name Windows shows), and a certificate from a CA or a signing
   service. Since June 2023 a CA issues code-signing keys only in hardware (a token or an HSM), so CI signs through a
   cloud signing service or a cloud HSM, not with a key file.
2. **Credentials, as secrets of the `release` environment only**, read by the signing command from the environment,
   never on its command line. A service that takes OIDC (federated credentials) needs no stored secret: the `app` job
   then gets `permissions: id-token: write` and the `release` environment.
3. **An RFC 3161 timestamp server**, so that a signature stays valid after the certificate expires.
4. **The signing in the build**: Tauri's bundler signs during `cargo tauri build` when `bundle.windows.signCommand` (a
   command, with `%1` for the file) or `bundle.windows.certificateThumbprint` is set; pass it for the release build
   only (`cargo tauri build --config <file>`), so that development builds stay unsigned.
5. **The workflow**: `AUTHENTICODE: enabled`, and the body of the setup step replaced by the service's setup (it
   fails on purpose until then). `plan` then gets `--authenticode`, and the check step checks the installer with
   `Get-AuthenticodeSignature`.
6. **A check on the Windows test PC** after installing: `Get-AuthenticodeSignature` on the installer, on `P2PC.exe`
   and on the uninstaller in the install directory, each `Valid` and with the expected signer.

Authenticode is applied before the release key signs: the updater's signature (§14.1) covers the installer's final
bytes, Authenticode signature included.
