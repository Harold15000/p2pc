# web-manifest

Writes, signs and verifies the web app's `web-manifest.json` (H2 spec §9.6 item 1). A release tool: it is a workspace
crate so that `cargo test --workspace` runs its tests, but nothing ships it.

```sh
# List a web build. scripts/build-web.sh runs this after the Vite build.
cargo run -p web-manifest -- write --dist apps/web/dist --package apps/web/package.json

# Sign it with the release key (a minisign secret key file, or Tauri's base64 of one). An encrypted key's password
# comes from the environment variable named by --password-env, never from the command line. Build first, so that no
# build script runs with the password in its environment, and set it for the one command (deploy/web/README.md):
cargo build --locked --release -p web-manifest
read -rs pw
RELEASE_KEY_PASSWORD="$pw" target/release/web-manifest sign --dist apps/web/dist --secret-key release.key \
    --password-env RELEASE_KEY_PASSWORD
unset pw

# Verify a build as the desktop app verifies a deployed one: the signature, then every file.
cargo run -p web-manifest -- verify --dist apps/web/dist --public-key release.pub
```

## What it writes

`<dist>/web-manifest.json`:

```json
{
  "web_version": "0.1.0",
  "min_hub_version": "0.1.0",
  "files": [
    {
      "path": "assets/index-1a2b3c4d.js",
      "sha256": "…64 lowercase hex digits…"
    }
  ]
}
```

- `web_version` is `version` in `apps/web/package.json`, and `min_hub_version` is its `p2pc.minHubVersion` (§14.3).
  Both must be semantic versions, and `web_version` must rise with every release: the desktop app refuses a build
  below the highest it has verified.
- `files` is every regular file under the build directory, sorted by path byte by byte, with its SHA-256. Four files
  at the top of the directory are left out: the manifest and its signature, and the config files a host reads and does
  not serve (`_headers` for Cloudflare Pages, `vercel.json` for Vercel). The desktop app fetches every listed file and
  calls the build tampered if one is missing.
- The JSON has two-space indents and a final newline, and nothing else varies, so the same build always gives the same
  bytes: two builds of one commit can be compared by the manifest's SHA-256, which `write` prints.

`write` refuses what the desktop app would refuse (T2-45, `apps/desktop/src-tauri/src/update/web.rs`): a path that is
not `/`-separated segments of `A-Z a-z 0-9 . _ ~ -` (none empty, `.` or `..`, at most 512 bytes), a symbolic link or any
other file that is not a regular one, a file over 64 MiB, more than 10,000 files, a manifest over 1 MiB, and a version
that is not semantic. It removes a `web-manifest.json.minisig` left from before, which would be another manifest's.

`sign` writes `<dist>/web-manifest.json.minisig`: a minisign signature (prehashed, the only kind the desktop app
accepts) over the exact bytes of the manifest, whose trusted comment is
`p2pc-web web_version=<web_version> min_hub_version=<min_hub_version>`. It signs only a manifest in the bytes `write`
gives it, and only while the build directory is exactly what the manifest lists: a file changed, added or removed after
`write` stops it. `verify` checks the signature, then that the trusted comment names the manifest's versions, then
every file.

## The key

No signing key is generated or committed. The release key is the minisign key pair of spec §5.1: the private half
stays offline with the release manager, the public half is compiled into the app and the hub. `sign` reads the secret
key file and `verify` the public key (a `.pub` file, minisign's one-line base64 as the app compiles it in, or Tauri's
base64 of the `.pub` file). Tests make throwaway keys at test time.
