# Changelog

All notable changes to P2PC are recorded here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Before 1.0, a minor release (0.x) can include breaking
changes; they are listed under **Changed** or **Removed**.

## [Unreleased]

### Added

- H2 workspace scaffold: empty crates `p2pc-device` and `p2pc-wsl`, and placeholder directories `apps/desktop`,
  `apps/web`, `templates/`, `deploy/relay` and `deploy/web`. No behaviour change.
- Proto: the H2 JobSpec extension (`kind`, `service`, `volumes`, blob `inputs`, read-only `template`) with
  kind-dependent defaults and context-aware validation, the service view, principals, devices, pairing tickets, join
  requests, blobs, volumes, templates, the H2 scopes, audit kinds and error codes; the Python SDK models gain the
  matching response fields. H1 wire formats are unchanged.
- Proto: the H2 protocol types: the `p2pc/pair/1`, `p2pc/device/1` and `p2pc/invite/1` ALPNs, pairing tickets and
  invites, the hub, approval and node check phrases (BLAKE3, BIP-39 English list), the `p2pc/device/1` limits, and the
  agent capabilities, stream headers, messages and additive `Welcome`/`Heartbeat` fields (H2 §6.1).
- Server: paired devices as principals next to API keys (pairing tickets, device listing and revocation, `init
  --owner-device`, `devices add`, `devices revoke`), join requests with approval phrases, `pre_approved` join tokens,
  node approval, the H2 database tables and config keys. The database is migrated forward on first start. `GET
  /v1/whoami` gains `principal`, and join tokens list `created_by`, `pre_approved` and `bound_iroh_node_id`; `key_id`
  and `created_by_key_id` are `null` for a device.
- Server: the hub's iroh endpoint serves `p2pc/pair/1` (only while a pairing ticket is open) and `p2pc/device/1` (the
  REST API for paired devices, in-process, with its own stream budget), each under pre-auth limits (H2 §5.3, §6.3,
  §10.5).
- Server: service jobs (restart on node loss with a cap of 5 restarts in 24 h, health from agents, idle cancel, stop
  reasons, the wait for the node that holds a volume), agent capabilities in placement, the `kind` filter and the
  `service` view of `GET /v1/jobs/{id}`, the template view of the job routes for `templates:launch`, and `nodes:join`
  join tokens whose node gets no lease until an `admin` approves it.
- Server: `POST /v1/jobs/{id}/ports/{port}/connect` opens a connection into a port of a running service over an HTTP/1.1
  upgrade. Template services are reachable by non-admin principals only through their `allowed_routes`, one filtered
  HTTP request per connection. `GET /v1/jobs/{id}` shows today's `service.traffic`.
- Server: blobs (H2 §7.5): `POST`/`HEAD`/`DELETE /v1/blobs/{sha256}` and `GET /v1/blobs`, per-account storage with
  account and device quotas, a tombstone GC and a staging sweep; blob `inputs` on jobs; `BlobFetch` delivers them to
  agents.
- Server: the template bundle with an anti-rollback high-water mark, `GET /v1/templates` and
  `POST /v1/templates/{id}/launch`; `GET /v1/volumes` and `DELETE /v1/volumes/{node_id}/{name}`; the hub's own model
  pull for template services, reported as `service.setup`; `volumes` on service jobs (H2 §7.3, §7.6).
- Server: `Leave` removes the node (audited `node_left`); placement skips paused nodes and honours volume holders and
  the `volumes_mb` budget; `PATCH /v1/server` sets `hub_name`, and `GET /v1/server` reports `api_version` 2, `hub_name`
  and `max_blob_mb`.
- Agent: service jobs run in the same sandbox under H1's wall-clock limit, up to 30 days, with health checks
  (`starting`/`healthy`/`unhealthy`, stopped as `health_check_failed`), `ServiceHealth` reports, a 64 MiB log ring, and
  `used_cpu_ms`/`max_rss_mb` in heartbeats.
- Shim and agent: service ports through an ingress bridge. The agent listens on its own socket in the job's read-only
  `/.p2pc` mount and the shim dials it from inside the container, so the container keeps `--network=none` and the port
  never exists on a host interface. The agent serves the hub's `PortOpen` streams and its own health checks through it,
  and declares the `service_jobs` capability.
- Agent: persistent volumes for services and template jobs (H2 §11.3). New config keys `share.volumes_mb` (default 0:
  off) and `volume_retention_days` (default 30). Volumes are per-account, hash-named directories of the agent, mounted
  with `:U` after a no-follow check, held by one lease at a time, and reported with `VolumeReport`; `VolumeDelete`
  deletes one that no lease uses. New job errors `volume_unsafe` and `volume_limit`.
- Agent: `p2pc-agent status --json` (iroh NodeId before enrollment, node phrase, approval, hub version, pause), `share
  set` (live share changes and the owner's pause: refused leases answered `draining`, a resume reconnects), `leave`
  (bounded and confirmed), `Welcome.pending_approval` and `NodeApproved` handling, and the `BlobFetch` client (H2 §5.5,
  §6.1, §8.4, §8.7).
- Agent: declares `share_update` and reports `owner_paused` and `volumes_mb`; fetches, verifies and places blob inputs
  at job start (`blob_inputs`), which count against the job's disk limit; a service without a `health` block that
  never accepts a connection is stopped at the end of its start period (`health_check_failed`).
- `p2pc-wsl`: WSL checks, pinned image download with resume and SHA-256 verification, distro import and the "P2PC node"
  scheduled task, ported from `install.ps1` with a parity test.
- Desktop app shell (Tauri 2): tray with the H2 §8.4 states, single instance, start at sign-in (opt-out),
  DPAPI-protected device key, strict CSP and a capability limited to the app's own commands.
- Desktop app: first run (welcome with the opt-in update choice, checks with the elevated WSL install and its reboot,
  image download and import, the share with the disk arithmetic, "Create my cloud" with the hub's blob quota and a
  pre-approved token for the hub PC's own node, "Add my phone"), resumable from `setup.json`, with the H2 §8.8 errors
  and the mirrored-networking warning.
- Desktop app: keeps the PC awake while sharing (opt-in, only on AC power on a laptop), keeps the hub running when the
  hub PC's own node is removed, and sends the GPU share as `all` or `none`.
- Desktop app: the distro upgrade keeps the hub's data, and the uninstall removes the node and keeps any failed
  upgrade's backup unless asked. App updates are signed and never downgrade, with automatic checks only when you opted
  in. The app also verifies the web app against its signed manifest and delivers signed template bundles to the hub.
- Device: the `p2pc-device` crate (H2 §4.1), one code base for the desktop app and, compiled to WebAssembly, the web
  app: pairing over `p2pc/pair/1`, the phone's side of a phone-assisted join over `p2pc/invite/1`, the device
  connection over `p2pc/device/1` with HTTP/1.1 on its streams, and `open_port`. A native test client,
  `p2pc-device-test-client` (feature `test-client`), serves the revocation check. CI builds the crate natively and
  for `wasm32-unknown-unknown`.
- Web app (H2 §9): the installable web app for phones and browsers. It pairs from the QR link, the camera or a pasted
  link, keeps the device key sealed in IndexedDB, and has Settings with "Forget this cloud". It applies the version rule
  of §14.3, and builds with §9.5's headers, CSP and SRI. A lint refuses HTML and code sinks (SI-H2-12). Its build ships
  `THIRD-PARTY-NOTICES.txt` with the license of every npm package and crate it bundles. `scripts/build-web.sh` builds
  it with `p2pc-device` compiled to WebAssembly (`crates/p2pc-device-wasm`).
- Web app: reproducible builds with a signed `web-manifest.json` (`scripts/web-manifest`), a service worker that caches
  the app shell, and Cloudflare Pages, Vercel and nginx configs generated from the CSP (`deploy/web/`).
- Web app: the home page (hub, PCs, running services, shortcuts), a read-only jobs page, and the private chat. The chat
  starts with a chosen model, shows the model download, and streams answers rendered through a Markdown subset that
  never makes HTML from text; an answer can be stopped while it streams. Its history is kept on the device, encrypted.
  The service can be stopped and restarted.
- Web app: `/transcribe` uploads a recording to the hub (with its progress, and the hub's size limit and quotas),
  launches the `transcribe` template, follows the job, and shows the transcript with downloads (text, SRT, VTT) and the
  share sheet. `/invite` adds a PC from the phone: it scans or takes the QR code of the new PC, exchanges the nonces,
  waits for the approval on the hub PC, hands over the join token and shows the hub phrase. `p2pc-device-wasm` exports
  the phone's side of an invite and uploads whose body is written in pieces (H2 §5.4, §7.5, §9.4).
- Templates: the Private AI chat and Transcribe audio templates, and `templates-bundle`, the tool that checks, compiles
  and signs the template bundle (H2 §7.6).
- CLI and client: `p2pc service`, `blobs`, `volumes`, `templates`, `devices` and `nodes approve`, `run --input`, and the
  client calls behind them (H2 §7.8).
- MCP: new tool `p2pc_blob_put` (Unix only for now; reads only the `--upload-dir`, default `~/p2pc-uploads`, never
  through a symbolic link) and `inputs` by blob digest in `p2pc_run`/`p2pc_estimate`. Python SDK: `blobs.put`, job
  `inputs`, `services.run`/`connect`, `templates.list`/`launch`.
- Relays: `deploy/relay/` runs `iroh-relay` 1.4.1 in plain-HTTP mode behind a PaaS TLS edge (E12 config, digest-pinned
  image, PaaS and TLS+UDP-host guides). `p2pc-net` validates relay maps (schemes, hosts, address discovery for nodes,
  browser reach and the web app's CSP for the hub). `p2pc-agent doctor` reports each relay's reachability, latency and
  address discovery, and `p2pc-agent run` warns at start when no relay offers address discovery (H2 §10.2-§10.3).
- Release: the desktop app's release pipeline (`scripts/release/`, `.github/workflows/release.yml`): one Tauri
  `latest.json` per channel signed with the release key, the node image pinned by SHA-256 at a version every release
  raises (`deploy/wsl/image-version`), a gate that stops a release not above its channel before anything is built, the
  signed web build deployed before the app update, the signed template bundle, signing only where the tag is the built
  commit, and a dry run of two releases with a throwaway key.
- Server, agent and proto: `[devices] min_web_version`, reported by `GET /v1/server`; `running_leases`
  in `p2pc-agent status --json`; a repeated `status` in `GET /v1/jobs`; a `reason_code` beside `reason` that says why a
  queued job waits (a forward-only migration adds its column); and the device protocol's port waits and refused-stream
  code as shared constants in `p2pc-proto`. The Python SDK's job models gain `reason_code`, and `jobs.list` takes
  several states (H2 §7.2, §14.2, §14.3).
- Desktop app: the app talks to its hub over its own device connection and drives its node. "Create my cloud" sets the
  web app's address and the relays, the controls pause, resume, stop and start the node, a status poll shows a PC that
  was removed, a hub that is unreachable or gone and an approval that is pending, the share and the web app's address
  can be changed after first run, template bundles reach the hub, and uninstalling the hub PC removes the other PCs from
  the cloud first.
- Desktop app: the window is now the desktop build of the web app (first run, This PC, Settings and the uninstaller),
  and it reaches the hub through the app's own device connection. First run's "Add my phone" lists each phone that
  paired with its code, with "Not you? Revoke".
- Release: the app job fails when a built `.exe` imports a DLL of the Visual C++ redistributable, which a clean
  Windows 11 lacks.
- Security docs: `docs/security/residual-risks.md` covers the risks that H2 adds (R-3 to R-21);
  `docs/security/model-loader-check.md` records the check that the template images run no code from model files, pinned
  by a `templates-bundle` test; `SECURITY.md` lists the H2 surfaces in scope.
- Windows node: `install.ps1 -Unattended` (with `-Join`, or alone on a joined PC) runs the "P2PC node" task whether the
  user is signed in or not, for a PC nobody signs in to (a tower, a lab box), so a reboot after a Windows Update no
  longer leaves the node down. The task is the same one, as the user with `LogonType S4U` and `RunLevel Limited` (no
  password stored, never elevated), started at boot and by the 5-minute watchdog, with no sign-in trigger. Registering
  it needs an elevated PowerShell: without one it stops with the new exit 39 before anything is touched. `-Join`,
  `-Join -Force` and `-Upgrade` keep the mode the task has, `-Unattended:$false` switches back, and `-Status` adds
  `Runs when nobody is signed in: yes|no`. It signs nobody in, and the desktop app (which keeps the interactive mode)
  does not run then, so the agent follows the WSL VM's memory alone (H2 §8.10).

### Changed

- Hard rules 3 and 4 (CONTRIBUTING, H1 §9 and §10) each gain the one bounded H2 exception: agent-created per-account
  persistent volumes (ADR-015) and inbound iroh on the hub PC and a joining PC's relay-only invite listener (ADR-016),
  both now Accepted (O-16).
- Server: services are metered one UTC day at a time. Their usage is cut at every 00:00 UTC (with a catch-up at start),
  a capped principal's service reserves one day of its cap and is stopped with `cap_reached`, `spent(P, D)` counts each
  unit once, and `GET /v1/usage` counts finished attempts over slices, adds `estimated_slices`, and groups by `device`,
  `principal`, `kind` and `template` (H2 §12).
- WSL node image 0.3.0: the distro can host the hub.
  - `p2pc-run` replaces `p2pc-node-run` (kept as a symlink). It runs `p2pc-server` while
    `/var/lib/p2pc-server/hub.enabled` exists, with the REST listener on loopback only, enforced from the config and
    from `/proc`.
  - `install.ps1 -Upgrade` carries `/var/lib/p2pc-server`, after checking that the drives have room.
  - `p2pc-test-distro` checks that nothing of the distro listens on a non-loopback TCP address.
  - Each binary ships its `LICENSE` and `THIRD-PARTY-LICENSES`.
- Server: `p2pc-server serve` refuses to start when a relay of `[iroh] relays` is one phones cannot use (H2 §10.3).
  `PATCH /v1/server` applies the whole hub name rule from `p2pc-proto`, so a name over 128 bytes is now `422 too_large`.
- Web app: a new PC's invite link (`/invite#p2pc_inv_…`) now opens on every static host and offline; a hub without a
  name shows as "your cloud" on every page; the web build needs an H2 hub (`min_hub_version` `0.2.0-0`), and the release
  pipeline's `plan` refuses a web build that would accept an H1 hub.

### Security

- RUSTSEC-2026-0462: upgraded `rmcp` to 3.9.0 (unbounded response buffering in its Streamable HTTP clients).
- Upgrade `curve25519-dalek` to 5.1.0 (RUSTSEC-2026-0620) and `url` to 2.5.9 (RUSTSEC-2026-0592), plus `cookie` to
  0.18.3 in the desktop app (RUSTSEC-2026-0594). Replace the unmaintained `humantime` with a built-in duration parser in
  the CLI (RUSTSEC-2026-0542), and drop `chrono` from the MCP server by upgrading `rmcp` to 3.12.1 (RUSTSEC-2026-0543).
- RUSTSEC-2026-0459 (bundled SQLite in `libsqlite3-sys` 0.37): not yet fixed upstream for `sqlx`. The server opens only
  its own database, so the exposure is limited to restoring a database backup from an untrusted source: don't. The
  advisory is ignored in `deny.toml` until a `sqlx` release allows `libsqlite3-sys` 0.39.
- The hub limits what a peer may send before it is checked: 4 streams, no unidirectional stream and 64 KiB unread per
  connection, widened per protocol after the check, with room on a known agent's connection for every port stream the
  hub opens toward it (R-17). A device stream whose response the device stops reading ends after the keep-alive limit
  (R-8). `p2pc_blob_put` stages its copy in a private directory and file (R-10). A node that waits for approval is told
  so in its `Welcome` (R-16). A test pins that relayed service bytes and their counts are never logged (R-18).
- The web app checks the SHA-384 of its WebAssembly module itself before it runs it, and `apps/web/check.sh` fails on a
  high or critical npm advisory against the web app's run-time packages (H2 security pass, S-6 and S-10).
- The desktop app's web app verification, template bundle check and node image download now have an overall deadline
  (10 min, 5 min, 4 h). The verification no longer blocks the automatic update checks, and it checks the configured
  self-hosted web app origin. CI now runs the desktop app's gates (H2 security pass, S-7, S-8 and S-9).

## [0.1.0] - preview

First public release (milestone "Personal Cloud"): jobs run on machines you own. **Preview:** functional end to end,
not production-ready. The Python SDK in `sdk/python` has its own version and changelog.

### Added

- **Server.** `install-server.sh` installs the control plane (`p2pc-server`) as a hardened systemd service in one
  command, and prints the admin key once. The server keeps its state in SQLite and opens no port to the internet: its
  REST API listens on loopback, and clients elsewhere reach it through its server address (`p2pc_srv_…`) over an
  encrypted iroh tunnel.
- **Node enrollment** with a single-use token: `install-node.sh` on Linux (rootless Podman), and `install.ps1 -Join` on
  Windows 11 (a dedicated `p2pc-node` WSL2 distro). Tokens are never read from a command line. Machines connect outbound
  over QUIC (iroh), so they work behind NAT.
- **Jobs:** an OCI image, a command, and the CPU, memory, GPU, disk and time they need. Live logs, the job's exit
  code, and output files from `/outputs`, each checked against its SHA-256. Small input files (up to 512 KiB in all).
- **NVIDIA GPUs** on Linux and WSL2 nodes, through CDI (`--gpu 1`).
- **Best-fit scheduler:** each job goes to the machine it fits most tightly, so the big machines stay free for big
  jobs, and what does not fit anywhere waits in the queue. A job whose machine is lost is retried on another one, and a
  machine that comes back never runs a stale attempt.
- **Clients:** the `p2pc` CLI, the REST API (`docs/api/openapi.json`), the Python SDK, and an MCP
  server (`p2pc mcp`) for AI agents such as Claude Code.
- **Node controls:** each machine sets the share of its CPU, memory and GPUs it offers. `p2pc machines drain`, `resume`
  and `rm` from the CLI.
- **API keys:** scopes, an expiry, a daily cap in compute units and an image allowlist. The MCP server accepts
  only a capped, non-admin key by default (`--allow-admin` and `--allow-uncapped` override it, with a warning).
- **Usage:** `p2pc usage` shows what was reserved and used, per job, per machine or per key.
- **Sandbox:** all capabilities dropped, `no-new-privileges`, the default seccomp profile, no host paths except
  the job's own scratch directories, and limits on CPU, memory, PIDs, disk and time.
- **Egress:** no network by default. `--egress` names the domains a job may reach, through the agent's egress proxy,
  which always refuses loopback, private ranges, CGNAT (Tailscale included), link-local addresses and the host itself.
- **Reproducible release:** static (musl) Linux binaries, `SHA256SUMS`, SBOMs and the third-party license texts.
- **Windows downloads** are listed with their SHA-256 in `SHA256SUMS-windows`, published with the release.
- **No telemetry.**

### Known limitations

- **No macOS nodes.** A Mac can only be a client, with `p2pc` built from source.
- **A single server.** There is no high availability: if the server is down, no new jobs are placed.
- **Linux nodes run jobs in rootless containers, not VMs.** That is fine for your own jobs, and it is the reason
  running other people's code, and sharing your machines with others, is out of scope.
- **The egress proxy has residual risks,** for example a node that can never open its egress gate on some networks.
  They are listed in [`docs/security/residual-risks.md`](docs/security/residual-risks.md).
- **Binaries for x86_64 Linux only** in the release. The CLI builds from source on other systems.
- **By default the machines meet through n0's public iroh relays,** which are meant for development. They see only node
  IDs, timing and sizes, never a request, a key or a job. Set `relays` to use your own.
- **Inputs are small** (512 KiB in all, inline in the job): a job fetches bigger data itself, through its egress
  allowlist.
- **No checkpointing.** A job that loses its machine starts again from the beginning on the next one.

[Unreleased]: https://github.com/Harold15000/p2pc/compare/v0.1.0...HEAD
[0.1.0]: https://github.com/Harold15000/p2pc/releases/tag/v0.1.0
