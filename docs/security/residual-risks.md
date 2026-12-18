# Residual risks

Known gaps that the code cannot close today, with their impact and what limits it. Each entry names the spec rule it
falls short of, so that a later change can retire it.

## R-1 · Remote peers can make an endpoint use addresses in forbidden ranges (spec §10)

- **Rule.** §10 "Address hygiene": agents and the server MUST "not advertise **or use**" addresses in
  `100.64.0.0/10` (CGNAT, Tailscale), link-local addresses, or container and VM bridge networks.
- **What is enforced.** The *local* half: each endpoint binds, and so advertises, only the addresses that
  `p2pc_proto::net::select_addresses` picks (never those ranges, never a bridge), and selects them again when the
  network changes (`Reselector`). The agent dials the server with its NodeId and relay URLs only, never with direct
  addresses taken from anywhere else.
- **What is not.** The *remote* half. In iroh 1.4 a peer's candidate addresses arrive in QUIC NAT-traversal frames
  (noq's `n0_nat_traversal`), and iroh hole-punches to every candidate on its own (`socket/remote_map/remote_state.rs`,
  `trigger_holepunching`). iroh 1.4 has **no stable API to filter them**:
  - `Builder::addr_filter` filters only what is *published* to address-lookup services, which we do not use;
  - `Builder::path_selector` (`PathSelector`) exists only behind the `unstable-custom-transports` feature, with no
    semver guarantee, and it only chooses among paths that are already open: the probes to the forbidden addresses
    are sent before it runs.
- **Impact.**
  - A misbehaving peer can make the other end send QUIC hole-punching probes to addresses of its choosing in those
    ranges, for example a Tailscale `100.x` address or a Docker bridge. For the server, the peer can be any NodeId
    (connecting costs nothing before `Join`). The probes are small, rate-limited by iroh, and carry no
    application data; they cannot open a connection to anything but an iroh endpoint holding the expected key.
  - If the peer *is* reachable on such an address (it really is on the same tailnet or bridge), the connection may
    move to that path, as E4 saw. The traffic stays end-to-end encrypted and authenticated by the NodeIds, so this is
    a routing and privacy issue (it can reveal that both ends share a tailnet), not a confidentiality one.
  - It does not give a **job** any network access: jobs run with `--network=none` behind the egress proxy (hard rule
    2), which is unaffected.
- **Limits in place.** Both ends bind only hygienic addresses, so the probes leave from the default-route interface
  (a probe to a bridge address from a socket bound elsewhere follows the host's routing table); the server caps
  connections from unknown NodeIds (§6 "Before `Join`").
- **To retire it.** Filter remote candidates with the same rules as the local side (`is_forbidden_address`, plus the
  bridge networks) once iroh offers a stable hook, either upstream or through a stable `PathSelector`. Track it on
  every iroh upgrade.

## R-2 · The egress gate fails closed, and some hosts can never open it (spec §9 "hairpin NAT")

- **Rule.** §9: the provider's IP and LAN are never used or touched. The egress proxy refuses the node's own public
  addresses, so a job cannot reach a port-forwarded LAN service through the router. It can only do that once the node
  knows its public IPv4, which iroh learns by QUIC address discovery through a relay.
- **What is enforced.**
  - On a host with IPv4, the egress gate (`p2pc_net::EgressGate`) is open only after a public IPv4 has been observed
    **on the current network**. It closes again when IPv4 comes up after it opened on IPv6, and when the network
    changes (the endpoint is rebound, or the default route moves). The published list of public addresses is kept
    when the gate closes, until a fresh observation of the same family replaces it (a new public IPv4 replaces the
    old one; an observation with no IPv4 changes nothing).
  - **A move of the default route is fail-closed until a fresh observation on a new endpoint (T10l, review of
    PR #48).** The watcher of the endpoint that was bound before the move closes the gate and never reopens it: what
    that endpoint lists afterwards can be the old network's QAD address under the new network's local addresses, so
    nothing it lists is an observation on the new route, however long ago the move was (there is no timer). **The
    watcher that sees the move is the one that asks for the new endpoint**, so a move it sees always leads to a
    rebind, whatever any other network monitor saw: after the events of a burst have been quiet for the
    network-change debounce it signals the connector (`p2pc_net::GateSinks::rebind`, a `Notify`: requests in a row,
    or made while the daemon is busy, give one rebind), the daemon ends the session, the connector binds a new
    endpoint with the same addresses and the daemon reconnects. If no rebind has come `p2pc_net::REBIND_RETRY` (8 s)
    later, the watcher logs "still pending" at `info` and asks again, and keeps asking every `REBIND_RETRY` until the
    rebind stops it; only the fifth repeat (more than the 30 s the daemon can legitimately spend connecting) is a
    `warn`.
    One rebind covers the requests made before it starts, not those made after: when a move of the route also changes
    the address selection, the network watcher's change and the gate watcher's request each wait their own debounce,
    and whichever is handled second can cause one more rebind (the first binds the old selection, the second the new
    one). That costs an extra session teardown and reconnect; it does not weaken the gate, which stays closed until
    the endpoint of the last rebind observes a public IPv4 on the current network.
    Move-triggered rebinds are counted across endpoints: when `p2pc_net::REBIND_LOOP_AFTER` (5) of them come with
    less than `p2pc_net::REBIND_LOOP_STABLE` (60 s) between them, one `warn` names the loop with the interface names
    before and after the move (a route that really flaps, or two readings of the default route that disagree); the
    gate stays closed all the same.
    The address selection can be the same (a multi-homed host with `direct_addresses` CIDRs, a route that flaps inside
    the debounce); the rebind happens all the same. A new endpoint cannot list a stale QAD address: its first net
    report gives the current network's public IPv4, and that opens the gate. Until then the old IPv4 stays denied and
    the gate says "a public IPv4 was seen on an earlier network; none on this one yet". What is not covered: a move
    that shows no route event (a Wi-Fi network change that keeps the interface, its route and its private address),
    for which the endpoint's list is whatever iroh's own net report has measured; and a host where the network cannot
    be watched (the log says so), where the gate keeps the state measured at start.
  - **The gate says why.** Every change of the gate is logged at `info` ("egress gate changed") with its state, the
    reason and the inputs: whether the host has IPv4, the default-route interface, whether the endpoint is bound to
    an IPv4 address, and whether a public IPv4 (known; seen on this network) and a public IPv6 were seen. Public
    addresses are never in it; at `debug` each look at the endpoint's addresses is logged with public ones masked
    (`203.0.x.x`). `p2pc-agent status` prints the same state and reason on an `Egress gate:` line (from
    `<data_dir>/egress-gate.json`, 0600, no addresses), marked `(last run)` when no agent holds the data dir's lock.
  - Egress proxies that are already running follow the gate for every new upstream connection: while it is not open
    they refuse IPv4 destinations (`X-P2PC-Egress: egress-unavailable`) and keep allowing IPv6 ones. IPv6 is covered by
    the host's own networks, the /56 around its global addresses, and its public IPv6 addresses.
- **What is not.**
  - **A node that can never open the gate.** On a host with IPv4 whose iroh endpoint is bound to no IPv4 address, the
    public IPv4 is never learned. That is the case for `iroh.direct_addresses = "none"` (no IP socket is bound at all),
    for a dual-stack host with IPv6-only `iroh.direct_addresses`, and for a CGNAT-only host. The gate stays closed:
    that is safe, but the node cannot run egress jobs. The job's error and the agent's log say so and name the setting
    (`iroh.direct_addresses`). A CGNAT `100.64.0.0/10` address is never bound, so a node whose only IPv4 address is one
    cannot run egress jobs at all. The message is given only once a rebind had its time
    (`p2pc_net::NO_IPV4_BOUND_SETTLE`, twice the network-change debounce) after the host's IPv4 state changed, or
    since the endpoint's address watcher started (agent start, each rebind); until then the error is the plain
    "not known yet". Jobs without egress are not affected.
  - **An uplink named like a container bridge is never bound.** `select_addresses` drops every interface named like
    a container, VM or overlay network (`br-*`, `docker*`, `podman*`…) under every policy, an explicit CIDR in
    `iroh.direct_addresses` included. The default-route interface still counts as host IPv4 (see the next point), so
    when the default route is on an up interface with a bridge-like name (`br-*`, `virbr*`, `lxcbr*`, `lxdbr*`,
    `docker*`, `podman*`, `cni*`, for example `br-lan` or `br-ex`) that has an IPv4 address iroh could bind (not
    CGNAT or link-local), iroh does not bind it, the public IPv4 is never learned, and the gate stays closed. A
    CGNAT-only interface, or an overlay such as `tailscale*` or `zt*`, is not given this advice: renaming it would
    not help, and the gate says `NoIpv4Bound` instead. This holds whatever the other interfaces have: a real-named
    `eth1` with IPv4 but without the default route can be bound by a CIDR, but that is not a supported fix; what it
    does depends on the host's routing. Setting `iroh.direct_addresses` is therefore not the advice given. The gate
    reports a separate state (`EgressGate::BridgeNamedUplink`, in place of `NoIpv4Bound`), and the job's error and
    the agent's log say that the uplink's name looks like a container bridge and that the reliable way out is to
    rename the interface (for example `lan0`). The state is reported after the same settle time as the previous
    point.
  - **"Has IPv4" is judged from interface names, except for the default route.** Interfaces named like containers,
    VMs and overlays (`podman*`, `docker*`, `br-*`, `virbr*`, `veth*`, `tailscale*`, and the rest of
    `p2pc_proto::net::VIRTUAL_INTERFACE_PREFIXES`) are ignored, whatever their addresses, *unless* they carry the
    default route: that interface always counts, so a real uplink called `br-lan` or `br-ex` is not mistaken for a
    bridge. What is left: an interface with such a name that is a real uplink but does **not** carry the default route
    (a second uplink reached by policy routing) is ignored, so a host whose only IPv4 is there is taken for IPv6-only
    and the gate opens on its public IPv6. A bridge with an unusual name, or a Tailscale interface renamed by the
    owner, still counts as IPv4: the gate then waits for a public IPv4 that may never come. That direction fails
    closed. When the interface list cannot be read, the host is taken to have IPv4, again closed.
  - **A route change without a rebind is best effort.** When the endpoint is rebound (the usual case: the default
    selection follows the default route), the new endpoint knows nothing from before, so the gate is exact once the
    rebind lands, and best effort during the Reselector's 2 s debounce before it. When it
    is not (a fixed list of networks in `direct_addresses`), the gate closes on a change of the default-route
    interface, but iroh may still list the old network's WAN IPv4 until address discovery runs again; if the next
    update of its address list still carries that address, the gate reopens on it. The old address stays denied; the
    new WAN IPv4 may be missing from the deny list until iroh reports it. A running proxy then refuses IPv4 only
    while the gate is closed.
- **To retire it.** Learn the public IPv4 without an IPv4 socket bound to iroh (a one-off STUN or HTTPS probe through the
  agent, which needs the owner's consent under hard rule 6), and ask iroh for a signal that says an address was
  re-observed.

## Risks added by the desktop app and the phone web app (H2)

R-3 to R-21 bring H2 §11.5 ("Residual sandbox risks added by H2") and §15.2 ("Threat model additions") into this
file. Most of them are risks the design accepts, not rules the code falls short of. Where the code does fall short,
the entry says so under "What is left", with the rating the review gave it: P1 blocks, P2 is a real bug or a missing
security test, P3 is an improvement. The review found no P1.

- **Where they come from.** A reading review of `main` at commit `7f467d9`. Files and lines are those of that commit.
  Nothing was run against a hub, probed or fuzzed.
- **Who is exposed.** *The provider* is a PC that runs jobs or services, and its user. *The owner* is the person whose
  cloud it is: they hold the hub PC and the `admin` devices. *The phone user* is whoever uses a paired phone.
- **Facts and hypotheses.** A statement with no mark is a fact read in the cited code or spec. **(H)** marks a
  hypothesis: something that was not read to its end, or that only running it would show.
- **Not on `main` yet.** A mitigation the spec names whose code belongs to a task that is not merged.
- **What would close it.** A proposal for a later task, not a decision of the spec.

## R-3 · A container escape now reaches the hub (H2 §11.5, §15.2 "Container escape")

- **Risk.** The hub runs in the same WSL2 distro as the first PC's jobs (decision D1, H2 §4.2). A process that
  escapes its container there reaches the hub's database, blobs and identity key, on top of the node identity it
  already reached in H1.
- **Who is exposed.** The owner: the hub's database and key are the whole cloud (its devices, keys, jobs and blobs),
  and the hub relays every chat (R-18). The provider no more than in H1.
- **Mitigation in the code.**
  - The H1 sandbox, unchanged. A job's container is created with `--network=none`, `--cap-drop=all`,
    `--security-opt=no-new-privileges`, a PID limit and, in WSL2, `--userns=auto`
    (`crates/p2pc-agent/src/sandbox/argv.rs:214-230`), with memory and CPU limits (`:236-238`). A volume is mounted
    only from the agent's own `<data_dir>/volumes/<account_id>/<hash>/data` (`:138-162`).
  - Owner's jobs only (SI-1): the agent rejects a lease of another account
    (`crates/p2pc-agent/src/sandbox/driver.rs:1283-1285`).
  - Template images are pinned by digest: the bundle's check refuses an image without `@sha256:`
    (`scripts/templates-bundle/src/check.rs:238-246`).
- **What is left.** The whole risk. Nothing inside the distro stands between the agent's containers and the hub: the
  distro's default user is root (`deploy/wsl/build-rootfs.sh:473-474`), and the same runner starts the hub with
  `HOME=/root` and no change of user (`deploy/wsl/p2pc-run:475-478`). **(H)** An escape that ends as root in the
  distro therefore reads and writes the hub's data directory. No escape was looked for.
- **What would close it.** The alternatives the spec weighed and turned down under D1: the hub as a Windows service,
  or in a second distro. Within D1 nothing cheap is known. **(H)** A user of its own for the hub would stop only an
  escape that does not also gain root in the distro.

## R-4 · Volumes outlive jobs (H2 §11.5)

- **Risk.** A volume stays on the PC when its job ends (H2 §11.3). A compromised service can leave files in its
  volume, and a later job of the same account and volume name reads them. For templates those files are models.
- **Who is exposed.** The owner and the phone users, whose later chats and transcriptions run on what an earlier job
  left. The provider only through a parser bug (R-6) followed by an escape (R-3).
- **Mitigation in the code.**
  - Volumes exist only for services and template launches (`crates/p2pc-proto/src/validate/h2_spec.rs:209-222`), and
    a client cannot pass a job off as a template's: `template` is refused on create (`:340-344`).
  - On the node a volume is reserved only for its owner, and a template's volume only for a job of that template
    (SI-H2-9) (`crates/p2pc-agent/src/volumes.rs:448-480`).
  - Before a volume is used the agent walks its tree and refuses a hard link, a symbolic link or a special file,
    within an entry budget and a depth limit (`crates/p2pc-agent/src/volumes.rs:684-688`,
    `crates/p2pc-agent/src/volumes/fs.rs:307-353`).
  - `transcribe` checks its whisper model against a pinned SHA-256 on every run
    (`templates/transcribe/transcribe.sh:74-121`), so a changed model file is not used.
- **What is left.** `private-chat`'s volume holds Ollama's blobs. The hub pulls the manifests again on each attempt
  (H2 §7.6), but Ollama loads a blob that is already in the volume without hashing it (finding L-1 of
  [the model-loader check](model-loader-check.md), P3). A blob that a compromised service changed is then served as
  the model. It is still read as data (R-6).
- **What would close it.** Hash every file of the blob volume against its `sha256-<hex>` name before `ollama serve`
  starts (L-1).

## R-5 · Template images are third-party code (H2 §11.5, §15.2 "Compromised upstream template image")

- **Risk.** Templates run images the project did not write (Ollama, whisper.cpp's CPU image), with egress to model
  hosts. An upstream may be compromised when a digest is pinned, and an update endpoint may withhold a fix.
- **Who is exposed.** The provider, whose PC runs the image inside the sandbox. The owner and the phone users, whose
  prompts and audio pass through it.
- **Mitigation in the code.**
  - Digest pinning. The bundle's check refuses an image without a digest, and a release refuses the placeholder
    digest (`scripts/templates-bundle/src/check.rs:238-246`, tested in
    `scripts/templates-bundle/tests/rules.rs:46-53`; the release compiles the bundle with `--release`,
    `.github/workflows/release.yml:154`).
  - A signed bundle. The signature and its trusted comment are checked
    (`scripts/templates-bundle/src/sign.rs:107-125`) against the release key compiled into the hub
    (`crates/p2pc-server/src/templates.rs:76-86`). A bundle is loaded only above the hub's high-water mark
    (`:288-341`, `crates/p2pc-server/src/store/templates.rs:40-54`), so a stale or hostile endpoint cannot bring back
    a replaced digest (SI-H2-14).
  - A launch builds its job from the stored template, never from an image the client names
    (`crates/p2pc-server/src/templates_api.rs:181-184`).
  - Egress goes only to the hosts a template declares (`templates/private-chat.toml:93-98`,
    `templates/transcribe.toml:85-86`), and a device reaches a template service only through its `allowed_routes`
    (`crates/p2pc-server/src/ports_api.rs:215-232`).
  - A frozen endpoint becomes visible: "Could not check for updates since …" after 14 days without a successful
    check (`apps/desktop/src-tauri/src/update/policy.rs:31-32`, `:123-134`).
- **What is left.** Trust in upstream at pin time. **(H)** The images at the pinned digests are built from the source
  that [the model-loader check](model-loader-check.md) read: the check read source at the pinned versions, not the
  images' binaries. The 14-day notice exists only where the user turned automatic checks on (hard rule 6). Without
  them a withheld bundle shows nowhere.
- **What would close it.** Images that the project builds from reviewed source, or a check of upstream's build
  provenance each time a digest is bumped.

## R-6 · Model files come from the internet (H2 §11.5)

- **Risk.** The models a template uses are downloaded from the internet and parsed inside the template's container,
  by llama.cpp's loader (in Ollama) and by whisper.cpp's.
- **Who is exposed.** The provider, if a parser bug gives code execution in the container; R-3 then decides how far
  it goes. The owner and the phone users, if a model is not the one the template names.
- **Mitigation in the code.**
  - Only the hub pulls, and only a model the template declares. The pull is the hub's own request to the service
    (`crates/p2pc-server/src/model_pull.rs:463-471`) for a value of the template's `model` parameter
    (`templates/private-chat.toml:53-59`).
  - No principal without `admin` reaches a model-writing route: a template service is reached only through its
    `allowed_routes` (`templates/private-chat.toml:127-135`, enforced in
    `crates/p2pc-server/src/ports_api.rs:215-232`).
  - `transcribe` checks each whisper model against a pinned SHA-256 on every run
    (`templates/transcribe/transcribe.sh:74-121`).
  - The loaders execute no code from a model file. [The model-loader check](model-loader-check.md) read both at the
    pinned versions and passes, under four conditions that `scripts/templates-bundle/tests/loader_check.rs` pins.
- **What is left.**
  - A memory-safety bug in the parsers. **(H)** None is known. The check looked for paths that execute code by
    design, not for bugs, and nothing was fuzzed.
  - Three gaps the check found, each P3. A blob already in the volume is not hashed again (L-1, see R-4).
    `private-chat`'s models are pinned by tag, not by digest (L-2). A device can make the service send a chat to
    Ollama's cloud by naming a cloud model (L-3).
- **What would close it.** The fixes of L-1 to L-3, in the check's findings table. A parser bug stays behind the
  sandbox.

## R-7 · A stolen, unlocked phone (H2 §15.2)

- **Risk.** Whoever holds a paired, unlocked phone acts as that device until it is revoked or expires.
- **Who is exposed.** The owner, whose models answer the thief and whose PCs run what the thief launches. The
  provider, for templates only. Other phone users are not: a device sees only its own template jobs.
- **Mitigation in the code.**
  - Bounded scopes. The default phone profile is `nodes:read`, `templates:launch`, `blobs:write` and `nodes:invite`,
    without `nodes:join` (`crates/p2pc-proto/src/api.rs:1805-1810`).
  - The template view (SI-H2-18). A device without `admin` sees only the template jobs it launched
    (`crates/p2pc-server/src/jobs_api.rs:107-119`, `:124-140`), reaches a service only through `allowed_routes`
    (`crates/p2pc-server/src/ports_api.rs:196-203`, `:215-232`), sees no other device
    (`crates/p2pc-server/src/devices_api.rs:420-428`, `:456-467`) and withdraws only its own blob claims
    (`crates/p2pc-server/src/blobs_api.rs:456-457`).
  - Revocation in at most 5 s (`crates/p2pc-proto/src/device.rs:54-59`). `DELETE` commits and then closes the
    device's connections (`crates/p2pc-server/src/devices_api.rs:550-559`). A sweep closes those revoked by another
    process (`:176-191`, `:194-205`). A new connection registers and then checks again
    (`crates/p2pc-server/src/gateway/device.rs:113-121`). Every request reads the device again
    (`crates/p2pc-server/src/auth.rs:321-337`). Open port connections end with it
    (`crates/p2pc-server/src/ports_api.rs:233-244`, `crates/p2pc-server/src/gateway/ports.rs:505-509`).
  - Devices are listed with `last_seen_at` (`crates/p2pc-server/src/store/devices.rs:396-398`).
  - At most 2 open join requests per device (`crates/p2pc-server/src/join_requests_api.rs:43-48`, `:165-171`), each
    approved with an `admin` principal (`:356-381`).
- **What is left.** What the spec lists: until revoked, the thief chats through the shared service, launches
  templates, reads the jobs that phone launched, sees the PCs, uploads blobs and opens join requests. Inside that, a
  device queues as many template jobs as it likes unless its ticket set `daily_unit_cap`
  (`crates/p2pc-server/src/templates_api.rs:318-328`), and **(H)** revoking a device does not cancel the jobs it
  launched.
- **What would close it.** An unlock in the web app (open item O-9, H3) narrows the window. A default daily cap in
  the phone profile would bound what a thief queues.

## R-8 · Misbehaving or many paired phones (H2 §15.2)

- **Risk.** Paired phones open many streams, or hold them open, and use up the hub.
- **Who is exposed.** The other phone users, who wait. Not the owner's app on the hub PC.
- **Mitigation in the code.**
  - Three caps under one lock: per device, in total, and a share that only `admin` devices may use
    (`crates/p2pc-server/src/gateway/limits.rs:169-187`; the numbers in `crates/p2pc-proto/src/device.rs:33-51`). A
    stream over a cap is reset (`crates/p2pc-server/src/gateway/device.rs:232-237`).
  - 2 connections per device (`crates/p2pc-server/src/gateway/device.rs:186-195`). After the device check the
    connection allows only the device's share of bidirectional streams and no unidirectional one (`:216-218`).
  - Idle limits on upgraded streams (`crates/p2pc-server/src/gateway/device.rs:410-415`, `:496-504`) and on port
    connections (`crates/p2pc-server/src/gateway/ports.rs:529-556`).
- **What is left.**
  - What the spec accepts: phones slow each other down.
  - A missing timeout (P2). A response that the phone does not read has no deadline on a stream that is not
    upgraded. The write just waits (`crates/p2pc-server/src/gateway/device.rs:502-505`), the router's limits are on
    the handler and on the request body (`crates/p2pc-server/src/app.rs:290-300`), and hyper 1.12.0 does not read a
    connection in the middle of a message when half-close is allowed (its `src/proto/h1/conn.rs`, lines 493-499).
    The stream keeps its slot of the budget, although H2 §6.3 says that streams come back within 10 minutes.
    **(H)** Not run.
  - Streams are served by tasks that nothing tracks (`crates/p2pc-server/src/gateway/device.rs:239`). **(H)** The
    slots of a revoked device stay counted until its handlers next write (P3).
- **What would close it.** A write-stall timer in the device stream's `poll_write`, and a task set that the
  connection aborts when it ends.

## R-9 · Local processes at the loopback REST listener (H2 §15.2)

- **Risk.** The hub's REST API listens on loopback in the distro. Other processes of the hub PC reach it: other
  Windows sessions and the user's other WSL2 distros, Docker Desktop's included.
- **Who is exposed.** The owner, through the API-key clients of that PC (the CLI, the SDK, MCP), which can be delayed.
- **Mitigation in the code.**
  - An API key on every request: the REST routes are behind `require_api_key`
    (`crates/p2pc-server/src/app.rs:273-277`; `crates/p2pc-server/src/auth.rs:278-291`, `:300-307`). Only `/healthz`
    and the OpenAPI document are public (`crates/p2pc-server/src/app.rs:284-286`).
  - The listener stays on loopback. It is the default (`crates/p2pc-server/src/config.rs:27`), and the distro's
    runner does not start a hub whose config binds elsewhere and stops one that listens elsewhere
    (`deploy/wsl/p2pc-run:471-472`, `:441-448`).
  - A device is a device because of its connection, not because of anything a request says: the transport sets the
    principal (`crates/p2pc-server/src/gateway/device.rs:250-252`). A local process cannot pose as one.
  - Device streams have their own budget, apart from the TCP connection cap
    (`crates/p2pc-server/src/gateway/limits.rs:120-128`, `crates/p2pc-server/src/serve.rs:110`).
- **What is left.** What the spec accepts: local processes can fill the TCP cap and delay API-key clients on that PC;
  never the devices, nor the owner's revocation. The review found no gap.
- **What would close it.** Nothing is proposed: the listener is how the CLI and the SDK of that PC reach the hub.

## R-10 · A prompt-injected agent behind MCP (H2 §15.2)

- **Risk.** An AI agent that drives `p2pc mcp` follows instructions hidden in what it reads, and uses its tools
  against its user.
- **Who is exposed.** The owner, as the user of that agent: their files, and their cloud's time.
- **Mitigation in the code.**
  - `p2pc_blob_put` reads only regular, non-hidden files inside one upload directory, through no symbolic link
    (SI-H2-21) (`crates/p2pc-cli/src/mcp/upload.rs:69-104`, `:135-173`, `:300-361`;
    `crates/p2pc-cli/src/mcp/tools.rs:616-628`, `:659-667`).
  - H1's capped key. `p2pc mcp` does not start with an `admin` key or with a key that has no cap
    (`crates/p2pc-cli/src/mcp/check.rs:28-85`). A key's image allowlist holds for template launches too
    (`crates/p2pc-server/src/templates_api.rs:267-272`).
- **What is left.**
  - What the spec accepts: files the user put in the upload directory can be uploaded and used as job inputs.
  - A gap (P2). `p2pc_blob_put` stages its copy in a temporary directory that it creates with no mode, and in a file
    made with `File::create` (`crates/p2pc-cli/src/mcp/tools.rs:829-834`), under a comment that calls the directory
    private. tempfile 3.27.0 creates such a directory with the process's umask (its `src/dir/imp/unix.rs`, lines
    11-20), so with the usual umask of 022 other local users can read the copy while the upload runs.
  - `p2pc mcp` accepts a capped key that has no image allowlist, and says nothing (P3). H1 asks only for no `admin`
    and a cap.
- **What would close it.** A 0700 directory and a 0600 file for the staged copy, with a test that reads their modes.
  A warning when the key has no image allowlist.

## R-11 · XSS in the web app (H2 §15.2)

- **Risk.** Script injected into the web app reads the device key and acts as the phone.
- **Who is exposed.** The phone user and, through the device's scopes, the owner (R-7's list).
- **Mitigation in the code.**
  - The CSP: `default-src 'none'`, scripts and styles from the app's own origin only, connections to that origin and
    the build's relays only. It is built in one place (`apps/web/build/csp.ts:63-81`) and carried by every host
    config (`deploy/web/_headers:3`, `deploy/web/nginx.conf:28`, `deploy/web/vercel.json:8-9`) and by a `<meta>` copy
    in the page (`apps/web/build/html.ts:27-40`).
  - Trusted Types are required and no policy is allowed (`apps/web/build/csp.ts:77-78`).
  - No HTML sinks. A lint refuses them in `apps/web/src` (`apps/web/scripts/lint-sinks.mjs:30-44`), run by
    `apps/web/check.sh:14` in CI (`.github/workflows/ci.yml:90`). Model output is rendered as elements, never as
    HTML (`apps/web/src/markdown/Markdown.tsx:59-76`), and a link opens only after a confirmation (`:78-111`,
    `apps/web/src/markdown/links.ts:15-16`).
  - No third-party code at run time: two run-time packages (`apps/web/package.json:24-27`), one script with an SRI
    hash (`apps/web/build/plugin.ts:93-99`, `:109`), and the WebAssembly module fetched with its hash
    (`apps/web/build/wasm-asset.ts:12-18`, `apps/web/src/transport/load.ts:23`).
- **What is left.**
  - What the spec accepts: a bug in the project's own code can still leak the device key.
  - No test would notice the WebAssembly fetch losing its hash (P2, a missing security test). The only test of the
    loader runs without the module (`apps/web/src/transport/load.test.ts:7-13`). Where the browser enforces Trusted
    Types the service worker, which checks the same file's hash, is not registered
    (`apps/web/src/sw/register.ts:45`), so that fetch is the only check there.
  - The sink lint reads `apps/web/src` only (`apps/web/scripts/lint-sinks.mjs:310`), not the build scripts (P3).
- **What would close it.** A test that fails when the loader's fetch has no integrity. The residual itself has no
  fix: R-7's limits bound what a leaked device key can do.

## R-12 · A malicious or compromised static host (H2 §15.2)

- **Risk.** The host that serves the web app serves a changed one, to everyone or to one phone, or keeps serving an
  old build.
- **Who is exposed.** The phone user, because the page holds the device key, and through the device's scopes the
  owner.
- **Mitigation in the code.**
  - A reproducible build. `scripts/build-web.sh --check-reproducible` builds twice and compares, in CI
    (`.github/workflows/ci.yml:113`) and in the release (`.github/workflows/release.yml:135`).
  - A signed, versioned manifest of every build. It is signed only if the directory is what it lists
    (`scripts/web-manifest/src/sign.rs:78-86`) and verified with its trusted comment (`:117-127`). A release is not
    published before the deployed web app matches it (`scripts/release/src/publish.rs:707-708`).
  - The desktop app's verification (SI-H2-22): the signature first, then every listed file, a refusal to go below
    the stored mark, and the mark raised at the end (`apps/desktop/src-tauri/src/update/web.rs:232-301`), with caps
    on what it reads (`:37-43`). It runs at start and daily only with the user's yes
    (`apps/desktop/src-tauri/src/update/policy.rs:74-89`), and from its own button
    (`apps/desktop/src-tauri/src/app.rs:647-651`).
- **What is left.**
  - What the spec accepts. Tampering aimed at one client is not detected: a phone cannot check what it was served,
    the desktop app checks what the host serves to *it*, and the host can tell the two apart (the app's check sends
    `User-Agent: p2pc-desktop/<version>`, `crates/p2pc-wsl/src/image.rs:510`). A host can also withhold a newer
    build.
  - No time limit for the whole check (P2). Each read may take 60 s (`crates/p2pc-wsl/src/image.rs:484-486`,
    `:508-509`; reqwest 0.13.5 applies a blocking client's timeout to each read of a body, its
    `src/blocking/response.rs`, lines 439-440), the reads add no deadline
    (`apps/desktop/src-tauri/src/update/fetch.rs:50-59`), and a manifest may list 10,000 files of up to 64 MiB. The
    check runs in the thread of the automatic update checks (`apps/desktop/src-tauri/src/update/glue.rs:547-558`),
    so a slow origin stops them.
  - The desktop crate's tests, SI-H2-22's among them, are not run by CI (P2). The crate is outside the workspace
    (`Cargo.toml:18-20`) and its gates are run by hand (`apps/desktop/check.sh:4-6`).
  - The app verifies only the origin compiled into it (`apps/desktop/src-tauri/src/update/glue.rs:281`, `:290-295`).
    There is no setting for a self-hosted copy (P2).
  - Smaller ones (P3). The mark is saved with no lock and no "never lower" rule
    (`apps/desktop/src-tauri/src/update/glue.rs:163-171`, `:307-309`). The window shows the verdict's messages and
    not its offers (`apps/web/src/desktop/settings.page.tsx:298-304`).
- **What would close it.** A deadline for the whole verification, off the update thread. The desktop crate's tests in
  CI. A `web_app_origin` setting. The residual stays: only a copy that the owner hosts takes the host out (H2 §9.6).

## R-13 · A malicious or compromised relay (H2 §15.2)

- **Risk.** A relay between a phone and the hub is run by someone else, or is taken over.
- **Who is exposed.** The phone user and the owner: who talks to whom, when and how much, and whether it arrives.
- **Mitigation in the code.**
  - End-to-end encryption between NodeIds is iroh's [S1], not this repository's code. A device dials the hub by its
    NodeId (`crates/p2pc-device/src/device.rs:577`) and takes a relay list only from the hub it paired with
    (`:613-618`).
  - A phone uses only relays that its build's CSP allows (`apps/web/src/pairing/relays.ts:66-68`,
    `apps/web/src/pairing/flow.ts:83`, `apps/web/src/hub/session.ts:166-175`), and its endpoint is bound to exactly
    the hub's relays (`crates/p2pc-device-wasm/src/js.rs:63-71`).
  - A hub does not start with a relay map that a phone cannot use (`crates/p2pc-server/src/serve.rs:43`, `:231-238`;
    the rules in `crates/p2pc-net/src/relays.rs:336-410`).
  - The project's own relay is a pinned build of `iroh-relay` that runs unprivileged
    (`deploy/relay/Dockerfile:10-12`, `:22-23`), open to any NodeId under rate limits
    (`deploy/relay/relay.toml:17-28`).
- **What is left.** What the spec accepts: a relay sees NodeIds, timing and volume, and can drop traffic. A phone in
  a browser has no other path: its endpoint has no IP transport (`crates/p2pc-device-wasm/src/js.rs:67-69`), so all
  of its traffic crosses a relay. The hub does not compare its relays with the web app's list
  (`crates/p2pc-server/src/serve.rs:227-238`) (P3), so a mismatch shows only when a phone fails to connect.
- **What would close it.** A relay that the owner runs (`deploy/relay/`) moves the trust to them. Nothing takes a
  relay out of a browser's path.

## R-14 · A photographed pairing QR (H2 §15.2)

- **Risk.** Someone photographs the pairing QR on the hub PC's screen and pairs their own phone with it.
- **Who is exposed.** The owner: the stranger's phone becomes a device of the cloud, with the ticket's profile.
- **Mitigation in the code.**
  - A 10-minute, single-use ticket: its lifetime (`crates/p2pc-proto/src/validate/h2_api.rs:23-26`), its creation
    (`crates/p2pc-server/src/devices_api.rs:245-264`, `:289`), and its use in one transaction that checks expiry,
    revocation and a first use (`crates/p2pc-server/src/store/devices.rs:823-829`, `:830-832`, `:836-841`,
    `:860-862`), with the time read under the write lock (`crates/p2pc-server/src/gateway/pair.rs:246-248`).
  - `p2pc/pair/1` is served only while a ticket is open (`crates/p2pc-server/src/gateway/pair.rs:80-106`), behind
    the limits of H2 §5.3 (`:65-73`, `:113-137`, `:161-163`, `:182-203`, `:222-224`, `:314-322`).
  - The web app takes the ticket out of the address bar (`apps/web/src/shell/address.ts:27-42`).
  - The desktop app revokes the ticket when its step is left (`apps/desktop/src-tauri/src/setup/flow.rs:1101-1104`,
    `:1125-1144`). Step 5 lists each phone that used one of its tickets, found by the ticket's `device_id`
    (`:1020-1078`), as "Paired: <platform> — not you? Revoke" (`apps/web/src/desktop/setup/FirstRun.tsx:557-576`),
    and "Revoke" revokes that device on the hub (`flow.rs:1080-1097`,
    `apps/desktop/src-tauri/src/device/api.rs:430-442`).
- **Not on `main` yet (T2-47).** The app's setup is not connected to a hub: it is given a stand-in
  (`apps/desktop/src-tauri/src/app.rs:214`, `apps/desktop/src-tauri/src/setup/hub.rs:116-149`).
- **What is left.**
  - What the spec accepts: a race inside the window. Whoever presents the ticket first is the device. Step 5 shows
    it with a platform that the pairing phone chose (`crates/p2pc-proto/src/pair.rs:423-424`, `:534-535`), and the
    owner can revoke it there.
  - `p2pc devices pair` never says which device paired (`crates/p2pc-cli/src/commands/devices.rs:101-136`) (P3).
- **What would close it.** The race would need a confirmation on the hub PC before a device is live, which the spec
  does not ask for.

## R-15 · A photographed invite QR, or a compromised web origin during a join (H2 §15.2)

- **Risk.** A new PC shows an invite QR for the owner's phone. A stranger photographs it and tries to have their own
  hub adopt the PC, or the web app on the owner's phone is compromised while it carries the join.
- **Who is exposed.** The provider-to-be, whose PC would join a stranger's cloud and run its jobs. The owner, whose
  cloud a stranger's PC would join.
- **Mitigation in the code.**
  - The two phrases, 6 words each, the approval phrase from the listener's commitment and the hub's nonce
    (`crates/p2pc-proto/src/invite.rs:480-490`, `:529-531`, `:537-547`).
  - The hub's side of a join request. Its NodeIds and expiry are checked
    (`crates/p2pc-proto/src/validate/h2_api.rs:221-246`), it is approved only with an `admin` principal, and its
    token is bound to the agent's NodeId (`crates/p2pc-server/src/join_requests_api.rs:141-185`, `:232-248`,
    `:356-381`, `:399-441`; `crates/p2pc-server/src/store/join_tokens.rs:251-255`).
  - The phone's side (`crates/p2pc-device/src/invite.rs:243`, `:304-308`;
    `apps/web/src/pages/invite.page.tsx:215-233`).
- **Not on `main` yet (T2-44).** The new PC's half: the invite listener that binds to the first phone, the phrases
  on its screen, and the approval screen on the hub PC. `main` has only a test stand-in for the listener
  (`crates/p2pc-device/tests/common/listener.rs:3-6`). Until that task lands no PC joins this way, so the risk is
  not reachable and half of the row's mitigation is not there to review.
- **What is left.** What the spec accepts: a user who confirms without comparing the phrases, and a photographer who
  opens the listener first and so blocks that join.
- **What would close it.** Nothing replaces the comparison. T2-44 should come with the tests of SI-H2-16.

## R-16 · Leaked invite text (H2 §15.2)

- **Risk.** The owner pastes a PC's invite text into a chat app, and someone else uses it first.
- **Who is exposed.** The owner: a stranger's PC joins the cloud and, once approved, is sent jobs with their inputs.
- **Mitigation in the code.**
  - 15 minutes, single use: the default lifetime (`crates/p2pc-proto/src/auth.rs:44-46`,
    `crates/p2pc-proto/src/validate/keys.rs:112`), the invite's creation
    (`crates/p2pc-server/src/nodes_api.rs:153-164`, `:187-189`, `:583-599`) and the token's one use at enrollment
    (`crates/p2pc-server/src/gateway/agent.rs:385-395`, `crates/p2pc-server/src/store/join_tokens.rs:251-255`).
  - Its node starts `pending_approval` (`crates/p2pc-server/src/store/nodes.rs:319-327`, `:351-356`), and a pending
    node gets no work (`crates/p2pc-server/src/scheduler/fit.rs:296-299`,
    `crates/p2pc-server/src/scheduler/mod.rs:765-778`, `:1493-1509`).
  - Approval shows the node phrase and asks to compare it with the machine's own screen
    (`crates/p2pc-cli/src/commands/machines.rs:299-320`).
- **Not on `main` yet (T2-44, T2-47).** The desktop app's approval screen.
- **What is left.**
  - What the spec accepts: with "Pre-approve", whoever uses the text first within 15 minutes joins and gets work;
    without it, a user who approves without comparing.
  - The hub always answers `pending_approval: false` (`crates/p2pc-server/src/gateway/agent.rs:591-592`), so a PC
    that waits for approval is told that it is approved (`crates/p2pc-agent/src/connection/state.rs:330-336`), and
    the only hub test of the field asserts that value (`crates/p2pc-server/tests/gateway.rs:321-322`) (P2). The
    person at the waiting PC gets no sign that anything is pending.
  - The row does not cover a token made with an `admin` API key (`crates/p2pc-cli/src/commands/tokens.rs:54-58`).
    Its node is approved at enrollment, and the token may live up to 24 h (`crates/p2pc-proto/src/auth.rs:44-46`).
    That is a question for the spec.
  - Enrollment judges the token's expiry with a time read before the write lock, and does not check again that the
    token's maker is still live (`crates/p2pc-server/src/gateway/agent.rs:318`, `:376`) (P3 each).
- **What would close it.** A `Welcome` that says what the node's row says. The spec's row extended to `admin`
  tokens, or their lifetime cut to the invite's.

## R-17 · Unauthenticated peers at the hub's iroh endpoint (H2 §15.2)

- **Risk.** In H2 the hub takes iroh connections from phones, so anyone who learns its NodeId reaches its endpoint
  before any credential is checked.
- **Who is exposed.** The owner, because the hub is the whole cloud, and the hub PC, whose memory and CPU the hub
  uses.
- **Mitigation in the code.**
  - Four ALPNs and no other, `p2pc/pair/1` only while a ticket is open
    (`crates/p2pc-server/src/gateway/endpoint.rs:173-183`, `crates/p2pc-server/src/gateway/pair.rs:80-106`,
    `crates/p2pc-server/src/gateway/mod.rs:554-576`). The endpoint binds only the selected addresses, with no port
    mapping and no address lookup (`crates/p2pc-net/src/lib.rs:92-98`).
  - Every ALPN is behind a token, a ticket, a key or a paired NodeId, with limits before that check
    (`crates/p2pc-server/src/gateway/limits.rs:85-118`). On `p2pc/agent/1`: unknown NodeIds at once and the time for
    the first message (`crates/p2pc-server/src/gateway/agent.rs:174-184`, `:186-206`). On `p2pc/pair/1`:
    connections, pending checks, the deadline and the failure rates
    (`crates/p2pc-server/src/gateway/pair.rs:113-137`, `:182-203`). On `p2pc/device/1`: unchecked connections and
    the 5 s deadline (`crates/p2pc-server/src/gateway/device.rs:85-104`, `:128-152`, `:157-168`). On `p2pc/http/1`:
    connections per NodeId and in total, with the API key checked by the REST layer
    (`crates/p2pc-server/src/gateway/tunnel.rs:24-43`).
  - A frame's length is checked before it is allocated (`crates/p2pc-proto/src/protocol.rs:1477-1480`), and decoding
    is capped across connections (`crates/p2pc-server/src/gateway/limits.rs:216-236`).
- **What is left.**
  - What the spec accepts: bugs in what is parsed before authentication, and LAN peers that reach the same surface
    directly under mirrored networking.
  - No QUIC limit of the hub's own before authentication (P2). The endpoint is bound with the library's transport
    defaults (`crates/p2pc-net/src/lib.rs:92-112`; iroh 1.4.1, `src/endpoint/quic.rs`, lines 154-164): 100
    bidirectional and 100 unidirectional streams per connection, a receive window of 1.25 MB per stream and none for
    the connection (noq-proto 1.4.0, `src/config/transport.rs`, lines 575-588). What arrives on a stream is kept
    whether or not the hub has accepted that stream (noq-proto, `src/connection/streams/recv.rs`, lines 84-91). No
    protocol of P2PC uses a unidirectional stream, and only the device handler lowers the limits, after the device
    check (`crates/p2pc-server/src/gateway/device.rs:216-218`). The tunnel takes connections from any NodeId, 8 per
    NodeId and 256 in all, with no deadline, and accepts only bidirectional streams
    (`crates/p2pc-server/src/gateway/tunnel.rs:24-43`). **(H)** A peer with no credential can therefore leave up to
    125 MB of unread stream data per tunnel connection, 1 GB per NodeId and 32 GB in all, more than a hub PC has.
    Not run.
  - Smaller ones (P3). On `p2pc/agent/1` the NodeId lookup runs before the unknown-connection cap and the deadline
    (`crates/p2pc-server/src/gateway/agent.rs:153`, `:174-186`). One handshake cap serves every ALPN
    (`crates/p2pc-server/src/gateway/mod.rs:556-562`). A `Pair` frame that is too long or cut short closes the
    connection without counting as a failed pairing (`crates/p2pc-server/src/gateway/pair.rs:131`, `:135-137`). The
    tunnel writes to its peer with no timeout (`crates/p2pc-server/src/gateway/tunnel.rs:119`).
- **What would close it.** Bind the hub's endpoint with no unidirectional streams, a receive window for the
  connection and a small one per stream, and widen them once the peer is known. A test that reads the endpoint's
  limits.

## R-18 · The hub relays service bytes in clear (H2 §15.2)

- **Risk.** A phone reaches a service through the hub (decision D2). The hub relays the bytes between two encrypted
  connections, and so handles them in clear.
- **Who is exposed.** The phone user and the owner: their chats and their audio.
- **Mitigation in the code.** The hub is the owner's own machine. Its relay keeps nothing of what it carries. It
  counts bytes and connections per service and UTC day (`crates/p2pc-server/src/store/ports.rs:97-116`), and by the
  module's own rule it logs neither the counts nor a byte of the content
  (`crates/p2pc-server/src/gateway/ports.rs:24-27`). The hub's model pull reads four fields of each progress line
  and skips the rest (`crates/p2pc-server/src/model_pull.rs:87-99`).
- **What is left.** What the spec accepts: a compromised hub sees chats, and R-3 says what compromises it. No test
  pins "never logged" (H2 §7.4) (P2, a missing security test). The code logs none today, and nothing would notice a
  later log line.
- **What would close it.** A test that relays a marked payload and then reads the hub's log. A direct path from a
  device to a node (open item O-6, H3) would take the hub out.

## R-19 · Loss of the hub PC (H2 §15.2)

- **Risk.** The hub PC breaks, is reinstalled or is given away. The hub's database and identity go with it.
- **Who is exposed.** The owner, whose cloud is gone. The providers, whose joined PCs keep an agent that dials a hub
  that will not come back. The phone users, who are paired with nothing.
- **Mitigation in the code.** The app's state machine knows `hub_gone` as a final error
  (`apps/desktop/src-tauri/src/state.rs:129-148`), and the uninstaller has the step that deletes the other nodes
  before it removes the hub (`apps/desktop/src-tauri/src/uninstall/mod.rs:188-210`, `:213-231`).
- **Not on `main` yet (T2-44, T2-47).** What makes both mitigations work. Nothing counts the 14 days: no production
  code raises `hub_gone`, and the agent only records the time of its last `Welcome`
  (`crates/p2pc-agent/src/connection/daemon.rs:118-120`). The uninstaller is given a stand-in that lists and deletes
  no node (`apps/desktop/src-tauri/src/uninstall/mod.rs:116-123`,
  `apps/desktop/src-tauri/src/uninstall/glue.rs:206`).
- **What is left.** What the spec accepts: the cloud is gone; pair and join again. Until those tasks land, also a
  joined PC that retries for ever, and a hub uninstall that leaves the other PCs joined to nothing.
- **What would close it.** Hub backup and migration (open item O-12, H3).

## R-20 · A fake installer while the beta is unsigned (H2 §15.2)

- **Risk.** The beta's installer has no Authenticode signature. Windows shows the same warning for it and for a
  fake.
- **Who is exposed.** Whoever installs: the owner and every provider.
- **Mitigation in the code.**
  - A published hash. The release page names the installer's SHA-256 and says what SmartScreen will show
    (`scripts/release/src/publish.rs:655-675`). `SHA256SUMS` lists every asset
    (`scripts/release/src/staging.rs:505-515`), and a release is verified against it
    (`scripts/release/src/verify.rs:255-281`).
  - After the first install the app's own updates do not depend on Authenticode. They are signed with the release
    key (`scripts/release/src/sign.rs:130-162`), and the app checks an installer before it runs one
    (`apps/desktop/src-tauri/src/update/artifact.rs:48-73`).
  - A stable release does not build without Authenticode (`.github/workflows/release.yml:56-66`).
- **What is left.** What the spec accepts: users may be tricked until signing (open item O-1). A hash on the page
  that a user downloads from says nothing against a fake page. "Official links only" is not code: the README names
  the releases page (`README.md:106`), and `SECURITY.md` says that it is the only source and asks for reports of
  copies offered elsewhere. No test reads the release notes for the hash (P3).
- **What would close it.** Code signing (O-1).

## R-21 · The npm supply chain (H2 §15.2)

- **Risk.** A dependency of the web app's build is compromised and changes what is built.
- **Who is exposed.** The phone users of every build made with it and, through their devices, the owner.
- **Mitigation in the code.**
  - A lockfile, installed with `npm ci --ignore-scripts` in the checks and in the build (`apps/web/check.sh:13`,
    `scripts/build-web.sh:136`).
  - Every locked package must come from the npm registry, with a sha512 integrity and a license that `deny.toml`
    allows (`apps/web/scripts/check-licenses.mjs:107-128`).
  - Few dependencies: two at run time (`apps/web/package.json:24-27`). The CSP keeps other code out at run time
    (R-11).
- **What is left.**
  - What the spec accepts: a compromised dependency at build time. The build runs its tools' code on the CI and
    release runners.
  - The row's "advisory checks" do not exist for npm (P2). Both installs pass `--no-audit`, and no other tool reads
    advisories for the web app's lockfile.
  - The row's SBOM covers the Rust crates only (`scripts/release.sh:232-257`) (P3). The release's build of the web
    app runs one binding test and none of the other web checks (`scripts/build-web.sh:138-143`,
    `.github/workflows/release.yml:134-135`) (P3).
- **What would close it.** An advisory check of the lockfile in CI. An SBOM of the npm packages in the release.

## R-22 · A job with `kvm` reaches the host kernel's KVM interface (H2 §11.5, §11.6)

Added with job devices, after the review that wrote R-3 to R-21. Its code is named by file and function, without line
numbers. Nothing was run against real Podman or a real `/dev/kvm` for this entry: the tests that do are `#[ignore]`d
(`crates/p2pc-agent/tests/podman_real.rs`) and need a test node.

- **Risk.** A job that asks for the device `kvm` gets the host's `/dev/kvm` in its container, read-write. KVM's
  ioctls are a much larger kernel surface than a plain container reaches, and a KVM bug can give the job the host.
- **Who is exposed.** The provider whose machine offers `kvm`, and through an escape the owner (R-3, when that
  machine is the hub PC). No other machine: a node that did not turn the device on never gives it to any job.
- **Mitigation in the code.**
  - Off by default. A node offers a device only after its owner listed it in `[share] devices`
    (`p2pc-agent share set --devices kvm`; `Share::devices` in `crates/p2pc-agent/src/config.rs`), and only while the
    agent's check passes (`check_kvm` in `crates/p2pc-agent/src/devices.rs`): the runtime is not `runsc`, `lstat`
    finds the character device 10:232 and not a link, its mode has read and write for others, and the agent opens it
    as its own user. The agent never changes the mode.
  - Only the job that asked gets it. The argument is one fixed string per name of a closed list in the code,
    `--device=/dev/kvm:/dev/kvm:rw` (`device_arg` and `create_argv` in `crates/p2pc-agent/src/sandbox/argv.rs`): no
    string of a job reaches the argv, there is no `m` permission, no `--group-add`, no capability and no
    `--privileged`, and a job that did not ask has the argv it had before, byte for byte (the golden tests there).
    Every other restriction of the sandbox stays (R-3).
  - The check runs again when a lease is accepted (`DeviceGate::admit`), against the share in force at that moment. A
    lease for a device that is not offered gets `device_unavailable`, and nothing is started.
  - A `devices` default in a `containers.conf` that Podman reads would give the device to every container. While one
    is there the sandbox is not ready and the node gets no job (`containers_conf_devices` in
    `crates/p2pc-agent/src/devices.rs` and `crates/p2pc-agent/src/platform.rs`); a file that cannot be read or parsed
    counts as one.
  - Who may ask: a key with the `admin` scope, or a key whose `allowed_devices` names the device; a paired device
    never, whatever its scopes (`PrincipalLimits::may_ask_for_device` in `crates/p2pc-proto/src/validate/h2_api.rs`, checked by
    `POST /v1/jobs`, `POST /v1/estimate` and a template launch). A key grants only devices its creator may ask for
    (`check_limits_no_escalation`).
  - The hub places a device job only on a node that declared `job_devices` and offers every requested name
    (`crates/p2pc-server/src/scheduler/fit.rs`), and reads `Inventory.devices` only from such an agent.
  - Owner's jobs only (SI-1), in pool `mine`: the one pool that may carry `resources.devices`.
- **What is left.**
  - The whole kernel surface of KVM, for the jobs that ask on the nodes that offer it. Nothing narrows the ioctls a
    job may call. **(H)** Podman's default seccomp profile does not filter them by request; this was not checked.
  - The mode the check asks for, `crw-rw-rw-`, is a property of the machine and not of the job. On Linux a udev rule
    that sets it gives KVM to every local user of that machine. On WSL2 it must be set at every start of the distro,
    and **(H)** the WSL2 VM's `/dev` may be shared by every distro of that Windows user, so the change would reach all
    of them (not verified). Job devices have not been run on a real WSL2 node (the spec's open item O-18).
  - Devices are shared: any number of jobs that asked may hold `/dev/kvm` on a node at once, within its CPU, memory
    and disk. One job's virtual machines are not isolated from another's by anything but KVM itself.
  - The agent builds its sandbox driver once, at start. A `devices` default added to `containers.conf` while the
    agent runs is reported at the next detection (at most 10 minutes), and the hub then places no job there; a lease
    accepted before that still runs with Podman's default (P3).
  - A paired device with the `admin` scope cannot ask for a device, but it can create an `admin` key, which can
    (the scopes rule of H1 §5). The spec's rules, read literally, give this; whether it is intended is an open
    question for the spec.
- **What would close it.** A VM-class sandbox that gives the job a KVM device inside its own guest, never the host's
  (H2 §11.6 "Security", hard rule 1). Short of that: read `containers.conf` again at lease acceptance; a seccomp
  profile for device jobs that allows only the KVM ioctls an emulator needs **(H)**.
