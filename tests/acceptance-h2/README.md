# H2 acceptance harness

This folder checks the H2 beta acceptance criteria, AC-H2-1 to AC-H2-17 of the
[H2 spec](../../docs/specs/H2-desktop-app.md) (§16), and E11 part 2b (§18), and writes an evidence report. It follows
the H1 harness ([`tests/acceptance/`](../acceptance/README.md)): one module per criterion, each run as a list of
checks with a status and the evidence behind it.

Two kinds of checks:

- **Scripted**, on one Linux machine: a hub of this checkout on loopback, native device clients
  (`p2pc-device-test-client`) and this checkout's CLI, all started by the harness; the tests of the workspace, the
  desktop app and the web app that the criteria and their security invariants name; and, when asked, the H1 harness,
  the v0.1 clients, a deployed web app and real relays.
- **Manual protocols**, for what needs a phone, a clean Windows VM, a second PC, a GPU or a stopwatch: exact steps,
  the values to write down and the thresholds that pass, in [`MANUAL.md`](MANUAL.md). A tester records the values with
  `record.py`; the harness reads the sheet. **A protocol nobody recorded is reported as "manual: not run", never as
  passed.**

On a machine without Windows, a phone or a GPU (CI), every scripted check runs or is skipped with its reason, and every
protocol is "manual: not run".

## Quick start

```sh
cargo build -p p2pc-server -p p2pc-cli
cargo build -p p2pc-device --features test-client --bin p2pc-device-test-client
python3 tests/acceptance-h2/run.py                  # every criterion
python3 tests/acceptance-h2/run.py --only AC-H2-7   # one criterion
python3 tests/acceptance-h2/run.py --list           # the table below
```

`run.py` needs Python 3.12 or newer, and nothing beyond its standard library. It prints one line per criterion and
writes the report to `target/acceptance-h2/<run id>/`: `report.json` and `report.md`, with every check's evidence and
every command it ran with its output, secrets redacted.

## What it checks

The output of `run.py --list` (a self-test keeps this table equal to it):

| ID | Criterion | Checked by the harness | Manual protocols |
|---|---|---|---|
| AC-H2-1 | Install on a clean Windows 11 | nothing: every step needs a person | `clean-vm-without-wsl`, `clean-vm-with-wsl` |
| AC-H2-2 | Join a second PC | the tests of SI-H2-19 pass (a real hub in a test process): a node enrolled with a token minted by a non-admin principal, a nodes:join device among them, is pending_approval, and the scheduler never offers a lease to a pending node until an admin approves it | `phone-assisted`, `invite-text-pending`, `invite-text-pre-approved` |
| AC-H2-3 | Pair the phones | a hub on loopback and a native test device that pairs with a fresh ticket: GET /v1/devices lists it once, live, with the label it sent (not the ticket's), the ticket's scopes, its platform, last_seen_at set and paired_by the admin key | `iphone-home-screen`, `android` |
| AC-H2-4 | Private chat from the phone | nothing: every step needs a person | `first-download`, `cached-start`, `conversation` |
| AC-H2-5 | Transcribe a 30-minute recording | a hub on loopback and this checkout's CLI: `p2pc blobs put` of a 30-minute recording (28.8 MB) prints its digest, and `p2pc templates launch transcribe --param model=small` queues a transcribe job that reads that blob, asks for 4 processor threads and pins the blob | `phone-upload`, `cli-on-the-lab` |
| AC-H2-6 | Service isolation | the tests of SI-H2-10 pass: a service container keeps --network=none (golden argv test) and, on a test node with Podman (--include-ignored), its port answers only through the ingress bridge | `port-scan` |
| AC-H2-7 | Revocation | a hub on loopback and two native test devices, each holding a log stream open: revoking one closes its connection and its stream within 5 s with not_paired, and its next connection is refused (exit 3); the other keeps its stream and gets 200 on every later request | `mid-chat` |
| AC-H2-8 | Pause, resume, stop sharing, turn off | the tests of §8.4's controls pass: p2pc-agent share set (pause, refusals), a share change sent as InventoryUpdate within seconds, the hub storing it and placing nothing on a paused node, and the desktop app's controls and states | `share-change`, `hub-pc-controls`, `joined-pc-controls` |
| AC-H2-9 | Uninstall | the tests of §8.7 and §8.8 pass: the cleanup's order and backup rule, only the app's own folders and values removed, the hub PC deleting every other node first, a deleted node's agent told not_enrolled and exiting 7, and the app's 14-day hub_gone count with an injected clock | `inventory-backup-kept`, `inventory-backup-deleted`, `joined-pc-leaves`, `hub-uninstall` |
| AC-H2-10 | Update from N to N+1 | the tests of SI-H2-14, SI-H2-15 and SI-H2-22 pass (signatures, versions, rollbacks and downgrades refused); the release dry run publishes two test-signed releases into one channel and they verify with the app's and the hub's code; the distro upgrade keeps the hub's and the agent's directories byte for byte; a distro is never downgraded and a joined PC waits for its hub | `n-to-n-plus-1` |
| AC-H2-11 | Security invariants, headers and pentest | the root workspace's, the desktop app's and the web app's test suites run once (cargo test, vitest and the sink lint); each of SI-H2-1 to SI-H2-24: the tests that cite it exist and pass; each of H1's SI-1 to SI-13: the tests the H1 suite's AC-11 expects exist and pass; with --web-url: check-headers.sh finds every header of §9.5 on the deployed web app, with a CSP that allows at least one relay and every --relay (n0: n0's public relays) | `internal-pentest` |
| AC-H2-12 | H1 regression | with --h1-machines: the H1 harness (tests/acceptance/run.py) passes AC-1 to AC-12 with this checkout's hub; with --h1-cli: every command of the v0.1 CLI that needs no node works against a hub of this checkout on loopback; with --h1-cli: the v0.1 CLI's MCP server lists its seven tools and runs machines, estimate, run, status and cancel; with --h1-sdk: the v0.1 Python SDK lists nodes, estimates, creates, reads, lists and cancels a job, and lists keys and join tokens | none |
| AC-H2-13 | Relays | for each --relay (our relay's https URL, or n0 for n0's public relays): a hub with that relay map and no direct address, and a native test device with no direct address, pair and exchange requests through the relay alone | `phone-n0-relay`, `phone-our-relay`, `egress-gate` |
| AC-H2-14 | Docs for beta testers and self-hosters | docs/beta-guide.md covers each topic the spec lists (with the app's own words) plus joining a second PC and how to report a problem, and states the free space that the app's disk arithmetic asks for; docs/self-hosting.md covers the web app and the relay; SECURITY.md has its H2 section and its known limits; every button and message the guides quote is still in the app's sources; every relative link of both guides resolves, to its heading when it names one | `fresh-tester` |
| AC-H2-15 | Job devices (KVM) | the tests of SI-H2-23 pass: a job gets one fixed --device argument only when it asked, the hub refuses unknown names and callers that may not ask, and its scheduler places a device job only on a node that offers the device; on a test node with Podman and a usable /dev/kvm (--include-ignored), the same against real Podman; a hub on loopback with no node: the admin key and a key that lists kvm may ask (the job is queued with the device in its spec, and its estimate is not feasible), a key that does not list it gets 403 job_device_not_allowed, an unknown name or a path gets 422 unsupported_device, and no refused request creates a job; with --kvm-agent, on a native Linux node of the hub this shell's p2pc talks to: `p2pc run --device kvm` prints 12 (KVM_GET_API_VERSION) and the same job without --device kvm finds no /dev/kvm; after `p2pc-agent share set --devices none`, `p2pc estimate --device kvm` is not feasible and a new job stays queued with reason_code device_not_offered; `share set --devices kvm` runs it within 30 s | none |
| AC-H2-16 | Live capacity on a fake node | the integration test of the criterion passes: the real agent on a fake /proc and /sys, joined to the real hub in one process, with the real times of §8.10 (the offer follows MemAvailable, PSI and the battery; node_memory_low and node_on_battery; memory_unavailable without an attempt; fixed mode unchanged; no lease is ever touched); the tests of SI-H2-24 pass: the offer never exceeds the cap or free minus reserve, InventoryUpdates keep 5 s apart, the rise, pressure and battery rules hold over generated sequences, an InventoryUpdate carries only the offer, the cap, one reason and one bool, and host-report refuses what it must | none |
| AC-H2-17 | Live capacity on real nodes | the tests of SI-H2-24 pass (the rules the nodes follow, on fake machines); with --live-node and --live-node-shell, on a native Linux node in available mode and idle: a balloon of half its offer, run outside P2PC through the lab's SSH, lowers offered.memory_mb within 15 s with free_memory; a job that no longer fits waits with node_memory_low or runs on another node; the job that ran there all along ends succeeded; once the balloon is gone the offer rises within 45 s | `windows-balloon`, `laptop-battery` |
| E11-2b | E11 part 2b: the template service in the WSL2 distro | the agent's tests against real Podman pass (on a test node, --include-ignored): a service port reached only through the ingress bridge, --network=none blocking the internet, a volume that persists between jobs and refuses a planted link | `service-in-the-distro` |

Why some parts can only be manual on this machine:

- **No agent can join the harness's hub.** A hub refuses a relay on loopback or in plain HTTP (§10.3: phones must be
  able to reach it), and an agent reaches a hub only through the relay or the hub's direct addresses, which a loopback
  hub does not give. So the hub of a scripted check has a placeholder relay, `https://relay.example.invalid/`, and only
  the native device clients, which dial its loopback sockets directly, reach it. Whatever needs a node (AC-H2-2, the
  share change of AC-H2-8, a job that runs) is a protocol on the lab's PCs, or, for AC-H2-15 and AC-H2-17, a scripted
  run on a node of the lab (`--kvm-agent` and `--live-node`, below). AC-H2-16 needs no node at all: its agent and its
  hub are one test process of the workspace, joined over a loopback connection.
- **No local relay.** For the same reason, AC-H2-13 checks real relays only (`--relay`).

## Options

| Option | What it does |
|---|---|
| `--only IDS` | Runs these criteria only, comma-separated: `AC-H2-7,ac-h2-11,E11-2b`. |
| `--list` | Prints the table above and exits. |
| `--strict` | The release gate: exits 1 unless every criterion is `pass` (a skip or a protocol not run fails it). |
| `--report-dir DIR` | Where the report goes (default: `target/acceptance-h2/`). |
| `--repo DIR` | The checkout to test (default: this one). |
| `--bin-dir DIR` | The built binaries (default: `target/debug/` of the checkout). |
| `--sheet FILE` | The manual result sheet that `record.py` fills in. |
| `--relay URL` | AC-H2-13: a relay to reach the hub through, alone: our relay's `https://` URL, or `n0` for n0's public relays. Repeatable. Needs the internet. With `--web-url`, AC-H2-11 also requires each one in the web app's CSP. |
| `--web-url URL` | AC-H2-11: the deployed web app's origin, for the header check of §9.5 (`check-headers.sh`, below). |
| `--h1-machines FILE` | AC-H2-12: the H1 harness's machines file; the H1 harness then runs AC-1 to AC-12 against the lab. |
| `--h1-cli FILE` | AC-H2-12: the `p2pc` binary of the v0.1 release, to run against a hub of this checkout. |
| `--h1-sdk DIR` | AC-H2-12: the `sdk/python` folder of the v0.1 release, run with `uv` against a hub of this checkout. |
| `--kvm-agent COMMAND` | AC-H2-15: the command that runs `p2pc-agent` on this machine, a native Linux node, as the agent's user. The harness then runs the criterion's jobs through the hub of `P2PC_SERVER` and turns the node's `kvm` on, off and on again. |
| `--live-node NODE_ID` | AC-H2-17: the ID (`node_…`) of a native Linux test node that is idle and in `available` mode. With `--live-node-shell`, the harness holds half of its offered memory in a balloon and watches the offer and two jobs through the hub of `P2PC_SERVER`. |
| `--live-node-shell COMMAND` | AC-H2-17: the command that runs a command line on that node, for example the lab's SSH. The balloon is a `python3` one-liner run through it, outside P2PC. |
| `--no-cargo` | Does not run the workspace's tests (AC-H2-11 and the criteria that name tests then skip). |
| `--include-ignored` | Also runs the `#[ignore]`d tests, which need a real Podman: only on a test node that has it. |

Statuses: `pass`; `fail` (a check found a problem: the report says which); `skip` (something the check needs is not
there: the report says what, and how to provide it); `manual` (a protocol not recorded, or recorded in part). A
criterion's status is its worst check's. `run.py` exits 0 when nothing failed, 1 when something failed (with
`--strict`, when anything is not `pass`), 2 for a usage or sheet error, and 130 when interrupted (the report of what
ran is still written).

## Manual protocols and the sheet

[`MANUAL.md`](MANUAL.md) lists every protocol: the lab pieces it needs, the steps, and the values to record, with the
threshold that passes. A threshold marked (H) is one of the spec's hypotheses: a miss fails the criterion and sends the
hypothesis back to the spec. `MANUAL.md` is generated from the criteria modules: after changing a protocol, run
`record.py checklist --write` (a self-test fails while the file is stale).

```sh
python3 tests/acceptance-h2/record.py template target/acceptance-h2/sheet.json --release 0.2.0-beta.1
python3 tests/acceptance-h2/record.py steps AC-H2-3 iphone-home-screen
python3 tests/acceptance-h2/record.py set target/acceptance-h2/sheet.json AC-H2-3 iphone-home-screen \
    pair_s=74 listed_live=yes platform="iOS Safari" relay_in_use=use1-1.relay.n0.iroh.link \
    still_paired_after_reopen=yes --tester "a maintainer" --lab "the reference PC and the iPhone, on 5G"
python3 tests/acceptance-h2/record.py check target/acceptance-h2/sheet.json
python3 tests/acceptance-h2/run.py --sheet target/acceptance-h2/sheet.json
```

- `record.py template SHEET` writes an empty sheet (`--only` for some criteria); it never overwrites one.
- `record.py set SHEET ID PROTOCOL key=value…` records values, read as their measure's kind: seconds and numbers
  (`74`, `74.5`), counts (`2`), yes or no, text, and files (a path next to the sheet, recorded with its SHA-256).
  `--date` (default: today, with the first value), `--tester`, `--lab` and `--notes` fill in the rest. It checks the
  whole sheet before it writes it.
- `record.py check SHEET` prints each protocol's verdict and exits 1 when one fails.
- `record.py steps [ID [PROTOCOL]]` prints the steps, as `MANUAL.md` has them.
- `record.py checklist [--write | --check]` prints, writes or checks `MANUAL.md`.

**The filled-in sheet goes into the release PR, which is public.** Name testers by their role ("a maintainer", "a
tester who did not build it"), never by name, and describe the lab in generic words. The sheet refuses e-mail
addresses, IP addresses other than loopback and the documentation ranges, home folders, and anything that looks like a
key, a join token, a pairing ticket or an invite.

## On the lab

- **Test nodes with Podman.** `--include-ignored` runs the `#[ignore]`d tests too: the agent's tests against real
  Podman (AC-H2-6, AC-H2-15, E11 part 2b), which need a node with rootless Podman
  (`crates/p2pc-agent/tests/podman_real.rs` says how to run them). The ones of AC-H2-15 also need a `/dev/kvm` that
  the user who runs them can open.
- **A native Linux node with KVM** (AC-H2-15): the one criterion that the harness runs on a node. On a Linux PC with
  hardware virtualization, installed with `deploy/linux/install-node.sh` and enrolled in the lab's hub, as a user who
  may run commands as the agent's user:

  ```sh
  cargo build -p p2pc-server -p p2pc-cli
  export P2PC_SERVER=https://hub.example.com   # the lab's hub
  export P2PC_API_KEY=...                      # an admin key, or one from `p2pc keys create --device kvm`
  python3 tests/acceptance-h2/run.py --only AC-H2-15 \
      --kvm-agent 'sudo -n runuser -u p2pc -- /usr/local/bin/p2pc-agent'
  ```

  It runs the criterion's job with and without `--device kvm`, then `p2pc-agent share set --devices none`, an estimate
  and a job that must stay queued with `device_not_offered`, then `share set --devices kvm` and the 30 s limit. It
  leaves the node opted in to `kvm`, as the criterion found it, and cancels a job it could not see end. **No other
  node of that hub may offer `kvm`** (the check fails, saying so, when the estimate stays feasible), and the first job
  pulls `docker.io/library/python:3.12-slim`. The command is split into arguments and never goes through a shell; the
  report says only that the option was given. WSL2 is O-18: the same run inside a real WSL2 node's distro.
- **A native Linux node in `available` mode** (AC-H2-17): on the hub PC, or any machine with this checkout that reaches
  the node over the lab's SSH. The node is idle, has `python3`, and shares only its free memory (`p2pc-agent share set
  --memory available`):

  ```sh
  cargo build -p p2pc-cli
  export P2PC_SERVER=https://hub.example.com   # the lab's hub
  export P2PC_API_KEY=...                      # a key with jobs:write, jobs:read and nodes:read
  python3 tests/acceptance-h2/run.py --only AC-H2-17 \
      --live-node node_01ARZ3NDEKTSV4RRFFQ69G5FAV \
      --live-node-shell 'ssh -o BatchMode=yes lab-node'
  ```

  It starts a small job on the node, then a balloon of half the node's offer through that shell, and expects the lower
  offer with `free_memory` within 15 s. A second job, which asks for what the node offered before, must wait with
  `node_memory_low` or run on another node. The balloon holds its memory for 60 s and ends by itself, so nothing stays
  on the node if the harness stops; the offer must rise within 45 s of its end, and the first job must end
  `succeeded`. The harness changes no setting of the node and cancels a job it could not see end. The first job pulls
  `docker.io/library/alpine:3.20`. The report says only that the options were given, not the node or the command.
  The Windows test PC and the laptop are two manual protocols (`windows-balloon`, `laptop-battery`).
- **Nothing for AC-H2-16**: it is one integration test of the workspace, which takes about 3 minutes because it keeps
  the real times of §8.10 (the 30 s before an offer rises, the 60 s before a node on power shares again).
- **The H1 harness** (AC-H2-12): give it the lab's machines file with `--h1-machines`; set up the lab as
  [`tests/acceptance/README.md`](../acceptance/README.md) says, with this checkout's hub.
- **The v0.1 clients** (AC-H2-12): build the v0.1 CLI from its tag, and take its SDK folder. Extract the tag outside
  this checkout: a second tree inside it would put a second copy of every test file in the root `pytest` run.

  ```sh
  v01="$(mktemp -d)"
  git archive v0.1.0 | tar -x -C "$v01"
  cargo build --manifest-path "$v01/Cargo.toml" -p p2pc-cli
  python3 tests/acceptance-h2/run.py --only AC-H2-12 --h1-cli "$v01/target/debug/p2pc" --h1-sdk "$v01/sdk/python"
  ```

  The SDK check runs `uv run --project <sdk> --frozen --no-dev`, so it needs `uv` and the SDK's locked dependencies
  (from PyPI).
- **Relays** (AC-H2-13): `--relay https://relay.example.com/ --relay n0`, on a machine with the internet.
- **The deployed web app** (AC-H2-11): `--web-url https://app.example.com`. Its CSP must allow each `--relay` (`n0`
  as `https://*.relay.n0.iroh.link`, the origin the web build allows for n0's relays), and a CSP that allows no relay
  fails. The same check runs alone: `bash tests/acceptance-h2/check-headers.sh [--relay ORIGIN]... URL [PATH]...`
  fetches the app's pages and reports each header of §9.5 that is missing or different.

## Tests of the harness

```sh
python3 -m unittest discover -s tests/acceptance-h2
```

The root `pytest` run collects them too (`test_harness_h2.py`). They need no network, no Windows and no phone. They
cover the statuses, the sheet and its privacy rules, the recorder, the report, the registry (every module against its
spec row, every test a criterion names still in the sources, `MANUAL.md` and the table above still generated), the
local hub's config, and real runs of the scripted criteria against the built binaries.

The real runs (AC-H2-3, AC-H2-7 and AC-H2-15's hub) start a hub and test devices on loopback, but their iroh endpoints look names up,
at public DNS-over-HTTPS resolvers when there is no local resolver, so they run only when asked to:

```sh
P2PC_ACCEPTANCE_NET=1 python3 -m unittest discover -s tests/acceptance-h2
```

Without it they are skipped, and so they are when the binaries are not built (the skip says how to build them).
