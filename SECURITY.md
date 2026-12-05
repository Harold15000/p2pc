# Security policy

P2PC runs workloads on people's computers, so we treat security reports as the highest priority.

## Reporting a vulnerability

- **Do not open a public issue.** Use GitHub's private vulnerability reporting: the repository's **Security** tab,
  then **Report a vulnerability**.
- Include:
  - the affected version or commit;
  - the component (agent, server or hub, CLI, shim, SDK, desktop app, web app, device library, template bundle,
    relay or web host configuration, installer or another release artifact);
  - a description;
  - reproduction steps;
  - the impact you expect.
- **Response times:**
  - We acknowledge reports within 3 working days.
  - We aim to give an assessment within 10 working days.
  - We coordinate the disclosure with you, and credit you if you wish.

## In scope

- Escaping a job sandbox, or reaching the host, the LAN or a tailnet from a job.
- Bypassing authentication or access control: cross-account access, or using API keys or join tokens beyond their
  scope.
- Leaking secrets: keys, tokens or job environment values.
- Tricking a node into running a job it should refuse.
- Memory-safety or denial-of-service issues triggered by network input to the agent or the server.

### The desktop app and the phone web app (H2)

With H2 a phone uses the owner's PCs through a **hub**, a server that runs on one of those PCs. That adds the
surfaces below. A report about any of them is in scope.

- **The hub's iroh endpoint.** It accepts incoming connections on a home PC. In scope: anything that a peer with no
  join token, pairing ticket, API key or paired device gets beyond a refused handshake or a refused request. That
  includes reaching `p2pc/pair/1` while no pairing ticket is open, getting past a limit that applies before
  authentication, and a crash, a hang or unbounded memory use caused by a frame.
- **Pairing** (the pairing QR code and `p2pc/pair/1`). Pairing a device without a valid ticket; using a ticket twice
  or after it expired; a device that gets more power than the principal that created its ticket; an answer that
  tells a valid ticket from an invalid one.
- **Invites and joining a PC** (the invite QR code, the invite text, join requests and `p2pc/invite/1`). A PC that
  gets work before an `admin` approved it; a check phrase that matches for a request the owner did not make; an
  invite code or a join token used twice, after its expiry or by another NodeId.
- **The device protocol** (`p2pc/device/1`). A device that acts outside its scopes or its template view: it reads
  another principal's jobs, logs, outputs or blobs, opens a port it may not open, or sends a template service a
  request that the template's `allowed_routes` do not list. A revoked or expired device that still connects or keeps
  a stream. A paired device that keeps the owner from using or revoking devices.
- **Service ports and volumes.** A service port reached by any path other than the hub's bridge. A job that reads or
  writes a volume of another account, or that makes the agent follow a link out of a volume.
- **The web app.** Script that runs from a model answer, a job log, a name or any other untrusted text; a device key
  read from another origin; a header file we publish for a static host that lacks the Content Security Policy of the
  spec.
- **The web app's static host.** The host serves the code that holds the device key. In scope: a changed or
  rolled-back build that the desktop app's "Verify web app" accepts as a signed P2PC build.
- **Template bundles.** A bundle that the hub loads without a valid release signature or below the version it has
  already loaded; a template parameter that changes more than its declared target; a template image that is not
  pinned by digest; a model file that makes a template's image run code.
- **The release pipeline and updates.** An app update, node image, web build or template bundle that is accepted
  with a bad signature, without a signed version, or as a downgrade; a signing key or another secret that reaches a
  log, an artifact or a cache; a workflow that runs code it did not pin.
- **The desktop app.** A page or a script from outside the app's bundle that runs in its window; an app command that
  acts on arguments it did not check; a device key that another Windows user can read; a listener that another
  machine on the LAN can reach.

### Known limits

[docs/security/residual-risks.md](docs/security/residual-risks.md) lists the risks we know and cannot close today,
with what limits each one. Examples: a relay sees who talks to whom and when; the static host can serve other code
to one chosen visitor; the beta installer is not code-signed. A report that only repeats one of them is not a new
vulnerability. A report that shows more impact than the document describes is in scope.

The installer is published on this repository's releases page only. Until it is code-signed, compare its SHA-256
with the one in the release's notes, or with `SHA256SUMS`, before you run it. A copy of P2PC offered anywhere else is
not ours: please tell us about it.

Templates run third-party images (Ollama, whisper.cpp). Please report a bug in that software to its own project
too. It is in scope here when it affects the image digest that a P2PC template pins.
[docs/security/model-loader-check.md](docs/security/model-loader-check.md) describes what we checked about model
files.

## Supported versions

Before v1.0, only the latest release gets security fixes.
