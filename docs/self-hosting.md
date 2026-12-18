# Self-hosting the web app and the relay

Your P2PC cloud runs on your own PCs. Two pieces of it live on the internet, because a phone cannot reach a PC at home
directly:

- **the web app**, a static site that your phone opens. It holds no data: it is a page, its scripts and its pictures.
  The phone keeps its own key in the browser, and every request goes from the phone to your hub PC, end-to-end
  encrypted;
- **the relay**, which forwards that encrypted traffic between your phone and your hub PC. It cannot read it.

The P2PC project runs both for everyone. You can run your own instead, together or one at a time: this page says
how, and what the desktop app checks for you. The details are in [`deploy/web/README.md`](../deploy/web/README.md),
[`deploy/relay/README.md`](../deploy/relay/README.md) and the [H2 spec](specs/H2-desktop-app.md) (§9.5, §9.6, §10).

## How the pieces fit

Three settings must agree:

| Where | Setting | What it is |
|---|---|---|
| The hub PC's `server.toml` | `[devices] web_app_origin` | The address your phone opens: pairing QR codes point to it. |
| The hub PC's `server.toml` | `[iroh] relays` | The hub's relay list. A phone reaches the hub only through the hub's home relay, which iroh picks from the whole list by latency. |
| The web app's build | `P2PC_WEB_RELAYS` | The relays the web app may connect to. They become its Content Security Policy (`connect-src`). |

So **every relay of the hub's list must be an `https` address that browsers reach, and one that the web app allows**.
If the two lists disagree, a phone fails to connect: the hub checks browser reach when it starts, but it cannot know
what a web build allows.

The PCs' own nodes have one more need: at least one relay that offers QUIC address discovery, such as n0's public
relays or a relay of yours with TLS and UDP. Without one, a node never learns its public address, never opens its
egress gate, and every job with internet access fails with `egress_unavailable`, the chat's and transcription's model
downloads included (§10.3).

**In the beta**, every piece uses n0's public relays (`https://*.relay.n0.iroh.link`), and the official web app allows
them. Nothing needs changing to use P2PC.

## 1. Your own relay

Follow [`deploy/relay/README.md`](../deploy/relay/README.md). In short:

- On a platform that runs a container and forwards WebSockets over HTTPS (the README's steps use Railway), the relay
  runs in plain HTTP behind the platform's TLS, on your own domain, `relay.example.com`. It relays only: it does not
  offer address discovery, so the nodes still need a relay that does.
- On a host with a public address that accepts TCP 80 and 443 and UDP 7842, the same relay runs with TLS and also
  offers address discovery, so it can stand in for n0's relays.
- Check it from any machine: `curl -sI https://relay.example.com/ping` answers `200`.

Relay addresses end up in pairing tickets, configs and the web app's CSP. Use your own domain, not the platform's
generated one, and keep an old relay running for one release after you move to a new one.

### Only on my private network

You can keep the relay inside your own Tailscale network (your tailnet), so that only your machines can reach it.

P2PC never connects over Tailscale addresses: it drops them on purpose (H1 §10). So a hub and a node on different
networks always meet through a relay, and this one is it:

1. On a machine of the tailnet, run `iroh-relay` (built as [`deploy/relay/README.md`](../deploy/relay/README.md)
   says) in plain HTTP on loopback only:
   `http_bind_addr = "127.0.0.1:3340"` and `enable_quic_addr_discovery = false` in its `relay.toml`.
2. Put Tailscale's HTTPS in front of it: `tailscale serve --bg --https=8443 http://127.0.0.1:3340`.
3. The relay's address is then `https://<machine>.<tailnet>.ts.net:8443/`. It is a DNS name with a valid certificate,
   so P2PC's relay check accepts it.
4. Put that address in the hub's `[iroh] relays` (in `server.toml`) before the nodes join: a node takes the hub's
   relays with its join. A node that joined before needs it in its own `agent.toml` (`[iroh] relays`).

The hub and every node must be in the tailnet. A phone must be too, and it also needs a web app that allows the relay:
the official one allows only n0's relays, so build your own (see below).

**Known cost:** this relay does not offer QUIC address discovery. A node then never learns its public address, and
its egress gate stays closed: `p2pc-agent doctor` shows `relay_no_address_discovery`, and every job with internet
access (`p2pc run --egress …`) fails with `egress_unavailable`. Jobs without network run as usual.

## 2. Your own copy of the web app

Build it from a release's tag, with your relays, following [`apps/web/README.md`](../apps/web/README.md) for the
tools it needs:

```sh
P2PC_WEB_RELAYS="https://relay.example.com" scripts/build-web.sh
P2PC_WEB_RELAYS="https://relay.example.com" npm --prefix apps/web run deploy-configs -- ../my-host-configs
```

`P2PC_WEB_RELAYS` takes origins separated by commas or spaces, and wildcards such as `https://*.example.com`. List
every relay your hub may use: add `https://*.relay.n0.iroh.link` if your hub keeps n0's relays too. Left unset, the
build allows n0's relays only, like the official one.

The second command writes the host configs (`_headers` for Cloudflare Pages, `vercel.json` for Vercel, `nginx.conf`
for nginx) with the same relays. Then deploy all of `apps/web/dist/` unchanged, over HTTPS only, as
[`deploy/web/README.md`](../deploy/web/README.md) describes for each host. Turn off every feature of the host that
rewrites files (analytics snippets, e-mail obfuscation, script optimizers): a changed file breaks the page.

Check the headers your host sends, with your relays:

```sh
bash tests/acceptance-h2/check-headers.sh --relay https://relay.example.com https://app.example.com
```

It fetches the app's pages and checks the headers of §9.5 on each, the CSP's relays among them: one `ok` line per page,
or one `FAIL` line per problem (and a non-zero exit).

## 3. Point your cloud at them

On the **hub PC**, open the P2PC window, then **Settings**, section **"Web app"**. It has two fields:

- **"The address your phone opens (pairing QR codes point to it)"**: your web app's origin, such as
  `https://app.example.com` (`https`, no path);
- **"Relays of your cloud, one per line"**: your relays, such as `https://relay.example.com/`.

Click **"Save and restart my cloud"**. The app checks the list before it writes anything: an `http` relay, an IP
address, more relays than a hub may have, or (with the official address) a relay the official web app does not allow is
refused, and the fields keep what you typed. It then writes both into the hub's `server.toml`
(`/var/lib/p2pc-server/server.toml`, in the `p2pc-node` WSL distro), keeps every other setting, and restarts your cloud:
phones and PCs lose it while it restarts.

**After a change of the address, pair your phones again.** A phone's key belongs to the address it was paired with
(browsers keep data per address), so a phone paired with the old address cannot use the new one. The desktop app pairs
phones only during its first run, so pair them with the command-line client: on the hub PC, with an admin key,
`p2pc devices pair` prints a pairing link and, on a terminal, its QR code (see
[`p2pc devices pair`](cli.md#p2pc-devices-pair---scopes-scope---cap-units---image-pattern) in the command-line guide).

The PCs that joined your cloud took the hub's relay list of that time with their join. After a change of the relays,
check on each of them that the P2PC window still says **Sharing**.

## What the desktop app verifies

The desktop app checks the web app that your phone loads (§9.6), at start and once a day when you chose "Yes" to
automatic checks at first run, otherwise when you click **"Verify web app"** in Settings:

- **The official address.** The app fetches `web-manifest.json` and its signature from the address, checks the
  signature against the release key built into the app, then fetches every file the manifest lists and compares its
  SHA-256. It remembers the newest version it has verified. Settings says **"This is the P2PC web app of this
  release."** A changed file gives a red warning that the web app may have been tampered with; a missing or invalid
  signature, or a version older than one the app already verified, gives a warning too.
- **Your own address.** A copy you built yourself cannot carry the release's signature, so Settings says **"Not
  verified: self-built copy"**, without a warning. Checking it is up to you: `scripts/build-web.sh` prints the SHA-256
  of the build's `web-manifest.json`, so you can build the same tag again, on another machine, and compare; and the
  manifest lists every file of the build with its SHA-256, so you can compare what your host serves with it.

These checks see what the host serves to the desktop app. A host can serve other bytes to other visitors, so they do not
prove what a phone loaded: that residual risk, and what a stolen phone key can and cannot do, are in
[`SECURITY.md`](../SECURITY.md) and [`docs/security/residual-risks.md`](security/residual-risks.md). On the phone,
**Settings** shows the web app's version under **"Versions"**, and **"How to verify this app"** says how to check it.
