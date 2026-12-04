> **Live demos and hosted apps:** <https://blog.bergling.net/apps/>

# Remote

**Remote support for humans and machines, without giving the internet a path
into the broker.**

**Status:** Phase 2 · 2026-12-03 · password admin login with optional passkeys,
tickets, queue, audit, view-only WebRTC, a 443-only screen relay, ticket chat,
live ticket/queue/chat updates, TURN, public demo mode, new-ticket SMTP email,
and Linux/Windows agent
preview downloads are implemented. The full-control agent is next.

Remote is a self-hosted support portal at `https://remote.bergling.net`. A user
opens the site, creates a support ticket, and waits. The single administrator
sees the queue, claims a ticket, and starts a session only after the user
consents.

There are two lanes:

| Lane | User software | What the admin gets |
| --- | --- | --- |
| **Support View** | None. A normal browser. | View-only screen share, chat. |
| **Support Control** | A custom Linux/Windows agent (preview). | SSH/VNC access now; native capture/input later. |

The same agent connects the administrator's own machines outbound to the
broker. No machine accepts an inbound connection from the internet, and the
broker itself is never a remote-control target.

---

## Screenshots

| Public support page | Admin queue and chat |
| --- | --- |
| ![Public support page](docs/screenshots/public.png) | ![Admin queue and chat](docs/screenshots/admin.png) |

| Remote client downloads |
| --- |
| ![Linux and Windows remote client downloads](docs/screenshots/client.png) |

All screenshots are from the running app with a test ticket. They show the
current Phase 2 UI, including Windows agent downloads and ticket spam/delete
actions.

---

## Decisions

| # | Decision |
| --- | --- |
| 1 | No-install users are **view-only**. Full control requires the agent. |
| 2 | One origin: `https://remote.bergling.net`. The public portal is at `/`; the admin plane is at `/admin` on the same origin. HAProxy routes `/admin` to the admin listener and can add source-IP ACLs. Password login works everywhere; an optional passkey uses RP ID `remote.bergling.net`. |
| 3 | The agent is custom from day one, for Linux, and does not require an installer: one static binary, optional systemd user unit. |
| 4 | One administrator. Username + password by default; passkeys are optional and can be added later. No RBAC. |

The hard boundary is deliberate: a normal browser cannot inject keyboard and
mouse events into the operating system. TeamViewer's “no install” QuickSupport
is still a downloaded executable. Remote does not pretend otherwise.

---

## Architecture at a glance

```text
Internet, inbound 443/tcp only
│
├── remote.bergling.net       one origin
│   ├── /                     public app: tickets, waiting room, screen share
│   └── /admin                admin app: login, queue, control
├── agent.bergling.net        outbound mTLS/WSS from agents
└── turn.bergling.net         TURN/TLS 443 for WebRTC relay

Edge (HAProxy or Caddy)
  TLS, HSTS, SNI, rate limits
  plain HTTP only to the private Docker network

Private network
  public-app · admin-app · signaling · agent-gateway · SQLite · coturn
```

Read [docs/architecture.md](docs/architecture.md) for the full design,
[docs/threat-model.md](docs/threat-model.md) for the security analysis, and
[docs/deployment.md](docs/deployment.md) for production, TURN, demo, and GHCR
operations.

The hostnames are examples; the invariant is that the admin plane is a
**separate listener and cookie path** (`/admin`) with HAProxy ACLs and app-level
authentication/authorization. Because it shares the origin with the public portal, the
origin-isolation benefit of a separate hostname is not present. The admin
cookie is `Path=/admin`, the admin listener has no ticket-creation route, and
every admin request is authenticated and CSRF-checked. A separate `admin.`
hostname remains an option but is not required.

---

## Phase 1 implemented

- Public ticket creation, live status updates (SSE with a polling fallback),
  and cancellation.
- Single-admin bootstrap with a one-time URL and a password.
- Username + password login; optional WebAuthn passkeys and passkey step-up.
- Changing the admin password and adding passkeys from the dashboard.
- Admin queue with claim, close, spam, and permanent delete actions. Delete
  cascades the ticket's chat and view sessions.
- SQLite persistence with WAL, audit events, and ticket events.
- Separate public and admin listeners, `Path=/admin` cookies, CSRF checks,
  Origin checks, rate limits, strict security headers.
- HAProxy example for one origin with `/admin` path routing.

WebRTC screen sharing, chat, and TURN credential issuance are now implemented
too; see [Phase 2 implemented](#phase-2-implemented). Full control and the
agent's enrollment/tunnel path are not.

---

## Phase 2 implemented

- Admin starts a view for a claimed ticket; a fresh password or passkey
  verification is required first.
- User sees an explicit consent prompt and shares a screen, window, or tab with
  the browser's own picker.
- WebRTC video is view-only; no keyboard or mouse channel exists.
- **Relay view** is a fallback for restrictive networks. It sends JPEG screen
  frames from the user browser to the app over the existing HTTPS/WSS 443
  connection and on to the admin. It needs no TURN server and no extra inbound
  ports; it costs more server bandwidth and latency than WebRTC.
- WebSocket signaling relays SDP, ICE, chat, consent, and end events.
- Chat works in both directions while the session is active.
- Ticket chat is persistent: the user and admin can message before, during, or
  without a screen view.
- Server-sent events push ticket, queue and chat changes to both planes. The
  existing polling loops remain as a reconnect and expiry fallback.
- Demo mode adds a public showcase banner and a configurable support name.
- Optional new-ticket email notification over SMTP; ticket creation never waits
  for the mail server.
- TURN REST credentials are issued from `TURN_SECRET`; coturn verifies them.
- Either side can end the view; disconnects and ticket closure end it too.
- Session state is stored in SQLite and audited.

Full control and the agent's control channel are not implemented yet.

---

## What it will do

- A user creates a ticket without an account or an installed app.
- The admin logs in with a username/password or an optional passkey, sees the
  queue, and claims a ticket.
- The user explicitly consents to share a screen, window, or tab. The admin
  gets a view-only WebRTC stream and chat.
- Full control uses the Linux/Windows agent: outbound-only, Ed25519 device
  identity, signed updates, explicit capabilities, visible consent.
- The admin's own Linux machines enroll once and appear in the device list. No
  port forwarding, no inbound firewall rules.
- Every auth event, ticket transition, session start/end, and agent enrollment
  is audited.
- The broker never appears as a target, and users have no route to the admin
  plane.

## What it will not do

- It will not give full desktop control with nothing installed on the user's
  machine.
- It will not expose SSH, RDP, VNC, or a database directly to the internet.
- It will not proxy arbitrary host/port pairs.
- It will not install an agent on the broker host.
- It does not provide email or SMS recovery. A lost password requires
  host-level intervention.
- It does not provide recovery codes or an automated break-glass path. The
  password or a second passkey is the fallback.
- It does not record sessions.
- It will not support macOS agents in v1. Windows is published as a preview
  binary while the control channel is still Phase 3.
- It will not support mobile-browser screen capture in v1.

---

## Container image

Published from `main` to GHCR for `linux/amd64` and `linux/arm64`:

```text
ghcr.io/rogerbergling/support:latest
ghcr.io/rogerbergling/support:main
ghcr.io/rogerbergling/support:sha-<commit>
ghcr.io/rogerbergling/support:v<tag>
```

The workflow is [.github/workflows/docker-publish.yml](.github/workflows/docker-publish.yml).
It publishes SBOM and provenance attestations. If the package is private,
authenticate with a token that has `read:packages`, or make the package public
under **Packages → support → Package settings**.

See [docs/deployment.md](docs/deployment.md) for the production Compose file,
updates, backups, TURN, and the demo instance.

## Remote client

The public page has a **Remote client** card. It links to the latest GitHub
release, so a new agent build does not require rebuilding the container:

```text
https://github.com/RogerBergling/support/releases/latest
https://github.com/RogerBergling/support/releases/latest/download/remote-agent-linux-amd64
https://github.com/RogerBergling/support/releases/latest/download/remote-agent-linux-arm64
https://github.com/RogerBergling/support/releases/latest/download/remote-agent-windows-amd64.exe
https://github.com/RogerBergling/support/releases/latest/download/SHA256SUMS
```

The agent is a **Phase 3 preview**. Support View needs no client; the agent's
enrollment, outbound tunnel, and full-control paths are not implemented yet.
See [docs/agent.md](docs/agent.md).

---

## Run it

The app builds and starts three listeners:

| Listener | Default | Purpose |
| --- | --- | --- |
| Public | `http://localhost:8080` | Ticket creation and status |
| Admin | `http://localhost:8081/admin` | Password/passkey login, bootstrap, queue |
| Health | `http://localhost:8082/healthz` | Private health check |

```bash
cp .env.example .env
make run
```

Open `http://localhost:8080` and `http://localhost:8081/admin`. The public
portal creates real tickets. The admin page requires a password; a passkey can
be added later.

### Testing before HTTPS

If the admin origin is plain HTTP on a non-localhost hostname, the server
refuses to start. For a UI-only test you can explicitly override that:

```env
APP_ENV=development
PUBLIC_ORIGIN=http://webbergling.internal:8022
ADMIN_ORIGINS=http://webbergling.internal:8022
WEBAUTHN_RP_IDS=webbergling.internal
ALLOW_INSECURE_ADMIN_ORIGIN=true
```

The server starts. Passkeys will not work in the browser on that origin, and
**screen sharing will not work either** because the browser blocks
`getDisplayMedia` outside a secure context. Password login, bootstrap, tickets,
and ticket chat work. The password is sent in clear over HTTP, so use HTTPS at
OneGate or a reverse proxy even for testing. Do not use this override in
production.

For a full admin test without public HTTPS, use an SSH tunnel to localhost:

```bash
ssh -L 8022:127.0.0.1:8022 user@webbergling.internal
```

Then use:

```env
PUBLIC_ORIGIN=http://localhost:8022
ADMIN_ORIGINS=http://localhost:8022
WEBAUTHN_RP_IDS=localhost
ALLOW_INSECURE_ADMIN_ORIGIN=false
```

Open `http://localhost:8022/admin`. `localhost` is a secure context, so passkeys
work; this is a separate passkey registration for the `localhost` RP ID.

A temporary HTTPS certificate is the other clean option. Do not use the
insecure override in production.

### First run

On start, if no administrator exists, the server logs a one-time bootstrap URL:

```text
bootstrap required: open this single-use URL, then set the admin password
  url=http://localhost:8081/admin/bootstrap?token=...
```

Open it, choose a username, display name, and password. The token is single-use
and expires after 24 hours. After that, sign in at `/admin` with the username and
password you chose. Passkeys are optional; add one from the dashboard if your
browser and origin support WebAuthn.

There are no recovery codes. A lost password requires host-level database
intervention.

Tickets created on the public page appear in the admin queue. Claim and close
them from the dashboard. Audit events are written to SQLite.

### Email notifications

Set these in `.env` to receive an email when a new ticket arrives:

```env
SMTP_HOST=mail.bergling.net
SMTP_PORT=25
SMTP_FROM=remote@bergling.net
SMTP_TO=admin@bergling.net
SMTP_USERNAME=
SMTP_PASSWORD=
SMTP_TLS=auto
SMTP_TLS_SERVER_NAME=
SMTP_TLS_INSECURE_SKIP_VERIFY=false
```

`SMTP_HOST` empty disables notifications. Port 25 is the default. `SMTP_TLS=auto`
uses STARTTLS when the server advertises it and falls back to plaintext if the
handshake fails; use `SMTP_TLS=starttls` to require encryption or `SMTP_TLS=none`
to disable it. For a self-signed internal relay, keep STARTTLS and set
`SMTP_TLS_INSECURE_SKIP_VERIFY=true` if you accept an unverified certificate.
Authentication is optional. The Compose files pass all SMTP variables through,
so no container rebuild is needed.

The email contains the reference, name, issue text, and admin URL. Ticket
creation does not fail if SMTP is down; failures are logged and the queue keeps
working. Use a hostname or IP reachable from inside the container; `localhost`
would point at the container itself, not your host relay. The admin dashboard
shows a **Test email** button when SMTP is configured; it reports the SMTP error
directly if delivery fails.

### Screen view flow

1. The user creates a ticket.
2. The admin signs in, claims the ticket, and clicks **View screen** (WebRTC) or
   **Relay view** (443-only relay).
3. The admin confirms with a fresh password or passkey step-up.
4. The user clicks **Share screen** and picks a screen, window, or tab in the
   browser's picker.
5. Video appears in the admin page. Chat is available both ways.
6. Either side ends the view; closing the ticket or losing the connection also
   ends it.

The user can stop sharing at any time. The admin has no input channel. Use
**Relay view** when the user's network blocks UDP or when no TURN server is
available. Relay mode sends about 3–8 Mbps at 6–8 frames per second with a
1280-pixel-wide JPEG, so it is a fallback, not the quality lane.

Both pages must be loaded over HTTPS or `localhost`. On plain HTTP, the browser
blocks `getDisplayMedia` and screen sharing cannot start, even though password
login and chat work.

For the best quality over the internet, configure TURN. If you cannot expose a
TURN server, use **Relay view**; it works over the public 443 portal alone.
Localhost works without either:

```env
STUN_URLS=stun:turn.bergling.net:3478
TURN_URLS=turn:turn.bergling.net:3478?transport=udp,turns:turn.bergling.net:443?transport=tcp
TURN_SECRET=<same value as coturn static-auth-secret>
TURN_FORCE_RELAY=false
```

See [deploy/turn](deploy/turn).

### Ticket chat

Every ticket has a persistent chat thread. The user can send a message as soon
as the ticket exists; the admin sees a **Chat** button in the queue. Messages are
stored in SQLite, rate-limited, and rendered as text. SSE wake-ups deliver new
messages and queue changes immediately, including while a tab is in the
background; polling remains the fallback and reconnects refresh once. This works
without a screen view, so a demo visitor can talk to support before claiming or
sharing.

### Demo deployment

Use a separate instance, database, and hostname for the public demo. Suggested
`demo.bergling.net`:

```env
APP_ENV=production
PUBLIC_ORIGIN=https://demo.bergling.net
ADMIN_ORIGINS=https://demo.bergling.net
WEBAUTHN_RP_IDS=demo.bergling.net
DEMO_MODE=true
SUPPORT_NAME=Roger
DATABASE_PATH=/data/demo.db
SESSION_KEY=<long random value>
TICKET_HMAC_KEY=<different long random value>
```

The public page shows a **Demo instance** banner. Use a separate database and
volume, do not put real secrets or fleet access in it, and clear the demo data
periodically. Anyone can create tickets, chat, and request a view; the admin
plane is still login-protected. Screen sharing is real, so the banner warns
visitors not to share sensitive content.

Checks:

```bash
make check          # gofmt, vet, tests
go test -race ./...
```

Docker:

```bash
cp .env.example .env
docker compose up -d --build
```

Published image:

```bash
docker pull ghcr.io/rogerbergling/support:latest
```

Production Compose using the image:

```bash
cp .env.example .env
docker compose -f compose.prod.yaml pull
docker compose -f compose.prod.yaml up -d
```

The Compose files publish only loopback ports and run the container read-only,
non-root, with all capabilities dropped. The image creates `/data` owned by the
non-root user. If you replace the named volume with a bind mount, make the host
directory writable by UID/GID `65532` (`chown 65532:65532 ./data`).

The Compose files pin the project name to `support` and store SQLite in the
`support-data` volume, so recreating the container does not recreate the admin.
Do not use `docker compose down -v` on a deployment you want to keep. If an old
volume needs migrating, see
[docs/deployment.md](docs/deployment.md#admin-account-disappears-after-a-restart).

TURN runs separately from the app container. See [deploy/turn](deploy/turn).

---

## Stack

| Layer | Choice | Why |
| --- | --- | --- |
| Server | Go, standard library + small packages | Single static binary, strong crypto/concurrency |
| Agent | Go, static Linux binary | Same language, cross-compilation, no installer |
| Frontend | Server-rendered HTML + small ES modules | No framework or build step required |
| Database | SQLite WAL | Single self-hosted node; simple, reliable backups |
| Edge | HAProxy or Caddy | Existing operational experience; TLS and SNI |
| TURN | coturn | Proven WebRTC relay; TURN/TLS on 443 |
| Email | SMTP, default port 25 | New-ticket notifications; optional auth/STARTTLS |
| Optional gateway | Apache Guacamole/guacd | RDP/VNC/SSH in the browser without a custom codec |
| Packaging | Docker Compose + GHCR | Same deployment style as the other projects |

`deploy/haproxy.cfg` is the primary edge example. It terminates TLS for the
single origin, routes `/admin` to the admin listener, and includes an optional
source-IP ACL for internal-only admin access.

Phase 2 now includes SQLite, password/passkey login, step-up, tickets, the
queue, audit events, view-only WebRTC, chat, and TURN credential issuance. The
full-control agent is the next implementation phase.

---

## Layout

```text
cmd/remote/                 server entrypoint (exists)
cmd/agent/                  Linux/Windows agent CLI (exists, Phase 3 network)
internal/auth/              WebAuthn, sessions, step-up, recovery (exists)
internal/tickets/           ticket state machine, expiry, rate limits (exists)
internal/view/              WebRTC signaling, consent, chat hub (exists)
internal/events/            live update broker for SSE (exists)
internal/notify/            new-ticket SMTP notifications (exists)
internal/agentgw/           outbound agent gateway, device registry (Phase 3)
internal/store/             SQLite schema and migrations (exists)
internal/config/            environment and origin validation (exists)
internal/httpapi/           routes, middleware, CSRF, headers (exists)
internal/version/           build metadata (exists)
web/                        embedded pages, CSS, favicon (exists)
deploy/                     HAProxy edge, Caddy example, cert and TURN notes
docs/                       architecture, threat model, protocol
compose.yaml
compose.prod.yaml
Dockerfile
.env.example
docs/                       architecture, threat model, deployment, agent
.github/workflows/          CI, GHCR publish, agent release (exists)
```

---

## Security posture

- Public and admin planes use separate listeners, separate muxes, and a
  `Path=/admin` admin cookie. HAProxy adds a source ACL when internal-only
  admin access is required.
- Because the admin plane shares the public origin, an XSS in the public page
  is a higher risk than with a separate hostname. Strict CSP, no inline
  scripts, escaped text, and CSRF checks are mandatory; a separate admin host
  remains the stronger option if the threat model changes.
- Passwords are stored as Argon2id hashes; failed logins are rate-limited.
- Passkeys are optional. When present, starting a screen view still requires a
  fresh password or passkey step-up.
- WebRTC media is DTLS-SRTP encrypted. TURN relays ciphertext; it does not
  decode the screen.
- Relay view is TLS in transit on both legs, but the app decodes each JPEG frame
  to relay it. The frame is forwarded only to the admin joined to that session,
  is capped at 2 MiB, and is never written to disk. Prefer WebRTC when TURN is
  available.
- Ticket and chat text is rendered with `textContent`; CI rejects unsafe DOM
  sinks such as `innerHTML` and `eval`.
- TURN credentials are short-lived HMAC credentials, not a static password.
- New-ticket email contains the ticket name and issue text; use a trusted SMTP
  relay. Port 25 is plaintext unless STARTTLS succeeds. `SMTP_TLS=auto` can fall
  back to plaintext when a self-signed certificate fails; use
  `SMTP_TLS=starttls` with `SMTP_TLS_INSECURE_SKIP_VERIFY=true` for encrypted but
  unverified delivery, or a trusted certificate.
- Ticket chat is persisted in SQLite, rate-limited, and rendered as text, never
  HTML.
- The user must choose a screen in the browser picker; no capture starts
  silently.
- Demo mode is a separate instance with its own database; the banner warns
  visitors that messages are visible to the operator.
- The agent dials out; the broker accepts no inbound control connections.
- Targets are enrolled agent IDs, not arbitrary `host:port` values.
- TURN denies loopback, RFC1918, link-local, and metadata peers.
- Containers run non-root, read-only, with all capabilities dropped, no Docker
  socket, and `no-new-privileges`.
- Strict CSP, HSTS, frame denial, no third-party scripts.
- Audit events exist now. Kill switch, encrypted backups, and signed agent
  updates are planned with the session and agent phases.

See [docs/threat-model.md](docs/threat-model.md) for the full model and the
acceptance tests. Report vulnerabilities privately; see
[SECURITY.md](SECURITY.md).

---

## Internal access

There is one origin, `https://remote.bergling.net`, so there is no internal
passkey problem. HAProxy decides who can reach `/admin` from inside or outside;
the app then requires a login and CSRF token regardless.

If the admin port is behind OneGate and a firewall, keep that network boundary
and let OneGate terminate HTTPS. Set `ADMIN_ORIGINS` to the public URL the
browser actually uses, not the internal HTTP port. OneGate should preserve the
`Host` and `Origin` headers. Password login works over HTTP, but the password
would be sent in clear; always use HTTPS at the proxy. Passkeys and screen
sharing both require a secure browser context, so they will not work on a
plain-HTTP internal URL.

If you use a separate internal hostname, it needs its own HTTPS certificate and
its own WebAuthn RP ID, and therefore its own passkey registration. Plain HTTP
on a non-localhost hostname cannot use passkeys at all.

A mixed setup is supported, for example:

```env
ADMIN_ORIGINS=https://support.og.bergling.net,http://web.bergling.internal:8022
WEBAUTHN_RP_IDS=support.og.bergling.net,web.bergling.internal
ALLOW_INSECURE_ADMIN_ORIGIN=true
```

The cookie is written as `Secure` and `__Secure-` only when that particular
request came over HTTPS, so password login works on both the HTTPS and the
plain-HTTP admin origin. Plain HTTP still sends the password in clear and
cannot use passkeys; prefer HTTPS or a localhost SSH tunnel.

The server still enforces the secure-context rule: an insecure non-localhost
admin origin is rejected at startup unless `ALLOW_INSECURE_ADMIN_ORIGIN=true`.

---

## Development

Requires Go 1.26 or newer.

```bash
make build          # bin/remote and bin/remote-agent
make check          # gofmt, vet, tests
go test -race ./...
go run ./cmd/remote
go run ./cmd/agent version
```

The repository is expected to be verified with `git-create` before pushing, as
noted in the original README.

---

## License

TBD. Do not assume a license until one is added.

---

## Development note

This project is developed with AI assistance and human review. The maintainer
defines the requirements, threat model, edge cases, and acceptance criteria; AI
helps write and refactor code; the maintainer tests, breaks, and verifies it.
The software is provided as-is, without warranty.
