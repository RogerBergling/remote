# Remote — architecture

**Status:** Phase 2 implemented · 2026-12-03  
**Owner:** Roger Bergling  
**Repository:** `github.com/RogerBergling/support`  
**Public origin:** `https://remote.bergling.net`  
**Admin plane:** `https://remote.bergling.net/admin`

---

## 1. Scope

Remote is a self-hosted support portal and session broker.

A user opens the public site, creates a support ticket, and waits. The single
administrator sees the queue, claims a ticket, and starts a session only after
the user consents. Two session lanes exist:

| Lane | User software | What the admin gets |
| --- | --- | --- |
| **Support View** | None. A normal browser. | View-only screen share, chat. |
| **Support Control** | The custom Linux/Windows agent. | Full keyboard/mouse control or SSH/VNC/RDP through the agent. |

The public site is also the control plane for the administrator's own machines.
Those machines run the same agent outbound-only; no inbound ports are opened.

### Agreed decisions

1. **No-install users are view-only.** Full remote control requires the agent.
2. **One origin.** `https://remote.bergling.net` serves the public portal at `/`
   and the admin plane at `/admin`. HAProxy routes `/admin` to the admin
   listener and may add source-IP ACLs. One passkey with RP ID
   `remote.bergling.net` works inside and outside. A separate admin origin is
   still supported, but not required.
3. **The agent is custom from day one, for Linux, and does not require an
   installer.** It is a single static binary. An optional systemd user unit is
   a convenience, not a requirement.
4. **Single administrator.** One admin account with a local password; passkeys
   are optional. No RBAC.

### Non-goals for v1

- Multi-tenant organisations, teams, roles, or per-customer branding.
- Windows and macOS agents. The protocol is portable; the first agent is Linux.
- Mobile browser screen capture. The Support View lane is desktop-first.
- Unattended access to a customer machine without the agent.
- Arbitrary host/port proxying. Targets are enrolled agents only.
- A built-in file manager, printer redirection, or wake-on-LAN.
- Recording. It is not implemented; if added, it must be opt-in and visible.

---

## 2. Vocabulary

| Term | Meaning |
| --- | --- |
| **Ticket** | A user's request for help. Metadata only until consent. |
| **Session** | One admin-to-target interaction: view, control, or terminal. |
| **Target** | A user browser (view lane) or an enrolled agent (control lane). |
| **Agent** | The custom Linux binary that dials out to the broker. |
| **Public plane** | `remote.bergling.net`: ticket creation, waiting room, consent. |
| **Admin plane** | `/admin` on `remote.bergling.net`: passkeys, queue, control. |
| **Broker** | The server components that authenticate, authorize, signal, and audit. |

---

## 3. Topology

```text
Internet, inbound 443/tcp only
│
├── remote.bergling.net
│   ├── /                     public app: tickets, waiting room, screen share
│   └── /admin                admin app: passkeys, queue, control
├── agent.bergling.net        outbound mTLS/WSS from agents
└── turn.bergling.net         TURN/TLS 443 for WebRTC relay

Edge (HAProxy or Caddy)
  TLS 1.3, HSTS, SNI routing, rate limits, body/header limits
  forwards plain HTTP only to the private Docker network

Private Docker network
  public-app        one Go binary, public listener
  admin-app         same Go binary, admin listener and separate origin
  signaling         WebSocket screen hub + SSE update broker
  agent-gateway     device registry and reverse tunnels
  SQLite            single writer, WAL, backups
  coturn            TURN/TLS 443 + UDP relay range
  guacd (optional)  RDP/VNC/SSH browser gateway
```

The public and admin listeners share a codebase and database but are separate
services, origins, cookies, and middleware. The public listener never mounts an
admin route. The admin listener never serves a ticket-creation form.

### Hostnames and ports

| Name | Exposure | TLS | Purpose |
| --- | --- | --- | --- |
| `remote.bergling.net` | Internet 443 | Public CA | Public portal at `/`, admin at `/admin` |
| `agent.bergling.net` | Internet 443 | Public CA | Agent gateway (mTLS/WSS) |
| `turn.bergling.net` | Internet 443/tcp, 3478/udp, relay range | Public CA | TURN/TLS |
| Backend app ports | Private network only | None | Plain HTTP between edge and app |

Only the edge publishes 443. Application containers publish no host ports.
The database and agent gateway are reachable only on the private network.

### 3.1 Internal and external DNS

### 3.1 One origin, HAProxy path ACLs

The deployment uses one origin:

- `https://remote.bergling.net/` → public app listener (8080).
- `https://remote.bergling.net/admin` → admin app listener (8081).
- One certificate, one WebAuthn RP ID (`remote.bergling.net`), one passkey.
- Internal and external clients use the same URL. The edge decides whether
  `/admin` is reachable from a given network with source-IP ACLs.
- The admin listener has no ticket-creation route. The public listener has no
  admin route. HAProxy path routing is defense in depth, not the only boundary.

A separate admin origin is still possible, but it needs its own certificate,
RP ID, and passkey registration. It is not part of the chosen deployment.

---

## 4. Same-origin admin and passkeys

The public portal and the admin plane share one origin,
`https://remote.bergling.net`. That means:

- One WebAuthn RP ID and one passkey registration. The passkey works inside and
  outside because the URL is the same.
- The admin session cookie is scoped to `Path=/admin`; the public page cannot
  read it and does not send it to public API routes.
- The admin listener is separate, and HAProxy routes `/admin` to it. The app
  also enforces authentication, CSRF, and Origin checks on every admin request.
- Same-origin isolation is weaker than a separate hostname. A public-page XSS
  could attempt same-origin requests to `/admin`. Strict CSP, no inline scripts,
  escaped text, HttpOnly cookies, CSRF tokens, and step-up assertions are
  mandatory. A separate `admin.` host remains the stronger option if the threat
  model changes.

Configuration:

```text
PUBLIC_ORIGIN=https://remote.bergling.net
ADMIN_ORIGINS=https://remote.bergling.net
WEBAUTHN_RP_IDS=remote.bergling.net
```

WebAuthn still requires a secure context. `https://` and `localhost` work;
plain HTTP on a non-localhost hostname is rejected at startup. Backend service
ports remain plain HTTP inside the private network.

See `deploy/haproxy.cfg` for the `/admin` routing example and the optional
source-IP ACL.

---

## 5. Components

### 5.1 Edge

- HAProxy or Caddy. HAProxy fits the existing operational experience; Caddy is
  simpler for automatic certificates. `deploy/haproxy.cfg` is the primary
  example: one origin, `/admin` path routing, and optional source-IP ACLs.
- Terminates TLS, redirects HTTP to HTTPS, sends HSTS after the deployment is
  stable.
- Routes by SNI/host and path: public, `/admin`, agent, TURN.
- Enforces per-IP connection and request limits, header/body limits, timeouts.
- Strips client-supplied forwarding/identity headers and sets its own.
- Never exposes the app container directly.

### 5.2 Public app

- Renders the landing page, ticket form, waiting room, consent UI, and chat.
- Creates tickets with high-entropy IDs and an HttpOnly ticket cookie.
- Serves no admin route and no agent enrollment route.
- Rate limits ticket creation and enforces a global queue cap.
- Uses server-rendered HTML plus small ES modules; strict CSP, no third-party
  scripts, no CDN.

### 5.3 Admin app

- Same binary, separate listener, mounted under `/admin` on the single origin.
- Password/passkey login, step-up verification, queue, session control, agent
  inventory, audit viewer, kill switch.
- Every route requires an admin session and, for sensitive actions, a fresh
  password or passkey step-up.
- Admin cookie scoped to `Path=/admin`; public routes never receive it.
- HAProxy routes `/admin` to this listener; the public listener has no admin
  mux.
- Can be restricted to a VPN/overlay or a source-IP ACL at the edge without
  changing the public site.

### 5.4 Signaling

- WebSocket for screen signaling; SSE for ticket, queue and chat wake-ups
  between browsers and the app.
- Authenticated by session/ticket cookie; messages are JSON with a versioned
  schema and strict size limits.
- Relays WebRTC offers/answers/ICE candidates; never relays arbitrary URLs or
  host/port pairs.
- In relay mode, forwards bounded JPEG frames from the ticket's user socket to
  the admin socket joined to the same session. Frames are never stored, and
  WebRTC signals are rejected for relay sessions.
- Session state is stored in SQLite; in-memory hubs survive only while the
  process runs. A restart drops live sessions and agents reconnect.

### 5.5 Agent gateway

- Accepts outbound mTLS/WSS connections from enrolled agents only.
- Maps agent public keys to device IDs; rejects unknown keys.
- Opens short-lived reverse tunnels to `127.0.0.1` on the gateway or bridges a
  WebSocket stream to an admin session.
- Never accepts an inbound connection from a user browser to an agent.
- Never exposes a generic TCP proxy. Target selection is by agent ID and
  declared capability.

### 5.6 TURN

- coturn with TURN/TLS on 443 and ephemeral HMAC credentials.
- `no-multicast-peers`, quotas, bandwidth caps, and denied peer ranges for
  loopback, RFC1918, link-local, and cloud metadata addresses.
- TURN relays encrypted WebRTC packets; it does not terminate DTLS/SRTP.
- If 443 is shared with HTTPS, route by SNI at the edge or use a second public
  IP for TURN. A dedicated IP is simpler and less fragile.

### 5.7 Database

- SQLite in WAL mode for a single self-hosted node.
- One writer; migrations embedded in the binary.
- Encrypted backups; audit export; no secrets in logs.
- Postgres is a later option if the app ever runs multiple instances.

---

## 6. Identity and access

### 6.1 Single administrator

- One `admin_user` row.
- Username + password is the default credential. Passwords are stored as
  Argon2id hashes; minimum 12 characters.
- Optional WebAuthn credentials (hardware key + platform passkey) can be added
  from the dashboard.
- No email/SMS reset. The password or a second passkey is the recovery path.
- Bootstrap via a one-time URL printed on the server console; the first admin
  sets a password and is signed in.
- Failed password attempts are rate-limited (five per username/IP per 15
  minutes).

### 6.2 Password rules

- Argon2id: 64 MiB memory, 3 iterations, 2 lanes, 32-byte key, random 16-byte
  salt.
- Validate 12-200 characters; never log the password or hash.
- Compare in constant time.
- Rate-limit failed login and step-up attempts.
- A password-only admin is acceptable behind OneGate/firewalls, but HTTPS at
  the edge is still required; an HTTP password is a cleartext password.

### 6.3 Passkey rules

- Passkeys are optional. Require user verification (`UV=required`).
- Prefer resident/discoverable credentials; support username-first login too.
- Verify origin, RP ID, challenge, and signature server-side; challenges are
  single-use and expire in minutes.
- Store credential ID, public key, sign count, transports, AAGUID, label, and
  backup flags. Never store a private key.
- Require a fresh password or passkey step-up before adding a passkey, starting
  a view, or viewing an agent.
- Revoke all sessions and step-up state when a credential is added or removed.

### 6.4 Sessions

- Admin cookie is `HttpOnly`, `SameSite=Lax`, `Path=/admin`. It uses
  `__Secure-` and `Secure` when the browser request is HTTPS, and a plain
  cookie on an explicitly allowed internal HTTP admin origin. The choice is
  per request, so one deployment can serve both origins.
- Random 256-bit session IDs; only a hash is stored in SQLite.
- 12-hour absolute lifetime, 30-minute idle timeout, rotation on login and
  step-up.
- CSRF token for every state-changing request plus an `Origin` check.
- IP and User-Agent hashes are recorded for anomaly detection, not used as
  strict bindings (mobile networks change IPs).

### 6.5 Step-up

Starting a screen view or adding a passkey requires a fresh password or passkey
verification no older than five minutes, bound to the session. A stolen session
cookie alone cannot start a view.

---

## 7. Ticket lifecycle

### 7.1 States

```text
waiting ──claim──> claimed ──consent──> active ──end──> ended
   │                  │                   │
   ├──expire──────────┴──cancel───────────┴──> expired/cancelled
```

### 7.2 Flow

1. User opens the public site and submits a display name and issue.
2. Server creates a ticket:
   - random 128-bit internal ID;
   - short human reference such as `R-7F3K2M` (a label, never a credential);
   - 15-minute waiting expiry;
   - per-IP and global rate limits;
   - an HttpOnly ticket cookie tied to the browser.
3. Admin sees metadata only: reference, name, issue, age, status.
4. Admin claims the ticket. The user page receives an SSE wake-up and shows the
   claimed state. The user and admin can chat from the ticket at any point while
   it is waiting or claimed.
5. Admin starts a view; the user sees a consent card. The user chooses a lane:
   - **View:** click “Share screen”, browser picker, WebRTC starts.
   - **Control:** download/run the agent, confirm the ticket reference, agent
     dials out.
6. Either side can end the session. Closing the tab ends it. Tokens and TURN
   credentials expire. The agent disconnects.
7. Events are audited: created, claimed, consent granted/revoked, view
   requested/started/ended, recording created/deleted.

### 7.3 Consent

- The user sees who is connecting, what will be shared, and a persistent
  banner while sharing.
- Screen capture requires a browser gesture and the browser's own picker.
- Control requires an agent-side confirmation and a visible tray indicator.
- The user can revoke at any time with one click or a hotkey.
- The admin cannot disable the indicator, re-request silently, or start a
  second stream without a new consent event.

### 7.4 Abuse controls

- Per-IP: 3 open tickets, 1 new ticket per 10 minutes.
- Global: 20 open tickets, queue full returns a friendly retry page.
- Optional proof-of-work challenge if spam appears; CAPTCHA only as a last
  resort and only with a privacy-respecting provider.
- Tickets expire automatically; no ticket is a persistent account.
- Admin can mark a ticket as spam or permanently delete it. Delete ends any
  live view and cascades chat, view sessions, and ticket events.
- Chat text is escaped and size-limited. File transfer is off in v1.

---

## 8. Support View (no install)

```text
WebRTC lane:
User browser ──HTTPS/WSS──> public app ──signaling──> admin browser
      │                       │                          │
      │                       └── view_session (SQLite)  │
      └──────────── WebRTC media (DTLS-SRTP) ────────────┘
                    direct or via TURN/TLS 443

443 relay lane:
User browser ──WSS 443 JPEG frames──> app hub ──WSS 443──> admin browser
```

### 8.1 Session flow

1. Admin claims a ticket and calls `POST /admin/api/tickets/{id}/view` with a
   fresh password or passkey verification and `{"mode":"webrtc"}` or
   `{"mode":"relay"}`. The server creates a `view_session` in `pending` state
   and returns the session ID, mode, and ICE servers.
2. Admin opens `/admin/api/ws` and joins the session. The admin browser creates
   a `recvonly` video transceiver.
3. The user page receives an SSE wake-up. A pending view session shows a consent
   card.
4. The user clicks **Share screen**. The browser opens its own picker via
   `getDisplayMedia({ video: true, audio: false })`.
5. The user calls `POST /api/tickets/view/join`, opens `/api/ws`, and joins the
   session. The server marks the session `active` and sends `peer_ready` to both
   sides.
6. In WebRTC mode, the admin creates an SDP offer; the server relays it. The
   user adds the screen track, creates an answer, and the ICE candidates flow
   through the same hub. In relay mode, the user starts sending JPEG frames over
   the same WebSocket instead; see §8.3.
7. The admin receives the video or canvas. Chat messages are relayed in both
   directions. No input channel exists.
8. Either side can send `end`; closing the ticket, closing the tab, or losing a
   WebSocket ends the session.

### 8.2 Signaling

- Two authenticated WebSocket endpoints: `/api/ws` (ticket cookie) and
  `/admin/api/ws` (admin session cookie).
- The hub validates the session belongs to the ticket/admin before relaying
  anything. It relays SDP, ICE, chat, state, and end events; it never relays
  arbitrary host/port values.
- Message size and text length are bounded. Chat is plain text and is rendered
  with `textContent`, never HTML.
- The hub keeps no media history. Chat is live-only in Phase 2.

### 8.3 Relay mode (443 only)

- Selected with **Relay view** in the admin queue. The session stores
  `mode=relay`, and both sides are told the mode when they start or join.
- The user browser draws the selected screen into a hidden canvas at most 1280
  pixels wide, encodes JPEG at about 8 fps, and sends each frame as a binary
  WebSocket message on `/api/ws`. The app relays it to the admin on
  `/admin/api/ws` without writing it to disk.
- No TURN server and no extra inbound port are needed. Only the public HTTPS/WSS
  443 portal is used.
- Trade-off: the app carries the media, so bandwidth and CPU scale with each
  session. Frames are capped at 2 MiB, and the user skips a frame when the
  socket is backed up.
- Relay sessions reject SDP and ICE messages. WebRTC sessions ignore binary
  messages. Chat, consent, and end events work the same way in both modes.

### 8.4 TURN

- `TURN_SECRET` is shared with coturn's `static-auth-secret`.
- The app issues a short-lived `timestamp:random` username and HMAC-SHA1
  credential. A static TURN password never reaches the browser.
- `TURN_URLS` can include UDP and `turns:` TCP endpoints. `TURN_FORCE_RELAY`
  selects `iceTransportPolicy: "relay"` in the browser.
- coturn denies loopback, RFC1918, link-local, and metadata peers. See
  `deploy/turn/turnserver.conf`.

### 8.5 Privacy limits

- `getDisplayMedia` requires a secure context. HTTPS or `localhost` is required;
  a plain-HTTP non-localhost origin cannot start screen sharing. Password login
  and ticket chat still work over HTTP, but the password is cleartext.
- No audio is requested. The admin sees the selected screen only.
- The browser picker and the user's Stop control remain authoritative.
- Mobile-browser screen capture is not a v1 target; support is inconsistent.
- A TURN relay sees metadata and volume, not the media content, because WebRTC
  media stays DTLS-SRTP encrypted.
- In relay mode the app necessarily handles decoded JPEG frames. It keeps them
  in memory only for the duration of the relay and never stores or logs them.

### 8.6 Ticket chat and demo mode

- Ticket chat is separate from the live view chat. It is stored in
  `ticket_message` and served over REST, so it survives reconnects and works
  without a screen session. SSE wake-ups deliver changes immediately; polling
  remains the fallback.
- The user can chat while the ticket is waiting or claimed; the admin can chat
  from the queue without claiming. Messages are rate-limited per ticket and
  rendered with `textContent`.
- `DEMO_MODE=true` adds a public banner and exposes `SUPPORT_NAME` to the
  portal. It is intended for a separate instance, database, and hostname.
- Demo mode does not weaken admin authentication. It still requires a password
  or passkey,
  and screen views still require a fresh assertion and user consent.
- The demo operator is responsible for clearing the database/volume and for not
  putting real secrets or fleet access in the demo instance.

---

## 9. Support Control (Linux/Windows agent)

### 9.1 Agent properties

- Single static binary, `linux/amd64`, `linux/arm64`, `windows/amd64`, and
  `windows/arm64` release builds.
- No package, installer, root, or inbound port required.
- Runs from any directory; optional `systemd --user` unit for unattended start.
- Config at `~/.config/remote/agent.json` (mode `0600`); state at
  `~/.local/state/remote/`.
- Ed25519 device key generated on first run; private key never leaves the
  machine.
- Enrollment token is single-use, short-lived, and approved by the admin.

### 9.2 Modes

```bash
remote-agent enroll --server https://agent.bergling.net --token <one-time>
remote-agent run                         # persistent fleet mode
remote-agent connect --ticket R-7F3K2M   # one-time support session
remote-agent status
remote-agent forget                      # remove local identity
```

### 9.3 Transport

- Outbound WSS (HTTP/2 or HTTP/1.1 upgrade) over TLS to
  `agent.bergling.net:443`.
- Device authentication: Ed25519 signature over a server challenge, plus
  optional mTLS with a client certificate issued at enrollment.
- Server pins the agent's public key; a new key requires a new enrollment.
- Heartbeats every 30 seconds; exponential backoff on reconnect.
- No inbound listener. The agent never accepts a connection from the internet.

### 9.4 Capabilities

The agent advertises capabilities explicitly; the server routes only those.

| Capability | v1 | Notes |
| --- | --- | --- |
| `ssh` | Yes | Reverse tunnel to local `sshd`, or agent-spawned PTY. |
| `vnc` | Yes, if present | Tunnel to a local VNC server; admin uses a browser VNC client. |
| `rdp` | Later | Tunnel to a local RDP server; Guacamole/guacd optional. |
| `screen` | Phase 4 | Native capture and input injection. |
| `files` | Later | Explicit, size-limited, no auto-open. |
| `pty` | Yes | Agent-spawned shell with a PTY, for machines without sshd. |

For the first release, “full remote” on Linux is delivered through the agent's
secure tunnel to SSH/VNC. This is a real custom agent, but it avoids writing a
screen codec and input injector before the security model is proven. Native
capture/input is the next step, not a prerequisite for the portal.

### 9.5 Linux GUI notes

- **X11:** capture and input are straightforward; `XTest`/`uinput` can inject
  events. A local VNC server is the path of least resistance.
- **Wayland:** capture goes through `xdg-desktop-portal` and PipeWire; input
  injection is restricted. `libei`/`uinput` may need privileges or a user
  service with device access. GNOME/KDE differ.
- **Headless servers:** SSH is the primary use case; no GUI stack is needed.
- **No install:** if the target has no VNC/SSH server, the agent can still run,
  but full GUI control needs either a bundled capture/input path (Phase 4) or a
  local VNC server. Document this per capability.

### 9.6 Updates

- Signed manifest (Ed25519) with version, OS/arch, SHA-256, and minimum version.
- Agent verifies the signature and hash before replacing itself.
- Staged rollout and rollback; no unsigned auto-update.
- v1 may use manual updates; the signature format is defined early so automatic
  updates do not require a protocol change.

---

## 10. Data model

```text
admin_user(id, username, display_name, password_hash, created_at, disabled_at)
webauthn_credential(id, user_id, credential_id, public_key, sign_count,
                    transports, aaguid, label, backup_eligible,
                    backup_state, created_at, last_used_at)
admin_session(id_hash, user_id, created_at, last_seen_at, expires_at,
              step_up_at, ip_hash, ua_hash, revoked_at)
ticket(id, public_ref, secret_hash, display_name, issue, status,
       created_at, expires_at, claimed_at, consent_at, closed_at, ip_hash)
ticket_event(id, ticket_id, ts, type, actor, metadata_json)
ticket_message(id, ticket_id, sender, body, created_at)
view_session(id, ticket_id, admin_id, status, created_at, started_at,
             ended_at, consent_at, ended_by)
remote_session(id, ticket_id, admin_id, mode, state, started_at, ended_at,
               agent_id, recording_id, bytes_in, bytes_out)
agent(id, name, os, arch, public_key, status, last_seen, labels_json,
      enrolled_at, revoked_at)
agent_enrollment(id, token_hash, created_at, expires_at, used_at, created_by)
audit_event(id, ts, actor_type, actor_id, action, target_type, target_id,
            ip_hash, metadata_json)
```

`view_session` has a partial unique index on `ticket_id` for `pending`/`active`
rows, so one ticket cannot have two live views. Only hashes of session tokens,
ticket secrets, enrollment tokens, and recovery codes are stored. Ticket
references are labels. Agent public keys are public; private keys never leave
the agent.

---

## 11. Security invariants

These are non-negotiable; tests should assert them.

1. **The broker is never a target.** No agent is installed on the broker host.
   The server never appears in the device list.
2. **No inbound control listener.** Agents dial out. Browsers connect to the
   app. The server never accepts an unsolicited control connection.
3. **One-way routing.** Admin → target only. A user session cannot request
   control of an admin machine or the broker.
4. **Targets are agent IDs.** No arbitrary `host:port` field. The gateway
   resolves only enrolled agents with the requested capability.
5. **Hard deny list.** Loopback, RFC1918, link-local, multicast, and cloud
   metadata ranges are rejected by the app, the agent gateway, and coturn.
6. **Separate admin listener and cookie path.** Public and admin are separate
   muxes/listeners; the admin cookie is `Path=/admin`. The shared origin is an
   accepted trade-off; HAProxy path/source ACLs and app-level auth/CSRF remain
   mandatory.
7. **Step-up before sensitive actions.** A stolen session alone cannot start a
   screen view or add a passkey.
8. **Explicit consent.** No silent capture. The browser picker and a visible
   stop control remain authoritative.
9. **Least privilege.** Non-root containers, read-only filesystems,
   `cap_drop: ALL`, `no-new-privileges`, no Docker socket, separate networks.
10. **Audit and kill switch.** Every auth and session event is recorded; the
    admin can terminate all sessions immediately.
11. **No unsigned updates.** Agent and image updates are signed and verified.
12. **No arbitrary proxy.** The public app has no URL-fetch, port-forward, or
    file-execution endpoint.

---

## 12. Operations

### 12.1 Configuration

- `.env` for local development; Docker secrets or a secret manager in
  production.
- Required secrets: session key, ticket HMAC key, TURN shared secret, bootstrap
  token, optional private-CA key.
- `PUBLIC_ORIGIN`, `ADMIN_ORIGINS`, `WEBAUTHN_RP_IDS`, `AGENT_ORIGIN`.
- WebRTC: `STUN_URLS`, `TURN_URLS`, `TURN_SECRET`, `TURN_FORCE_RELAY`.
- Email: `SMTP_HOST`, `SMTP_PORT`, `SMTP_FROM`, `SMTP_TO`,
  `SMTP_USERNAME`, `SMTP_PASSWORD`, `SMTP_TLS`, `SMTP_TLS_SERVER_NAME`,
  `SMTP_TLS_INSECURE_SKIP_VERIFY`. Empty `SMTP_HOST` disables notifications.
  `SMTP_TLS=auto` prefers STARTTLS and falls back to plaintext only when the TLS
  handshake fails.
- Demo: `DEMO_MODE`, `SUPPORT_NAME`.
- `ALLOW_INSECURE_ADMIN_ORIGIN` permits a plain-HTTP admin origin, for example
  a trusted internal hostname. Password login works and the cookie adapts per
  request, but passkeys do not work over HTTP and the password crosses the
  network in clear. Prefer HTTPS or a localhost SSH tunnel; enable this only on
  a trusted network.
- No secret is ever rendered into HTML or logged. TURN credentials are
  short-lived and generated per view request.

### 12.2 Backups

- SQLite online backup every hour; encrypted at rest; tested restore monthly.
- Audit log export to a separate host or object store.
- Backups contain ticket metadata and audit events; treat them as sensitive.

### 12.3 Monitoring

- `/healthz` on the private listener; not public.
- Alerts: failed passkey attempts, new passkey, new agent enrollment, session
  start/end, queue depth, certificate expiry, TURN quota exhaustion.
- Logs are structured JSON to stdout; no ticket secrets, session tokens, or
  screen data.

### 12.4 Upgrades

- Pinned image digests; migrations run on startup with a lock.
- Agent updates are signed; the server exposes a manifest, not binaries from
  the public origin.
- GitHub Releases publish Linux and Windows agent binaries plus `SHA256SUMS` on
  every `v*` tag. The support page links to
  `/releases/latest/download/...`, so client releases do not rebuild the
  container.
- Rollback: keep the previous image and a database backup before migration.

### 12.5 Firewall

- Inbound: 443/tcp to the edge; 3478/udp and the TURN relay range if TURN is
  used; nothing else.
- Outbound: app to SMTP/ntfy only if alerts are configured; agents outbound
  only; database no egress.
- Admin plane can be restricted to a VPN/overlay or an IP allowlist.

---

## 13. Build and test

- Go 1.26 or newer for the server and agent.
- SQLite via a pure-Go driver; no CGO for the server.
- Frontend: server-rendered HTML + small ES modules; no build step required.
- Tests: `go test ./...`, `go vet ./...`, HTTP smoke tests, WebAuthn virtual
  authenticator tests, WebRTC loopback tests.
- Docker multi-stage build; non-root, read-only, distroless or minimal base.
- GitHub Actions: CI on push/PR; multi-arch GHCR publish on `main` and version
  tags, with SBOM and provenance.
- Deployment details: `docs/deployment.md`.

---

## 14. Delivery phases

| Phase | Scope | Status |
| --- | --- | --- |
| **0. Design** | Architecture, threat model, decisions | Complete |
| **1. Foundation** | Server, config, SQLite, admin passkey, tickets, queue, audit | Implemented |
| **2. Support View** | WebRTC, TURN, 443 relay, chat, consent | Implemented |
| **3. Agent v1** | Enroll, outbound WSS, SSH/VNC tunnel, device list | Planned |
| **4. Full Control** | Native capture/input or RDP/Guacamole; one-time agent | Planned |
| **5. Hardening** | Recording, retention, alerting, load/abuse tests | Planned |

---

## 15. Open decisions

1. **Internal TLS:** Layout A (split DNS, one passkey) or Layout B (private CA,
   separate passkey)? This document supports both; A is recommended.
2. **Agent v1 transport:** SSH/VNC tunnel first, or native capture/input first?
   The recommendation is tunnel first, native capture in Phase 4.
3. **Recording:** required for audit, or prohibited by policy? Default is off.
4. **Alert channel:** email, ntfy, or an external monitor. Avoid relying on the
   same host for alert delivery.
5. **Domain and CA:** public CA via DNS-01; private CA only if Layout B is
   chosen.
