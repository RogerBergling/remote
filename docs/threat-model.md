# Remote — threat model

**Status:** design v0.1 · 2026-12-03  
**Related:** [Architecture](architecture.md)  
**Scope:** the self-hosted broker at `remote.bergling.net`, the public portal,
the admin plane, the Linux agent, TURN, and the data they handle.

---

## 1. Assets

| Asset | Why it matters | Where it lives |
| --- | --- | --- |
| Admin password hash and passkeys | Full control of the broker and fleet | Server hashes, admin devices |
| Admin session cookie | Can claim tickets and start sessions | Admin browser |
| Agent private keys | Impersonate a managed machine | Agent host only |
| Agent enrollment tokens | Add a rogue device | One-time, server hash |
| Live screen/audio | Sensitive user content | Browser/agent memory, TURN relay |
| Session metadata | Who helped whom, when, from where | SQLite, audit logs |
| Ticket data | Names, issue descriptions, IP/browser details | SQLite |
| Audit logs | Investigation and accountability | SQLite, external export |
| Broker host | Holds all of the above | Private network |
| Managed machines | Admin fleet and customer data | Agent hosts |

The broker is the highest-value target. Compromise of the broker means
compromise of the admin session, the device registry, and the audit trail.

---

## 2. Actors

| Actor | Capability | Trust |
| --- | --- | --- |
| Anonymous internet user | Create tickets, view public pages | Untrusted |
| Malicious user | Spam, probe, social-engineer, attempt IDOR | Untrusted |
| Admin | Full control after passkey + step-up | Trusted, but device may be compromised |
| Agent | Outbound connection, declared capabilities | Enrolled, least privilege |
| Network attacker | Observe/modify traffic, block, replay | Untrusted |
| Supply-chain attacker | Dependency, image, or update compromise | Untrusted |
| Insider | Single admin; physical access | Trusted with audit |
| TURN peer | Relay traffic to arbitrary addresses if misconfigured | Restricted |

There is one human administrator. There is no multi-tenant isolation problem,
but there is also no second person to catch a mistake. Automation and audit
matter more, not less.

---

## 3. Trust boundaries

```text
[Untrusted internet]
        │  443/tcp, TLS
        ▼
[Edge proxy] ── plain HTTP ──> [Public app] ──> [SQLite]
        │                          
        ├── plain HTTP ──> [Admin app] ──> [SQLite]
        │
        ├── TLS/SNI ─────> [coturn]
        │
        └── mTLS/WSS ────> [Agent gateway] <── outbound ── [Agent] ──> [Target services]

[Admin browser] ── HTTPS/WSS ──> edge
[User browser]  ── HTTPS/WSS ──> edge
```

Boundaries that must be enforced, not assumed:

1. Internet → edge.
2. Edge → app (only the edge may reach the app port).
3. Public app → admin app (no shared session, no shared route).
4. App → database (credentials, least privilege).
5. Agent gateway → agent (enrolled key only).
6. Agent → target service (localhost or allowlisted).
7. TURN → peer (denied private ranges).

---

## 4. STRIDE summary

| Threat | Example | Primary controls |
| --- | --- | --- |
| **Spoofing** | Forged admin cookie; rogue agent | Passkeys, `__Host-` cookies, Ed25519 agent identity, mTLS |
| **Tampering** | Modified ticket state; altered agent update | Server-side state machine, signed updates, hash checks |
| **Repudiation** | Admin denies starting a session | Append-only audit events, timestamps, IP/UA hashes |
| **Information disclosure** | Screen leak; ticket data leak; TURN relay to LAN | Consent, DTLS-SRTP, TURN deny list, encryption at rest, no secrets in logs |
| **Denial of service** | Ticket flood; TURN quota exhaustion; connection flood | Rate limits, queue caps, quotas, edge limits, timeouts |
| **Elevation of privilege** | User reaches admin route; agent asks for another capability | Separate origins, role checks, capability allowlist, step-up |
| **SSRF / pivot** | User supplies a host/port; TURN relays to metadata | Agent-ID-only targets, deny RFC1918/link-local/metadata, no generic proxy |

---

## 5. Abuse cases and controls

### 5.1 User tries to reach the admin plane

**Attack:** guess `/admin`, reuse a public cookie, call an admin API directly,
or trick the public app into proxying an admin request.

**Controls:**

- Public and admin listeners are separate services; HAProxy routes `/admin` to
  the admin listener and can add a source-IP ACL.
- The public listener has no admin routes compiled into its mux.
- The admin cookie is `Path=/admin`, `HttpOnly`, `SameSite=Lax`, and never sent
  to public API paths.
- Every admin route checks the session server-side; there is no client-side
  gate.
- CSRF tokens and `Origin` checks on state-changing requests.
- No open redirect, no URL fetch, no proxy endpoint on the public app.
- Admin login uses passkeys and can be rate-limited at the edge.

**Residual risk:** the admin plane shares the public origin, so a public-page
XSS is more dangerous than with a separate hostname. Mitigations: strict CSP,
no inline scripts, escaped text, HttpOnly cookies, CSRF, and a separate admin
listener. A separate `admin.` origin remains the stronger option if the threat
model changes.

### 5.2 User tries to make the admin connect to the broker

**Attack:** create a ticket that references the broker host, a private IP, or a
malicious service; convince the admin to “just connect to this machine.”

**Controls:**

- Targets are enrolled agent IDs, never host/port strings.
- The broker host is not enrolled and has no agent.
- The agent gateway and TURN deny loopback, RFC1918, link-local, multicast, and
  metadata ranges.
- The admin UI shows the device name and enrollment date; unknown devices
  require an explicit enrollment.
- One-time agents are approved by the admin and bound to a ticket.
- No arbitrary “connect to IP” feature exists, even for the admin.

**Residual risk:** the admin could manually SSH to the broker outside the
product. That is outside the product boundary and should use a separate
hardened path.

### 5.3 Stolen admin session

**Attack:** malware or XSS steals the session cookie; an attacker uses it to
claim tickets or start sessions.

**Controls:**

- `HttpOnly`, `Secure`, `__Secure-` cookie scoped to `/admin`.
- Short idle/absolute lifetimes; rotation on login and step-up.
- Fresh password or passkey step-up (max 5 minutes) before starting a view or
  adding a passkey.
- Session binding to an IP/UA hash for anomaly detection and alerting.
- Revoke all sessions on credential changes.
- Strict CSP, no third-party scripts, no inline event handlers.
- Dedicated admin browser profile/device recommended.

**Residual risk:** a compromised admin device with an unlocked password manager
or authenticator can still act. A dedicated device and network boundary reduce
this; nothing eliminates it.

### 5.4 Credential lockout and password guessing

**Attack:** a lost password/passkey locks the admin out, or an exposed password
is guessed or stuffed from a breach.

**Controls:**

- Password login is the default; passkeys are an optional second path.
- Argon2id hashes with a random salt; minimum 12 characters.
- Failed login and step-up attempts are rate-limited per username/IP.
- Keep `/admin` behind OneGate and firewall rules; terminate HTTPS at the edge.
- Bootstrap token is one-time and disabled after first setup.
- A second passkey can be added from the dashboard.
- Documented break-glass procedure with physical access to the host.

**Residual risk:** a reused or weak password can still be guessed if the rate
limit is bypassed or the edge is exposed. A password manager and a unique
password are required. Losing both the password and every passkey requires host
access and a manual database intervention.

### 5.5 Ticket spam and queue flooding

**Attack:** a bot creates thousands of tickets, hides a real request, or exhausts
disk/connections.

**Controls:**

- Per-IP and global limits; queue cap; ticket expiry.
- Admin can mark a ticket as spam or delete it. Delete hides the ticket from
  public access and moves it to admin History; chat/view rows are retained for
  the admin record.
- Optional proof-of-work challenge; CAPTCHA only as a fallback.
- No file uploads in v1; small text fields only.
- Database growth bounded by retention and cleanup jobs.
- Edge connection/request limits and timeouts.

**Residual risk:** a distributed botnet can still fill the queue. A
proof-of-work challenge raises the cost; the admin can pause new tickets with a
kill switch.

### 5.6 Malicious agent or stolen agent key

**Attack:** an attacker enrolls a rogue device or steals an agent's private key
and impersonates a managed machine.

**Controls:**

- Enrollment tokens are single-use, short-lived, and approved by the admin.
- Agent private key is generated locally and stored `0600`; never exported.
- Server pins the public key; re-enrollment creates a new device ID.
- mTLS or signed challenge-response on every connection.
- Capability allowlist; the agent cannot request capabilities it did not
  declare at enrollment.
- Admin can revoke a device instantly; revocation kills live tunnels.
- Agent updates are signed; the agent verifies hash and signature.
- Audit every enrollment, connection, capability use, and revocation.

**Residual risk:** a compromised agent host can abuse its declared capabilities
(e.g., SSH to localhost) within its own network. Least privilege and network
segmentation limit the blast radius.

### 5.7 TURN abuse and private-network pivot

**Attack:** use the TURN server as a relay to reach the broker's LAN, cloud
metadata, or arbitrary internet hosts; exhaust bandwidth.

**Controls:**

- Ephemeral HMAC credentials, short TTL, per-user quotas.
- `no-multicast-peers`.
- Denied peer ranges: loopback, RFC1918, link-local, multicast, metadata.
- Bandwidth and allocation limits.
- TURN runs on a separate public IP or SNI route; it cannot reach the app's
  private network.
- Monitor allocation counts and traffic; alert on anomalies.

**Residual risk:** TURN is inherently a relay. If an allowed peer range is too
broad, it can be abused. Keep the allowlist as narrow as the deployment
permits.

### 5.8 Screen/audio leakage

**Attack:** a user shares more than intended; a malicious admin watches without
consent; a relay or recording leaks content.

**Controls:**

- Starting a view requires a fresh password or passkey verification; a stolen session alone
  cannot start one.
- The user must have a pending/active view session and explicitly click Share
  screen; the browser picker shows what will be captured.
- The server binds each WebSocket to the admin session or ticket cookie, checks
  the view session owner before relaying, and rejects unknown origins.
- Browser picker plus a persistent sharing banner; the user can stop at any
  time. Closing the tab or losing the WebSocket ends the session.
- View-only lane has no input channel.
- WebRTC media is DTLS-SRTP encrypted; TURN relays ciphertext.
- Recording is not implemented. If it is added, both sides must see a notice
  and the recording must be encrypted with a retention limit.
- No analytics or third-party scripts on session pages.
- Chat is plain text, escaped, length-limited, and rendered with `textContent`.

**Residual risk:** the admin's own screen can be photographed; the user can
share the wrong window. The UI can warn but cannot prevent human mistakes.

### 5.9 Malicious file or chat content

**Attack:** send a malicious file or link to the admin; exploit the browser or a
helper application.

**Controls:**

- File transfer is out of scope for v1.
- Ticket chat is plain text, stored in SQLite, length-limited, rate-limited per
  ticket, and rendered with `textContent`.
- Links are displayed as text or with a warning, not auto-opened.
- No HTML rendering of user content; strict CSP.
- If file transfer is added: separate download origin, size limits, malware
  scan, `Content-Disposition: attachment`, no inline preview, no auto-open.

**Residual risk:** the admin can still copy a link into a browser. Training and
a dedicated admin profile reduce this.

### 5.10 Supply-chain compromise

**Attack:** a malicious dependency, base image, GitHub Action, or agent update
runs with broker/agent privileges.

**Controls:**

- Minimal dependencies; pinned versions; `go.sum`; Dependabot review.
- Multi-stage builds; distroless/minimal runtime; non-root.
- SBOM and provenance attestations; signed images (cosign or equivalent).
- GitHub Actions pinned to commit SHAs; least-privilege `GITHUB_TOKEN`.
- Agent updates signed with an offline key; rollback supported.
- No unsigned auto-update; no Docker socket; no privileged containers.

**Residual risk:** a compromised maintainer account or signing key is a
high-impact incident. Use hardware-backed keys and a separate release process.

### 5.11 SSRF through the app

**Attack:** a feature accepts a URL or host and the server fetches it, reaching
the metadata service or internal admin port.

**Controls:**

- No URL-fetch feature in the public app.
- Targets are agent IDs, not URLs.
- If a webhook/alert URL is added, allowlist schemes/hosts and block private
  ranges at resolve time and connect time.
- Egress firewall on app containers.

### 5.12 Session fixation and CSRF

**Attack:** force a known session ID; submit a state-changing request from
another origin.

**Controls:**

- Server-generated 256-bit session IDs; rotate on login and step-up.
- `SameSite` cookies; `Origin`/`Referer` checks; per-session CSRF tokens.
- No state-changing GET requests.
- JSON content type required for APIs; no CORS by default.

### 5.13 Denial of service against the admin

**Attack:** flood the queue or the admin WebSocket so the admin cannot work.

**Controls:**

- Separate admin listener and path; rate limits.
- Queue cap and automatic expiry.
- WebSocket message size/frequency limits.
- SSE subscribers are capped globally, events contain only wake-up metadata,
  and heartbeats keep idle connections bounded.
- Edge timeouts and connection limits.
- Admin can pause ticket creation.

### 5.14 Unauthorized view session or signaling

**Attack:** a user joins another ticket's view session; a public page connects
to the admin WebSocket; an attacker sends arbitrary relay messages; a stale
session is replayed.

**Controls:**

- `/api/ws` requires the ticket cookie and a `claimed` ticket; `/admin/api/ws`
  requires a valid admin session cookie.
- `/api/tickets/events` requires an open ticket cookie; `/admin/api/events`
  requires a valid admin session cookie. SSE payloads contain no ticket or
  message content.
- Both endpoints require an allowed `Origin`; cross-origin WebSockets are
  rejected.
- The hub loads the `view_session` row and verifies `ticket_id` for users and
  `admin_id` for the admin before attaching a connection.
- One live session per ticket is enforced by a partial unique index.
- Only SDP, ICE, chat, state, and end messages are relayed. There is no generic
  proxy or arbitrary host/port field.
- Binary screen frames are accepted only from the ticket's user socket and only
  in `relay` mode; the hub forwards them to the admin joined to the same
  session. Relay sessions reject SDP/ICE, and WebRTC sessions ignore binary
  frames. Frames are capped, never stored, and never logged.
- Message size, chat length, and read limits are bounded.
- Ending a ticket, closing a WebSocket, or a disconnect ends the session.
- TURN credentials are short-lived and HMAC-derived; the static secret never
  reaches the browser.

**Residual risk:** a cross-site scripting bug on the public origin could act
with the user's ticket cookie. The admin plane's shared origin is the larger
concern; see §9.

### 5.15 Demo mode abuse

**Attack:** a public demo is flooded with tickets or chat, used to host
offensive content, or mistaken for a production support channel.

**Controls:**

- Run the demo as a separate instance, hostname, database, and volume.
- Keep the demo's admin plane login-protected; never reuse production
  credentials or fleet access.
- Ticket and message rate limits, queue cap, and expiry.
- A visible demo banner states that messages are visible to the operator and
  may be removed.
- Clear the demo database/volume periodically.
- Do not enable real agents, real TURN credentials, or production secrets in
  the demo.

**Residual risk:** a public demo is still a public chat service. The operator
must monitor it and remove content; the app cannot judge content.

### 5.16 Ticket email leakage

**Attack:** ticket content is sent to an unintended recipient, logged, or sent
in clear text over port 25.

**Controls:**

- `SMTP_HOST` empty disables email entirely.
- `SMTP_TO` and `SMTP_FROM` are validated addresses.
- The email contains the reference, name, issue, and admin URL; no passwords,
  session tokens, or passkey data.
- `SMTP_TLS=auto` prefers STARTTLS but falls back to plaintext if the handshake
  fails; `SMTP_TLS=starttls` requires encryption. Prefer an internal relay on a
  private network for port 25.
- `SMTP_TLS_INSECURE_SKIP_VERIFY=true` allows encrypted delivery to a
  self-signed relay without certificate verification; it is a deliberate
  trade-off and should be scoped to a trusted host.
- SMTP credentials are optional and never logged.
- Email failure does not block ticket creation; the ticket remains in the queue.

**Residual risk:** port 25 is often plaintext, and `auto` may downgrade to
plaintext when a self-signed certificate fails. Anyone who can observe that hop
can read the ticket content. Use `starttls` plus
`SMTP_TLS_INSECURE_SKIP_VERIFY` for encrypted-but-unverified delivery, or a
trusted certificate and a TLS-capable submission service.

---

## 6. Privacy

- Collect the minimum needed for support: display name, issue text, timestamps,
  IP hash, observed client IP, user agent, and best-effort browser details
  (platform, language, timezone, screen, hardware, connection hints, local IPs
  if the browser exposes them).
- Do not collect email or phone unless the user volunteers it in the issue
  text (and warn them not to).
- IP addresses are hashed with a rotating key for rate limiting/anomaly
  detection. The observed client IP is also retained with the ticket so the
  admin can diagnose connection problems. Raw connection details are visible
  only in the authenticated admin plane and follow the ticket retention policy.
- Session metadata retention: 90 days by default; audit events 1 year;
  configurable.
- Ticket chat messages are stored with the ticket and follow the same retention
  and deletion policy. The demo banner warns visitors that the operator can see
  them.
- Screen content is not stored; recording is not implemented.
- Provide a privacy notice and a deletion request path for ticket data.
- If operating in the EU, document the legal basis and retention in a privacy
  policy; this is not legal advice.

---

## 7. Security acceptance tests

These should become automated tests or checklist items.

### Authentication

- [ ] Password bootstrap rejects short/mismatched passwords.
- [ ] Password login rejects a wrong password and rate-limits repeated failures.
- [ ] Password step-up older than five minutes cannot start a view.
- [ ] Password hashes use Argon2id and never appear in logs or HTML.
- [ ] Passkey registration rejects an invalid challenge, origin, or RP ID.
- [ ] Passkey login rejects a replayed challenge and a wrong signature.
- [ ] Step-up older than five minutes cannot start a session.
- [ ] A public session cookie cannot access an admin route.
- [ ] CSRF token missing/wrong is rejected.
- [ ] Session rotates on login and step-up.
- [ ] Recovery code is single-use and revokes sessions. (Planned; not
      implemented.)

### Tickets

- [ ] Ticket reference alone cannot join or read a ticket.
- [ ] Ticket cookie is HttpOnly and scoped correctly.
- [ ] Expired/closed tickets cannot start a session.
- [ ] Per-IP and global limits hold under concurrency.
- [ ] Chat content is escaped; oversized input is rejected.

### Session routing

- [ ] A user cannot request an agent ID they do not own.
- [ ] A ticket cannot target the broker host or a private IP.
- [ ] Agent capability not declared at enrollment is rejected.
- [ ] Revoking an agent kills live tunnels immediately.
- [ ] TURN rejects loopback/RFC1918/link-local/metadata peers.

### View sessions

- [ ] Starting a view without a fresh password or passkey step-up returns 403.
- [ ] A user without a ticket cookie cannot join a view or open `/api/ws`.
- [ ] A user cannot join another ticket's view session.
- [ ] An admin WebSocket without a valid session is rejected.
- [ ] WebSocket origin mismatch is rejected.
- [ ] View ends on ticket close, either side's end event, or disconnect.
- [ ] One ticket cannot have two live view sessions.
- [ ] Relay frames from a user are delivered only to that session's admin.
- [ ] Relay sessions reject SDP/ICE; WebRTC sessions ignore binary frames.
- [ ] Chat is plain text, length-limited, and escaped by the client.
- [ ] TURN credentials expire; the static secret is never sent to the browser.

### Ticket chat and demo

- [ ] User messages require the ticket cookie; admin messages require a session.
- [ ] `/api/tickets/events` requires an open ticket cookie; `/admin/api/events`
      requires an admin session.
- [ ] SSE payloads contain only event type and ticket ID, never chat content.
- [ ] Excess SSE subscribers are rejected by the global cap.
- [ ] A closed/expired ticket rejects new messages.
- [ ] Per-ticket message rate limiting works.
- [ ] Message bodies are length-limited and rendered as text.
- [ ] CI rejects unsafe DOM sinks (`innerHTML`, `eval`, `document.write`).
- [ ] Demo mode exposes only the banner flag and support name via `/api/meta`.
- [ ] Demo mode is a separate instance/database with no production secrets.

### Deployment

- [ ] App ports are not published to the host.
- [ ] Admin origin is HTTPS or localhost; plain HTTP is rejected for WebAuthn.
- [ ] Security headers present: CSP, HSTS, `X-Content-Type-Options`,
      `Referrer-Policy`, `Permissions-Policy`, frame denial.
- [ ] Containers run non-root, read-only, `cap_drop: ALL`,
      `no-new-privileges`, no Docker socket.
- [ ] Secrets are absent from logs, HTML, and image layers.
- [ ] `/healthz` is not publicly routable.
- [ ] New-ticket email works with SMTP_HOST/SMTP_TO configured.
- [ ] Ticket creation still works when SMTP is disabled or unreachable.

---

## 8. Incident response

1. **Contain:** disable ticket creation, revoke all admin sessions, revoke all
   agents, stop TURN.
2. **Preserve:** export audit logs and SQLite backup; do not overwrite logs.
3. **Rotate:** session key, ticket HMAC key, TURN secret, bootstrap token; if a
   device key is suspected, revoke and re-enroll.
4. **Notify:** if user data or sessions were exposed, follow the applicable
   privacy/legal process.
5. **Learn:** add a regression test and update this threat model.

A single-admin deployment has no second responder. Keep a written break-glass
procedure offline: host access, database location, backup location, how to
revoke credentials, and how to restore service.

---

## 9. Residual risks

- A compromised admin device with an unlocked authenticator can act as the
  admin. Hardware UV, a dedicated profile, and short sessions reduce this.
- The broker is a single point of failure. Backups and a documented restore
  path are mandatory.
- Linux Wayland input injection is restricted and may require privileges or a
  portal-specific path.
- TURN is a relay by design; misconfiguration can expose networks. Even a
  correct TURN server costs bandwidth and adds latency, especially with
  `TURN_FORCE_RELAY`.
- WebRTC behavior varies by browser, OS, and network. The headless test covers
  signaling and a synthetic video track, not every real screen-capture or
  firewall combination.
- Chat is live-only in Phase 2. It is not stored, so a reconnect loses history.
- A single admin can be social-engineered. Consent screens and device names
  help, but cannot eliminate human error.
- The admin plane shares an origin with the public portal. A public-page XSS is
  a higher-impact event; strict CSP, no inline scripts, and escaped output are
  load-bearing. A separate admin hostname is the stronger isolation.
- Browser zero-days in media/codec handling are outside the app's control.
  Keep browsers and the host updated; isolate the admin profile.
