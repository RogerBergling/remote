# Remote — deployment

This is the operational guide. The architecture is in
[architecture.md](architecture.md), the threat model in
[threat-model.md](threat-model.md), and the edge/TURN examples under
[`deploy/`](../deploy/).

---

## Container image

The published multi-arch image is:

```text
ghcr.io/rogerbergling/support:latest
ghcr.io/rogerbergling/support:main
ghcr.io/rogerbergling/support:sha-<commit>
ghcr.io/rogerbergling/support:v<tag>
```

`main` pushes publish `latest`, `main`, and `sha-<short>`. Version tags publish
the tag name. The image is built for `linux/amd64` and `linux/arm64` with SBOM
and provenance.

If the package is private, authenticate before pulling:

```bash
echo "$CR_PAT" | docker login ghcr.io -u YOUR_GITHUB_USERNAME --password-stdin
docker pull ghcr.io/rogerbergling/support:latest
```

A personal access token needs `read:packages`. Make the package public once in
**GitHub → Packages → support → Package settings → Change visibility → Public**
if anonymous pulls are required. A public repository does not automatically
make its GHCR package public.

## Agent releases

Pushing a tag such as `v0.2.0` also runs
[`release-agent.yml`](../.github/workflows/release-agent.yml). It builds
`remote-agent-linux-amd64`, `remote-agent-linux-arm64`,
`remote-agent-windows-amd64.exe`, `remote-agent-windows-arm64.exe`, and
`SHA256SUMS`, then publishes them as a GitHub Release.

The support site links to the **latest** release:

```text
https://github.com/RogerBergling/support/releases/latest
https://github.com/RogerBergling/support/releases/latest/download/remote-agent-linux-amd64
```

That means a new client release does not require rebuilding or redeploying the
container. The agent is still a Phase 3 preview; see
[agent.md](agent.md).

---

## Production layout

```text
Internet 443/tcp
  HAProxy
    TLS + HSTS + rate limits
    /       -> 127.0.0.1:8080   public app
    /admin  -> 127.0.0.1:8081   admin app
  127.0.0.1:8082                private health

coturn (optional, separate IP/ports)  TURN/TLS + relay
```

If you cannot expose coturn ports, leave `TURN_URLS` empty and use the admin's
**Relay view** action. It carries JPEG frames over the existing 443/WSS portal,
so no extra inbound port is needed. The app server then pays the bandwidth and
CPU cost per session; WebRTC remains the quality lane.

The app publishes only loopback ports in `compose.prod.yaml`. Do not expose
8080/8081/8082 to the internet. The admin listener is not public just because
HAProxy can reach it; use the `/admin` route and optional source ACL.

See [deploy/haproxy.cfg](../deploy/haproxy.cfg) and
[deploy/certs/README.md](../deploy/certs/README.md).

---

## 1. Configure

```bash
cp .env.example .env
chmod 600 .env
```

Minimum production values:

```env
APP_ENV=production
PUBLIC_ORIGIN=https://remote.bergling.net
ADMIN_ORIGINS=https://remote.bergling.net
WEBAUTHN_RP_IDS=remote.bergling.net
RP_DISPLAY_NAME=Remote
SUPPORT_NAME=Roger
DATABASE_PATH=/data/remote.db
LISTEN_PUBLIC=127.0.0.1:8080
LISTEN_ADMIN=127.0.0.1:8081
LISTEN_HEALTH=127.0.0.1:8082
SESSION_KEY=<openssl rand -base64 48>
TICKET_HMAC_KEY=<different openssl rand -base64 48>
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

`SMTP_HOST` empty disables new-ticket email. Port 25 is the default.
`SMTP_TLS=auto` prefers STARTTLS and falls back to plaintext if the handshake
fails; `starttls` requires encryption and `none` disables it. For a self-signed
internal relay, set `SMTP_TLS=starttls` and
`SMTP_TLS_INSECURE_SKIP_VERIFY=true` if you accept an unverified certificate.
Username/password are optional.
The Compose files pass these variables through, so no image rebuild is needed.
The email includes the ticket reference, name, issue text, and admin URL.
Ticket creation never waits for SMTP; failures are logged. Use a hostname or IP
reachable from inside the container; `localhost` points at the container, not
the Docker host.

WebAuthn requires HTTPS or `localhost`. A plain HTTP admin origin on a
non-localhost hostname is rejected at startup. Backend ports may use plain HTTP
inside the private network.

If OneGate or another proxy fronts `/admin`, set `ADMIN_ORIGINS` to the public
HTTPS URL the browser sees, not the internal HTTP address. The proxy should
preserve `Host` and `Origin`. Password login works without WebAuthn, but HTTPS
is still required so the password is not sent in clear.

To allow both an HTTPS admin origin and a direct internal HTTP origin such as
`http://web.bergling.internal:8022`, list both and enable the test escape hatch:

```env
ADMIN_ORIGINS=https://support.og.bergling.net,http://web.bergling.internal:8022
WEBAUTHN_RP_IDS=support.og.bergling.net,web.bergling.internal
ALLOW_INSECURE_ADMIN_ORIGIN=true
```

The session cookie is now selected per request: HTTPS gets `Secure` and the
`__Secure-` prefix, HTTP gets a plain cookie. Password login works on both.
Passkeys still require HTTPS or `localhost`.

The admin **Test email** button sends one message synchronously and shows the
SMTP error if delivery fails.

WebRTC (optional but recommended for internet users):

```env
STUN_URLS=stun:turn.bergling.net:3478
TURN_URLS=turn:turn.bergling.net:3478?transport=udp,turns:turn.bergling.net:443?transport=tcp
TURN_SECRET=<same value as coturn static-auth-secret>
TURN_FORCE_RELAY=false
```

See [deploy/turn](../deploy/turn).

Demo instance:

```env
DEMO_MODE=true
SUPPORT_NAME=Roger
DATABASE_PATH=/data/demo.db
PUBLIC_ORIGIN=https://demo.bergling.net
ADMIN_ORIGINS=https://demo.bergling.net
WEBAUTHN_RP_IDS=demo.bergling.net
```

Use a separate database/volume and clear it periodically. Do not put real
secrets or fleet access in the demo.

---

## 2. Start

Pull and start the published image:

```bash
docker compose -f compose.prod.yaml pull
docker compose -f compose.prod.yaml up -d
```

Or build locally:

```bash
docker compose up -d --build
```

The container runs non-root, read-only, with all capabilities dropped and no
Docker socket. The image creates `/data` owned by UID/GID `65532`. For a bind
mount, `chown 65532:65532 ./data`.

---

## 3. Bootstrap the admin

If no administrator exists, the server logs a one-time URL:

```bash
docker compose -f compose.prod.yaml logs --tail=30
```

Look for:

```text
bootstrap required: open this single-use URL, then set the admin password
  url=https://remote.bergling.net/admin/bootstrap?token=...
```

Open it, choose a username, display name, and password. The token is single-use
and expires after 24 hours. Sign in at `/admin` with that password. Passkeys are
optional; add one from the dashboard if the browser and origin support WebAuthn.

There are no recovery codes. A lost password requires host-level database
intervention.

---

## 4. Verify

```bash
curl -fsS http://127.0.0.1:8082/healthz
curl -fsSI https://remote.bergling.net/
curl -fsSI https://remote.bergling.net/admin
```

Expected:

- `/healthz` returns JSON with `"status":"ok"` and the current phase.
- Public and admin pages return `200` over HTTPS.
- `/admin` requires a password or passkey; the public page does not expose admin routes.
- `/api/meta` returns the demo flag and support name.
- The bootstrap URL is absent from logs after setup.
- **Test email** reports success or the SMTP error in the dashboard.

Screen view check:

1. Create a ticket in a private browser window.
2. Sign in as admin at `/admin`, claim the ticket, click **View screen**, and
   confirm your password or passkey.
3. The user clicks **Share screen** and selects a window.
4. Video and chat should work. End the view and close the ticket.

If WebRTC fails on a remote network, check TURN URLs, the shared secret, and the
relay ports. `TURN_FORCE_RELAY=true` is a useful diagnostic but costs bandwidth.
If the user's network blocks UDP or TURN is not deployed, repeat the test with
**Relay view**; it should work through the public 443 portal alone. Relay mode is
slower and uses more app bandwidth, so treat it as the fallback.

---

## 5. Testing before HTTPS

The app refuses a plain-HTTP admin origin on a non-localhost hostname because
WebAuthn requires a secure context. There are three options:

### Recommended: SSH tunnel to localhost

```bash
ssh -L 8022:127.0.0.1:8022 user@webbergling.internal
```

Set:

```env
PUBLIC_ORIGIN=http://localhost:8022
ADMIN_ORIGINS=http://localhost:8022
WEBAUTHN_RP_IDS=localhost
ALLOW_INSECURE_ADMIN_ORIGIN=false
```

Open `http://localhost:8022/admin`. `localhost` is a secure context, so
passkeys work. This is a separate RP ID (`localhost`) and a separate passkey
registration.

### Temporary HTTPS

Use a self-signed certificate or a private CA trusted by the admin device. Set
the admin origin to the HTTPS URL and matching RP ID. This is the closest test
to production.

### UI-only override

For a public-page/ticket/chat test without admin login:

```env
APP_ENV=development
PUBLIC_ORIGIN=http://webbergling.internal:8022
ADMIN_ORIGINS=http://webbergling.internal:8022
WEBAUTHN_RP_IDS=webbergling.internal
ALLOW_INSECURE_ADMIN_ORIGIN=true
```

The server starts, but the browser refuses WebAuthn on that origin and blocks
`getDisplayMedia`, so passkeys and screen sharing do not work. Password login,
bootstrap, tickets, and ticket chat work; the password is sent in clear over
HTTP. Use HTTPS at the proxy. Do not use this override in production.

---

## 6. Update

```bash
docker compose -f compose.prod.yaml pull
docker compose -f compose.prod.yaml up -d --force-recreate
curl -fsS http://127.0.0.1:8082/healthz
```

Pin `IMAGE_TAG` to a reviewed version or digest for production. Keep a database
backup before migrations.

Rollback:

```bash
IMAGE_TAG=sha-<previous> docker compose -f compose.prod.yaml up -d
```

---

## 7. Backups

The database is SQLite in WAL mode under the `support-data` volume. Compose
pins the project name to `support` and the volume name to `support-data`, so
renaming the checkout directory does not create a fresh database.

```bash
docker compose -f compose.prod.yaml exec remote \
  sh -c 'cp /data/remote.db /data/remote-backup.db'
```

Distroless images have no shell, so use a short-lived helper container or copy
the volume from the host instead:

```bash
docker run --rm -v support-data:/data -v "$PWD":/backup alpine \
  sh -c 'cp /data/remote.db /backup/remote-$(date -u +%Y%m%d).db'
```

Encrypt backups at rest and test a restore. The database contains ticket
metadata, chat, audit events, password hashes, passkey public keys, and session
hashes.

---

## 8. Demo

Run the demo as a separate deployment:

- separate hostname (`demo.bergling.net`),
- separate `.env`,
- separate database and volume,
- `DEMO_MODE=true`,
- no production TURN secret unless intended,
- periodic data reset.

The public page shows a demo banner. Anyone can create a ticket, chat, and
request a view; the admin plane is still password/passkey protected. Screen
sharing is real if a visitor chooses it.

---

## 9. Troubleshooting

### `Request origin is not allowed`

The browser sends an `Origin` header. It must exactly match an entry in
`ADMIN_ORIGINS` for admin actions, or `PUBLIC_ORIGIN` for public ticket/chat
actions. Scheme, host, and port all matter; no trailing slash.

Check the startup log:

```text
"origins","public":"http://localhost:8080","admin":["http://localhost:8081"]
```

Check the browser's request headers: **DevTools → Network → request → Headers →
Origin**. Then align `.env`:

```env
# Direct HTTP test
PUBLIC_ORIGIN=http://webbergling.internal:8022
ADMIN_ORIGINS=http://webbergling.internal:8022
WEBAUTHN_RP_IDS=webbergling.internal
ALLOW_INSECURE_ADMIN_ORIGIN=true

# Behind OneGate with HTTPS
PUBLIC_ORIGIN=https://remote.bergling.net
ADMIN_ORIGINS=https://remote.bergling.net
WEBAUTHN_RP_IDS=remote.bergling.net
ALLOW_INSECURE_ADMIN_ORIGIN=false
```

If you use both a direct internal URL and an external OneGate URL for admin,
list both:

```env
ADMIN_ORIGINS=http://webbergling.internal:8022,https://remote.bergling.net
WEBAUTHN_RP_IDS=webbergling.internal,remote.bergling.net
```

`ALLOW_INSECURE_ADMIN_ORIGIN` only lets the process start; it does **not**
bypass the Origin check. The origin still has to match.

If OneGate rewrites `Host` or `Origin`, the app sees the rewritten value. Either
preserve the browser's headers or add the rewritten origin to the allowlist.

### Passkeys say “browser does not support passkeys”

Use the password login. Passkeys require a secure browser context: HTTPS or
`localhost`. They do not work on `http://webbergling.internal:8022`. This is a
browser rule, not an app bug.

### “This browser cannot share a screen”

Screen sharing uses `getDisplayMedia`, which browsers only expose in a secure
context: HTTPS or `localhost`. `http://webbergling.internal:8022` is not a
secure context, so the browser removes the API entirely.

Options:

1. Put the public page behind HTTPS (OneGate/HAProxy/Caddy). This is the real
   fix.
2. Use an SSH tunnel and open `http://localhost:8022`.
3. For a throwaway test browser only:

   ```bash
   google-chrome \
     --unsafely-treat-insecure-origin-as-secure=http://webbergling.internal:8022 \
     --user-data-dir=/tmp/remote-test-profile
   ```

   Do not use that browser profile for real credentials.

Also use a current desktop browser. Mobile browsers usually do not expose
screen capture to web pages.

### Login succeeds but the session does not stick

The configured admin origin is HTTPS, so the cookie is `Secure`, but the browser
is on HTTP. Use HTTPS, or set the HTTP origin for the test and keep
`ALLOW_INSECURE_ADMIN_ORIGIN=true`.

### Admin account disappears after a restart

The admin lives in SQLite under the `support-data` volume. A new Compose project
name or a removed volume creates a new, empty database and a new bootstrap URL.

Check:

```bash
docker volume ls | grep -E 'support|remote'
docker inspect support-remote-1 --format '{{json .Mounts}}'
docker run --rm -v support-data:/data alpine ls -l /data
```

`compose.yaml` and `compose.prod.yaml` now pin:

```yaml
name: support
volumes:
  support-data:
    name: support-data
```

If the old data is in `remote_remote-data` or `support_remote-data`, stop the
stack and copy it once:

```bash
docker compose down
./scripts/migrate-volume.sh support_remote-data
# or: ./scripts/migrate-volume.sh remote_remote-data
docker compose up -d
```

Never use `docker compose down -v` on a deployment you want to keep. If you run
`docker run` manually, mount `support-data:/data`.

---

## 10. Operations checklist

- [ ] 443/tcp only at the edge; 8080/8081/8082 loopback only.
- [ ] Admin `/admin` protected by password/passkey and HTTPS.
- [ ] HAProxy HSTS and rate limits enabled.
- [ ] TURN on a separate IP/ports, private peer ranges denied.
- [ ] `SESSION_KEY` and `TICKET_HMAC_KEY` are long, random, and different.
- [ ] `TURN_SECRET` matches coturn.
- [ ] `ALLOW_INSECURE_ADMIN_ORIGIN` is false, or the exception is limited to a
      trusted internal admin hostname.
- [ ] Two admin passkeys enrolled (optional, recommended).
- [ ] Database backups tested.
- [ ] GHCR image pinned by tag/digest.
- [ ] Demo uses separate data and no real secrets.
