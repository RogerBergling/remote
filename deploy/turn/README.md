# TURN for Remote

TURN relays WebRTC media when the user and admin cannot connect directly. The
app issues short-lived TURN REST credentials; coturn verifies them with the same
shared secret.

## 1. Configure coturn

Use [turnserver.conf](turnserver.conf). Replace:

- `static-auth-secret` with a long random value.
- `cert` and `pkey` with your `turn.bergling.net` certificate paths.
- The relay port range and quotas for your bandwidth.

Set the same secret in the app:

```env
TURN_SECRET=<the same value>
TURN_URLS=turn:turn.bergling.net:3478?transport=udp,turns:turn.bergling.net:443?transport=tcp
STUN_URLS=stun:turn.bergling.net:3478
```

`TURN_FORCE_RELAY=true` forces all media through TURN. It hides client IPs from
each other and makes 443/TCP the only required path, but it costs bandwidth and
adds latency.

## 2. Network

Required ports:

| Port | Purpose |
| --- | --- |
| 3478/udp and 3478/tcp | STUN/TURN |
| 5349/tcp | TURN/TLS (or 443 on a dedicated IP) |
| 49160-49200/udp | Relay range |

TURN is not HTTP and cannot share the HTTP frontend on the same IP. Options:

1. Give coturn a dedicated public IP and bind TLS to 443 there.
2. Route TLS by SNI in a separate HAProxy TCP frontend, isolated from the app
   network.
3. Use `turns:...:5349` for the default TLS port.

Keep coturn off the private app network. The config denies loopback, RFC1918,
link-local, and metadata peers, but network isolation is the stronger control.

## 3. Verify

From a host outside the LAN:

```bash
turnutils_uclient -t -u <ephemeral-user> -w <ephemeral-credential> turn.bergling.net
```

The app's `/admin/api/tickets/{id}/view` and `/api/tickets/view/join` responses
include the ephemeral `ice_servers` array. Do not put a static TURN password in
the frontend.

## 4. Run

A minimal host-network container example:

```yaml
services:
  coturn:
    image: coturn/coturn:4.6.3
    network_mode: host
    command: ["-c", "/etc/coturn/turnserver.conf"]
    volumes:
      - ./turnserver.conf:/etc/coturn/turnserver.conf:ro
      - /etc/letsencrypt:/etc/letsencrypt:ro
    restart: unless-stopped
```

Pin the image digest for production. Host networking is needed for the relay
range; review the coturn documentation for your platform.
