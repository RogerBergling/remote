# Remote Linux agent

The agent is the optional client for full remote control and for connecting the
administrator's own Linux machines. Support View does **not** need it.

## Current status

**Phase 3 preview.** The current binary is a CLI skeleton: `version`, `status`,
`forget`, and placeholders for `enroll`, `run`, and `connect`. Enrollment,
outbound mTLS/WSS, SSH/VNC tunnels, and input injection are not implemented yet.
Do not rely on it for remote control today.

The support site links to the latest GitHub release so a new client release does
not require rebuilding the container.

## Download

- Latest release: https://github.com/RogerBergling/remote/releases/latest
- Linux amd64: `remote-agent-linux-amd64`
- Linux arm64: `remote-agent-linux-arm64`
- Checksums: `SHA256SUMS`

Verify:

```bash
sha256sum -c SHA256SUMS --ignore-missing
chmod +x remote-agent-linux-amd64
./remote-agent-linux-amd64 version
```

## Build locally

```bash
GOOS=linux GOARCH=amd64 CGO_ENABLED=0 \
  go build -trimpath -o remote-agent-linux-amd64 ./cmd/agent
```

The agent is a single static binary. It does not require a package or an
installer. An optional `systemd --user` unit can keep it running for unattended
access after enrollment is implemented.

## Security model

- Outbound-only; no inbound listener.
- Ed25519 device identity and signed updates are planned.
- Enrollment tokens are single-use and approved by the admin.
- The agent never runs on the broker host.
- Full control is view-only until the agent's control channel is implemented.

The agent will eventually target `agent.bergling.net:443` over mTLS/WSS. See
[architecture.md](architecture.md) for the protocol and
[deploy/haproxy.cfg](../deploy/haproxy.cfg) for the separate agent frontend.
