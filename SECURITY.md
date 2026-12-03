# Security policy

Remote is a remote-support broker. Treat a report here as potentially
high-impact: authentication bypass, session hijacking, cross-tenant access,
agent impersonation, or a path from the public portal to the admin plane.

## Reporting

Do not open a public issue for a suspected vulnerability. Use GitHub's private
vulnerability reporting for this repository, or contact the maintainer through
the address published on the GitHub profile.

Include:

- the affected version or commit,
- the deployment shape (single origin, HAProxy/Caddy, TURN enabled or not),
- reproduction steps or a proof of concept,
- the impact you believe is possible,
- whether any user data or sessions may have been exposed.

## Design and boundaries

The architecture is in [docs/architecture.md](docs/architecture.md). The threat
model, abuse cases, and acceptance tests are in
[docs/threat-model.md](docs/threat-model.md).

The most important boundaries:

- The broker is never a remote-control target.
- The public listener has no admin routes.
- The admin listener requires a password or passkey session and CSRF for state
  changes.
- Agents dial out; they do not accept inbound connections.
- TURN must deny private, loopback, link-local, and metadata peers.

## Scope

In scope:

- password or passkey registration/login/step-up flaws,
- password hash, rate-limit, or session fixation issues,
- ticket IDOR or ticket-secret leakage,
- admin/public route confusion,
- SQL injection or unsafe rendering,
- agent enrollment or capability escalation,
- TURN relay abuse,
- secret leakage in logs or HTML.

Out of scope:

- missing security headers on a non-production localhost deployment,
- self-XSS that requires the administrator to paste code into devtools,
- denial of service from an unconfigured/unlimited edge,
- vulnerabilities in a browser, operating system, or third-party dependency
  that are already publicly known and not exploitable through this app's
  contract.

## Supported versions

The repository is pre-1.0. Security fixes land on `main`; there are no
maintained release branches yet. Pin deployments to a reviewed commit or image
digest and rebuild after fixes.
