# Certificates for the HAProxy edge

The single-origin deployment needs one public certificate for
`remote.bergling.net`. HAProxy loads one PEM file per hostname from
`/etc/haproxy/certs/`. Each file must contain the **private key**, the **leaf
certificate**, and the **chain**.

## Public origin

Let's Encrypt with a DNS-01 challenge is a good fit because it does not require
port 80 to be reachable on the hostname.

```bash
cat fullchain.pem privkey.pem \
  | sudo tee /etc/haproxy/certs/remote.bergling.net.pem >/dev/null
sudo chown root:haproxy /etc/haproxy/certs/remote.bergling.net.pem
sudo chmod 0640 /etc/haproxy/certs/remote.bergling.net.pem
```

If you also use a separate admin hostname, it needs its own public certificate
and its own passkey registration. The single-origin layout avoids that.

## Validate and reload

```bash
sudo haproxy -c -f /etc/haproxy/haproxy.cfg
sudo systemctl reload haproxy
```

Verify the origin before enrolling a passkey:

```bash
curl -fsSI https://remote.bergling.net/
curl -fsSI https://remote.bergling.net/admin
```

A certificate warning means WebAuthn will not work. Fix the certificate chain
and trust before enrolling.
