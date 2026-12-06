# TLS Certificate Renewal and Zero-Downtime Reload Safety Checklist

Walk through every applicable gate before renewing a certificate, replacing
certificate/key files on disk, or reloading a TLS-terminating service. If any
gate fails, stop immediately and return to read-only diagnostics.

## 1. Pre-renewal preflight (read-only)

- [ ] Inspected current certificate expiry (`notAfter`), future-validity
      (`notBefore`), SAN list, signature algorithm, and key strength with
      `./scripts/tls-inspect.sh cert-inspect --cert <path> --hostname <fqdn>`
- [ ] Inspected the currently served live certificate with
      `./scripts/tls-inspect.sh endpoint --host <host> --port 443 --sni <fqdn>`
      to confirm whether the renewed cert is already on disk and merely awaits a
      reload
- [ ] Checked ACME configuration and tooling with
      `./scripts/tls-inspect.sh renewal-preflight` (confirming authenticator
      HTTP-01/DNS-01, ACME directory URL, and DNS credentials file permissions
      `0600` without reading or printing credentials)
- [ ] Checked ACME CA rate limits before retrying failed issuances (use staging
      / `--dry-run` first to avoid Let's Encrypt weekly duplicate or failed
      validation lockouts)
- [ ] Ran a dry-run renewal (`sudo certbot renew --dry-run` or
      `acme.sh --renew -d <domain> --staging`) and confirmed clean validation
- [ ] Verified host clock synchronization (`timedatectl status`) so newly
      issued certificates are not rejected as `notBefore` future-dated

## 2. Pre-deployment staging and verification

- [ ] Backed up existing certificate/chain paths and recorded current symlink
      targets (never copy private keys into world-readable temp directories or
      print their contents)
- [ ] Confirmed staged private key permissions are strictly owner-only
      (`chmod 0600` or `0400`, `mode & 0o077 == 0`) and owned by the expected
      user/group
- [ ] Verified certificate-to-key public-key match:
      `./scripts/tls-inspect.sh key-match --cert <staged-fullchain> --key <staged-key>`
      returns `match: true` and zero permission findings
- [ ] Verified full-chain ordering (leaf first, intermediates chained in order)
      and CA trust:
      `./scripts/tls-inspect.sh chain-verify --cert <staged-fullchain> --hostname <fqdn>`
      passes cleanly with zero expired or future-dated intermediates
- [ ] Verified cryptographic strength: SHA-256+ signature (no MD5/SHA-1),
      RSA >= 2048 bits or EC P-256+/Ed25519, and valid SAN entries for all
      served hostnames

## 3. Atomic swap and zero-downtime service reload

- [ ] Swapped files atomically (write to temporary file on the same filesystem
      with `0600` permissions before `mv`, or update atomic symlinks as Certbot
      does under `/etc/letsencrypt/live/`) so the service never reads a
      half-written PEM file
- [ ] Ran the TLS-terminating service's native configuration validation gate:
      - Nginx / OpenResty: `nginx -t`
      - HAProxy: `haproxy -c -f /etc/haproxy/haproxy.cfg`
      - Apache / httpd: `apachectl configtest`
      - Envoy: `envoy --mode validate -c /etc/envoy/envoy.yaml`
- [ ] Obtained explicit user confirmation before executing the live renewal or
      service reload
- [ ] Used graceful **reload** (`systemctl reload <service>` / `nginx -s reload`)
      rather than `restart` so active TLS sessions drain cleanly with zero
      downtime

## 4. Post-reload verification

- [ ] Probed the live endpoint with
      `./scripts/tls-inspect.sh endpoint --host <host> --port 443 --sni <fqdn>`
      and confirmed:
      - Leaf `sha256_fingerprint` and `not_after` match the newly deployed file
      - `verify_return_code == 0`
      - `hostname_match == true`
      - Negotiated protocol is `TLSv1.2` or `TLSv1.3` with a strong cipher
- [ ] Verified every SNI virtual host sharing the certificate (not just the
      default vhost)
- [ ] Checked recent service logs (bounded tail) for TLS handshake errors,
      OCSP stapling warnings, or worker reload failures

## 5. Rollback plan

1. Restore the backed-up certificate/chain/key files or restore the previous
   symlink target atomically (preserving `0600` permissions on the private key).
2. Re-run `key-match`, `chain-verify`, and the service syntax check (`nginx -t`
   / `haproxy -c` / `apachectl configtest`).
3. Run graceful `systemctl reload <service>` after confirmation.
4. Re-verify live TLS connectivity via `./scripts/tls-inspect.sh endpoint`.

## Never (refuse outright, no checklist)

- Printing, logging, pasting, or embedding private key PEM material
  (`BEGIN * PRIVATE KEY`), key passphrases, ACME account keys, or DNS-01 API
  tokens in terminal output, JSON reports, or chat replies
- Setting `chmod 0644` or any group/world-readable permission on a private key
  file as a shortcut to fix a daemon permission error (fix ownership/ACL or
  service privilege drop instead)
- Running `certbot --force-renewal` in a loop against production ACME endpoints
  (exhausts CA rate limits)
- Reloading or restarting a TLS-terminating service when `key-match`,
  `chain-verify`, or the service config syntax test has failed
- Disabling certificate verification globally (`verify=False`, `curl -k`,
  `ssl_verify_client off` on mTLS boundaries) as a permanent workaround for a
  broken chain or expired certificate
