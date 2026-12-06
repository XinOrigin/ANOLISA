---
name: tls-cert-admin
version: 0.1.0
description: Use this skill when auditing, troubleshooting, or preparing renewals for X.509/TLS certificates on Linux hosts - inspecting PEM/DER certificate validity (both notAfter expiry and notBefore future-validity/clock-skew), verifying SAN/hostname matches and full-chain ordering/trust, validating certificate-to-private-key correspondence via public-key SHA-256 fingerprints without ever exposing private key material, auditing private key permissions and ownership, probing live TLS endpoints (protocol, cipher, handshake, chain), running ACME/certbot/acme.sh renewal preflight checks, and following a safe zero-downtime service reload checklist. Triggers on TLS/SSL certificate expiry, openssl x509/verify/s_client, CERT_HAS_EXPIRED, certificate is not yet valid, unable to verify the first certificate, private key mismatch, weak SHA-1/MD5 or RSA<2048 audits, deprecated TLSv1/TLSv1.1 checks, and certbot/acme.sh renewal preflight.
layer: system
lifecycle: production
category: security
tags: [tls, ssl, x509, certificates, pki, openssl, acme, certbot, security, troubleshooting]
dependencies: []
platforms:
  - cosh
  - claude-code
  - gemini-cli
  - openai-codex
license: Apache-2.0
maintainers:
  - github: XinOrigin
---

# TLS Certificate Operational Administration

Day-2 operational security administration and read-only-first diagnostics for
X.509/TLS certificates, keystores, live TLS endpoints, and ACME renewal
pipelines on Linux servers. Every certificate and private key on a host is
treated as a production security asset: read-only inspection always runs first,
private key material and ACME secrets are never printed or logged, both
`notAfter` expiration and `notBefore` future-validity (clock-skew) windows are
checked, full-chain ordering and public-key correspondence are verified before
any reload, and mutating renewal or service reload actions require explicit
user confirmation.

---

## When to use this skill

Trigger this skill when the user:

- Wants to inspect PEM or DER X.509 certificates for expiry (`notAfter`),
  future-dated validity (`notBefore` / clock skew), subject, issuer, serial,
  SHA-256 fingerprint, SANs, key type/size, or weak signatures (MD5/SHA-1)
- Needs to verify hostname/SAN matching (including RFC 6125 wildcard rules and
  IP SANs) against a leaf certificate or live TLS server
- Wants to validate full-chain certificate bundle ordering (leaf -> intermediate
  -> optional root), detect missing intermediate certificates, or verify trust
  against a system or custom CA bundle
- Needs to verify that a certificate and private key belong together
  (`key values mismatch`) and audit private key permissions/ownership (`0600`
  / `0400` vs overly permissive group/world access)
- Wants a symlink-safe audit across a directory of TLS certificates and keys
  (e.g., `/etc/letsencrypt`, `/etc/pki/tls`, `/etc/nginx/ssl`)
- Reports TLS handshake errors (`CERT_HAS_EXPIRED`, `certificate is not yet
  valid`, `unable to get local issuer certificate`, `Hostname/IP does not match
  certificate's altnames`, `tlsv1 alert protocol version`) and wants a live
  endpoint handshake/protocol/cipher audit
- Needs a read-only ACME (`certbot` / `acme.sh`) renewal preflight check or a
  safe zero-downtime renewal and service reload procedure

Do NOT trigger this skill for:

- Designing or operating an offline Root CA ceremony, HSM/PKCS#11 hardware key
  provisioning, or enterprise Vault PKI architecture
- Managing cloud-managed certificate control planes (AWS ACM, Alibaba Cloud CAS,
  Cloudflare Universal SSL) where certificates are not stored or terminated on
  the local Linux host
- General web-server reverse-proxy routing, upstream tuning, or HTTP 502/504
  triage (use dedicated web-server management workflows; use `tls-cert-admin`
  for deep X.509/chain/key/ACME audits)
- General systemd unit troubleshooting or journal triage (use dedicated
  service-manager workflows)
- Application-layer JWT, OAuth, or API key debugging unrelated to X.509/TLS

---

## Key principles

1. **Read-only first** — Inspect certificates, chains, key fingerprints,
   directory inventories, live endpoints, and ACME configuration in read-only
   mode before proposing any renewal, file change, or service reload.
2. **Zero private key or secret disclosure** — NEVER print, log, echo, copy
   into chat, or embed PEM private key blocks (`-----BEGIN * PRIVATE KEY-----`),
   key passphrases, ACME account private keys, or DNS-01 API tokens/credentials.
   To verify certificate-to-key correspondence, compare ONLY the SHA-256 digest
   of the derived public key (`openssl pkey -pubout` vs `openssl x509 -pubkey`).
3. **Check BOTH `notAfter` and `notBefore`** — A certificate with `notBefore`
   in the future (newly issued across skewed clocks or misconfigured NTP) fails
   TLS handshakes immediately just like an expired certificate. Always evaluate
   both boundaries against UTC time.
4. **Enforce strict cryptographic and permission baselines** — Flag MD5 and
   SHA-1 signatures, RSA/DSA keys under 2048 bits, deprecated TLSv1.0/TLSv1.1
   or weak ciphers (`RC4`, `3DES`, `NULL`, `EXPORT`), missing SANs on leaf
   certificates, and private key files with group or world access
   (`mode & 0o077 != 0`) as CRITICAL operational risks.
5. **Harden every subprocess and filesystem traversal** — Never use shell
   interpolation (`shell=True`), always pass explicit argv lists with bounded
   timeouts and `LC_ALL=C`, reject leading `-` option injection and `..` path
   traversal, validate host/port/SNI inputs strictly, and scan directories with
   `followlinks=False` while rejecting symlinked scan roots.
6. **Verify before reloading and dry-run before renewing** — Never trigger live
   ACME issuance without first running a dry-run preflight (`--dry-run` /
   staging) and getting explicit confirmation. Never reload a TLS-terminating
   service (`nginx`, `haproxy`, `apache2`/`httpd`, `envoy`) until `key-match`,
   `chain-verify`, key permissions, and the service's own config syntax check
   all pass.

---

## Built-in diagnostic helper

Use the bundled read-only helper script (`scripts/tls-inspect.sh`, backed by
Python 3.8+ stdlib `scripts/tls_diagnose.py`) for deterministic, structured
audits. Every subcommand supports `--json` for machine-readable triage and
bounded `--timeout <seconds>`.

```bash
# 1. Inspect a single PEM or DER certificate (expiry, notBefore, SANs, crypto strength)
./scripts/tls-inspect.sh cert-inspect --cert /etc/nginx/ssl/fullchain.pem --hostname api.example.com

# 2. Verify full-chain ordering, intermediate linkage, and CA trust
./scripts/tls-inspect.sh chain-verify --cert /etc/nginx/ssl/fullchain.pem --hostname api.example.com

# 3. Verify cert-to-key match via public-key SHA-256 fingerprint + key permission audit
./scripts/tls-inspect.sh key-match --cert /etc/nginx/ssl/fullchain.pem --key /etc/nginx/ssl/privkey.pem

# 4. Symlink-safe directory inventory of certs and key permissions
./scripts/tls-inspect.sh scan-dir --dir /etc/nginx/ssl --warn-days 30 --crit-days 7 --json

# 5. Live TLS endpoint handshake, protocol, cipher, SNI, and chain audit
./scripts/tls-inspect.sh endpoint --host api.example.com --port 443 --sni api.example.com --json

# 6. Read-only ACME (certbot / acme.sh) renewal preflight
./scripts/tls-inspect.sh renewal-preflight --renewal-dir /etc/letsencrypt/renewal --json

# 7. Consolidated operational summary
./scripts/tls-inspect.sh summary --cert /etc/nginx/ssl/fullchain.pem --key /etc/nginx/ssl/privkey.pem --json
```

Exit codes:
- `0` — Healthy (`OK`) or informational checks only
- `1` — Operational `WARN` or `CRITICAL` findings detected (or probe/OpenSSL error)
- `2` — CLI usage or input security validation failure (option injection, path traversal, symlinked scan root, invalid host/port/SNI)

---

## Operational workflows

### 1. Certificate validity, SAN, and cryptographic audit (`cert-inspect`)

When inspecting a certificate file on disk:

1. Run `./scripts/tls-inspect.sh cert-inspect --cert <path> [--hostname <fqdn>] --json`.
2. Verify **both** validity bounds:
   - `not_yet_valid == true` (`now < notBefore`): check host NTP/clock sync
     (`timedatectl status`) or confirm the issuing CA did not back/forward-date
     the certificate.
   - `expired == true` or `days_remaining <= crit_days` (default `7`): treat as
     P1 renewal incident.
   - `days_remaining <= warn_days` (default `30`): schedule renewal and verify
     ACME automation.
3. Verify **SAN coverage**: modern TLS clients ignore Common Name (`CN`) when
   Subject Alternative Name (`SAN`) is absent. Missing SANs on a leaf cert or
   a hostname mismatch against DNS/IP SANs (including RFC 6125 single-label
   wildcard rules: `*.example.com` matches `a.example.com`, not `example.com`
   or `a.b.example.com`) must be fixed before deployment.
4. Verify **cryptographic strength**: reject MD5 or SHA-1 signatures, RSA/DSA
   keys smaller than 2048 bits, and EC keys smaller than 256 bits.
5. Check whether the file is a combined cert+key PEM: if so, ensure strict
   private key permissions (`0600` or `0400`) and never echo the file contents.

### 2. Full-chain ordering and trust verification (`chain-verify`)

A common production outage after manual renewal is deploying a leaf certificate
without its intermediate chain, or placing certificates in reverse order
(root/intermediate first, leaf last).

1. Run `./scripts/tls-inspect.sh chain-verify --cert <fullchain.pem> [--chain <chain.pem>] [--ca-file <ca.pem>] [--hostname <fqdn>] --json`.
2. Confirm:
   - Position `0` is the non-CA leaf certificate.
   - Each certificate `i` chains to `i+1` (`cert[i].issuer == cert[i+1].subject`).
   - No certificate in the chain (including intermediates!) is expired or
     `notBefore` future-dated.
   - `openssl verify` succeeds against the system trust store (or explicit
     `--ca-file`).
   - Avoid bundling a self-signed root CA inside server `fullchain.pem` unless a
     legacy client explicitly requires it (wastes handshake bytes).

### 3. Certificate-to-key match and permission audit (`key-match`)

Before swapping a renewed certificate into Nginx, HAProxy, Envoy, or Apache,
confirm the certificate's public key matches the configured private key and
that key file permissions are locked down.

1. Run `./scripts/tls-inspect.sh key-match --cert <cert.pem> --key <privkey.pem> --json`.
2. Confirm `match == true` (`cert_pubkey_sha256 == key_pubkey_sha256`).
3. Confirm private key permissions satisfy `mode & 0o077 == 0` (`0600` or
   `0400`) and ownership matches the daemon or root user. Any group- or
   world-accessible private key (`0644`, `0640`, `0660`, etc.) is flagged as
   CRITICAL — remediate with `chmod 0600 <key>` (after explicit user
   confirmation) and consider rotating the key if it was world-readable on a
   multi-user host.
4. If the private key is passphrase-encrypted (`encrypted_key == true`), the
   helper fails fast without hanging on a TTY prompt; verify whether the target
   service supports unattended restarts or requires a key decrypt/systemd
   credential workflow.

### 4. Symlink-safe directory inventory (`scan-dir`)

When auditing all certificates and keys under a host directory:

1. Run `./scripts/tls-inspect.sh scan-dir --dir <directory> --warn-days 30 --crit-days 7 --json`.
2. The scanner rejects symlinked scan roots and never follows symlinked
   subdirectories or files (`followlinks=False`), preventing traversal escapes
   or infinite directory loops while reporting `skipped_symlinks`.
3. Private key files (`.key` or PEM files containing private key blocks) are
   audited for permissions ONLY — their contents are never logged or emitted.

### 5. Live TLS endpoint audit (`endpoint`)

After verifying files on disk (or when triaging a remote/local port mismatch
where the running daemon has not reloaded the new certificate):

1. Run `./scripts/tls-inspect.sh endpoint --host <host> --port <port> [--sni <fqdn>] [--ca-file <ca.pem>] --json`.
2. Compare the live leaf `sha256_fingerprint` and `not_after` against the
   on-disk certificate from `cert-inspect` to detect stale in-memory certs
   awaiting a graceful reload.
3. Flag deprecated TLS protocols (`SSLv3`, `TLSv1`, `TLSv1.1`), weak ciphers,
   untrusted chains (`verify_return_code != 0`), missing intermediate chains,
   and SNI hostname mismatches.

### 6. ACME renewal preflight (`renewal-preflight`)

Before renewing certificates via `certbot` or `acme.sh`:

1. Run `./scripts/tls-inspect.sh renewal-preflight [--renewal-dir /etc/letsencrypt/renewal] [--cert <path>] --json`.
2. Review detected ACME clients, renewal config parameters (authenticator,
   installer, certificate paths, ACME directory URL), and credentials file
   permissions (credentials files referenced by `dns_*_credentials` are checked
   for `mode & 0o077 == 0` without ever reading or printing their contents).
3. Recommend a dry-run test before live renewal:
   - Certbot: `sudo certbot renew --dry-run`
   - acme.sh: `acme.sh --renew -d <domain> --staging`
4. Obtain explicit user confirmation before executing any live renewal,
   deploy hook, or service reload.

### 7. Safe zero-downtime service reload

Always walk through `references/renewal-safety-checklist.md` before deploying a
renewed certificate or reloading a TLS-terminating service:

1. Stage the new `fullchain.pem` and `privkey.pem` atomically with strict key
   permissions (`0600`) and verified ownership.
2. Run `cert-inspect`, `chain-verify`, and `key-match` against the staged files.
3. Run the service's native config syntax test (`nginx -t`, `haproxy -c -f ...`,
   `apachectl configtest`, `envoy --mode validate`) as a hard gate.
4. Prefer graceful `reload` (`systemctl reload nginx`) over `restart` after
   explicit user confirmation.
5. Verify the live handshake with `./scripts/tls-inspect.sh endpoint` and check
   service logs for TLS/key errors.

---

## References

- `references/diagnostics-quickref.md` — OpenSSL, ACME, and helper script
  command quick reference plus common TLS failure signatures
- `references/renewal-safety-checklist.md` — Step-by-step pre-renewal,
  staging, zero-downtime reload, post-check, rollback, and hard-refusal rules
