# TLS Certificate Diagnostics Quick Reference

Read-only command reference for day-2 X.509/TLS certificate inspection, chain
validation, private-key correspondence checks, live endpoint handshakes, and
ACME renewal triage. Never print or log private key PEM contents, passphrases,
ACME account keys, or DNS API tokens.

## Built-in diagnostic helper (`scripts/tls-inspect.sh`)

| Task | Command |
| :--- | :--- |
| Inspect cert expiry, `notBefore`, SANs, key size, sig alg | `./scripts/tls-inspect.sh cert-inspect --cert <path> [--hostname <fqdn>] [--json]` |
| Verify full-chain order & CA trust | `./scripts/tls-inspect.sh chain-verify --cert <fullchain> [--chain <chain>] [--ca-file <ca>] [--hostname <fqdn>] [--json]` |
| Verify cert/key match + key permissions | `./scripts/tls-inspect.sh key-match --cert <cert> --key <key> [--json]` |
| Symlink-safe directory cert & key audit | `./scripts/tls-inspect.sh scan-dir --dir <dir> [--warn-days 30] [--crit-days 7] [--json]` |
| Live TLS endpoint protocol, cipher & chain | `./scripts/tls-inspect.sh endpoint --host <host> [--port 443] [--sni <fqdn>] [--json]` |
| ACME (`certbot`/`acme.sh`) renewal preflight | `./scripts/tls-inspect.sh renewal-preflight [--renewal-dir /etc/letsencrypt/renewal] [--cert <path>] [--json]` |
| Consolidated audit summary | `./scripts/tls-inspect.sh summary [--cert <cert>] [--key <key>] [--dir <dir>] [--host <host>] [--json]` |

## Equivalent read-only OpenSSL & OS commands

Always set `LC_ALL=C` when parsing output, pass bounded timeouts (`timeout 10`),
and separate file arguments cleanly.

| Check | Read-only command |
| :--- | :--- |
| Subject, issuer, dates, serial, SHA-256 fingerprint | `LC_ALL=C openssl x509 -in <cert> -noout -subject -issuer -dates -serial -fingerprint -sha256 -nameopt RFC2253` |
| Extensions (SAN, Basic Constraints, Key Usage) | `LC_ALL=C openssl x509 -in <cert> -noout -text -certopt no_sigdump` |
| Public-key SHA-256 from certificate (safe) | `openssl x509 -in <cert> -pubkey -noout \| openssl pkey -pubin -outform DER \| sha256sum` |
| Public-key SHA-256 from private key (safe, never prints key) | `openssl pkey -in <key> -pubout -passin pass: \| openssl pkey -pubin -outform DER \| sha256sum` |
| Verify leaf + intermediate chain against CA store | `LC_ALL=C openssl verify -untrusted <chain.pem> <leaf.pem>` |
| Verify against custom CA + hostname | `LC_ALL=C openssl verify -CAfile <ca.pem> -verify_hostname <fqdn> <fullchain.pem>` |
| Live TLS handshake with SNI (non-interactive EOF) | `timeout 10 openssl s_client -connect <host>:443 -servername <fqdn> -showcerts </dev/null` |
| Check private key permissions & ownership | `stat -c '%a %U:%G %n' <privkey.pem>` |
| Check host clock sync (`notBefore` issues) | `timedatectl status` |
| List Certbot managed certs (read-only) | `certbot certificates` |
| List acme.sh managed certs (read-only) | `acme.sh --list` |

## Common TLS failure signatures

| Symptom / OpenSSL error | Likely root cause | First diagnostic step |
| :--- | :--- | :--- |
| `certificate has expired` (`CERT_HAS_EXPIRED`) | Leaf or intermediate `notAfter` is in the past, or daemon not reloaded after renewal | Compare `cert-inspect` on disk vs `endpoint` live fingerprint |
| `certificate is not yet valid` | Leaf/intermediate `notBefore` is in the future or host clock is skewed | Check `not_before` in `cert-inspect` and verify `timedatectl status` |
| `unable to get local issuer certificate` / `unable to verify the first certificate` | Missing intermediate cert in server `fullchain.pem` or private CA missing from trust store | Run `chain-verify` to inspect chain order and intermediate linkage |
| `self-signed certificate` / `self-signed certificate in certificate chain` | Self-signed leaf deployed in prod, or custom root not trusted by client | Check `self_signed` and `issuer` via `cert-inspect` / `chain-verify` |
| `Hostname/IP does not match certificate's altnames` | Requested SNI/host absent from SANs, or multi-level subdomain against single-label wildcard `*.example.com` | Run `cert-inspect --hostname <fqdn>` and `endpoint --sni <fqdn>` |
| `key values mismatch` / `SSL_CTX_use_PrivateKey_file` | Deployed certificate does not match configured private key | Run `key-match --cert <cert> --key <key>` before reloading |
| `tlsv1 alert protocol version` / `unsupported protocol` | Client or server negotiating deprecated TLSv1.0/TLSv1.1 or incompatible TLS 1.3 cipher | Run `endpoint` to inspect negotiated `protocol` and `cipher` |
| `wrong version number` | Connecting TLS to a plaintext HTTP port or misconfigured `listen ... ssl` | Verify target port and listener config on the service |
