# Defaults and why

This page lists every default tiny-pki ships with, the guidance behind it, and how to override it. It is the output of the defaults audit ([#32](https://github.com/the-hcma/tiny-pki/issues/32)). Constants are exported from `tiny_pki` unless noted.

## Keys and signatures

| Setting | Default | Override | Rationale |
| --- | --- | --- | --- |
| Key type | RSA (`DEFAULT_KEY_TYPE`) | `key_type="ec-p384"` or `"ec-p256"` / `--key-type ec-p384` or `ec-p256` | RSA fails safe on devices with weak random number generators; an ECDSA signature made with a repeated or predictable nonce leaks the key. EC keys are smaller and much faster to generate; choose them (P-384 for new ones) when every client is modern (see [security.md](./security.md#key-types-sizes-and-validity)). |
| CA key size | 4096-bit RSA (`DEFAULT_CA_KEY_SIZE`) | `key_size=` / `--key-size` | The CA outlives its leaves by years. NIST SP 800-57 accepts 2048-bit RSA only through 2030, so the long-lived key gets the most headroom. |
| Leaf key size | 3072-bit RSA (`DEFAULT_LEAF_KEY_SIZE`) | `key_size=` / `--key-size` | About 128-bit security (NIST SP 800-57), acceptable past 2030, and still fast on phones. |
| Allowed key sizes | 2048, 3072, 4096 (`ALLOWED_KEY_SIZES`) | none | Smaller keys are broken or deprecated; larger ones cost a lot and add little. 2048 remains for constrained or legacy clients. |
| ECDSA curve | NIST P-384 or P-256 (`KEY_TYPES`) | `key_type="ec-p384"` or `"ec-p256"` / `--key-type` | Use P-384 (about 192-bit security) for new keys; P-256 (about 128-bit) is [deprecated](./security.md#p-256-is-deprecated) and stays readable for what already uses it. Ed25519 has poor client-certificate support on phones. |
| Public exponent | 65537 | none | The only value interoperable stacks expect (RFC 8017, NIST SP 800-56B). |
| Signature hash | SHA-256, or SHA-384 when the signing key is P-384 (certificates, CRLs and OCSP responses; RSA PKCS#1 v1.5 or ECDSA) | none | CA/B Forum Baseline Requirements minimum, with the hash matched to the curve; universally supported. |
| Serial numbers | 159 random bits (`x509.random_serial_number()`) | none | Baseline Requirements require at least 64 bits of CSPRNG output; unpredictable serials block chosen-prefix collision attacks. |

## Lifetimes

| Setting | Default | Cap | Override | Rationale |
| --- | --- | --- | --- | --- |
| CA validity | 3650 days (`DEFAULT_CA_VALIDITY_DAYS`) | 36500 days (`MAX_VALIDITY_DAYS`) | `validity_days=` / `--days` | Re-installing a root on every device is expensive, so a private root lasts about ten years. Leaves may not outlive it. |
| Intermediate CA validity | 1825 days (`DEFAULT_INTERMEDIATE_VALIDITY_DAYS`) | the issuer's `notAfter` | `validity_days=` / `--days` | Half the root's default, so an intermediate can be renewed (and its key rotated) without replacing the root on devices; it may not outlive its issuer. |
| Server validity | 90 days (`DEFAULT_SERVER_VALIDITY_DAYS`) | 200 days (`MAX_SERVER_VALIDITY_DAYS`); 36500 even with the override | `allow_long_validity=True` / `--allow-long-validity` | Let's Encrypt issues 90-day certificates. CA/B Forum SC-081 caps public TLS at 200 days from 2026-03-15, falling to 100 (2027) and 47 (2029). |
| Client validity | 397 days (`DEFAULT_CLIENT_VALIDITY_DAYS`) | 825 days (`MAX_CLIENT_VALIDITY_DAYS`); 36500 even with the override | `allow_long_validity=True` / `--allow-long-validity` | Client certificates are re-provisioned by hand on phones, so they get about a year (the pre-SC-081 public limit). The cap matches Apple's limit. |
| Apple warning | above 825 days (`APPLE_MAX_SERVER_VALIDITY_DAYS`) | n/a | n/a | iOS and macOS reject TLS server certificates valid for more than 825 days, even from private CAs. tiny-pki emits `TinyPkiWarning` when a bypass goes past it. |
| Leaf outliving CA | rejected | n/a | none | A leaf that expires after its CA fails validation for its last stretch. `TinyPkiError` says which `validity_days` still fits, or tells you to renew the CA. |
| Clock-skew backdate | 5 minutes (`CLOCK_SKEW_BACKDATE`) | n/a | none | `notBefore` and a CRL's `lastUpdate` are backdated so devices with slightly slow clocks accept fresh artifacts. The whole window shifts, so the encoded lifetime still equals `validity_days`. |
| CRL `nextUpdate` | 7 days (`DEFAULT_CRL_VALIDITY_DAYS`) | 36500 days (`MAX_VALIDITY_DAYS`) for `generate_crl`; 365 days (`MAX_STORE_CRL_VALIDITY_DAYS`) for a store | `validity_days=` on `generate_crl`; for a store, `init --crl-days N` or `crl --days N` (`CertificateStore.set_crl_validity_days`), saved in `ca/crldays` and used by every republish, including the ones `create`, `revoke` and `delete` do | nginx rejects **every** client once the CRL passes `nextUpdate`, so the lifetime is how long a broken refresh timer can go unnoticed before mTLS goes down. It is also the longest a relying party that misses a republish can keep trusting a revoked certificate. Shorter means fresher revocation but less slack for a failed refresh. The 7-day default assumes a daily timer you monitor (`check --crl-renewal 1d` flags a lifetime under twice the interval); raise it with `crl --days 30` for a weekly or manual refresh. A store without `ca/crldays` that already has a CRL (one created without `--crl-days` and never changed with `crl --days`, such as a store on the old 30-day default with a weekly timer) keeps that CRL's lifetime: its next publish writes it to `ca/crldays`, so only new stores get 7 days. `crl --days 7` opts such a store in once its timer runs daily. |
| OCSP response `nextUpdate` | 7 days (`DEFAULT_OCSP_VALIDITY_DAYS`) | 30 days (`MAX_OCSP_VALIDITY_DAYS`) | `validity_days=` on `generate_ocsp_response*`; for a store, `ocsp --days N` (`CertificateStore.publish_ocsp(validity_days=N)`), saved in `ca/ocspdays` | A stapled response is refreshed on every CRL publish, so its lifetime only matters when the refresh stops: it is how long a server can keep stapling a stale `good`. A week gives a daily timer plenty of slack. |
| Expiry warning window | one third of the lifetime | 30 days for leaves (`MAX_LEAF_WARNING_DAYS`), 180 days for the CA (`MAX_CA_WARNING_DAYS`), uncapped for CRLs | `within=` / `by=` on `check_certificate` and `check_crl` | Let's Encrypt renews at a third of the lifetime remaining. The CA gets a longer runway because replacing it means re-installing the root on every device. |

## Names

| Setting | Default | Rationale |
| --- | --- | --- |
| Subject CN / O | trimmed; control, format, private-use, and separator characters rejected; 64 characters max. Leaf CNs also refuse the RFC 4514 special characters `, + = " < > ;` and a leading `#` (`allow_dn_special_chars=True` / `--allow-dn-special-chars` overrides) | RFC 5280 upper bounds. Invisible characters let two different names look identical, and DN special characters let a CN look like another identity in the `$ssl_client_s_dn` string relying parties match. |
| DNS SANs | lowercased, trailing dot stripped, IDNs converted to punycode, LDH labels, wildcard only as the whole leftmost label with at least two labels after it | RFC 1035/5890/6125 and the Baseline Requirements. Matching is done on the A-label form. |
| IP SANs | canonicalized; scope IDs and CIDR ranges rejected | An IP SAN names exactly one address. |
| URL SANs | rejected | A pasted `https://…` never matches a hostname. |
| CN as SAN | a host-like CN missing from the SANs is added, with a warning (the CLI asks first, or add `--yes` / `--no-cn-san`); on a name-constrained CA with no subtree for the CN's type it is left out, with a warning, when that is safe: a single-label CN such as `router` on an IP-only CA, or an IP CN on a DNS-only CA. A dotted DNS CN such as `google.com` on an IP-only CA is refused instead, because OpenSSL checks it against the DNS constraints | Browsers ignore the CN (RFC 6125); forgetting to repeat it in the SANs is the most common private-CA mistake. |

## CA constraints and CRLs

| Setting | Default | Rationale |
| --- | --- | --- |
| `BasicConstraints` | `ca=True, path_length=0` (critical); `path_length=1` with `path_length=1` / `init --path-length 1`; intermediates always `path_length=0` | A CA signs leaves only unless you ask for a root that signs intermediates, and an intermediate can never mint further CAs, so a chain is at most root, intermediate, leaf. |
| Name constraints | off; `permitted_subtrees=` / `init --permit` adds critical `NameConstraints` | Limits what a stolen CA key can impersonate, but only for the name types you list: constrain both DNS and IP (see [security.md](./security.md)). tiny-pki also refuses to issue leaves outside the constraints. |
| CRL extensions | `CRLNumber` (microseconds since the epoch; the CLI store also records the last number in `ca/crlnumber` and never goes below `last + 1`) and `AuthorityKeyIdentifier` | RFC 5280 requires both. A monotonic number lets clients discard older CRLs. |

## Secrets and bundles

| Setting | Default | Override | Rationale |
| --- | --- | --- | --- |
| PKCS#12 encryption | AES-256-CBC, PBKDF2-HMAC-SHA256, HMAC-SHA256 MAC | `legacy=True` / `export p12 --legacy` (3DES, SHA-1 MAC) | Modern, widely supported format. Legacy mode is only for older Android or Apple keychains. |
| PKCS#12 password | at least 16 bytes (`MIN_PKCS12_PASSWORD_LENGTH`) | none | The bundle can be attacked offline. The CLI never takes it as an argument (visible in history and `ps`). It prompts twice, or reads `--password-file` and then offers to delete the file. |
| Fernet secret | at least 32 characters (`tiny_pki.secrets.MIN_SECRET_LENGTH`) | none | The key is HKDF-SHA256 of the secret with the `DEFAULT_INFO` label (`info=None` reads legacy `sha256(secret)` tokens), with no stretching, so the secret must already be high-entropy (Django's `SECRET_KEY` is 50). Decryption accepts shorter secrets so you can rotate off them. |
| On-disk keys (CLI store) | mode `0600` from creation | none | No window where the file is world-readable. |
