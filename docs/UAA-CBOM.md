# UAA Cryptography Bill of Materials (CBOM)

UAA can describe the cryptography it is using right now as a Cryptography Bill of Materials (CBOM), in
[CycloneDX 1.6](https://cyclonedx.org/capabilities/cbom/) JSON
([ECMA-424](https://ecma-international.org/publications-and-standards/standards/ecma-424/)). Operators can use it to
see which algorithms and key sizes are in use across all identity zones, for example to plan the move to
post-quantum signatures.

This is a prototype. The format of the `uaa:` properties may change.

## Enable it

The endpoint is off by default. Turn it on in `uaa.yml`:

```yaml
uaa:
  cbom:
    enabled: true
```

## Read it

```bash
uaac target https://uaa.example.com
uaac token client get admin -s "$ADMIN_SECRET"
uaac curl /cbom
```

The response is `application/vnd.cyclonedx+json` (or `application/json` if asked for) with `Cache-Control: no-store`.

## Who can read it

The CBOM tells an attacker which keys are weakest, so access is narrow:

| Caller | Result |
|--------|--------|
| `uaa.admin` token issued by the default zone, request to the default zone | `200` |
| No token | `401` |
| Token without `uaa.admin` | `403` |
| A zone's own `uaa.admin` token, request to that zone | `403` |
| Default-zone `uaa.admin` token sent to another zone's host name or `/z/<subdomain>/cbom` | `401` (wrong issuer) |
| Default-zone `uaa.admin` token with `X-Identity-Zone-Id` set to another zone | `404` |
| Default-zone `uaa.admin` token while `uaa.cbom.enabled` is `false` | `404` |

Each successful read is written to the audit log as `CryptoInventoryRead`, with the caller and the number of
entries. The CBOM itself is not logged.

## What it contains

For every identity zone:

- **Token signing keys**: key ID, key type, size in bits, the JWS algorithm it signs with, and whether it is the
  active signing key (`state: active`) or kept only to verify older tokens (`state: deactivated`).
- **Token signing certificates**, if configured: subject, issuer, validity dates and signature algorithm.
- **SAML signing keys and certificates**: size, active key, subject, issuer, validity dates.

For the whole UAA:

- the SAML XML signature and digest algorithms (`login.saml.signatureAlgorithm`)
- bcrypt and its cost factor, used for user passwords and client secrets
- the JCA provider used for token signatures (Bouncy Castle FIPS), its version and whether it runs in
  FIPS approved-only mode

Every entry about a zone carries the properties `uaa:zone-id` and `uaa:zone-subdomain`. Zones that use the
default zone's token keys, or the UAA-wide SAML keys, are listed in `metadata.properties`.

Each algorithm entry carries `classicalSecurityLevel` (from NIST SP 800-57 Part 1 for RSA and EC key sizes) and
`nistQuantumSecurityLevel`. RSA and EC are `0`: a large quantum computer would break them. HMAC and bcrypt have no
single standard number, so these fields are left out for them.

## What it never contains

No private key, HMAC secret, passphrase, client secret or public key value. Keys are described by their type and
size only.

## Not covered yet

- Keys UAA trusts from external OIDC and SAML identity providers, and client `private_key_jwt` keys
- TLS: in Cloud Foundry, TLS ends at the router, so UAA cannot report it
- A per-zone view for zone administrators (`zones.<id>.admin`). Every zone entry already carries
  `uaa:zone-id`, so this would filter the same document.
