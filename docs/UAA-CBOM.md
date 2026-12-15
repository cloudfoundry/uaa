# UAA Cryptography Bill of Materials (CBOM)

UAA can describe its configured cryptography as a Cryptography Bill of Materials (CBOM), in
[CycloneDX 1.7](https://cyclonedx.org/capabilities/cbom/) JSON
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
uaa target https://uaa.example.com
uaa get-client-credentials-token admin -s "$ADMIN_SECRET"
uaa curl /cbom -H 'Accept: application/json'
```

The default response is `application/vnd.cyclonedx+json;version=1.7`. You can also request `application/json`.
UAA returns `406 Not Acceptable` if you request only an unsupported CycloneDX version. Successful responses
include `Cache-Control: no-store`.

## Who can read it

Send the bearer token in the `Authorization` header.

| Caller | Result |
|--------|--------|
| `uaa.admin` token issued by the default zone, request to the default zone | `200` |
| No token | `401` |
| Token without `uaa.admin` | `403` |
| A zone's own `uaa.admin` token, request to that zone | `403` |
| Default-zone `uaa.admin` token sent to a recognized tenant hostname or enabled `/z/<subdomain>/cbom` route | `401` (wrong issuer) |
| Default-zone `uaa.admin` token with `X-Identity-Zone-Id` set to another zone | `404` |
| Default-zone `uaa.admin` token while `uaa.cbom.enabled` is `false` | `404` |

Each successful read is written to the audit log as `CryptoInventoryRead`, with the caller and the number of
entries. The CBOM itself is not logged.

## What it contains

The inventory includes enabled and disabled identity zones.

- **Token signing keys** include the key ID, type, size in bits, and JWS algorithm. UAA reports the legacy
  `jwt.token.signing-key` when it supplies the default zone's key. A selected signing key in a disabled zone
  has `state: suspended`. A key kept for verification has `state: deactivated`.
- **Token signing certificates**, if configured: subject, issuer, validity dates, signature algorithm and a reference to
  the subject public key.
- **SAML signing keys and certificates** include the key size, active key, subject, issuer, and validity dates.
  Certificate-only credentials are listed as certificates and public keys with usage `saml-verification`.
  Unreadable verification certificates are listed in metadata under `uaa:saml-verification-certificate-unreadable`.
  A zone without keys inherits the default zone's stored SAML keys, then falls back to UAA-wide SAML settings,
  including the legacy service-provider credential if configured.
- **Client JWT verification keys** from inline RSA or EC JWKS include client ID, key ID when present, type, size,
  curve when applicable, and known JWS algorithm when specified and compatible with the key. Clients whose keys come from
  a remote JWKS source appear in `metadata.properties` under `uaa:client-jwks-uri-configured`. UAA does not fetch
  the JWKS or include its URL in the CBOM. Unreadable inline key sets appear under `uaa:client-jwt-keys-unreadable`.

For the whole UAA:

- the SAML XML signature and digest algorithms (`login.saml.signatureAlgorithm`)
- bcrypt and its cost factor, used for user passwords and client secrets
- Bouncy Castle FIPS, the provider UAA explicitly selects for RSA and EC JWT signing. HMAC uses JCA provider
  selection. The `uaa:fips-approved-only-mode-on-reporting-thread` value describes the request thread and
  is `unknown` if UAA cannot read it.

Zone entries carry `uaa:zone-id`, `uaa:zone-active`, and `uaa:zone-subdomain` when the subdomain is nonempty.
Inherited credentials and disabled zones are listed in `metadata.properties`.

RSA and EC JWS entries report a `classicalSecurityLevel`: the lower of the key's strength and the hash's collision
resistance (NIST SP 800-57 Part 1). An 8192-bit RSA key used with RS256 is 128, because SHA-256 is the limit. An
algorithm the CBOM does not recognize has no `classicalSecurityLevel`.
Their `nistQuantumSecurityLevel` is `0`, meaning they meet none of the NIST post-quantum security categories.

## How to read it

Filter keys by `uaa:usage` and `uaa:zone-id` to find active token signing keys, client keys pinned to a particular
signing algorithm, or SAML certificates nearing expiry. Follow `uaa:usage-algorithm-ref`
and each `ref` in a certificate's `relatedCryptographicAssets` to the matching `bom-ref`.
The certificate links identify its signature algorithm and subject public key. CycloneDX reserves `algorithmRef`
for key generation. References work independently of component order.
The default zone and the UAA-wide SAML configuration can describe the same configured credential.
For client JWT keys without a usage algorithm reference, `uaa:jws-algorithm-status` tells you whether the JWK leaves the
algorithm unpinned or declares one the CBOM could not map to that key.

## Key metadata

The CBOM describes keys by their metadata. Inline client public-key references use JWK thumbprints. Raw private and
public keys, HMAC secrets, passphrases and client secrets stay out of the inventory.

## Not covered yet

- Keys UAA trusts from external OIDC and SAML identity providers and keys served by remote client JWKS endpoints
- Federated client JWT credentials configured through `jwt_creds`
- SAML decryption usage. UAA can also use a SAML credential to decrypt incoming SAML data.
- TLS: in Cloud Foundry, TLS ends at the router, so UAA cannot report it
- A per-zone view for zone administrators (`zones.<id>.admin`). Every zone entry already carries
  `uaa:zone-id`, so this would filter the same document.
