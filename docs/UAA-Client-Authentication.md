# UAA Client Authentication

UAA acts as an OAuth2 / OIDC server, and this requires the separate authentication of users and clients. This document
focuses on
the clients and in detail on the key-based client authentication because this has special behaviors.
In [RFC 6749](https://www.rfc-editor.org/rfc/rfc6749#section-2.3.1) the password of a client is specified as so-called
secret (parameter client_secret). Its possession
or better the process of checking its possession means the authentication process.

The secrets can be passed to a server in different ways. It can happen through the HTTP header and/or the body. In the
case that an Authorization header is used,
the encoding of the secret needs to be done according to the RFC 6749. UAA fixed this behavior with <https://github.com/cloudfoundry/uaa/issues/778>.
The OIDC standard defines additional authentication mechanisms, see [section 9](https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication).
The usage of secrets via client_secret_basic and client_secret_post is straightforward to set up and to use, however, if
system-to-system communication is
in use, this can be a security problem because it will be hard to change secrets in running systems. The use of many
secrets is not
supported, also because the check can only be done sequentially. The exchange of a secret is a security problem in
itself. Therefore, the newer
standards define token-based authentication mechanisms for OAuth2 clients. They are:

* private_key_jwt [OIDC core standard](https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication) and
  [RFC 7523 from OAuth2 standard](https://www.rfc-editor.org/info/rfc7523)
* tls_client_auth [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705)

## Client administration API and CSRF

The `/oauth/clients/**` administration endpoints use stateless OAuth2 authentication, not login sessions or
HTTP Basic credentials. Send an access token with the required client-management scopes in an
`Authorization: Bearer <token>` header. These explicitly authenticated requests do not require a CSRF token.
The access token is still validated, and an invalid bearer header does not fall back to a login session.

For state-changing requests without a nonempty bearer header, CSRF protection is enabled. Legacy callers using
only the `access_token` request parameter must also supply the `X-Uaa-Csrf` cookie (named `__Host-X-Uaa-Csrf`
over HTTPS) and its matching value in the `X-CSRF-TOKEN` header or `X-Uaa-Csrf` request parameter.
Missing or mismatched CSRF tokens result in HTTP 403. Prefer the bearer header instead of sending access tokens
in request parameters. Read-only requests do not require a CSRF token, but still require OAuth2 authentication.
The CSRF token alone never authorizes a request.

## Client-secret rotation metadata

`GET /oauth/clients/{client_id}/secret` returns metadata for each active client secret in the current identity zone.
Send a bearer token with `clients.read`, `clients.admin`, or the appropriate zone/UAA admin authority.
The response contains no secrets or password hashes:

```json
[
  {"id": "4e5aafc0-9b09-4f82-8a32-877f94cd9aaf", "activated_at": null},
  {"id": "4f9326b1-0682-44a5-9bea-e5e9dd2b13eb", "activated_at": 1797508800000}
]
```

Each `id` is an opaque identifier, stable while that secret remains active. `activated_at` is its activation time
in Unix epoch milliseconds. Secrets created before metadata tracking have an explicit `null` activation time;
UAA assigns and persists their identifiers on first inspection or rotation, without guessing their age.
A client with no secret returns `[]`. The array length gives the active secret count (up to two).

Metadata follows the existing `PUT /oauth/clients/{client_id}/secret` rotation operations:

* `ADD` retains the existing entry and appends a new one with a new identifier. A different secret gets a new activation
  time; a duplicate inherits the existing activation time, including `null` when the age is unknown.
* `DELETE` removes the first entry and keeps the second entry's identifier and activation time.
* `UPDATE` replaces the active secrets with one new entry. If the supplied secret is already active, its existing
  identifier and activation time are retained.

The same tracking applies to client creation (including `secondary_client_secret`), bootstrap, and batch secret changes.
Bootstrap replacements of a configured secret pair are atomic; either retained secret keeps its identifier and age,
including when the pair is reordered.
Duplicate values keep distinct identifiers but share the earliest activation time among matching active secrets.
If any matching active secret has an unknown age, the shared activation time remains `null`. This also applies when
replacing a single secret with a duplicate pair, so deleting the original entry cannot make the credential appear younger.
Unrelated client updates do not change secret metadata. Metadata cannot be supplied or overwritten through the API;
identifiers are neither authentication credentials nor delete selectors. Client `lastModified` describes client
configuration changes, not credential age; use `activated_at` to decide when to rotate.

Secret hashes and metadata are stored atomically. Concurrent changes retry against the current state; after five
conflicts UAA returns HTTP 409, and the caller can retry. A read is a snapshot; another request can rotate secrets
after it completes. An unknown client returns HTTP 404, and insufficient scope returns HTTP 403.
Batch transactions lock the current secret state until commit or rollback, including with MySQL's default
repeatable-read isolation.
During a rolling upgrade, changes made by older nodes have unknown activation times; retained hashes keep their metadata.

## New methods

The new methods are based on asymmetric trust relation, so that the keys are divided into a private and a public one.
The private key should never leave
the original system, but only the public key should be exchanged.

### private_key_jwt (Partly finished)

The standard private_key_jwt is similar to the existing JWT bearer flow, but JWT bearer is for user principle
propagation, whereas private_key_jwt
is used for client authentication only. The used technics are similar and therefore the trust model is similar. Both
usages are specified in the same
[RFC 7523](https://www.rfc-editor.org/rfc/rfc7523.txt). The JWT bearer trust is based on parameters tokenKey and/or
tokenKeyUrl parameter, part of the
identity providers configuration section. The signature check of a client jwt can be verified with a set
of public keys, and this set can contain many keys because each key has its own kid (key id). The keys can be stored in
UAA's own persistency or with
a dynamic token key URI. OIDC has defined the parameter jwks_uri for this already. The structure of the keys is defined
with [RFC 7517](https://datatracker.ietf.org/doc/html/rfc7517).
UAA provides its own jwks_uri with endpoint /token_keys. The content of this endpoint is [JWKS](https://datatracker.ietf.org/doc/html/rfc7517#section-5).

The content of the JWT (parameter client_assertion) can be different. The standards define the difference. The
[OIDC core standard](https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication)
 simplifies the structure so that issuer and subject are the client_id of the authenticated OAuth2 client. The key
 rotation is supported with
jwks_uri, which retrieves the JWK. You can only have one JWKS_URI by the client. For the
[RFC 7523 from OAuth2 standard](https://www.rfc-editor.org/info/rfc7523) the
structure is more complex, but with seperated issuer and subject there can be more than one entry of federated credential.

The new parameters for JWKS Trust in UAA clients are:

* jwks_uri
* jwks

A key set that is sent to UAA must not contain the same `kid` twice (also not with the same key); such a request is
answered with 400. This holds for the `jwks` field, for `PUT /oauth/clients/{id}/clientjwt`, and for a `jwks` inside a
raw `client_jwt_config` on create (also when it is sent in the `additionalInformation` of the request) and on an update
that changes the value (`PUT /oauth/clients/{id}`, `PUT /oauth/clients/tx` and the update action of
`POST /oauth/clients/tx/modify`). A stored value that was saved earlier is not affected, and sending it back unchanged
is accepted. A key set that is read from a `jwks_uri` or configured for a client in `uaa.yml` keeps the last key of a
repeated `kid`, as before.
The key set of a client is changed with `PUT /oauth/clients/{id}/clientjwt` (requiring `clients.trust`, `clients.admin`
or the appropriate zone-admin authority). The response lists the key ids (`kids`), the `jwks_uri` and the federated
credentials (`jwt_creds`) of the client as stored when the request finished, the same as a read of the client returns,
except that the `jwks_uri` is listed without user information (`user:password@`). Unicode characters and existing percent
escapes in the stored path and query are retained. The `jwks_uri` is omitted when the client has none.
Changes of one client that arrive at the same time can replace each other; a caller compares the lists
with the state it wants and sends the change again if needed. A `kid` confirms the key id, not the key: `ADD` keeps a
key that is already stored under the same `kid`, and `UPDATE` replaces it. `ADD` also keeps a stored `jwks_uri`, and
`UPDATE` replaces it. A delete of a federated credential also removes it from `jwt_creds` in the additional information
of the client, where older UAA versions kept federated credentials. A federated-credential delete updates both stores
atomically, so concurrent deletes cannot leave different deletions in the two stores and restore credentials when merged.
If either stored value changes after the read, the delete reads both values again and reapplies the deletion, for up to
five attempts. Continued conflicts return HTTP `409 Conflict` with error `conflict`; the request has applied no partial
deletion, and the caller can retry it. The delete keeps other credentials and any JWK set or `jwks_uri`.
A general update of a client, `PUT /oauth/clients/{id}`, changes `client_jwt_config`
and `jwt_creds` only for admin callers, callers with `clients.admin`, and callers with `clients.trust` for their own
client. For other callers the stored `client_jwt_config` string stays byte-for-byte unchanged, including repeated keys
and unknown fields. A value they send is ignored, also one that repeats a `kid`, and the update is answered with 200.
This also applies when the stored configuration cannot be read: other client fields can still be updated, and the
response retains the raw string but omits the derived `jwks`, `jwks_uri` and `jwt_creds` fields. A supplied
`client_jwt_config` that is not valid JSON is rejected with 400 for every caller.

This should allow continuous trust between UAA to UAA communication, e.g., using own UAA instances or within a UAA using
different zones.

The new parameter for federated Credentials in UAA clients is (Work in progress parameter):

* jwt_creds

Each entry of `jwt_creds` describes one trusted combination of issuer and subject:

| Parameter | Required | Description |
| --- | --- | --- |
| `iss` | yes | The issuer of the client assertion. Always compared verbatim, because it selects the key set the assertion is verified against. |
| `sub` | one of `sub` or `sub_pattern` | The subject of the client assertion, compared verbatim. |
| `sub_pattern` | one of `sub` or `sub_pattern` | A subject pattern, see below. Do not supply it with `sub`; if both fields are present, their values must be identical. |
| `aud` | no | The expected audience. Defaults to the token endpoint of the UAA. |

#### Subject patterns

Some issuers derive the subject from the context the token was requested in. GitLab, for
example, issues `project_path:myteam/deploy:ref_type:branch:ref:main`, where the last component
is the branch, and GitHub issues `repo:octo-org/octo-repo:environment:Production`. Configuring
one credential per branch or environment does not scale and runs into the limit of ten
credentials per client, so `sub_pattern` accepts a wildcard instead:

```json
[{"iss":"https://gitlab.example.com","sub_pattern":"project_path:myteam/deploy:ref_type:branch:ref:*"}]
```

Subjects are structured by two separators, `:` between the claim components and `/` inside a
component that carries a path. A pattern has a wildcard for each:

| Wildcard | Matches | Use for |
| --- | --- | --- |
| `*` | one component, crossing neither `:` nor `/` | a group, a project, an environment |
| `**` | across `/` but never across `:` | a git ref, which may contain `/` |

For the pattern above, `…:ref:main` is accepted and `…:ref:main:extra` is not. A branch such as
`release/1.0` or `feature/nested` contains a `/`, so it needs `…:ref:**`. Every other character,
including `.`, is matched literally, and the pattern always has to match the whole subject.

The distinction matters where a component identifies who is calling. `repo:*:ref:refs/heads/main`
admits one repository, because `*` cannot cross the `/` between organisation and repository;
`repo:**:ref:refs/heads/main` would admit every repository of every organisation on that issuer.
Prefer `*` and reach for `**` only where the component genuinely holds a path.

A pattern must contain at least one wildcard and at least one component that is entirely
literal, so `*`, `a*` and `*:*` are rejected: they would authorise most of what the issuer can
assert. Patterns are limited to 256 characters and five `*` characters, so `**` counts as two.
The same length limit applies to the subject being matched, so a pattern does not match an
asserted subject longer than 256 characters.
Subject patterns use a non-backtracking matcher whose execution time is bounded by pattern
length multiplied by subject length, including for long subjects that nearly match overlapping
wildcards.

Only the subject can be a pattern. The issuer is always compared verbatim, and a pattern only
widens which subjects that one issuer may assert; the assertion is still rejected unless its
signature verifies against the key set of that issuer.

When deleting a credential, the subject is compared verbatim. Deleting `sub_pattern` removes the
credential stored under that pattern and does not remove the credentials it would match.

For compatibility during rolling upgrades, UAA persists and returns a pattern credential with
the pattern mirrored into `sub`. Submit only `sub_pattern` when registering a new pattern; if a
client sends both fields back, UAA accepts them only when their values are identical.

Do not register or activate subject patterns until every UAA node has been upgraded to a version
that supports `sub_pattern`. During a mixed-version rollout, an older node ignores
`sub_pattern` and compares the mirrored `sub` literally, so pattern-based authentication routed
to that node fails closed. An older node that rewrites the client JWT configuration can also
drop the unknown `sub_pattern` field and leave an exact credential. Complete the rollout before
updating clients to use subject patterns.

Before production activation, verify from the deployed UAA network that the configured issuer's
OIDC discovery document and JWKS are reachable, and test a signed assertion with a representative
dynamic subject. This exercises deployment-specific TLS trust, DNS, egress and issuer key-rotation
behavior that unit tests cannot reproduce.

### tls_client_auth ([RFC 8705](https://www.rfc-editor.org/rfc/rfc8705))

Mutual-TLS client authentication: a client presents an X.509 certificate at the TLS layer
instead of a `client_secret` or a signed JWT assertion. UAA validates the certificate against
a per-client trusted CA and, optionally, derives JWT claims from the certificate's subject
fields (e.g. mapping a Cloud Foundry app instance identity certificate to `app_guid`/
`space_guid`/`org_guid` claims).

The client is authenticated on the fixed dedicated endpoint, `/oauth/mtls/token`, rather than
the regular `/oauth/token`. A nonblank `tls-client-auth-ca` or valid `tls-client-auth-ca-ref` selects inbound mTLS
for a client, and configuring it is exclusive: the client must authenticate at
`/oauth/mtls/token` with its certificate, and every other credential path is refused, including
at the regular `/oauth/token` -- a client that keeps a `client_secret` alongside
`tls-client-auth-ca` cannot fall back to `client_secret_basic` there. This is deliberate:
allowing a dual path would let the same client obtain both certificate-bound and unbound
tokens, undermining the guarantee that a `tls-client-auth-ca`-configured client's tokens are
always certificate-bound.

The underlying TLS-layer change, however, is **connector-wide, not per-endpoint**: enabling
this feature (`uaa.mtls.enabled`) reconfigures the whole embedded Tomcat connector to request a
client certificate on *every* TLS handshake to this UAA instance (`certificateVerification=
optionalNoCA`; see `MtlsClientAuthTomcatCustomizer`), regardless of which path the request is
ultimately routed to. The request deliberately advertises an *empty* acceptable-issuer list
(`NoAcceptedIssuersTrustManager`), which tells the client that a certificate from any CA is
acceptable. Clients without a certificate respond with an empty `Certificate` message and are
unaffected. Clients that do have one may offer it on every connection; in particular, a browser
with client certificates installed (smart cards, corporate device certificates) can show a
certificate picker on UAA's login pages. Test this with your users' browsers before enabling
mTLS on a connector that also serves the login UI.

#### Deployment topology

UAA itself only ever sees the certificate presented by its *immediate* TLS peer -- whatever
that happens to be depends on how UAA is deployed:

* **Behind a Gorouter** with `forwarded_client_cert: sanitize_set` (the typical Cloud
  Foundry deployment): the Gorouter terminates the client's TLS connection, validates it, and
  forwards the client's certificate to UAA in the `X-Forwarded-Client-Cert` header over its own
  backend mTLS connection. Here, UAA's immediate TLS peer is the Gorouter itself, not the
  original client.
* **Direct connections**, e.g. an app connecting straight to UAA over BOSH DNS
  (`uaa.service.cf.internal`) where Application Security Groups permit it, bypassing the
  Gorouter entirely: UAA's immediate TLS peer *is* the original client.

`tls-client-auth-trusted-proxy-ca` determines which of the two topologies a *given client* uses --
the two are mutually exclusive per client, not two ways of satisfying the same requirement:

* **Not configured:** the client is direct-connection-only. UAA always authenticates it using the
  certificate its immediate TLS peer actually presented during the handshake, and never consults
  the `X-Forwarded-Client-Cert` header at all (even if one happens to be present -- e.g. noise
  from an unrelated proxy in the network path).
* **Configured:** the client is proxy-only. UAA requires the `X-Forwarded-Client-Cert` header to
  actually be present, and the genuine TLS peer must both validate against this CA and match
  `tls-client-auth-trusted-proxy-subject-dn` before UAA trusts the header-derived certificate.
  A direct connection (no header) is always
  rejected for this client, even if its own certificate happens to validate against the configured
  CA.

An operator who needs both a Gorouter-fronted access pattern and a direct-connection access
pattern for what is conceptually "the same" workload registers **two separate UAA clients** -- one
with `tls-client-auth-trusted-proxy-ca` set (proxy path) and one without it (direct path) -- rather
than expecting one client to accept either.

The proxy subject DN is mandatory whenever either proxy CA property is configured. CA validation alone would
also trust unrelated services issued certificates by a shared CA such as `service_cf_internal_ca`. Set the full
RFC 4514 subject DN of the proxy's backend client certificate, for example `CN=gorouter_backend_tls`; this is
separate from the workload's `tls_client_auth_subject_dn`. Missing or malformed proxy identities are rejected
at registration. Stored clients without a matching proxy identity fail authentication and cannot fall back to
direct connections.

#### Scoping a client to a specific org/space/app

Because Cloud Foundry's Diego instance-identity CA is shared across every app instance in a
foundation, any two clients configured with the same `tls-client-auth-ca` would otherwise
authenticate each other's certificates -- PKIX chain validation alone only proves a certificate
was issued by the configured CA, not that it belongs to *this* client specifically. RFC 8705
section 2.1.2 therefore requires the authorization server to compare a configured subject value
against the presented certificate.

**A client configuring `tls-client-auth-ca` must therefore also register exactly one expected
certificate subject value**, using one of the five RFC 8705 section 2.1.2 parameters. UAA rejects
the client otherwise, at registration and again at authentication time:

| Parameter | Matched against |
|-----------|-----------------|
| `tls_client_auth_subject_dn` | the certificate's subject DN, in RFC 4514 string form |
| `tls_client_auth_san_dns` | a `dNSName` subjectAltName entry |
| `tls_client_auth_san_uri` | a `uniformResourceIdentifier` subjectAltName entry |
| `tls_client_auth_san_ip` | an `iPAddress` subjectAltName entry, compared in binary form |
| `tls_client_auth_san_email` | an `rfc822Name` subjectAltName entry |

These are the IANA-registered client metadata names, spelled exactly as RFC 7591 dynamic client
registration sends them, so they use underscores rather than UAA's usual hyphens.

```yaml
tls-client-auth-ca: <instance-identity CA certificate PEM>
tls_client_auth_subject_dn: "CN=my-app,OU=space:<space-guid>,O=cloudfoundry"
```

Take the DN from the certificate itself rather than writing it by hand --
`openssl x509 -in cert.pem -noout -subject -nameopt RFC2253` prints exactly the form expected.
Comparison follows RFC 4517 `distinguishedNameMatch`: attribute-type case and whitespace around
separators are insignificant, but the order of the relative distinguished names is. Attribute types
may be written as keywords or OIDs (`CN=app` and `2.5.4.3=app` are the same DN), and types outside
the RFC 4514 short list, such as `SERIALNUMBER`, match the certificate's encoded value.
Malformed subject DNs, and DNs using unknown attribute keywords, are rejected during client creation,
updates, and `oauth.clients` bootstrap. The same rules apply to `tls-client-auth-trusted-proxy-subject-dn`.

UAA additionally offers `tls-client-auth-required-claims`, which constrains the certificate
further by matching values extracted through `tls-client-auth-claim-mappings`. That is a UAA
extension, not part of RFC 8705, and it does not substitute for the subject binding -- use it
*alongside* one, for example to pin a SAN-bound client to a particular CF space:

```yaml
tls_client_auth_san_dns: my-app.apps.internal
tls-client-auth-claim-mappings:
  - field: subject_ou
    pattern: "space:(.+)"
    claim: space_guid
tls-client-auth-required-claims:
  space_guid: <specific-space-guid>
```

An operator who needs two differently-scoped clients registers them as two separate UAA clients,
each with its own subject value.

#### Configuration

Per-client properties (set via the client-admin API, `oauth.clients` bootstrap, or the client
admin UI, alongside the client's other properties such as `authorized-grant-types`):

The mTLS token endpoint is fixed at `/oauth/mtls/token`; it is not configurable. A client opts
into mTLS by configuring a nonblank `tls-client-auth-ca` or a valid `tls-client-auth-ca-ref`.
The client must use that endpoint and
present a certificate whose chain validates to the configured CA; no separate
`token-endpoint-auth-method` property is used or supported.

| Property | Required | Description |
|----------|----------|--------------|
| `tls-client-auth-ca` | CA or reference required | PEM-encoded CA certificate. Mutually exclusive with `tls-client-auth-ca-ref`. Requests to `/oauth/mtls/token` authenticate with a presented leaf certificate only when it chains to this CA. |
| `tls-client-auth-ca-ref` | CA or reference required | Name of a CA bundle in this client's identity zone. Selects certificate-only authentication just like inline PEM; unknown or blank references are rejected. |
| `tls-client-auth-trusted-proxy-ca-ref` | no | Name of a bundle in this zone for the TLS proxy peer. Mutually exclusive with `tls-client-auth-trusted-proxy-ca`; the same proxy, XFCC and workload trust requirements apply. |
| `tls-client-auth-trusted-proxy-ca` | conditional | PEM-encoded CA certificate the Gorouter's own backend mTLS certificate must chain to. Configuring this switches the client to the Gorouter/XFCC-forwarding-only topology (requiring the `X-Forwarded-Client-Cert` header) -- see "Deployment topology" above. Leave unset for a direct-connection-only client. Requires `tls-client-auth-ca` or `tls-client-auth-ca-ref`: proxy trust alone is rejected at registration, and a stored client with proxy trust but no workload trust cannot authenticate. A present but null, blank, or non-string stored value fails authentication and token issuance rather than enabling direct authentication. |
| `tls-client-auth-trusted-proxy-subject-dn` | required with proxy CA or reference | Nonblank RFC 4514 subject DN identifying the genuine TLS proxy peer. UAA requires both this identity and the proxy CA chain to match before trusting XFCC. The comparison parses the DN, preserves RDN order and ignores insignificant formatting differences. A proxy subject without proxy CA trust is rejected. |
| one of `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip`, `tls_client_auth_san_email` | yes -- exactly one | The expected certificate subject value (RFC 8705 section 2.1.2). `tls_client_auth_san_ip` must be an IPv4 or IPv6 address literal, never a hostname (it is compared in binary form and is never resolved through DNS). Chain validation proves only that the CA issued the certificate; this is what identifies *this* client. See "Scoping a client" above. |
| `tls_client_certificate_bound_access_tokens` | no | [RFC 8705 section 3.4](https://www.rfc-editor.org/rfc/rfc8705#section-3.4) client metadata, named verbatim. `true` makes the access tokens issued to this client certificate-bound (`cnf.x5t#S256`) and requires a nonblank `tls-client-auth-ca` or valid `tls-client-auth-ca-ref`, and the subject binding. Registration is rejected without these prerequisites, whether or not mTLS is enabled; stored clients cannot fall back to secret authentication, and issuance fails if the token has no certificate confirmation. `false` or absent -- the RFC default -- issues an ordinary bearer JWT. Must be a boolean (`true`/`false`, or the same strings). Certificate authentication, chain validation and the subject binding are identical either way. Set at registration only; a token request parameter or claim template cannot change it. See "Certificate-bound access tokens" below. |
| `tls-client-auth-required-claims` | no | Map of `claimName -> requiredValue`, checked against the values produced by `tls-client-auth-claim-mappings`. A UAA extension applied in addition to the subject binding, not instead of it -- authentication fails unless every entry matches exactly. |
| `tls-client-auth-claim-mappings` | no | List of `{field, pattern, claim}` mappings from certificate subject fields (`subject_cn`, `subject_ou`, `subject_o`) to JWT claim names. `subject_cn` and `subject_o` map their values directly; `pattern` is rejected for either, since it is applied only to `subject_ou`, where it must contain at least one capturing group -- a pattern that only matches without capturing (e.g. `space:.+` instead of `space:(.+)`) is rejected too, since it would never produce a value. Patterns use RE2/J syntax and a linear-time matcher. OU values and pattern source are limited to 256 characters, and compiled patterns to 4096 instructions. Backreferences, lookaround, Java comments mode, and counted repetitions of groups are unsupported and rejected at registration; counts on literals and character classes are allowed. Invalid or unsupported patterns in stored configuration yield no claim, so a dependent required-claim check refuses authentication. Prefer simple anchored patterns such as `^space:(.+)$`. |
| `tls-client-auth-sub-template` | no | Template string rendered (using the mapped claim values) to produce the JWT `sub` claim. At most 256 characters; must contain at least one `{claim}` placeholder; every placeholder must name a claim declared in `tls-client-auth-claim-mappings`. |
| `tls-client-auth-aud-templates` | no | List of template strings rendered to produce the JWT `aud` claim. Each entry is subject to the same constraints as `tls-client-auth-sub-template`: at most 256 characters, at least one `{claim}` placeholder, and every placeholder must name a declared claim. Mutually exclusive with both allowed-resource properties. |
| `tls-client-auth-allowed-resources` | no | List of exact [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) resource values (absolute URIs, no fragment) this client may request at token time via the `resource` request parameter -- see "RFC 8707 resource indicators" below. Mutually exclusive with `tls-client-auth-allowed-resources-ref` and `tls-client-auth-aud-templates`. Must be non-empty if present. |
| `tls-client-auth-allowed-resources-ref` | no | Name of an operator-managed allowed-resource policy in this client's identity zone. UAA resolves it for every token request, so policy changes apply without rewriting clients. Unknown or blank references are rejected during create, update, and bootstrap. Mutually exclusive with the inline list and audience templates. |

Example (Gorouter-fronted; a Cloud Foundry app instance identity certificate mapped to
`cf_instance_guid`/`app_guid`/`space_guid`/`org_guid` claims):

```yaml
tls-client-auth-ca: <instance-identity CA certificate PEM>
tls-client-auth-trusted-proxy-ca: <Gorouter backend mTLS CA certificate PEM, e.g. service_cf_internal_ca>
tls-client-auth-trusted-proxy-subject-dn: CN=gorouter_backend_tls
tls-client-auth-claim-mappings:
  - field: subject_cn
    claim: cf_instance_guid
  - field: subject_ou
    pattern: "app:(.+)"
    claim: app_guid
  - field: subject_ou
    pattern: "space:(.+)"
    claim: space_guid
  - field: subject_ou
    pattern: "organization:(.+)"
    claim: org_guid
tls_client_auth_subject_dn: "CN=<app instance guid>,OU=organization:<org-guid>,OU=space:<space-guid>,OU=app:<app-guid>"
```

The subject binding is part of the example because the instance-identity CA issues a certificate
to every app instance in the foundation. Without it this client would accept any of them, and UAA
rejects that configuration. Where a single client must serve several app instances, bind on a SAN
they share and use `tls-client-auth-required-claims` to narrow it to an org, space or app.

For the direct-connection topology described above, omit `tls-client-auth-trusted-proxy-ca`
and `tls-client-auth-trusted-proxy-subject-dn` entirely -- configuring proxy trust switches this client to proxy-only.

Claim mappings cannot target reserved token or authentication claims, including the delegation claims
`act` and `may_act`, or dotted names beneath them such as `act.sub`. Registration rejects these mappings;
token enhancement also omits them from previously stored configurations. Delegation context must come from
the token-exchange flow, not from certificate subject fields.

#### Named CA trust bundles

Operators can define shared trust anchors for the default zone in `uaa.yml`:

```yaml
uaa:
  mtls:
    enabled: true
    trust_bundles:
      instance-identity: |
        -----BEGIN CERTIFICATE-----
        <CA certificate PEM>
        -----END CERTIFICATE-----
```

For other zones, set `config.mtls` through the identity-zone API:

```json
{
  "config": {
    "mtls": {
      "enabled": true,
      "trustBundles": {
        "instance-identity": "<CA certificate PEM>"
      }
    }
  }
}
```

This fragment belongs in a complete identity-zone update. Bundle names are case-sensitive, contain 1 to 128 letters,
digits, dots, underscores or hyphens, and start with a letter or digit. Each value is a PEM certificate or a
concatenated bundle. Names and contents are isolated per zone: no lookup falls back to the default zone.
The default zone's definitions are reapplied from `uaa.yml` on restart; other zones persist their definitions.
`config.mtls.enabled` defaults to `false`: zones opt in. Effective enablement requires both the deployment's
`uaa.mtls.enabled` and the current zone's `config.mtls.enabled`. A zone cannot override a disabled deployment.
Set the zone flag to `false` to disable certificate authentication and bundle-name discovery
for that zone. Its token endpoint returns `404`, and OIDC discovery omits the mTLS authentication method and alias.
Changing the zone flag takes effect on subsequent requests without restarting; re-enabling retains its clients and
bundles. It does not revoke tokens already issued or change the deployment's TLS connector.
The default zone's flag is also reapplied from `uaa.mtls.enabled` on restart. A `null` `mtls` or `enabled` value reads as
the default (disabled).
For YAML names containing underscores, use quoted bracket notation, such as `"[instance_identity]": |`,
to preserve the name through [Spring Boot map binding](https://docs.spring.io/spring-boot/3.3/reference/features/external-config.html#features.external-config.typesafe-configuration-properties.relaxed-binding.maps).
Identity-zone JSON uses the literal name, such as `"instance_identity"`.

Clients reference a bundle without storing its PEM:

```json
{
  "client_id": "payments-worker",
  "authorized_grant_types": ["client_credentials"],
  "authorities": ["uaa.resource"],
  "tls-client-auth-ca-ref": "instance-identity",
  "tls_client_auth_san_dns": "payments-worker.svc.identity",
  "tls_client_certificate_bound_access_tokens": true
}
```

The same exactly-one subject binding and required-claim checks still identify the individual client. Inline PEM
remains supported. To switch an existing client to a reference, clear its inline property explicitly with `null`
in the client update. A proxy bundle uses `tls-client-auth-trusted-proxy-ca-ref`, still requires
`tls-client-auth-trusted-proxy-subject-dn`, and remains separate from client trust.

Rotate a bundle by replacing its value with old and new CA PEMs concatenated together, then with the new CA alone.
Every referencing client uses the current zone configuration; registrations do not need rewriting. Changing the
default zone's YAML requires a UAA restart, while another zone's API update applies to subsequent requests.
An unknown reference is rejected at registration. Removing a referenced bundle denies subsequent authentication.
Persisted client references are not rechecked at startup or when a zone enables mTLS, because that would require
reading every client of the zone; a reference that does not resolve is denied at token time and works again once
the bundle is restored. Startup reads no tenant zones or clients, so startup time does not grow with the number of
zones. Malformed `uaa.mtls.trust_bundles` definitions prevent startup whether or not mTLS is enabled, because the
default zone is validated whenever it is bootstrapped. Invalid definitions are rejected on zone updates.

`GET /oauth/mtls/trust-bundles` returns only sorted names, for example
`{"trust_bundles":["instance-identity"]}`. It requires a bearer token with `clients.read`, `clients.admin`, or zone/UAA
admin authority. Missing authentication returns `401`, insufficient permission returns `403`, and mTLS disabled
returns `404`. This endpoint never returns the bundle contents.

#### RFC 8707 resource indicators

A client configured with an inline `tls-client-auth-allowed-resources` list or a named policy
reference may pass a `resource` parameter to `/oauth/mtls/token`:

```yaml
tls-client-auth-allowed-resources:
  - https://billing.apps.internal
  - https://reporting.apps.internal
```

```text
POST /oauth/mtls/token
grant_type=client_credentials&resource=https://billing.apps.internal
```

The requested value replaces the token's `aud` claim, letting one client obtain tokens scoped to
whichever of several permitted targets a given request needs. Without a configured allow-list a
client cannot request any resource -- an absent list authorizes nothing, it does not fall back to
an unrestricted `aud`. Requesting a value outside the list, requesting more than one resource in
the same call, or a value that is not an absolute URI without a fragment (per the RFC) is refused
as `invalid_target`, and no token is issued.

#### Named allowed-resource policies

Operators can share one allowed-resource policy across many default-zone clients:

```yaml
uaa:
  mtls:
    resource_policies:
      cf-workload-federation:
        allowed_resources:
          - https://sts.amazonaws.com
          - api://AzureADTokenExchange
```

Other zones configure the equivalent `config.mtls.resourcePolicies` map through the identity-zone
API, using `allowedResources` inside each policy. Names follow the trust-bundle name rules and are
case-sensitive. Policy lists must be non-empty; every entry must be an absolute URI without a
fragment.

```json
{
  "client_id": "cf:service-account:payments-worker",
  "tls-client-auth-allowed-resources-ref": "cf-workload-federation"
}
```

Policy definitions and references resolve only in the client's current identity zone. An unknown
reference is rejected when a client is created, updated, or bootstrapped. UAA resolves the policy
again during token issuance: adding a resource permits subsequent requests, removing one rejects
subsequent requests, and removing the policy fails explicit resource requests as `invalid_target`.
Existing tokens keep their original lifetime and audience. The inline property remains supported
for existing clients.

`PUT /oauth/clients/{id}` merges additional information into the stored client, so switching a
client from a policy reference to an inline list must clear the reference in the same request with
`"tls-client-auth-allowed-resources-ref": null`; otherwise the update is refused as mutually
exclusive.

#### Auditing resource requests and policy changes

| Audit event | Recorded when | `data` |
|---|---|---|
| `MtlsResourceAuthorizationSuccess` | A requested `resource` is written into the token's `aud` | `resource`; `allowed_by` (`inline` or `policy`); `policy` when a named policy allowed it |
| `MtlsResourceAuthorizationFailure` | A `resource` request is refused after the client authenticated | `resource`; `reason`; `policy` when the client references one |
| `MtlsResourcePoliciesModified` | A zone's named policies change, through the identity-zone API (create or update) or the default zone's `uaa.mtls.resource_policies` at startup | `zone_id`; `added` and `removed` (policy name to resources); `modified` (per policy, resources `added` and `removed`) |

The failure `reason` is one of `resource_not_permitted`, `allowed_resources_unresolved` (the
referenced policy is missing or no longer valid), `invalid_resource`, `multiple_resources`, or
`grant_type_not_permitted`. The client receives the same `invalid_target` in every case; the reason
is also logged at `DEBUG` by `org.cloudfoundry.identity.uaa.oauth.token.UaaTokenEndpoint` or
`org.cloudfoundry.identity.uaa.oauth.tls.MtlsClaimsEnhancer`, naming the client and policy but never
the requested resource. The requested resource in an audit record is truncated to 256 characters.
Policy changes are compared as sets of resources, so reordering a list, or a zone update that does
not touch the policies, records no policy change. Client create, update, and delete audit records
include `tls-client-auth-allowed-resources` or `tls-client-auth-allowed-resources-ref` when the
client has one.

#### Registering a `tls_client_auth` client

A client opts in by setting `tls-client-auth-ca` or `tls-client-auth-ca-ref` together with exactly one subject parameter
(`tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip`,
`tls_client_auth_san_email`). The same keys are accepted by every registration path, and every path enforces the same
rules:

| Path | Notes |
|---|---|
| Client admin API (`POST`/`PUT /oauth/clients`) | The keys are top-level JSON properties of the client. The field reference is generated from the API docs. |
| Zone client API (`/identity-zones/{id}/clients`) | A client with a nonblank `tls-client-auth-ca` or valid `tls-client-auth-ca-ref` may omit `client_secret`; a supplied secret is still checked against the zone's secret policy. |
| `oauth.clients` bootstrap (BOSH / `uaa.yml`) | Validated at startup with the same rules; an invalid mTLS client prevents the bootstrap from completing. |

mTLS client configuration is validated on every create and update, including bootstrap, whether or not either mTLS
switch is on: a valid configuration is stored, and an invalid one is rejected with `400`. Whether it is used is decided
per request. A client that sets either trust selector authenticates **only** at
`/oauth/mtls/token` and may not combine the certificate with a `client_secret`, so it cannot also be used at
`/oauth/token`.

Registration also enforces two rules that relate the mTLS settings to the rest of the client:

* A client with `tls-client-auth-ca` or `tls-client-auth-ca-ref` may only use the `client_credentials` grant, the only
  grant `/oauth/mtls/token` issues.
* The subject binding, claim mappings, `sub`/`aud` templates, required claims and allowed resources require
  `tls-client-auth-ca` or `tls-client-auth-ca-ref`, like proxy trust. Without workload trust they would never apply.

A setting with a `null` value counts as absent for these rules.

#### Certificate-bound access tokens

Authenticating with a certificate and receiving a certificate-bound token are separate
([RFC 8705 section 1](https://www.rfc-editor.org/rfc/rfc8705#section-1)). A token issued at `/oauth/mtls/token` is
bound to the client certificate it was requested with
([RFC 8705 section 3](https://www.rfc-editor.org/rfc/rfc8705#section-3)) only for a client registered with
`tls_client_certificate_bound_access_tokens: true`. For a client that sets it to `false`, or does not set it (the RFC
section 3.4 default), the same certificate, chain and subject checks apply and the token is an ordinary bearer JWT
without `cnf` -- for example a managed service account whose token is later used at resource servers that never see
its certificate. Besides the usual claims a token carries:

| Claim | Value |
|---|---|
| `cnf` | only when `tls_client_certificate_bound_access_tokens` is `true`: `{"x5t#S256": "<thumbprint>"}` — the base64url (no padding) SHA-256 of the DER encoding of the client certificate |
| `client_auth_method` | `tls_client_auth` |
| `sub`, `aud` | the client id and its default audience, unless `tls-client-auth-sub-template`, `tls-client-auth-aud-templates` or an allowed `resource` replace them |
| mapped claims | one per `tls-client-auth-claim-mappings` entry; a dotted claim name such as `cf.app` becomes a nested object |

Only `client_credentials` is issued here, and no refresh token is returned. Discovery advertises the capability as
`tls_client_certificate_bound_access_tokens: true`; whether a given client receives bound tokens is that client's own
setting.

**Binding is enforced by the resource server, not by UAA.** UAA stamps `cnf` but does not itself check it on its own
protected endpoints. A resource server that wants the binding to mean anything must, for every request, compute the
thumbprint of the certificate presented on *its* TLS connection and require it to equal `cnf.x5t#S256`; without that
check the token is an ordinary bearer token. To compute the thumbprint by hand:

```bash
openssl x509 -in client-cert.pem -outform DER | openssl dgst -sha256 -binary \
  | openssl base64 -A | tr '+/' '-_' | tr -d '='
```

A resource that cannot see the client's certificate can ask UAA instead: both `POST /introspect` and `POST
/check_token` return the token's `cnf` claim unchanged, for JWT and opaque tokens alike (RFC 8705 section 3.2). The
resource server still has to compare it with the certificate it saw.

#### Error responses at `/oauth/mtls/token`

| Status | When | Body |
|---|---|---|
| `404` | Deployment or zone mTLS is off (for every method), or the path is anything below `/oauth/mtls/token` | no OAuth error body |
| `405` with `Allow: POST` | any method other than `POST`, including `GET`, when mTLS is on for the zone | no OAuth error body |
| `401` `invalid_client` | no certificate was presented, the certificate is not the one registered for the client, it does not chain to `tls-client-auth-ca` (including expired, or a CA certificate used as the leaf), or `tls-client-auth-required-claims` is not satisfied | `tls_client_auth: certificate validation failed`, or `tls_client_auth: certificate chain validation failed: <reason>` |
| `401` `invalid_client` | the client's `tls-client-auth-ca` cannot be parsed | `tls_client_auth: CA configuration error: <reason>` |
| `401` `invalid_client` | a `client_secret` or Basic credentials were sent for a client that has `tls-client-auth-ca` | `tls_client_auth: configured clients must authenticate at /oauth/mtls/token without client credentials` |
| `401` `invalid_client` | a client with no `tls-client-auth-ca` calls this endpoint | `tls_client_auth: /oauth/mtls/token requires a client configured with tls-client-auth-ca` |
| `401` `invalid_client` | the client has `tls-client-auth-ca` but not exactly one subject parameter (a client stored before the check existed) | `tls_client_auth: client is configured with tls-client-auth-ca but does not register exactly one certificate subject value…` |
| `400` `invalid_grant` | any grant other than `client_credentials` | `the mTLS token endpoint only issues client_credentials tokens` |
| `400` `invalid_target` | `resource` is not in the client's allow-list, is repeated, is not an absolute URI without a fragment, or the client has no allow-list | e.g. `client_id=<id> is not authorized to request the given resource` |

Descriptions never echo submitted values such as the grant type or the resource. A missing certificate, a certificate
with the wrong subject and an unsatisfied `tls-client-auth-required-claims` all return the same message, so a caller
cannot probe which part of the registration it missed.

#### Compatibility and upgrade notes

Stored clients with malformed `tls-client-auth-ca` values, including a present key with a `null` value, cannot
authenticate using their secret. Remove the property explicitly when converting a client away from mTLS;
a malformed trust entry is not treated as an absent one. The same holds for a stored client that has proxy trust or
any of the certificate-only settings above without workload trust. A stored mTLS client whose
`tls_client_certificate_bound_access_tokens` or `tls-client-auth-allowed-resources` cannot be read is refused with
`401 invalid_client` naming the setting.

For Java API consumers, `UaaClientDetails` equality and hashing use the persisted client settings. The transient
typed mTLS mirror does not change equality, hash codes, or set membership after loading the same client from storage.

`uaa.mtls.enabled` defaults to `false`. With it off the feature does nothing observable. OIDC discovery includes
`tls_client_certificate_bound_access_tokens` only when mTLS is enabled for the deployment and the zone; RFC 8705
section 3.3 treats the omitted value as `false`. Identity-zone configuration includes `config.mtls` only once it
differs from the default (disabled, no bundles or resource policies), and a `null` value reads as that default.

**Token enhancers.** `MtlsClaimsEnhancer` is always registered alongside other `UaaTokenEnhancer` beans. It is active
only when deployment and zone mTLS are both enabled. It never activates refresh-claim copying, so refreshed access
tokens of other clients are unchanged in zones that enable mTLS. It
adds nothing to a request that was not authenticated with `tls_client_auth` and does not restrict or alter another
enhancer's claims, which are applied exactly as before. If two enhancers emit the same custom claim the later one in
the list wins, and `MtlsClaimsEnhancer` declares no order. `UaaTokenEnhancer` has a new `default` method,
`getLateOverrideClaims()`, returning an empty set; an enhancer that needs a claim such as `sub` or `aud` to survive
UAA's own defaults can opt in by returning its name. Existing implementations compile and behave unchanged.
`UaaTokenEnhancer.isEnabled()` defaults to `true`; mTLS overrides it to evaluate the current zone on each invocation.

## Configs

Here is a brief example of the `clients` section:

```yaml
oauth:
  clients:
    uaa-trust-uri:
      authorities: scim.zones,uaa.zones.read,uaa.zones.write,uaa.admin,clients.read,clients.write,clients.secret,zones.read,zones.uaa.admin
      authorized-grant-types: client_credentials
      id: uaa_trust
      scope: none
      jwks_uri: https://uaa.example.com/uaa/token_keys
    uaa-trust-keys:
      authorities: scim.zones,uaa.zones.read,uaa.zones.write,uaa.admin,clients.read,clients.write,clients.secret,zones.read,zones.uaa.admin
      authorized-grant-types: client_credentials
      id: uaa_trust
      scope: none
      jwks: |
        {
          "keys": [
            {
              "kty": "RSA",
              "e": "AQAB",
              "use": "sig",
              "kid": "legacy-token-key",
              "alg": "RS256",
              "n": "qMClJXznycV2bQ1pFbN8W-AWSYhpS2MVAGhkWNlmxv2Ix0_-n6zjivjdoxcq7RJR4kVycoVeD07DiWElYSnQLdeQPgKAcBiwilR30UyyDTKcqDQQ5rkCg2ONlwV0aMsg74KaXeXsV653ASs3FYEtuS1aD_Db5-FyXF8HkHo8xy19NUnqsDWQnh1Hhklynxu2tvW0fw2oDE1pwNl-WLEVPtlcpCtf4VSv-GawtBiI6xmYsGBMC9w29ESHFqPw0NSCRhlyJf6rDBNH_766mzK_vEzA4rzGTBEUqDxTg_8JpRhh9D3qljSsmqCtpQoloOAaUKCqSJb_hKPspe-7r9cYmw"
            }
          ]
        }
```

The example configuration above with jwks_uri enables continuous trust to a running UAA.

Keys retrieved from a jwks_uri, from an identity provider's tokenKeyUrl, or from a federated issuer's discovery
document are subject to these limits:

* JWKS and OIDC discovery fetches reject private, loopback (including `localhost`), link-local, cloud-metadata,
  multicast, unspecified, IPv6 unique-local, and carrier-grade NAT addresses. All resolved addresses are checked
  when connecting, including during background refreshes. Localhost fetches require the development/test-only
  [`rest.template.allowLoopback`](UAA-Configuration-Reference.md#resttemplateallowloopback) opt-in (default `false`),
  enabled in `scripts/boot/uaa.yml`. It exempts only loopback IP addresses from these checks.
* Redirects are not followed. These fetches connect directly rather than through JVM-configured HTTP proxies, which
  could otherwise bypass UAA's target-address checks. Use publicly reachable endpoints or configure inline `jwks`
  (or an identity provider's `tokenKey`) for keys that cannot be fetched safely.
* Custom `caCertificates` and `skipSslValidation` affect TLS trust only; neither bypasses the network restrictions.
* Responses larger than 1 MiB (JWKS and OIDC discovery documents) are rejected and the client authentication fails.
* A key set retrieved from a client's jwks_uri may contain at most 10 keys, the same limit as for inline jwks.
  A key set retrieved from an identity provider's tokenKeyUrl may contain at most 100 keys. Either document may
  contain at most 10,000 JSON values in total.
* Parsed key sets are cached. A cached key set becomes eligible for refresh 10 minutes after it was retrieved; the
  refresh is triggered by the next authentication that uses it and runs in the background while the cached keys are
  still served. Key sets are not fetched proactively, so a rotated key is picked up only after an authentication has
  triggered the refresh. If a refresh fails, the last successfully retrieved keys remain in use.
* The key set cache is bounded by the estimated memory of the cached key sets, so rarely used entries may be evicted
  and fetched again on the next authentication.

Here is a brief example of the oauth providers section, where UAA is acting as a client.

```yaml
login:
  oauth:
    providers:
      uaa.proxy:
        type: oidc1.0
        passwordGrantEnabled: true
        discoveryUrl: https://uaa.example.com/uaa/oauth/token/.well-known/openid-configuration
        issuer: https://uaa.example.com/uaa/oauth/token
        linkText: Login with another UAA
        relyingPartyId: uaa-trust-uri
        jwtClientAuthentication: true
        showLinkText: true
```

The option jwtClientAuthentication creates during the proxy flow a client assertion which is based on OIDC private_key_jwt.

### Developer implementation

As a developer, you should use the
[UAA documentation](https://docs.cloudfoundry.org/api/uaa/version/77.18.0/index.html#token). There is a description
about the new parameters client_assertion and client_assertion_type. In addition, you can check in the retrieved
access_token tokens for the existence
of claim client_auth_method with value private_key_jwt, (client_auth_method=private_key). This claim should guarantee
the used method of client
authentication. Tokens without this claim are authenticated with secrets. There might be use-cases where a stronger
authentication mechanism is
required.

### Production use

The support of private_key_jwt (according to OIDC) for a production system is given with the end of Q4/2024.

## Operating tls_client_auth

### Certificate revocation is not checked

UAA validates a presented client certificate's chain against the configured CA and enforces its
validity dates, but performs **no revocation checking**: PKIX validation runs with
`setRevocationEnabled(false)`, so neither CRL distribution points nor OCSP responders are consulted.

The practical consequence is that a stolen or mis-issued client certificate remains accepted until
it expires. RFC 8705 treats revocation as a deployment decision rather than a requirement, and
names it as the mitigation for certificate theft, so plan accordingly:

* Keep certificate lifetimes short. Cloud Foundry's Diego instance-identity certificates are
  already short-lived, which is what makes this acceptable for the workload-identity use case.
* To cut off a compromised client immediately, remove `tls-client-auth-ca` from that client (or
  delete the client), rather than relying on revoking the certificate.
* Do not point `tls-client-auth-ca` at a long-lived, broadly-issuing CA and treat revocation as the
  containment mechanism. It is not available.

### Rotating the CA

`tls-client-auth-ca` and `tls-client-auth-trusted-proxy-ca` accept **multiple concatenated
PEM certificates**, and every certificate in the value is treated as an independent trust anchor.

A trust anchor may be a root or an intermediate CA. Authentication works whether the peer omits the
trusted CA from its chain, includes it, or includes its parent certificates as well. Validation stops
at the configured trust anchor and still checks the leaf's validity and signature.

To rotate a CA without an outage:

1. Set the value to the outgoing CA followed by the incoming CA. Certificates issued by either now
   authenticate.
2. Wait for every certificate issued by the outgoing CA to expire or be reissued.
3. Set the value to the incoming CA alone.

A malformed entry rejects the whole value at client create/update time, so a bundle either parses
completely or is refused — UAA will not silently trust a subset of it.
