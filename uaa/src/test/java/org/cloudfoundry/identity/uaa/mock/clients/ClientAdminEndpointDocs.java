package org.cloudfoundry.identity.uaa.mock.clients;

import org.apache.commons.lang3.ArrayUtils;
import org.cloudfoundry.identity.uaa.client.TlsClientAuthConfiguration;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.oauth.client.ClientConstants;
import org.cloudfoundry.identity.uaa.oauth.client.ClientDetailsModification;
import org.cloudfoundry.identity.uaa.oauth.client.ClientJwtChangeRequest;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneSwitchingFilter;
import org.cloudfoundry.identity.uaa.zone.ClientSecretPolicy;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.restdocs.headers.HeaderDescriptor;
import org.springframework.restdocs.payload.FieldDescriptor;
import org.springframework.restdocs.snippet.Snippet;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.springframework.test.web.servlet.ResultActions;

import java.util.*;

import static org.cloudfoundry.identity.uaa.oauth.client.SecretChangeRequest.ChangeMode.*;
import static org.cloudfoundry.identity.uaa.test.SnippetUtils.*;
import static org.cloudfoundry.identity.uaa.util.JsonUtils.serializeExcludingProperties;
import static org.cloudfoundry.identity.uaa.util.JsonUtils.writeValueAsString;
import static org.cloudfoundry.identity.uaa.util.UaaMapUtils.entry;
import static org.cloudfoundry.identity.uaa.util.UaaMapUtils.map;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.restdocs.headers.HeaderDocumentation.headerWithName;
import static org.springframework.restdocs.headers.HeaderDocumentation.requestHeaders;
import static org.springframework.restdocs.mockmvc.MockMvcRestDocumentation.document;
import static org.springframework.restdocs.mockmvc.RestDocumentationRequestBuilders.*;
import static org.springframework.restdocs.operation.preprocess.Preprocessors.*;
import static org.springframework.restdocs.payload.JsonFieldType.*;
import static org.springframework.restdocs.payload.PayloadDocumentation.requestFields;
import static org.springframework.restdocs.payload.PayloadDocumentation.responseFields;
import static org.springframework.restdocs.request.RequestDocumentation.pathParameters;
import static org.springframework.restdocs.request.RequestDocumentation.queryParameters;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.assertj.core.api.Assertions.assertThat;

class ClientAdminEndpointDocs extends AdminClientCreator {
    private String clientAdminToken;

    private static final FieldDescriptor clientSecretField = fieldWithPath("client_secret").constrained("Required if the client allows `authorization_code` or `client_credentials` grant type").type(STRING).description("A secret string used for authenticating as this client.");
    private static final FieldDescriptor secondaryClientSecretField = fieldWithPath("secondary_client_secret").optional(null).type(STRING).description("An optional, secondary secret string used for authenticating as this client to support secret rotation.");
    private static final FieldDescriptor actionField = fieldWithPath("action").constrained("Always required.").description("Set to `secret` to change client secret, `delete` to delete the client or `add` to add the client");
    private static final HeaderDescriptor authorizationHeader = headerWithName("Authorization").description("Bearer token containing the scope required by the endpoint: `clients.read` for client reads, `clients.write` for client writes, `clients.secret` for individual secret changes, or `clients.trust` for individual JWT changes. `clients.admin` or zone/UAA admin authority also grants access; batch transaction endpoints under `/oauth/clients/tx` require admin authority. A client named `tx` still uses the individual-client scopes for GET and PUT credential changes. Explicit bearer headers do not require a CSRF token; mutations using only an `access_token` parameter require a matching CSRF cookie and token, otherwise they return HTTP 403.");
    private static final HeaderDescriptor IDENTITY_ZONE_ID_HEADER = headerWithName(IdentityZoneSwitchingFilter.HEADER).optional().description("If using a `zones.<zoneId>.admin` scope/token, indicates what zone this request goes to by supplying a zone_id.");
    private static final HeaderDescriptor IDENTITY_ZONE_SUBDOMAIN_HEADER = headerWithName(IdentityZoneSwitchingFilter.SUBDOMAIN_HEADER).optional().description("If using a `zones.<zoneId>.admin` scope/token, indicates what zone this request goes to by supplying a subdomain.");

    private static final FieldDescriptor lastModifiedField = fieldWithPath("lastModified").optional(null).description("Epoch (milliseconds) of the moment the client information was last altered");
    private static final String clientIdDescription = "Client identifier, unique within identity zone";

    private static final FieldDescriptor[] idempotentFields = new FieldDescriptor[]{
            fieldWithPath("client_id").required().description(clientIdDescription),
            fieldWithPath("authorized_grant_types").optional(null).description("List of grant types that can be used to obtain a token with this client. Can include `authorization_code`, `password`, `implicit`, and/or `client_credentials`."),
            fieldWithPath("redirect_uri").optional(null).type(ARRAY).description("Allowed URI pattern for redirect during authorization. Wildcard patterns can be specified using the Ant-style pattern. Null/Empty value is forbidden."),
            fieldWithPath("scope").optional("uaa.none").type(ARRAY).description("Scopes allowed for the client"),
            fieldWithPath("resource_ids").optional(Collections.emptySet()).type(ARRAY).description("Resources the client is allowed access to"),
            fieldWithPath("authorities").optional("uaa.none").type(ARRAY).description("Scopes which the client is able to grant when creating a client"),
            fieldWithPath("autoapprove").optional(Collections.emptySet()).type(Arrays.asList(BOOLEAN, ARRAY)).description("Scopes that do not require user approval"),
            fieldWithPath("allowpublic").optional(false).type(BOOLEAN).description("If true, allow to omit client_secret for authorization_code flow in combination with PKCE"),
            fieldWithPath("access_token_validity").optional(null).type(NUMBER).description("time in seconds to access token expiration after it is issued"),
            fieldWithPath("refresh_token_validity").optional(null).type(NUMBER).description("time in seconds to refresh token expiration after it is issued"),
            fieldWithPath(ClientConstants.ALLOWED_PROVIDERS).optional(null).type(ARRAY).description("A list of origin keys (alias) for identity providers the client is limited to. Null implies any identity provider is allowed."),
            fieldWithPath(ClientConstants.CLIENT_NAME).optional(null).type(STRING).description("A human readable name for the client"),
            fieldWithPath(ClientConstants.TOKEN_SALT).optional(null).type(STRING).description("A random string used to generate the client's revokation key. Change this value to revoke all active tokens for the client"),
            fieldWithPath(ClientConstants.CREATED_WITH).optional(null).type(STRING).description("What scope the bearer token had when client was created"),
            fieldWithPath(ClientConstants.APPROVALS_DELETED).optional(null).type(BOOLEAN).description("Were the approvals deleted for the client, and an audit event sent"),
            fieldWithPath(ClientConstants.REQUIRED_USER_GROUPS).optional(null).type(ARRAY).description("A list of group names. If a user doesn't belong to all the required groups, the user will not be authenticated and no tokens will be issued to this client for that user. If this field is not set, authentication and token issuance will proceed normally."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_CA).optional(null).type(STRING)
                    .description("PEM of the CA (or a bundle, for CA rotation) that client certificates must chain to, for [RFC 8705](https://www.rfc-editor.org/rfc/rfc8705) `tls_client_auth` mutual-TLS client authentication at `/oauth/mtls/token`. A root or intermediate CA may be trusted, whether the peer includes that CA and its parents in its chain or omits them. A client that sets it authenticates **only** with a certificate and must also register exactly one of the five subject parameters below. Validated on create and update whether or not mTLS is enabled; it is used only when deployment `uaa.mtls.enabled` and current-zone `config.mtls.enabled` are true; see [UAA Client Authentication](https://github.com/cloudfoundry/uaa/blob/develop/docs/UAA-Client-Authentication.md#tls_client_auth-rfc-8705)."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_CA_REF).optional(null).type(STRING)
                    .description("Name of an mTLS trust bundle in this client's identity zone. Mutually exclusive with `tls-client-auth-ca`. Unknown or blank references are rejected. Requires exactly one certificate subject binding, and is used only when deployment `uaa.mtls.enabled` and current-zone `config.mtls.enabled` are true; the client authenticates only with a certificate. CA rotation updates the zone bundle without rewriting clients."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_TRUSTED_PROXY_CA_REF).optional(null).type(STRING)
                    .description("Name of the zone's trust bundle for the TLS proxy peer. Mutually exclusive with `tls-client-auth-trusted-proxy-ca`; requires a trusted proxy, XFCC and workload trust (`tls-client-auth-ca` or `tls-client-auth-ca-ref`) just like the inline property. Bundle names are available from `GET /oauth/mtls/trust-bundles`, requiring `clients.read`, `clients.admin`, or zone/UAA admin authority. The endpoint returns names only."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_SUBJECT_DN).optional(null).type(STRING)
                    .description("RFC 8705 section 2.1.2: the certificate subject DN this client's certificate must carry (RFC 4514 form, order-significant, attribute-type and spacing insensitive). Malformed DN syntax is rejected on create and update, and during `oauth.clients` bootstrap. A client with `tls-client-auth-ca` must set **exactly one** of `tls_client_auth_subject_dn`, `tls_client_auth_san_dns`, `tls_client_auth_san_uri`, `tls_client_auth_san_ip`, `tls_client_auth_san_email`; chain validation alone only proves who issued the certificate, not that it belongs to this client."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_SAN_DNS).optional(null).type(STRING)
                    .description("RFC 8705 section 2.1.2: the dNSName subjectAltName the certificate must carry (case-insensitive). One of the five subject parameters; see `tls_client_auth_subject_dn`."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_SAN_URI).optional(null).type(STRING)
                    .description("RFC 8705 section 2.1.2: the uniformResourceIdentifier subjectAltName the certificate must carry (exact match). One of the five subject parameters; see `tls_client_auth_subject_dn`."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_SAN_IP).optional(null).type(STRING)
                    .description("RFC 8705 section 2.1.2: the iPAddress subjectAltName the certificate must carry (compared in binary form, so equivalent spellings of an address match). One of the five subject parameters; see `tls_client_auth_subject_dn`."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_SAN_EMAIL).optional(null).type(STRING)
                    .description("RFC 8705 section 2.1.2: the rfc822Name subjectAltName the certificate must carry (exact match). One of the five subject parameters; see `tls_client_auth_subject_dn`."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_TRUSTED_PROXY_CA).optional(null).type(STRING)
                    .description("PEM of the CA the TLS peer (for example a Gorouter) must chain to for the `X-Forwarded-Client-Cert` header to be trusted. Also requires `tls-client-auth-trusted-proxy-subject-dn` and workload trust (`tls-client-auth-ca` or `tls-client-auth-ca-ref`). Setting it makes this client proxy-only; leaving it unset makes the client direct-connection-only. The two are mutually exclusive per client."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_TRUSTED_PROXY_SUBJECT_DN).optional(null).type(STRING)
                    .description("Required with either proxy CA property. Full RFC 4514 subject DN of the genuine TLS proxy peer, for example `CN=gorouter_backend_tls`. Both the proxy CA and this identity must match before XFCC is trusted. Missing, blank, non-string or invalid DNs are rejected; stored clients without a matching identity cannot authenticate. Omit for direct clients."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_CLAIM_MAPPINGS).optional(null).type(Arrays.asList(ARRAY, STRING))
                    .description("List (or JSON string of a list) of `{field, pattern, claim}` mappings from certificate subject fields (`subject_cn`, `subject_ou`, `subject_o`) to claims in the issued token. `pattern` applies only to `subject_ou` and must contain a capture group; reserved claim names, including `act`, `may_act` and their dotted children, are rejected. Patterns use RE2/J syntax with linear-time matching. Pattern source and OU values are limited to 256 characters, and compiled patterns to 4096 instructions. Backreferences, lookaround, comments mode, and counted repetitions of groups are rejected. Invalid stored patterns yield no claim."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_SUB_TEMPLATE).optional(null).type(STRING)
                    .description("Template for the token's `sub` claim, with `{claim}` placeholders that must name claims declared in `tls-client-auth-claim-mappings`. At least one placeholder is required; at most 256 characters."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_AUD_TEMPLATES).optional(null).type(Arrays.asList(ARRAY, STRING))
                    .description("Templates for the token's `aud` claim, with the same placeholder rules as `tls-client-auth-sub-template`. Mutually exclusive with `tls-client-auth-allowed-resources` and `tls-client-auth-allowed-resources-ref`."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_REQUIRED_CLAIMS).optional(null).type(Arrays.asList(OBJECT, STRING))
                    .description("Map of claim name to the exact value that claim must have, extracted from the certificate via `tls-client-auth-claim-mappings`; authentication is refused otherwise. Scopes a client to, for example, one org, space or app. A UAA extension, not a substitute for a subject parameter."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES).optional(null).type(Arrays.asList(ARRAY, STRING))
                    .description("List of exact [RFC 8707](https://www.rfc-editor.org/rfc/rfc8707) resource values (absolute URIs, no fragment) this client may request with the `resource` parameter at `/oauth/mtls/token`; the requested value becomes the token's `aud`. An absent list authorizes nothing. Mutually exclusive with `tls-client-auth-allowed-resources-ref` and `tls-client-auth-aud-templates`."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF).optional(null).type(STRING)
                    .description("Name of an allowed-resource policy in this client's identity zone. UAA resolves the policy on every token request, so operator updates apply without rewriting the client. Unknown or blank references are rejected on create/update/bootstrap; a removed reference fails explicit resource requests closed as `invalid_target`. Mutually exclusive with `tls-client-auth-allowed-resources` and `tls-client-auth-aud-templates`."),
            fieldWithPath(TlsClientAuthConfiguration.TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS).optional(null).type(Arrays.asList(BOOLEAN, STRING))
                    .description("[RFC 8705 section 3.4](https://www.rfc-editor.org/rfc/rfc8705#section-3.4): `true` makes access tokens issued to this client at `/oauth/mtls/token` certificate-bound (`cnf.x5t#S256`) and requires a nonblank `tls-client-auth-ca` or a valid `tls-client-auth-ca-ref`, and exactly one subject binding. Registration is rejected without these prerequisites, whether or not mTLS is enabled; token issuance refuses a missing certificate confirmation. `false` or absent (the default) issues an ordinary bearer JWT after the same certificate, chain and subject validation. Must be `true` or `false`. Set at registration only; a token request cannot change it."),
            fieldWithPath("client_jwt_config").optional(null).type(STRING)
                    .description("**Preferred (top-level).** JSON string of the client's JWT trust for `private_key_jwt` client authentication, using the `ClientJwtConfiguration` shape: optional `jwks` (JWK set), `jwks_uri` (per OpenID `jwks_uri` semantics), and/or `jwt_creds` (array of `iss`/`sub`/`aud` objects for federated RFC 7523). Stored in the `client_jwt_config` column, merged on create/update, and re-read for token validation. For new work, set trust only here, not in duplicate legacy fields. On create the value follows the rules of `jwks_uri` and `jwks`. On update, it is applied only for callers with an admin token, with `clients.admin`, or with `clients.trust` for their own client; for other callers the value is ignored and the stored string stays byte-for-byte unchanged, including repeated keys and unknown fields. Such updates return 200 even if the stored configuration cannot be read; the response retains the raw string and omits derived `jwks`, `jwks_uri` and `jwt_creds` fields. A supplied value that is not valid JSON is rejected with 400 for every caller. A JWK set must not repeat a `kid`: on create, and on an update that applies a changed value, such a value is rejected with 400."),
            fieldWithPath("jwt_creds").optional(null).type(ARRAY)
                    .description("**Not preferred (legacy, backward compatibility).** A `jwt_creds` array in the same JSON object as the other top-level client fields. It is merged with `client_jwt_config` to form the effective `ClientJwtConfiguration` for the client, then normalized for responses. For new work, **prefer** placing `jwt_creds` (if required) only inside the `client_jwt_config` JSON string, with `client_jwt_config` as the only top-level field that carries JWT policy. On update, it is applied only for callers with an admin token, with `clients.admin`, or with `clients.trust` for their own client; for other callers the value is ignored and the stored value stays."),
            fieldWithPath("jwks_uri").optional(null).type(STRING)
                    .description("**Primarily returned** on get/list/retrieve when the response is a `ClientDetailsModification` with JWT trust: the trust can be decomposed to a top-level `jwks_uri` (OIDC) for readability. It is derived from the stored `client_jwt_config`. For **new write operations**, do not rely on sending a standalone `jwks_uri`; **prefer** the full `client_jwt_config` string or the client-JWT change endpoint, so the column is the source of truth."),
            fieldWithPath("jwks").optional(null).type(OBJECT)
                    .description("**Primarily returned** on get/list/retrieve as a decomposed inline JWK set when trust is present. It is derived from `client_jwt_config`. For **new configuration input**, **prefer** `client_jwt_config` over sending raw `jwks` alongside other client data."),
    };

    private static final FieldDescriptor[] secretChangeFields = new FieldDescriptor[]{
            fieldWithPath("clientId").required().description(clientIdDescription),
            fieldWithPath("oldSecret").constrained("Optional if authenticated as an admin client. Required otherwise.").type(STRING).description("A valid client secret before updating"),
            fieldWithPath("secret").required().description("The new client secret"),
            fieldWithPath("changeMode").optional(UPDATE).type(STRING).description("If change mode is set to `" + ADD + "`, the new `secret` will be added to the existing one and if the change mode is set to `" + DELETE + "`, the old secret will be deleted to support secret rotation. Currently only two client secrets are supported at any given time.")
    };

    private static final FieldDescriptor[] clientJwtChangeResponseFields = new FieldDescriptor[]{
            fieldWithPath("status").description("`ok` when the change was applied."),
            fieldWithPath("message").description("A description of the applied change."),
            fieldWithPath("kids").type(ARRAY).description("The key ids (`kid`) of the JWK set of the client after the change, as stored when the request finished. Changes of one client that arrive at the same time can replace each other; compare this list with the keys you want and send the change again if a key is missing. A `kid` confirms the key id, not the key: `ADD` keeps a key that is already stored under the same `kid`, and `UPDATE` replaces it."),
            fieldWithPath("jwks_uri").optional().type(STRING).description("The `jwks_uri` of the client after the change, as stored when the request finished, without user information (`user:password@`). Unicode characters and existing percent escapes in the stored path and query are retained. Omitted when the client has none. `ADD` keeps a `jwks_uri` that is already stored, and `UPDATE` replaces it."),
            fieldWithPath("jwt_creds").type(ARRAY).description("The federated credentials (`iss`, `sub` or `sub_pattern`, `aud`) of the client after the change, as stored when the request finished, including credentials that are kept as `jwt_creds` in the additional information of the client. It is the same list that a read of the client returns. A federated-credential delete removes the credential from both stores atomically, preserving other credentials and any JWK set or `jwks_uri`. Concurrent changes cause the delete to read both stores again and retry; after five failed attempts it returns HTTP `409 Conflict` with error `conflict` without applying a partial deletion. The caller can retry the request. Use the resulting list like `kids`."),
    };

    private static final FieldDescriptor[] clientJwtChangeFields = new FieldDescriptor[]{
            fieldWithPath("client_id").required().description(clientIdDescription),
            fieldWithPath("jwks").constrained("Optional only, if jwks_uri is used. Required otherwise. OIDC standard.").type(STRING).description("A valid JSON string according JSON Web Key Set standard, see [RFC 7517](https://www.rfc-editor.org/rfc/rfc7517), e.g. content of /token_keys endpoint from UAA. A key set must not repeat a `kid`; such a request is answered with 400."),
            fieldWithPath("jwks_uri").constrained("Optional only, if jwks is used. Required otherwise. OIDC standard.").type(STRING).description("A valid URI to token keys endpoint. Must be compliant to jwks_uri from [OpenID Discovery](https://openid.net/specs/openid-connect-discovery-1_0.html)."),
            fieldWithPath("iss").constrained("Optional only, if OIDC standard is used. Required otherwise. OAuth2 standard.").type(STRING).description("OIDC compliant issuer URI, matching the retrieved OAuth2 compliant JWT (iss claim)."),
            fieldWithPath("sub").constrained("Optional only, if OIDC standard is used. Required otherwise. OAuth2 standard.").type(STRING).description("A subject string, matching the retrieved OAuth2 compliant JWT (sub claim)."),
            fieldWithPath("sub_pattern").constrained("Optional. Do not supply with sub; if both fields are present, their values must be identical.").type(STRING).description(
                    "A subject pattern, matched against the whole sub claim of the retrieved OAuth2 compliant JWT. `*` matches one component of the subject, crossing neither the `:` claim separator nor `/`; `**` crosses `/` but never `:`, for a component such as a git ref that may contain a path. Every other character is matched literally. Intended for issuers that derive the subject from the execution context, e.g. `project_path:myteam/deploy:ref_type:branch:ref:**`. Must contain at least one wildcard and at least one entirely literal component, so `*` and `a*` are rejected; limited to 256 characters and five `*` characters (`**` counts as two), and a subject longer than 256 characters is not matched. For rolling-upgrade compatibility, UAA persists and returns a pattern credential with the pattern mirrored into `sub`. Do not register or activate patterns until every UAA node supports `sub_pattern`; older nodes fail closed and can drop the unknown field when rewriting client JWT configuration. Before production activation, verify issuer discovery and JWKS retrieval from the deployed UAA network with a representative signed assertion. When deleting, the pattern is compared verbatim and does not remove the credentials it would match."),
            fieldWithPath("aud").constrained("Optional. Otherwise UAA token endpoint is expected. OAuth2 standard.").type(STRING).description("An audience for the retreived OAuth2 compliant JWT (part of aud claim array)."),
            fieldWithPath("kid").constrained("Optional only, if a single JWK should be deleted, else ignored. OIDC standard.").type(STRING).description("If change mode is set to `" + ClientJwtChangeRequest.ChangeMode.DELETE + "`, it specifies `the id of the key` that will be deleted. The kid parameter is only applicable when jwks configuration is used."),
            fieldWithPath("changeMode").optional(ClientJwtChangeRequest.ChangeMode.ADD).type(STRING).description("If change mode is set to `" + ClientJwtChangeRequest.ChangeMode.ADD + "`, a new entry of either `JWKS` or `iss/sub/aud` will be added to the existing configuration and if the change mode is set to `" + ClientJwtChangeRequest.ChangeMode.DELETE + "`, the old `JWKS` or `iss/sub/aud` will be deleted. The option `" + ClientJwtChangeRequest.ChangeMode.UPDATE + "` overwrites the existing trust setting and allows switching between `JWKS` and `JWKS_URI`.")
    };

    @BeforeEach
    void setup() throws Exception {
        clientAdminToken = testClient.getClientCredentialsOAuthAccessToken(
                "admin",
                "adminsecret",
                "uaa.admin clients.admin clients.secret");
    }

    @Test
    void createClientWithoutBearerHeaderRequiresCsrf() throws Exception {
        ClientDetails client = createBaseClient(null, SECRET, Collections.singleton("client_credentials"), null, null);
        mockMvc.perform(post("/oauth/clients")
                        .param("access_token", clientAdminToken)
                        .contentType(APPLICATION_JSON)
                        .content(writeValueAsString(client)))
                .andExpect(status().isForbidden())
                .andDo(document("{ClassName}/{methodName}",
                        preprocessResponse(prettyPrint())));
    }

    @Test
    void createClient() throws Exception {
        Snippet requestFields = requestFields(
                (FieldDescriptor[]) ArrayUtils.addAll(idempotentFields,
                        new FieldDescriptor[]{clientSecretField, secondaryClientSecretField}
                ));

        Snippet responseFields = responseFields(
                (FieldDescriptor[]) ArrayUtils.addAll(idempotentFields,
                        new FieldDescriptor[]{
                                lastModifiedField
                        }
                ));

        ResultActions resultActions = createClientHelper();

        resultActions.andDo(document("{ClassName}/{methodName}",
                preprocessRequest(prettyPrint()),
                preprocessResponse(prettyPrint()),
                requestHeaders(
                        authorizationHeader,
                        IDENTITY_ZONE_ID_HEADER,
                        IDENTITY_ZONE_SUBDOMAIN_HEADER
                ),
                requestFields,
                responseFields
        ));
    }

    @Test
    void listClients() throws Exception {
        ClientDetails createdClientDetails = JsonUtils.readValue(createClientHelper().andReturn().getResponse().getContentAsString(), UaaClientDetails.class);

        ResultActions resultActions = mockMvc.perform(get("/oauth/clients")
                .header("Authorization", "Bearer " + clientAdminToken)
                .param("filter", "client_id eq \"%s\"".formatted(createdClientDetails.getClientId()))
                .param("sortBy", "client_id")
                .param("sortOrder", "descending")
                .param("startIndex", "1")
                .param("count", "10")
                .accept(APPLICATION_JSON));

        Snippet queryParameters = queryParameters(
                parameterWithName("attributes").optional(null).type(STRING).description("Comma separated list of plain attribute names to return. Omit or leave empty to return all attributes. Non-empty lists containing empty names, including trailing commas, are rejected with 400 Bad Request.").optional(),
                parameterWithName("filter").optional("client_id pr").type(STRING).description("SCIM filter for querying clients"),
                parameterWithName("sortBy").optional("client_id").type(STRING).description("Field to sort results by"),
                parameterWithName("sortOrder").optional("ascending").type(STRING).description("Sort results in `ascending` or `descending` order"),
                parameterWithName("startIndex").optional("1").type(NUMBER).description("Index of the first result on which to begin the page"),
                parameterWithName("count").optional("100").type(NUMBER).description("Number of results per page")
        );

        Snippet responseFields = responseFields(
                (FieldDescriptor[]) ArrayUtils.addAll(
                        subFields("resources[]", (FieldDescriptor[]) ArrayUtils.addAll(idempotentFields, new FieldDescriptor[]{lastModifiedField})),
                        new FieldDescriptor[]{
                                fieldWithPath("startIndex").description("Index of the first result on this page"),
                                fieldWithPath("itemsPerPage").description("Number of results per page"),
                                fieldWithPath("totalResults").description("Total number of results that matched the query"),
                                fieldWithPath("schemas").description("`[\"urn:scim:schemas:core:1.0\"]`")
                        }
                )
        );

        resultActions.andDo(document("{ClassName}/{methodName}",
                preprocessResponse(prettyPrint()),
                requestHeaders(
                        headerWithName("Authorization").description("Bearer token containing `clients.read`, `clients.admin` or `zones.{zone.id}.admin`"),
                        IDENTITY_ZONE_ID_HEADER,
                        IDENTITY_ZONE_SUBDOMAIN_HEADER
                ),
                queryParameters,
                responseFields
        ));
    }

    @Test
    void retrieveClient() throws Exception {
        ClientDetails createdClientDetails = JsonUtils.readValue(createClientHelper().andReturn().getResponse().getContentAsString(), UaaClientDetails.class);

        ResultActions resultActions = mockMvc.perform(get("/oauth/clients/{client_id}", createdClientDetails.getClientId())
                .header("Authorization", "Bearer " + clientAdminToken)
                .accept(APPLICATION_JSON)
        );

        resultActions.andDo(document("{ClassName}/{methodName}", preprocessResponse(prettyPrint()),
                pathParameters(
                        parameterWithName("client_id").required().description(clientIdDescription)
                ),
                requestHeaders(
                        headerWithName("Authorization").description("Bearer token containing `clients.read`, `clients.admin` or `zones.{zone.id}.admin`"),
                        IDENTITY_ZONE_ID_HEADER,
                        IDENTITY_ZONE_SUBDOMAIN_HEADER
                ),
                responseFields(
                        (FieldDescriptor[]) ArrayUtils.addAll(idempotentFields,
                                new FieldDescriptor[]{
                                        lastModifiedField
                                }
                        )
                )
        ));
    }

    @Test
    void retrieveClientSecretMetadata() throws Exception {
        ClientDetails client = JsonUtils.readValue(createClientHelper().andReturn().getResponse().getContentAsString(), UaaClientDetails.class);
        mockMvc.perform(get("/oauth/clients/{client_id}/secret", client.getClientId())
                        .header("Authorization", "Bearer " + clientAdminToken)
                        .accept(APPLICATION_JSON))
                .andExpect(status().isOk())
                .andDo(document("{ClassName}/{methodName}", preprocessResponse(prettyPrint()),
                        pathParameters(parameterWithName("client_id").required().description(clientIdDescription)),
                        requestHeaders(
                                headerWithName("Authorization").description("Bearer token containing `clients.read`, `clients.admin`, or zone/UAA admin authority."),
                                IDENTITY_ZONE_ID_HEADER, IDENTITY_ZONE_SUBDOMAIN_HEADER),
                        responseFields(
                                fieldWithPath("[].id").type(STRING).description("Opaque, read-only identifier of an active secret. Stable while the secret remains active; not usable for authentication or as a delete selector."),
                                fieldWithPath("[].activated_at").type(NUMBER).description("Activation time in Unix epoch milliseconds. Explicitly null for an existing secret whose activation time is unknown. Preserved across unrelated client updates and while the secret is retained during rotation. Duplicate values inherit the earliest activation time of matching active secrets, or null if any matching secret has an unknown age, including during additions and pair replacements."))));
    }

    @Test
    void updateClient() throws Exception {
        ClientDetails createdClientDetails = JsonUtils.readValue(createClientHelper().andReturn().getResponse().getContentAsString(), UaaClientDetails.class);
        UaaClientDetails updatedClientDetails = new UaaClientDetails();
        updatedClientDetails.setClientId(createdClientDetails.getClientId());
        updatedClientDetails.setScope(Arrays.asList("clients.new", "clients.autoapprove"));
        updatedClientDetails.setAutoApproveScopes(Collections.singletonList("clients.autoapprove"));
        updatedClientDetails.setAuthorizedGrantTypes(createdClientDetails.getAuthorizedGrantTypes());
        updatedClientDetails.setRegisteredRedirectUri(Collections.singleton("http://redirect.url"));

        ResultActions resultActions = mockMvc.perform(put("/oauth/clients/{client_id}", createdClientDetails.getClientId())
                .header("Authorization", "Bearer " + clientAdminToken)
                .contentType(APPLICATION_JSON)
                .accept(APPLICATION_JSON)
                .content(writeValueAsString(updatedClientDetails)))
                .andExpect(status().isOk());

        Snippet requestFields = requestFields(idempotentFields);

        Snippet responseFields = responseFields((FieldDescriptor[]) ArrayUtils.addAll(idempotentFields,
                new FieldDescriptor[]{
                        lastModifiedField
                }
        )
        );

        resultActions.andDo(document("{ClassName}/{methodName}", preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                pathParameters(
                        parameterWithName("client_id").required().description(clientIdDescription)
                ),
                requestHeaders(
                        authorizationHeader,
                        IDENTITY_ZONE_ID_HEADER,
                        IDENTITY_ZONE_SUBDOMAIN_HEADER
                ),
                requestFields,
                responseFields)
        );
    }

    @ParameterizedTest
    @CsvSource({"secret,clients.secret", "clientjwt,clients.trust"})
    void updateRestrictedClient(String clientId, String deniedScope) throws Exception {
        ClientDetailsModification caller = createBaseClient(null, SECRET, Collections.singleton("client_credentials"),
                Arrays.asList("clients.write", "clients.secret", "clients.trust"), Collections.singletonList("openid"));
        mockMvc.perform(post("/oauth/clients")
                        .header("Authorization", "Bearer " + clientAdminToken)
                        .contentType(APPLICATION_JSON)
                        .content(writeValueAsString(caller)))
                .andExpect(status().isCreated());

        UaaClientDetails client = new UaaClientDetails(clientId, null, "openid", "client_credentials", "uaa.none");
        client.setClientSecret(SECRET);
        mockMvc.perform(post("/oauth/clients/restricted")
                        .header("Authorization", "Bearer " + clientAdminToken)
                        .contentType(APPLICATION_JSON)
                        .content(writeValueAsString(client)))
                .andExpect(status().isCreated());

        try {
            client.setRegisteredRedirectUri(Collections.singleton("https://updated.example.com/callback"));
            String request = serializeExcludingProperties(client, "client_secret", "lastModified");
            String deniedToken = testClient.getClientCredentialsOAuthAccessToken(caller.getClientId(), SECRET, deniedScope);
            mockMvc.perform(put("/oauth/clients/restricted/{client_id}", clientId)
                            .header("Authorization", "Bearer " + deniedToken)
                            .contentType(APPLICATION_JSON)
                            .accept(APPLICATION_JSON)
                            .content(request))
                    .andExpect(status().isForbidden())
                    .andDo(document("ClientAdminEndpointDocs/updateRestrictedClient-" + clientId + "-forbidden",
                            preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                            requestHeaders(headerWithName("Authorization").description(
                                    "Bearer token containing only `" + deniedScope + "`, which does not authorize restricted-client updates."))));

            String clientsWriteToken = testClient.getClientCredentialsOAuthAccessToken(caller.getClientId(), SECRET, "clients.write");
            mockMvc.perform(put("/oauth/clients/restricted/{client_id}", clientId)
                            .header("Authorization", "Bearer " + clientsWriteToken)
                            .contentType(APPLICATION_JSON)
                            .accept(APPLICATION_JSON)
                            .content(request))
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.client_id").value(clientId))
                    .andDo(document("ClientAdminEndpointDocs/updateRestrictedClient-" + clientId,
                            preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                            pathParameters(parameterWithName("client_id").required().description(
                                    clientIdDescription + ". The identifiers `secret` and `clientjwt` also identify restricted clients here.")),
                            requestHeaders(
                                    headerWithName("Authorization").description(
                                            "Bearer token containing `clients.write`, `clients.admin`, or UAA/zone-admin authority (such as `uaa.admin` or `zones.{zone.id}.admin`). This also applies when `client_id` is `secret` or `clientjwt`; `clients.secret` or `clients.trust` alone is insufficient."),
                                    IDENTITY_ZONE_ID_HEADER,
                                    IDENTITY_ZONE_SUBDOMAIN_HEADER),
                            requestFields(idempotentFields),
                            responseFields((FieldDescriptor[]) ArrayUtils.addAll(idempotentFields,
                                    new FieldDescriptor[]{lastModifiedField}))));
        } finally {
            mockMvc.perform(delete("/oauth/clients/{client_id}", clientId)
                            .header("Authorization", "Bearer " + clientAdminToken))
                    .andExpect(status().isOk());
            mockMvc.perform(delete("/oauth/clients/{client_id}", caller.getClientId())
                            .header("Authorization", "Bearer " + clientAdminToken))
                    .andExpect(status().isOk());
        }
    }

    @Test
    void changeClientSecret() throws Exception {
        ClientDetails createdClientDetails = JsonUtils.readValue(createClientHelper().andReturn().getResponse().getContentAsString(), UaaClientDetails.class);

        ResultActions resultActions = mockMvc.perform(put("/oauth/clients/{client_id}/secret", createdClientDetails.getClientId())
                .header("Authorization", "Bearer " + clientAdminToken)
                .contentType(APPLICATION_JSON)
                .accept(APPLICATION_JSON)
                .content(writeValueAsString(map(
                        entry("clientId", createdClientDetails.getClientId()),
                        entry("secret", "new_secret")
                ))))
                .andExpect(status().isOk());

        resultActions.andDo(document("{ClassName}/{methodName}", preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                pathParameters(
                        parameterWithName("client_id").required().description(clientIdDescription)
                ),
                requestHeaders(
                        authorizationHeader,
                        IDENTITY_ZONE_ID_HEADER,
                        IDENTITY_ZONE_SUBDOMAIN_HEADER
                ),
                requestFields(secretChangeFields)
        )
        );
    }

    @Test
    void changeClientJwt() throws Exception {
        ClientDetails createdClientDetails = JsonUtils.readValue(createClientHelper().andReturn().getResponse().getContentAsString(), UaaClientDetails.class);

        ResultActions resultActions = mockMvc.perform(put("/oauth/clients/{client_id}/clientjwt", createdClientDetails.getClientId())
                .header("Authorization", "Bearer " + clientAdminToken)
                .contentType(APPLICATION_JSON)
                .accept(APPLICATION_JSON)
                .content(writeValueAsString(map(
                        entry("client_id", createdClientDetails.getClientId()),
                        entry("jwks_uri", "http://localhost:8080/uaa/token_keys")
                ))))
                .andExpect(status().isOk());

        resultActions.andDo(document("{ClassName}/{methodName}", preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                pathParameters(
                        parameterWithName("client_id").required().description(clientIdDescription)
                ),
                requestHeaders(
                        headerWithName("Authorization").description("Bearer token containing `clients.trust`, `clients.admin` or `zones.{zone.id}.admin`"),
                        IDENTITY_ZONE_ID_HEADER,
                        IDENTITY_ZONE_SUBDOMAIN_HEADER
                ),
                requestFields(clientJwtChangeFields),
                responseFields(clientJwtChangeResponseFields)
        )
        );
    }

    @Test
    void deleteClient() throws Exception {
        ClientDetails createdClientDetails = JsonUtils.readValue(createClientHelper().andReturn().getResponse().getContentAsString(), UaaClientDetails.class);

        ResultActions resultActions = mockMvc.perform(delete("/oauth/clients/{client_id}", createdClientDetails.getClientId())
                .header("Authorization", "Bearer " + clientAdminToken)
                .accept(APPLICATION_JSON));

        resultActions.andDo(document("{ClassName}/{methodName}", preprocessResponse(prettyPrint()),
                pathParameters(
                        parameterWithName("client_id").required().description(clientIdDescription)
                ),
                requestHeaders(
                        authorizationHeader,
                        IDENTITY_ZONE_ID_HEADER,
                        IDENTITY_ZONE_SUBDOMAIN_HEADER
                ),
                responseFields((FieldDescriptor[]) ArrayUtils.addAll(idempotentFields,
                        new FieldDescriptor[]{
                                lastModifiedField
                        }
                )))
        );
    }

    @Test
    void clientTx() throws Exception {
        // CREATE

        List<String> scopes = Arrays.asList("clients.read", "clients.write");
        UaaClientDetails createdClientDetails1 = createBasicClientWithAdditionalInformation(scopes);
        UaaClientDetails createdClientDetails2 = createBasicClientWithAdditionalInformation(scopes);

        ResultActions createResultActions = mockMvc.perform(post("/oauth/clients/tx")
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(Arrays.asList(createdClientDetails1, createdClientDetails2)))
                .header("Authorization", "Bearer " + clientAdminToken)
                .accept(APPLICATION_JSON));

        FieldDescriptor[] fieldsNoSecret = subFields("[]", idempotentFields);
        FieldDescriptor[] fieldsWithSecret = (FieldDescriptor[]) ArrayUtils.addAll(
                fieldsNoSecret,
                subFields("[]", clientSecretField)
        );
        FieldDescriptor[] fieldsWithSecretAndAction = (FieldDescriptor[]) ArrayUtils.addAll(
                fieldsWithSecret,
                subFields("[]", actionField)
        );

        Snippet responseFields = responseFields((FieldDescriptor[]) ArrayUtils.addAll(
                fieldsNoSecret,
                subFields("[]", lastModifiedField)
        ));
        Snippet responseFieldsWithAction = responseFields((FieldDescriptor[]) ArrayUtils.addAll(
                fieldsNoSecret,
                subFields("[]", lastModifiedField, actionField)
        ));
        createResultActions
                .andExpect(status().isCreated())
                .andDo(document("{ClassName}/createClientTx", preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                        requestHeaders(
                                authorizationHeader,
                                IDENTITY_ZONE_ID_HEADER,
                                IDENTITY_ZONE_SUBDOMAIN_HEADER
                        ),
                        requestFields(fieldsWithSecret),
                        responseFields
                )
                );

        //UPDATE

        createdClientDetails1.setRegisteredRedirectUri(Collections.singleton("http://updated.redirect.uri/"));
        createdClientDetails2.getAuthorities().add(new SimpleGrantedAuthority("new.authority"));

        ResultActions updateResultActions = mockMvc.perform(put("/oauth/clients/tx")
                .contentType(APPLICATION_JSON)
                .content("[" + serializeExcludingProperties(createdClientDetails1, "client_secret", "lastModified") + "," + serializeExcludingProperties(createdClientDetails2, "client_secret", "lastModified") + "]")
                .header("Authorization", "Bearer " + clientAdminToken)
                .accept(APPLICATION_JSON));

        updateResultActions
                .andExpect(status().isOk())
                .andDo(document("{ClassName}/updateClientTx", preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                        requestHeaders(
                                authorizationHeader,
                                IDENTITY_ZONE_ID_HEADER,
                                IDENTITY_ZONE_SUBDOMAIN_HEADER
                        ),
                        requestFields(fieldsNoSecret),
                        responseFields
                )
                );

        // CHANGE SECRET

        Map<String, Object> client1SecretChange = map(
                entry("clientId", createdClientDetails1.getClientId()),
                entry("secret", "new_secret")
        );

        Map<String, Object> client2SecretChange = map(
                entry("clientId", createdClientDetails2.getClientId()),
                entry("secret", "new_secret")
        );

        String content = JsonUtils.writeValueAsString(new Object[]{client1SecretChange, client2SecretChange});
        ResultActions secretResultActions = mockMvc.perform(post("/oauth/clients/tx/secret")
                .contentType(APPLICATION_JSON)
                .content(content)
                .header("Authorization", "Bearer " + clientAdminToken)
                .accept(APPLICATION_JSON));

        secretResultActions
                .andExpect(status().isOk())
                .andDo(document("{ClassName}/secretClientTx", preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                        requestHeaders(
                                authorizationHeader,
                                IDENTITY_ZONE_ID_HEADER,
                                IDENTITY_ZONE_SUBDOMAIN_HEADER
                        ),
                        requestFields(subFields("[]", secretChangeFields)),
                        responseFields((FieldDescriptor[]) ArrayUtils.addAll(
                                fieldsNoSecret,
                                subFields("[]",
                                        lastModifiedField,
                                        fieldWithPath("approvals_deleted").description("Indicates whether the approvals associated with the client were deleted as a result of this action")
                                )
                        ))
                )
                );

        // BATCH

        Map<String, Object> modify1 = map(
                entry("action", ClientDetailsModification.SECRET),
                entry("client_id", createdClientDetails1.getClientId()),
                entry("client_secret", "new_secret")
        );

        Map<String, Object> modify2 = map(
                entry("action", ClientDetailsModification.DELETE),
                entry("client_id", createdClientDetails2.getClientId())
        );

        UaaClientDetails createdClientDetails3 = createBasicClientWithAdditionalInformation(scopes);
        ClientDetailsModification modify3 = new ClientDetailsModification(createdClientDetails3);
        modify3.setAction(ClientDetailsModification.ADD);

        ResultActions modifyResultActions = mockMvc.perform(post("/oauth/clients/tx/modify")
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(new Object[]{modify1, modify2, modify3}))
                .header("Authorization", "Bearer " + clientAdminToken)
                .accept(APPLICATION_JSON));

        modifyResultActions
                .andExpect(status().isOk())
                .andDo(document("{ClassName}/modifyClientTx", preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                        requestHeaders(
                                authorizationHeader,
                                IDENTITY_ZONE_ID_HEADER,
                                IDENTITY_ZONE_SUBDOMAIN_HEADER
                        ),
                        requestFields(fieldsWithSecretAndAction),
                        responseFieldsWithAction
                )
                );

        //DELETE
        ResultActions deleteResultActions = mockMvc.perform(post("/oauth/clients/tx/delete")
                .contentType(APPLICATION_JSON)
                .content("[{\"client_id\":\"" + createdClientDetails1.getClientId() + "\"},{\"client_id\":\"" + createdClientDetails3.getClientId() + "\"}]")
                .header("Authorization", "Bearer " + clientAdminToken)
                .accept(APPLICATION_JSON));

        deleteResultActions
                .andExpect(status().isOk())
                .andDo(document("{ClassName}/deleteClientTx", preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                        requestHeaders(authorizationHeader, IDENTITY_ZONE_ID_HEADER, IDENTITY_ZONE_SUBDOMAIN_HEADER),
                        requestFields(fieldWithPath("[].client_id").required().description(clientIdDescription)),
                        responseFields((FieldDescriptor[]) ArrayUtils.addAll(
                                fieldsNoSecret,
                                subFields("[]", lastModifiedField, fieldWithPath("approvals_deleted").description("Indicates whether the approvals associated with the client were deleted as a result of this action"))
                        ))
                )
                );
    }

    @ParameterizedTest
    @CsvSource({
            "secret,rejected,a",
            "'update,secret',rejected,a",
            "secret,compliant,Another2Compliant",
            "'update,secret',compliant,Another2Compliant",
            "secret,unchanged,weak",
            "'update,secret',unchanged,weak"
    })
    void modifyClientTxSecretPolicy(String action, String scenario, String requestedSecret) throws Exception {
        String subdomain = new AlphanumericRandomValueStringGenerator().generate();
        MockMvcUtils.IdentityZoneCreationResult zone = MockMvcUtils.createOtherIdentityZoneAndReturnResult(
                subdomain, mockMvc, webApplicationContext, null, identityZoneManager.getCurrentIdentityZoneId());
        String currentSecret = "unchanged".equals(scenario) ? requestedSecret : "Compliant1Secret";
        ClientDetailsModification client = createBaseClient(null, currentSecret, null,
                Collections.singletonList("uaa.none"), Collections.singletonList("uaa.none"));
        mockMvc.perform(post("/oauth/clients")
                        .header("Authorization", "Bearer " + zone.getZoneAdminToken())
                        .header(IdentityZoneSwitchingFilter.HEADER, zone.getIdentityZone().getId())
                        .contentType(APPLICATION_JSON)
                        .content(writeValueAsString(client)))
                .andExpect(status().isCreated());

        zone.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(10, 255, 1, 0, 1, 0, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, zone.getIdentityZone().getId(),
                zone.getIdentityZone().getConfig());

        ResultActions result = mockMvc.perform(post("/oauth/clients/tx/modify")
                .header("Authorization", "Bearer " + zone.getZoneAdminToken())
                .header(IdentityZoneSwitchingFilter.HEADER, zone.getIdentityZone().getId())
                .contentType(APPLICATION_JSON)
                .accept(APPLICATION_JSON)
                .content(writeValueAsString(new Object[]{map(
                        entry("client_id", client.getClientId()),
                        entry("client_secret", requestedSecret),
                        entry("authorized_grant_types", Collections.singletonList("client_credentials")),
                        entry("action", action)
                )})));

        if ("rejected".equals(scenario)) {
            result.andExpect(status().isBadRequest())
                    .andExpect(jsonPath("$.error").value("invalid_client"));
            assertThat(JsonUtils.readValueAsMap(result.andReturn().getResponse().getContentAsString())
                    .get("error_description")).asString()
                    .contains("Client Secret must be at least 10 characters in length.");
        } else {
            result.andExpect(status().isOk())
                    .andExpect(jsonPath("$[0].approvals_deleted").value(!"unchanged".equals(scenario)));
        }
        result.andDo(document("ClientAdminEndpointDocs/modifyClientTx-" + scenario + "-" + action.replace(',', '-'),
                preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                requestHeaders(authorizationHeader, IDENTITY_ZONE_ID_HEADER),
                requestFields(
                        fieldWithPath("[].client_id").required().description(clientIdDescription),
                        fieldWithPath("[].client_secret").required().description(
                                "A new secret must meet the zone's client secret policy, or the global policy if the zone has no override. "
                                        + "Resubmitting the current secret is accepted even if it no longer meets the policy; approvals are retained."),
                        fieldWithPath("[].authorized_grant_types").optional(null).description("Client grant types for the update action."),
                        fieldWithPath("[].action").required().description("Use `secret` or `update,secret` to change the secret.")
                )));
        if ("rejected".equals(scenario)) {
            result.andDo(document("ClientAdminEndpointDocs/modifyClientTx-rejected-" + action.replace(',', '-'),
                    preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                    responseFields(
                            fieldWithPath("error").description("`invalid_client` when the proposed secret violates the effective policy."),
                            fieldWithPath("error_description").description("The client secret policy requirements that were not met.")
                    )));
        }
        String acceptedSecret = "rejected".equals(scenario) ? currentSecret : requestedSecret;
        assertThat(testClient.getClientCredentialsOAuthAccessToken(client.getClientId(), acceptedSecret, "", subdomain))
                .isNotBlank();
    }

    private UaaClientDetails createBasicClientWithAdditionalInformation(List<String> scopes) {
        UaaClientDetails clientDetails = createBaseClient(null, SECRET, null, scopes, scopes);
        clientDetails.setAdditionalInformation(additionalInfo());
        return clientDetails;
    }

    private ResultActions createClientHelper() throws Exception {
        return mockMvc.perform(post("/oauth/clients")
                .header("Authorization", "Bearer " + clientAdminToken)
                .contentType(APPLICATION_JSON)
                .accept(APPLICATION_JSON)
                .content(writeValueAsString(
                        createBasicClientWithAdditionalInformation(Arrays.asList("clients.read", "clients.write"))
                )))
                .andExpect(status().isCreated());
    }

    private Map<String, Object> additionalInfo() {
        Map<String, Object> additionalInformation = new HashMap<>();
        additionalInformation.put("redirect_uri", Arrays.asList("http://test1.com", "http://ant.path.wildcard/**/passback/*"));
        additionalInformation.put(ClientConstants.ALLOWED_PROVIDERS, Arrays.asList(OriginKeys.UAA, OriginKeys.LDAP, "my-saml-provider"));
        additionalInformation.put(ClientConstants.CLIENT_NAME, "My Client Name");
        additionalInformation.put(ClientConstants.AUTO_APPROVE, true);
        additionalInformation.put(ClientConstants.TOKEN_SALT, new AlphanumericRandomValueStringGenerator().generate());
        return additionalInformation;
    }
}
