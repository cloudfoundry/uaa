package org.cloudfoundry.identity.uaa.cbom;

import com.jayway.jsonpath.JsonPath;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.audit.AuditEventType;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.extensions.EnabledIfZonePathsEnabled;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.test.TestApplicationEventListener;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.TokenPolicy;
import org.cyclonedx.Version;
import org.cyclonedx.parsers.JsonParser;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpHeaders;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.context.support.GenericWebApplicationContext;

import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * {@code GET /cbom} with {@code uaa.cbom.enabled=true}: who gets it, and what it holds.
 */
@DefaultTestContext
@TestPropertySource(properties = "uaa.cbom.enabled=true")
class CbomEndpointMockMvcTests {

    private final AlphanumericRandomValueStringGenerator generator = new AlphanumericRandomValueStringGenerator();

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private GenericWebApplicationContext webApplicationContext;

    private TestApplicationEventListener<CryptoInventoryReadEvent> readEvents;
    private String adminToken;

    @BeforeEach
    void setUp() throws Exception {
        readEvents = MockMvcUtils.addEventListener(webApplicationContext, CryptoInventoryReadEvent.class);
        adminToken = MockMvcUtils.getClientCredentialsOAuthAccessToken(mockMvc, "admin", "adminsecret", "uaa.admin", null);
    }

    @AfterEach
    void tearDown() {
        MockMvcUtils.removeEventListener(webApplicationContext, readEvents);
    }

    @Test
    void platformOperatorGetsTheCbom() throws Exception {
        String body = mockMvc.perform(get("/cbom").header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andExpect(content().contentType(CbomEndpoint.CYCLONEDX_JSON_VALUE))
                .andExpect(header().string(HttpHeaders.CACHE_CONTROL, "no-store"))
                .andExpect(jsonPath("$.bomFormat").value("CycloneDX"))
                .andExpect(jsonPath("$.specVersion").value("1.7"))
                .andReturn().getResponse().getContentAsString();

        assertThat(new JsonParser().validate(body, Version.VERSION_17))
                .as("CycloneDX 1.7 schema validation errors")
                .isEmpty();

        Map<String, Object> bom = JsonUtils.readValueAsMap(body);
        assertThat(refs(bom)).contains(
                "zone/uaa/token-key/key-id-1",
                "crypto/algorithm/RS256-2048",
                "saml/uaa-wide/key/key1",
                "crypto/algorithm/bcrypt")
                .anyMatch(ref -> ref.startsWith("zone/uaa/client/client_with_jwks_trust/jwt-verification-key/"));
        List<String> remoteClients = JsonPath.read(body,
                "$.metadata.properties[?(@.name == 'uaa:client-jwks-uri-configured')].value");
        assertThat(remoteClients).contains("zone/uaa/client/client_with_allowpublic_and_jwks_uri_trust");
    }

    @Test
    void includesPersistedSigningAndClientVerificationKeysFromAnotherZone() throws Exception {
        String zoneId = generator.generate().toLowerCase(Locale.ROOT);
        IdentityZone zone = new IdentityZone();
        zone.setId(zoneId);
        zone.setSubdomain(zoneId);
        zone.setName("CBOM test");
        TokenPolicy.KeyInformation signingKey = new TokenPolicy.KeyInformation();
        signingKey.setSigningKey(generator.generate());
        zone.getConfig().getTokenPolicy().setKeyInformation(Map.of("tenant-signer", signingKey));
        mockMvc.perform(post("/identity-zones")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .contentType("application/json")
                        .content(JsonUtils.writeValueAsString(zone)))
                .andExpect(status().isCreated());

        String jwks = mockMvc.perform(get("/token_keys"))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        String clientId = "client_with_jwks_trust";
        UaaClientDetails client = new UaaClientDetails(clientId, null, "uaa.none", "client_credentials", "uaa.none");
        client.setClientSecret(generator.generate());
        var clientKeys = new ArrayList<>(JWKSet.parse(jwks).getKeys());
        clientKeys.add(new ECKeyGenerator(Curve.P_384)
                .algorithm(JWSAlgorithm.ES384).keyID("p384").generate().toPublicJWK());
        client.setClientJwtConfig(JsonUtils.writeValueAsString(Map.of("jwks", new JWKSet(clientKeys).toJSONObject())));
        String registrationToken = MockMvcUtils.getClientCredentialsOAuthAccessToken(
                mockMvc, "admin", "adminsecret", "uaa.admin,clients.admin", null);
        mockMvc.perform(post("/oauth/clients")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + registrationToken)
                        .header("X-Identity-Zone-Id", zoneId)
                        .contentType("application/json")
                        .content(JsonUtils.writeValueAsString(client)))
                .andExpect(status().isCreated());

        String body = mockMvc.perform(get("/cbom").header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();

        assertThat(new JsonParser().validate(body, Version.VERSION_17))
                .as("CycloneDX 1.7 schema validation errors")
                .isEmpty();

        String path = "/client/" + clientId + "/jwt-verification-key/";
        List<String> references = refs(JsonUtils.readValueAsMap(body));
        assertThat(references)
                .contains("zone/" + zoneId + "/token-key/tenant-signer")
                .anyMatch(ref -> ref.startsWith("zone/uaa" + path))
                .anyMatch(ref -> ref.startsWith("zone/" + zoneId + path) && ref.endsWith("/p384"));
        String tenantKeyRef = references.stream()
                .filter(ref -> ref.startsWith("zone/" + zoneId + path) && ref.endsWith("/key-id-1"))
                .findFirst().orElseThrow();
        List<String> usageRefs = JsonPath.read(body,
                ("$.components[?(@['bom-ref'] == '%s')].properties[?(@.name == 'uaa:usage-algorithm-ref')].value")
                        .formatted(tenantKeyRef));
        assertThat(usageRefs).containsExactly("crypto/algorithm/RS256-2048");
        List<List<String>> algorithmFunctions = JsonPath.read(body,
                "$.components[?(@['bom-ref'] == 'crypto/algorithm/RS256-2048')].cryptoProperties.algorithmProperties.cryptoFunctions");
        assertThat(algorithmFunctions).containsExactly(List.of("sign", "verify"));
        List<String> curves = JsonPath.read(body,
                "$.components[?(@['bom-ref'] == 'crypto/algorithm/ES384-P-384')].cryptoProperties.algorithmProperties.ellipticCurve");
        assertThat(curves).containsExactly("nist/P-384");
    }

    @ParameterizedTest
    @ValueSource(strings = {"application/vnd.cyclonedx+json", "application/vnd.cyclonedx+json;version=1.7"})
    void cyclonedxJsonCanBeRequested(String accept) throws Exception {
        mockMvc.perform(get("/cbom")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .accept(accept))
                .andExpect(status().isOk())
                .andExpect(content().contentType(CbomEndpoint.CYCLONEDX_JSON_VALUE))
                .andExpect(jsonPath("$.specVersion").value("1.7"));
    }

    @Test
    void unsupportedCyclonedxVersionIsRejected() throws Exception {
        mockMvc.perform(get("/cbom")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .accept("application/vnd.cyclonedx+json;version=1.6"))
                .andExpect(status().isNotAcceptable());

        assertThat(readEvents.getEventCount()).isZero();
    }

    @Test
    void plainJsonCanBeRequested() throws Exception {
        mockMvc.perform(get("/cbom")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken)
                        .header(HttpHeaders.ACCEPT, "application/json"))
                .andExpect(status().isOk())
                .andExpect(content().contentTypeCompatibleWith("application/json"));
    }

    @Test
    void neverContainsKeyMaterial() throws Exception {
        String body = mockMvc.perform(get("/cbom").header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        assertThat(body)
                .doesNotContain("-----BEGIN")
                .doesNotContain("PRIVATE KEY")
                .doesNotContain("passphrase")
                // a line of the configured token signing key (mockmvc_unittest_properties.yml, key-id-1)
                .doesNotContain("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQCowKUlfOfJxXZt");
    }

    @Test
    void everyReadIsAudited() throws Exception {
        readEvents.clearEvents();

        String body = mockMvc.perform(get("/cbom").header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        assertThat(readEvents.getEventCount()).isOne();
        var auditEvent = readEvents.getLatestEvent().getAuditEvent();
        assertThat(auditEvent.getType()).isEqualTo(AuditEventType.CryptoInventoryRead);
        assertThat(auditEvent.getPrincipalId()).isEqualTo("admin");
        assertThat(auditEvent.getIdentityZoneId()).isEqualTo(IdentityZone.getUaaZoneId());
        assertThat(JsonUtils.readValueAsMap(auditEvent.getData()))
                .containsExactlyEntriesOf(Map.of("components", refs(JsonUtils.readValueAsMap(body)).size()));
    }

    @Test
    void noTokenIsUnauthorized() throws Exception {
        mockMvc.perform(get("/cbom"))
                .andExpect(status().isUnauthorized());
        assertThat(readEvents.getEventCount()).isZero();
    }

    @Test
    void queryOnlyAdminTokenIsUnauthorized() throws Exception {
        mockMvc.perform(get("/cbom").queryParam("access_token", adminToken))
                .andExpect(status().isUnauthorized());
        assertThat(readEvents.getEventCount()).isZero();
    }

    @Test
    void tokenWithoutUaaAdminIsForbidden() throws Exception {
        String token = MockMvcUtils.getClientCredentialsOAuthAccessToken(mockMvc, "notifications", "notificationssecret", null, null);

        mockMvc.perform(get("/cbom").header(HttpHeaders.AUTHORIZATION, "Bearer " + token))
                .andDo(print())
                .andExpect(status().isForbidden());
        assertThat(readEvents.getEventCount()).isZero();
    }

    @Test
    void onlyGetIsAllowed() throws Exception {
        mockMvc.perform(post("/cbom").header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andExpect(status().isForbidden());
    }

    @Test
    void zoneAdminOfAnotherZoneCannotSeeIt() throws Exception {
        String subdomain = generator.generate().toLowerCase(Locale.ROOT);
        UaaClientDetails zoneAdmin = new UaaClientDetails("zone-admin", null, "uaa.admin", "client_credentials", "uaa.admin");
        zoneAdmin.setClientSecret("zone-admin-secret");
        MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, zoneAdmin,
                IdentityZone.getUaaZoneId());
        String zoneToken = MockMvcUtils.getClientCredentialsOAuthAccessToken(mockMvc, "zone-admin", "zone-admin-secret",
                "uaa.admin", subdomain);

        mockMvc.perform(get("/cbom")
                        .header(HttpHeaders.HOST, subdomain + ".localhost")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + zoneToken))
                .andDo(print())
                .andExpect(status().isForbidden());
        assertThat(readEvents.getEventCount()).isZero();
    }

    @Test
    void platformOperatorTokenDoesNotWorkInAnotherZone() throws Exception {
        String subdomain = generator.generate().toLowerCase(Locale.ROOT);
        MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null,
                IdentityZone.getUaaZoneId());

        mockMvc.perform(get("/cbom")
                        .header(HttpHeaders.HOST, subdomain + ".localhost")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andDo(print())
                .andExpect(status().isUnauthorized());
        assertThat(readEvents.getEventCount()).isZero();
    }

    @Test
    void zoneSwitchingHeaderDoesNotReachAnotherZone() throws Exception {
        String subdomain = generator.generate().toLowerCase(Locale.ROOT);
        IdentityZone zone = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc,
                webApplicationContext, null, IdentityZone.getUaaZoneId()).getIdentityZone();

        // the scope check passes (it runs before the zone switch); CbomEndpoint's own default-zone check refuses it
        mockMvc.perform(get("/cbom")
                        .header("X-Identity-Zone-Id", zone.getId())
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andDo(print())
                .andExpect(status().isNotFound());
        assertThat(readEvents.getEventCount()).isZero();
    }

    @Test
    @EnabledIfZonePathsEnabled
    void zonePathDoesNotReachAnotherZone() throws Exception {
        String subdomain = generator.generate().toLowerCase(Locale.ROOT);
        MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null,
                IdentityZone.getUaaZoneId());

        mockMvc.perform(get("/z/" + subdomain + "/cbom")
                        .header(HttpHeaders.AUTHORIZATION, "Bearer " + adminToken))
                .andDo(print())
                .andExpect(status().isUnauthorized());
        assertThat(readEvents.getEventCount()).isZero();
    }

    @SuppressWarnings("unchecked")
    private static List<String> refs(Map<String, Object> bom) {
        return ((List<Map<String, Object>>) bom.get("components")).stream()
                .map(c -> (String) c.get("bom-ref"))
                .toList();
    }
}
