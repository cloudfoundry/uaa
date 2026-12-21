package org.cloudfoundry.identity.uaa.mock.clients;

import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.test.TestClient;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneSwitchingFilter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.core.type.TypeReference;

import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@DefaultTestContext
class ClientSecretMetadataMockMvcTests {
    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private TestClient testClient;
    @Autowired
    private MultitenantJdbcClientDetailsService clientService;
    @Autowired
    private JdbcTemplate jdbcTemplate;
    @Autowired
    private WebApplicationContext webApplicationContext;

    private String clientId;
    private String adminToken;
    private String readToken;

    @BeforeEach
    void createClient() throws Exception {
        clientId = UUID.randomUUID().toString();
        adminToken = token("clients.admin");
        readToken = token("clients.read");
        mockMvc.perform(post("/oauth/clients").header("Authorization", "Bearer " + adminToken)
                        .contentType(APPLICATION_JSON).content(JsonUtils.writeValueAsString(Map.of(
                                "client_id", clientId, "client_secret", "first-secret",
                                "secondary_client_secret", "second-secret",
                                "authorized_grant_types", List.of("client_credentials")))))
                .andExpect(status().isCreated());
    }

    @AfterEach
    void removeClient() {
        clientService.removeClientDetails(clientId, "uaa");
    }

    @Test
    void readOnlyMetadataTracksRotationWithoutExposingCredentials() throws Exception {
        List<Map<String, Object>> both = readMetadata();
        assertThat(both).hasSize(2).allSatisfy(value -> {
            assertThat(value).containsOnlyKeys("id", "activated_at");
            assertThat(value.get("activated_at")).isInstanceOf(Number.class);
        });
        assertThat(both.getFirst().get("id")).isNotEqualTo(both.get(1).get("id"));
        assertThat(readMetadata()).isEqualTo(both);

        changeSecret("DELETE", "unused");
        assertThat(readMetadata()).containsExactly(both.get(1));
        changeSecret("ADD", "third-secret");
        assertThat(readMetadata()).hasSize(2).startsWith(both.get(1));
        changeSecret("UPDATE", "replacement-secret");
        assertThat(readMetadata()).singleElement().satisfies(value ->
                assertThat(value.get("id")).isNotIn(both.getFirst().get("id"), both.get(1).get("id")));
    }

    @Test
    void legacyActivationTimeIsJsonNull() throws Exception {
        jdbcTemplate.update("update oauth_client_details set client_secret_metadata = null where client_id = ? and identity_zone_id = 'uaa'", clientId);
        assertThat(readMetadata()).hasSize(2).allSatisfy(value ->
                assertThat(value).containsOnlyKeys("id", "activated_at").containsEntry("activated_at", null));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void duplicateAdditionAndDeletionPreserveCredentialAge(boolean legacy) throws Exception {
        changeSecret("DELETE", "unused");
        if (legacy) {
            jdbcTemplate.update("update oauth_client_details set client_secret_metadata = null where client_id = ? and identity_zone_id = 'uaa'", clientId);
        }
        Map<String, Object> original = readMetadata().getFirst();

        changeSecret("ADD", "second-secret");

        List<Map<String, Object>> both = readMetadata();
        assertThat(both).hasSize(2).startsWith(original)
                .allSatisfy(value -> assertThat(value.get("activated_at")).isEqualTo(original.get("activated_at")));
        assertThat(both.get(1).get("id")).isNotEqualTo(original.get("id"));
        changeSecret("DELETE", "unused");
        assertThat(readMetadata()).containsExactly(both.get(1));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void batchSecretChangesUpdateMetadataAndRollBackTogether(boolean legacy) throws Exception {
        List<Map<String, Object>> before = readMetadata();
        if (legacy) {
            jdbcTemplate.update("update oauth_client_details set client_secret_metadata = null where client_id = ? and identity_zone_id = 'uaa'", clientId);
        }
        Map<String, Object> storedBefore = storedSecretState();
        Map<String, Object> change = Map.of("clientId", clientId, "secret", "replacement-secret");
        mockMvc.perform(post("/oauth/clients/tx/secret").header("Authorization", "Bearer " + adminToken)
                        .contentType(APPLICATION_JSON).content(JsonUtils.writeValueAsString(List.of(
                                change, Map.of("clientId", UUID.randomUUID().toString(), "secret", "other-secret")))))
                .andExpect(status().isNotFound());
        // Inspect storage before a metadata GET could initialize the legacy row and hide a partial write.
        assertThat(storedSecretState()).isEqualTo(storedBefore);

        mockMvc.perform(post("/oauth/clients/tx/secret").header("Authorization", "Bearer " + adminToken)
                        .contentType(APPLICATION_JSON).content(JsonUtils.writeValueAsString(List.of(change))))
                .andExpect(status().isOk());
        assertThat(readMetadata()).hasSize(1).doesNotContainAnyElementsOf(before);
        assertThat(storedSecretState()).containsEntry("secret_version", ((Number) storedBefore.get("secret_version")).longValue() + 1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"clients.write", "clients.secret", "clients.trust"})
    void mutationScopesAloneCannotReadMetadata(String scope) throws Exception {
        mockMvc.perform(get("/oauth/clients/{id}/secret", clientId)
                        .header("Authorization", "Bearer " + token(scope)))
                .andExpect(status().isForbidden());
    }

    @Test
    void metadataReadUsesTheSelectedIdentityZone() throws Exception {
        var zone = MockMvcUtils.createOtherIdentityZoneAndReturnResult(UUID.randomUUID().toString(), mockMvc, webApplicationContext, null, "uaa");
        String zoneId = zone.getIdentityZone().getId();
        UaaClientDetails zoneClient = new UaaClientDetails(clientId, null, "uaa.none", "client_credentials", "uaa.none");
        zoneClient.setClientSecret("zone-secret");
        clientService.addClientDetails(zoneClient, zoneId);
        try {
            String body = mockMvc.perform(get("/oauth/clients/{id}/secret", clientId)
                            .header("Authorization", "Bearer " + zone.getZoneAdminToken())
                            .header(IdentityZoneSwitchingFilter.HEADER, zoneId))
                    .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
            assertThat(JsonUtils.readValue(body, new TypeReference<List<Map<String, Object>>>() { }))
                    .hasSize(1).doesNotContainAnyElementsOf(readMetadata());
        } finally {
            clientService.removeClientDetails(clientId, zoneId);
        }
    }

    @Test
    void readScopeCannotChangeSecrets() throws Exception {
        mockMvc.perform(put("/oauth/clients/{id}/secret", clientId)
                        .header("Authorization", "Bearer " + readToken)
                        .contentType(APPLICATION_JSON).content("{\"secret\":\"replacement-secret\"}"))
                .andExpect(status().isForbidden());
    }

    @Test
    void invalidTokenCannotReadMetadata() throws Exception {
        mockMvc.perform(get("/oauth/clients/{id}/secret", clientId)
                        .header("Authorization", "Bearer invalid-token"))
                .andExpect(status().isUnauthorized());
    }

    @ParameterizedTest
    @ValueSource(strings = {"tx", "restricted", "missing-client"})
    void missingClientsIncludingReservedNamesReturnNotFoundWithReadScope(String id) throws Exception {
        mockMvc.perform(get("/oauth/clients/{id}/secret", id)
                        .header("Authorization", "Bearer " + readToken))
                .andExpect(status().isNotFound());
    }

    private String token(String scopes) throws Exception {
        return testClient.getClientCredentialsOAuthAccessToken("admin", "adminsecret", scopes);
    }

    private List<Map<String, Object>> readMetadata() throws Exception {
        String body = mockMvc.perform(get("/oauth/clients/{id}/secret", clientId)
                        .header("Authorization", "Bearer " + readToken))
                .andExpect(status().isOk()).andReturn().getResponse().getContentAsString();
        assertThat(body).doesNotContain("first-secret", "second-secret", "encodedSecret", "$2a$", "$2b$");
        return JsonUtils.readValue(body, new TypeReference<>() { });
    }

    private Map<String, Object> storedSecretState() {
        return jdbcTemplate.queryForMap("""
                select client_secret, client_secret_metadata, secret_version from oauth_client_details
                where client_id = ? and identity_zone_id = 'uaa'""", clientId);
    }

    private void changeSecret(String mode, String secret) throws Exception {
        mockMvc.perform(put("/oauth/clients/{id}/secret", clientId)
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(Map.of("changeMode", mode, "secret", secret))))
                .andExpect(status().isOk());
    }
}
