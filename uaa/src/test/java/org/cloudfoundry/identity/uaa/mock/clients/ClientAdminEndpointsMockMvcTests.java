package org.cloudfoundry.identity.uaa.mock.clients;

import tools.jackson.core.StreamReadFeature;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.json.JsonMapper;
import com.google.common.base.Strings;
import com.google.common.collect.Iterables;
import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.approval.Approval;
import org.cloudfoundry.identity.uaa.approval.Approval.ApprovalStatus;
import org.cloudfoundry.identity.uaa.approval.JdbcApprovalStore;
import org.cloudfoundry.identity.uaa.audit.AuditEventType;
import org.cloudfoundry.identity.uaa.audit.event.AbstractUaaEvent;
import org.cloudfoundry.identity.uaa.client.ClientMetadata;
import org.cloudfoundry.identity.uaa.client.ClientJwtConfiguration;
import org.cloudfoundry.identity.uaa.client.InvalidClientDetailsException;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.client.UaaScopes;
import org.cloudfoundry.identity.uaa.client.event.ClientAdminEventPublisher;
import org.cloudfoundry.identity.uaa.client.event.ClientApprovalsDeletedEvent;
import org.cloudfoundry.identity.uaa.client.event.ClientCreateEvent;
import org.cloudfoundry.identity.uaa.client.event.ClientDeleteEvent;
import org.cloudfoundry.identity.uaa.client.event.ClientJwtChangeEvent;
import org.cloudfoundry.identity.uaa.client.event.ClientJwtFailureEvent;
import org.cloudfoundry.identity.uaa.client.event.ClientUpdateEvent;
import org.cloudfoundry.identity.uaa.client.event.SecretChangeEvent;
import org.cloudfoundry.identity.uaa.client.event.SecretFailureEvent;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.oauth.client.ClientDetailsCreation;
import org.cloudfoundry.identity.uaa.oauth.client.ClientDetailsModification;
import org.cloudfoundry.identity.uaa.oauth.client.ClientJwtChangeRequest;
import org.cloudfoundry.identity.uaa.oauth.client.SecretChangeRequest;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidClientException;
import org.cloudfoundry.identity.uaa.oauth.common.util.RandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.cloudfoundry.identity.uaa.resources.ActionResult;
import org.cloudfoundry.identity.uaa.resources.SearchResults;
import org.cloudfoundry.identity.uaa.scim.ScimGroup;
import org.cloudfoundry.identity.uaa.scim.ScimGroupMember;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.scim.endpoints.ScimGroupEndpoints;
import org.cloudfoundry.identity.uaa.scim.endpoints.ScimUserEndpoints;
import org.cloudfoundry.identity.uaa.test.TestClient;
import org.cloudfoundry.identity.uaa.test.UaaTestAccounts;
import org.cloudfoundry.identity.uaa.test.ZoneSeeder;
import org.cloudfoundry.identity.uaa.test.ZoneSeederExtension;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.ClientSecretPolicy;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneSwitchingFilter;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.AuthorityUtils;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.util.StringUtils;
import org.springframework.web.context.WebApplicationContext;

import jakarta.servlet.http.HttpServletResponse;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.mock.util.ClientDetailsHelper.arrayFromString;
import static org.cloudfoundry.identity.uaa.mock.util.ClientDetailsHelper.clientArrayFromString;
import static org.cloudfoundry.identity.uaa.mock.util.ClientDetailsHelper.clientFromString;
import static org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils.httpBearer;
import static org.cloudfoundry.identity.uaa.oauth.client.SecretChangeRequest.ChangeMode.ADD;
import static org.cloudfoundry.identity.uaa.oauth.client.SecretChangeRequest.ChangeMode.DELETE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_AUTHORIZATION_CODE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_JWT_BEARER;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoMoreInteractions;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// TODO: This class has a lot of helpers, why?
@DefaultTestContext
class ClientAdminEndpointsMockMvcTests {
    @Autowired
    private WebApplicationContext webApplicationContext;
    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private TestClient testClient;
    @Autowired
    private JdbcApprovalStore jdbcApprovalStore;
    @Autowired
    private ScimUserEndpoints scimUserEndpoints;
    @Autowired
    private ScimGroupEndpoints scimGroupEndpoints;
    @Autowired
    private ClientAdminEventPublisher eventPublisher;
    @Value("${clientMaxCount}")
    private int clientMaxCount;

    @Autowired
    @Qualifier("excludedClaims")
    LinkedHashSet excludedClaims;

    private static final String SECRET = "secret";
    private static final String TEST_PASSWORD = "password";

    private String adminUserToken;

    private ApplicationEventPublisher mockApplicationEventPublisher;
    private ApplicationEventPublisher originalApplicationEventPublisher;
    private ArgumentCaptor<AbstractUaaEvent> abstractUaaEventCaptor;
    private ScimUser testUser;
    private final RandomValueStringGenerator generator = new AlphanumericRandomValueStringGenerator(7);
    private static final String SECRET_TOO_LONG = Strings.repeat("a", 300);
    private List<ClientDetails> clientDetails;
    private String adminToken;
    private UaaTestAccounts testAccounts;

    @BeforeEach
    void setUp() throws Exception {
        abstractUaaEventCaptor = ArgumentCaptor.forClass(AbstractUaaEvent.class);

        originalApplicationEventPublisher = eventPublisher.getPublisher();
        mockApplicationEventPublisher = mock(ApplicationEventPublisher.class);
        eventPublisher.setApplicationEventPublisher(mockApplicationEventPublisher);

        clientDetails = new ArrayList<>();
        testAccounts = UaaTestAccounts.standard(null);
        adminToken = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "clients.admin clients.read clients.write clients.secret scim.read scim.write");

        String username = new RandomValueStringGenerator().generate() + "@test.org";
        testUser = new ScimUser(null, username, "givenname", "familyname");
        testUser.setPrimaryEmail(username);
        testUser.setPassword(TEST_PASSWORD);
        testUser = MockMvcUtils.createUser(mockMvc, adminToken, testUser);
        testUser.setPassword(TEST_PASSWORD);
    }

    @AfterEach
    void teardownClients() {
        for (ClientDetails clientDetail : clientDetails) {
            delete("/oauth/clients/" + clientDetail.getClientId())
                    .header("Authorization", "Bearer" + adminUserToken)
                    .accept(APPLICATION_JSON);
        }
    }

    @AfterEach
    void restorePublisher() {
        eventPublisher.setApplicationEventPublisher(originalApplicationEventPublisher);
    }

    @Test
    void testCreateClient() throws Exception {
        ClientDetails client = createClient(adminToken, new RandomValueStringGenerator().generate(), SECRET,
                Collections.singleton("client_credentials"));
        verify(mockApplicationEventPublisher, times(1)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getAuditEvent().getType()).isEqualTo(AuditEventType.ClientCreateSuccess);
        assertThat(client.getAdditionalInformation()).containsEntry("name", "Client " + client.getClientId());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "[\"scim.read\",\"cc.read\"] | cc.read,scim.read",
            "true | cc.read,true",
            "false | cc.read",
            "[] | cc.read"
    })
    void listsClientWithMergedAutoApproval(String legacyAutoApprove, String expectedScopes) throws Exception {
        String clientId = generator.generate();
        createClient(adminToken, clientId, SECRET, List.of("client_credentials"));
        webApplicationContext.getBean(JdbcTemplate.class).update(
                "update oauth_client_details set autoapprove = ?, additional_information = ? where client_id = ? and identity_zone_id = 'uaa'",
                "cc.read", "{\"autoapprove\":" + legacyAutoApprove + ",\"name\":\"Bootstrap client\"}", clientId);

        JsonNode client = listClientWithoutDuplicateKeys(clientId);

        assertThat(client.path("autoapprove").isArray()).isTrue();
        assertThat(client.path("autoapprove").valueStream().map(JsonNode::asString))
                .containsExactlyInAnyOrder(expectedScopes.split(","));
        assertThat(client.path("name").asString()).isEqualTo("Bootstrap client");
    }

    @Test
    void listsClientWithCanonicalResourceIds() throws Exception {
        String clientId = generator.generate();
        createClient(adminToken, clientId, SECRET, List.of("client_credentials"));
        webApplicationContext.getBean(JdbcTemplate.class).update(
                "update oauth_client_details set resource_ids = ?, additional_information = ? where client_id = ? and identity_zone_id = 'uaa'",
                "none", "{\"resource_ids\":\"legacy-resource\",\"name\":\"Bootstrap client\"}", clientId);

        JsonNode client = listClientWithoutDuplicateKeys(clientId);

        assertThat(client.path("resource_ids").isArray()).isTrue();
        assertThat(client.path("resource_ids").valueStream().map(JsonNode::asString)).containsExactly("none");
        assertThat(client.path("name").asString()).isEqualTo("Bootstrap client");
    }

    @Test
    void createsClientWithCanonicalApprovalAndResourceFields() throws Exception {
        String clientId = generator.generate();
        mockMvc.perform(post("/oauth/clients")
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(APPLICATION_JSON)
                        .content("""
                                {"client_id":"%s","client_secret":"secret",
                                 "authorized_grant_types":["client_credentials"],"scope":["cc.read"],
                                 "autoapprove":["cc.read"],"resource_ids":["requested-resource"]}
                                """.formatted(clientId)))
                .andExpect(status().isCreated());

        assertCanonicalClientFields(clientId, "cc.read");
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            ",\"autoapprove\":[] | ''",
            ",\"autoapprove\":[\"scim.read\"] | scim.read",
            "'' | true"
    })
    void updatesClientWithLegacyApprovalAndResourceFields(String approvalUpdate, String expectedStoredApproval) throws Exception {
        String clientId = generator.generate();
        createClient(adminToken, clientId, SECRET, List.of("client_credentials"));
        webApplicationContext.getBean(JdbcTemplate.class).update(
                "update oauth_client_details set scope = ?, autoapprove = ?, additional_information = ? where client_id = ? and identity_zone_id = 'uaa'",
                "cc.read,scim.read", "cc.read", """
                        {"autoapprove":true,"resource_ids":"legacy-resource","name":"Bootstrap client"}
                        """, clientId);

        mockMvc.perform(put("/oauth/clients/{clientId}", clientId)
                        .header("Authorization", "Bearer " + adminToken)
                        .contentType(APPLICATION_JSON)
                        .content("""
                                {"client_id":"%s","resource_ids":[]%s}
                                """.formatted(clientId, approvalUpdate)))
                .andExpect(status().isOk());

        assertCanonicalClientFields(clientId, expectedStoredApproval);
        assertThat(listClientWithoutDuplicateKeys(clientId).path("name").asString()).isEqualTo("Bootstrap client");
    }

    private void assertCanonicalClientFields(String clientId, String expectedStoredApproval) {
        Map<String, Object> row = webApplicationContext.getBean(JdbcTemplate.class).queryForMap(
                "select autoapprove, resource_ids, additional_information from oauth_client_details where client_id = ? and identity_zone_id = 'uaa'",
                clientId);
        assertThat(row).containsEntry("autoapprove", expectedStoredApproval).containsEntry("resource_ids", "none");
        assertThat(JsonUtils.readValueAsMap((String) row.get("additional_information")))
                .doesNotContainKeys("autoapprove", "resource_ids");
    }

    private JsonNode listClientWithoutDuplicateKeys(String clientId) throws Exception {
        String response = mockMvc.perform(get("/oauth/clients")
                        .header("Authorization", "Bearer " + adminToken)
                        .param("filter", "client_id eq \"" + clientId + "\"")
                        .accept(APPLICATION_JSON))
                .andExpect(status().isOk())
                .andReturn().getResponse().getContentAsString();

        JsonNode resources = JsonMapper.builder()
                .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                .build()
                .readTree(response)
                .path("resources");
        assertThat(resources.size()).isEqualTo(1);
        JsonNode client = resources.get(0);
        assertThat(client.path("client_id").asString()).isEqualTo(clientId);
        return client;
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void createClientWithJwtBearerGrant(String url) throws Exception {
        String id = new RandomValueStringGenerator().generate();
        ClientDetails client = createBaseClient(id, SECRET, Collections.singletonList(GRANT_TYPE_JWT_BEARER), null, Collections.singletonList(id + ".read"));
        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isCreated()).andReturn();
        verify(mockApplicationEventPublisher, times(1)).publishEvent(abstractUaaEventCaptor.capture());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void createClientWithJwtBearerGrantInvalid(String url) throws Exception {
        String id = new RandomValueStringGenerator().generate();
        ClientDetails client = createBaseClient(id, SECRET, Collections.singletonList(GRANT_TYPE_JWT_BEARER), null, null);
        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        MvcResult mvcResult = mockMvc.perform(createClientPost).andExpect(status().isBadRequest()).andReturn();
        assertThat(mvcResult.getResponse().getContentAsString()).contains("Scope cannot be empty for grant_type " + GRANT_TYPE_JWT_BEARER);
        verify(mockApplicationEventPublisher, times(0)).publishEvent(abstractUaaEventCaptor.capture());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void createClientWithInvalidRedirectUrl(String url) throws Exception {
        UaaClientDetails client = createBaseClient(new RandomValueStringGenerator().generate(), SECRET, Collections.singleton("implicit"));
        client.setRegisteredRedirectUri(Collections.singleton("*/**"));
        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isBadRequest()).andReturn();
        verify(mockApplicationEventPublisher, times(0)).publishEvent(abstractUaaEventCaptor.capture());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void createClientWithValidLongRedirectUri(String url) throws Exception {
        String id = new RandomValueStringGenerator().generate();
        UaaClientDetails client = createBaseClient(id, SECRET, Collections.singletonList(GRANT_TYPE_JWT_BEARER), null, Collections.singletonList(id + ".read"));

        // redirectUri shorter than the database column size
        HashSet<String> uris = new HashSet<>();
        for (int i = 0; i < 400; ++i) {
            uris.add("http://example.com/myuri/foo/bar/abcdefg/abcdefg" + i);
        }
        client.setRegisteredRedirectUri(uris);

        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isCreated()).andReturn();
        verify(mockApplicationEventPublisher, times(1)).publishEvent(abstractUaaEventCaptor.capture());
    }

    // TODO: put in a nested context to clean up the excluded claims
    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void createClient_withClientAdminToken_withAuthoritiesExcluded(String url) throws Exception {
        String clientId = generator.generate().toLowerCase();
        excludedClaims.add("authorities");
        try {
            String clientAdminToken = testClient.getClientCredentialsOAuthAccessToken(
                    testAccounts.getAdminClientId(),
                    testAccounts.getAdminClientSecret(),
                    "clients.admin");
            List<String> authorities = Arrays.asList("password.write", "scim.write", "scim.read");
            List<String> scopes = Arrays.asList("foo", "bar", "oauth.approvals");
            ClientDetailsModification client = createBaseClient(clientId, SECRET, Collections.singleton("client_credentials"), authorities, scopes);
            MockHttpServletRequestBuilder createClientPost = post(url)
                    .header("Authorization", "Bearer " + clientAdminToken)
                    .accept(APPLICATION_JSON)
                    .contentType(APPLICATION_JSON)
                    .content(JsonUtils.writeValueAsString(client));
            ResultActions createResult = mockMvc.perform(createClientPost).andExpect(status().isCreated());
            UaaClientDetails clientDetails = JsonUtils.readValue(createResult.andReturn().getResponse().getContentAsString(), UaaClientDetails.class);
            MockHttpServletRequestBuilder getClientMetadata = get("/oauth/clients/" + clientDetails.getClientId() + "/meta")
                    .header("Authorization", "Bearer " + clientAdminToken)
                    .accept(APPLICATION_JSON)
                    .contentType(APPLICATION_JSON);
            ResultActions getResult = mockMvc.perform(getClientMetadata).andExpect(status().isOk());
            JsonUtils.readValue(getResult.andReturn().getResponse().getContentAsString(), ClientMetadata.class);
        } finally {
            excludedClaims.remove("authorities");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void createClientWithLongSecret(String url) throws Exception {
        UaaClientDetails client = createBaseClient(new RandomValueStringGenerator().generate(), SECRET_TOO_LONG, Collections.singleton("client_credentials"));
        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isBadRequest());
        getClient(client.getClientId());
        verifyNoMoreInteractions(mockApplicationEventPublisher);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void createClientWithSecondarySecret(String url) throws Exception {
        var client = new ClientDetailsCreation();
        client.setClientId(new RandomValueStringGenerator().generate());
        client.setClientSecret("primarySecret");
        client.setSecondaryClientSecret("secondarySecret");
        client.setAuthorizedGrantTypes(List.of("client_credentials"));

        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));

        mockMvc.perform(createClientPost)
                .andExpect(status().isCreated());

        getClient(client.getClientId());
        verify(mockApplicationEventPublisher).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getAuditEvent().getType()).isEqualTo(AuditEventType.ClientCreateSuccess);
    }

    @Test
    void clientCRUDAsAdminUser() throws Exception {
        setupAdminUserToken();
        ClientDetails client = createClient(adminUserToken, SECRET, new RandomValueStringGenerator().generate(),
                Collections.singleton("client_credentials"));
        verify(mockApplicationEventPublisher, times(2)).publishEvent(abstractUaaEventCaptor.capture());
        for (AbstractUaaEvent event : abstractUaaEventCaptor.getAllValues()) {
            assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientCreateSuccess);
        }

        MockHttpServletRequestBuilder getClient = get("/oauth/clients/" + client.getClientId())
                .header("Authorization", "Bearer " + adminUserToken)
                .accept(APPLICATION_JSON);
        MvcResult mvcResult = mockMvc.perform(getClient)
                .andExpect(status().isOk())
                .andReturn();
        UaaClientDetails clientDetails = JsonUtils.readValue(mvcResult.getResponse().getContentAsString(), UaaClientDetails.class);
        assertThat(clientDetails.getClientId()).isEqualTo(client.getClientId());

        clientDetails.setAuthorizedGrantTypes(Collections.singleton(GRANT_TYPE_AUTHORIZATION_CODE));
        MockHttpServletRequestBuilder updateClient = put("/oauth/clients/" + client.getClientId())
                .header("Authorization", "Bearer" + adminUserToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clientDetails));
        MvcResult result = mockMvc.perform(updateClient).andExpect(status().isOk()).andReturn();
        UaaClientDetails updatedClientDetails = JsonUtils.readValue(result.getResponse().getContentAsString(), UaaClientDetails.class);
        assertThat(updatedClientDetails.getClientId()).isEqualTo(client.getClientId());
        assertThat(updatedClientDetails.getAuthorizedGrantTypes()).contains(GRANT_TYPE_AUTHORIZATION_CODE);

        MockHttpServletRequestBuilder deleteClient = delete("/oauth/clients/" + client.getClientId())
                .header("Authorization", "Bearer" + adminUserToken)
                .accept(APPLICATION_JSON);
        MvcResult deleteResult = mockMvc.perform(deleteClient).andExpect(status().isOk()).andReturn();
        UaaClientDetails deletedClientDetails = JsonUtils.readValue(deleteResult.getResponse().getContentAsString(), UaaClientDetails.class);
        assertThat(deletedClientDetails.getClientId()).isEqualTo(client.getClientId());
    }

    @Test
    void create_client_and_check_created_by() throws Exception {
        setupAdminUserToken();

        UaaClientDetails clientDetails = createClient(Arrays.asList("password.write", "scim.write", "scim.read", "clients.write"));

        ClientMetadata clientMetadata = obtainClientMetadata(clientDetails.getClientId());
        SearchResults<Map<String, Object>> marissa = (SearchResults<Map<String, Object>>) scimUserEndpoints.findUsers("id,userName", "userName eq \"" + testUser.getUserName() + "\"", "userName", "asc", 0, 1);
        String marissaId = (String) marissa.getResources().getFirst().get("id");
        assertThat(clientMetadata.getCreatedBy()).isEqualTo(marissaId);

        clientDetails = createClient(Collections.singletonList("uaa.resource"));

        clientMetadata = obtainClientMetadata(clientDetails.getClientId());
        assertThat(clientMetadata.getCreatedBy()).isEqualTo(marissaId);
    }

    @Test
    void read_restricted_scopes() throws Exception {
        MockHttpServletRequestBuilder createClientPost = get("/oauth/clients/restricted")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON);
        mockMvc.perform(createClientPost)
                .andExpect(status().isOk())
                .andExpect(content().string(JsonUtils.writeValueAsString(new UaaScopes().getUaaScopes())));
    }

    @Test
    void createRestrictedClientFails() throws Exception {
        String id = new RandomValueStringGenerator().generate();
        List<String> grantTypes = Arrays.asList("client_credentials", "password");
        UaaClientDetails clientWithAuthorities = createBaseClient(id, SECRET, grantTypes, new UaaScopes().getUaaScopes(), null);
        UaaClientDetails clientWithScopes = createBaseClient(id, SECRET, grantTypes, null, new UaaScopes().getUaaScopes());

        MockHttpServletRequestBuilder createClientPost = post("/oauth/clients/restricted")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clientWithAuthorities));
        mockMvc.perform(createClientPost).andExpect(status().isBadRequest());

        createClientPost = post("/oauth/clients/restricted")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clientWithScopes));
        mockMvc.perform(createClientPost).andExpect(status().isBadRequest());
    }

    @Test
    void createRestrictedClientSucceeds() throws Exception {
        String id = new RandomValueStringGenerator().generate();
        List<String> scopes = Collections.singletonList("openid");
        UaaClientDetails client = createBaseClient(id, SECRET, Arrays.asList("client_credentials", "password"), scopes, scopes);

        MockHttpServletRequestBuilder createClientPost = post("/oauth/clients/restricted")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isCreated());

        createClientPost = put("/oauth/clients/restricted/" + id)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isOk());

        client.setScope(new UaaScopes().getUaaScopes());
        createClientPost = put("/oauth/clients/restricted/" + id)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isBadRequest());
    }

    @Test
    void createRestrictedClientSucceedsWhenEndingInSlash() throws Exception {
        String id = new RandomValueStringGenerator().generate();
        List<String> scopes = Collections.singletonList("openid");
        UaaClientDetails client = createBaseClient(id, SECRET, Arrays.asList("client_credentials", "password"), scopes, scopes);

        MockHttpServletRequestBuilder createClientPost = post("/oauth/clients/restricted/")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isCreated());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx", "/oauth/clients/tx/"})
    void createClientsTxFailureSecretTooLong(String url) throws Exception {
        int count = 5;
        UaaClientDetails[] details = createBaseClients(count, SECRET_TOO_LONG, null);
        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(details));
        ResultActions result = mockMvc.perform(createClientPost);
        result.andExpect(status().isBadRequest());
        verifyNoMoreInteractions(mockApplicationEventPublisher);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx", "/oauth/clients/tx/"})
    void createClientsTxSuccess(String url) throws Exception {
        int count = 5;
        UaaClientDetails[] details = createBaseClients(count, SECRET, null);
        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(details));
        ResultActions result = mockMvc.perform(createClientPost);
        result.andExpect(status().isCreated());
        ClientDetails[] clients = clientArrayFromString(result.andReturn().getResponse().getContentAsString());
        for (ClientDetails client : clients) {
            ClientDetails c = getClient(client.getClientId());
            assertThat(c).isNotNull();
            assertThat(c.getClientSecret()).isNull();
        }
        verify(mockApplicationEventPublisher, times(count)).publishEvent(abstractUaaEventCaptor.capture());
        for (AbstractUaaEvent event : abstractUaaEventCaptor.getAllValues()) {
            assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientCreateSuccess);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx", "/oauth/clients/tx/"})
    void createClientsTxDuplicateId(String url) throws Exception {
        UaaClientDetails[] details = createBaseClients(5, SECRET, null);
        details[details.length - 1] = details[0];
        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(details));
        mockMvc.perform(createClientPost).andExpect(status().isConflict());
        for (ClientDetails client : details) {
            assertThat(getClient(client.getClientId())).isNull();
        }
        verify(mockApplicationEventPublisher, times(0)).publishEvent(abstractUaaEventCaptor.capture());
    }

    @Test
    void in_zone_client_write_failure_with_min_length_secret() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        result.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(7, 255, 0, 0, 0, 0, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, result.getIdentityZone().getId(), result.getIdentityZone().getConfig());

        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://sample.redirect");
        client.setClientSecret("secret");
        MockMvcUtils.createClient(mockMvc, result.getZoneAdminToken(), client, result.getIdentityZone(), status().isBadRequest());
    }

    @Test
    void in_zone_client_write_failure_with_secret_too_long() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        result.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 5, 0, 0, 0, 0, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, result.getIdentityZone().getId(), result.getIdentityZone().getConfig());

        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://sample.redirect");
        client.setClientSecret("secret");
        MockMvcUtils.createClient(mockMvc, result.getZoneAdminToken(), client, result.getIdentityZone(), status().isBadRequest());
    }

    @Test
    void in_zone_client_write_failure_with_secret_requires_uppercase_character() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        result.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 255, 1, 0, 0, 0, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, result.getIdentityZone().getId(), result.getIdentityZone().getConfig());

        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://sample.redirect");
        client.setClientSecret("secret");
        MockMvcUtils.createClient(mockMvc, result.getZoneAdminToken(), client, result.getIdentityZone(), status().isBadRequest());
    }

    @Test
    void in_zone_client_write_failure_with_secret_requires_lowercase_character() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        result.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 255, 0, 1, 0, 0, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, result.getIdentityZone().getId(), result.getIdentityZone().getConfig());

        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://sample.redirect");
        client.setClientSecret("SECRET");
        MockMvcUtils.createClient(mockMvc, result.getZoneAdminToken(), client, result.getIdentityZone(), status().isBadRequest());
    }

    @Test
    void in_zone_client_write_success_with_complex_secret_policy() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        result.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(6, 255, 1, 1, 1, 1, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, result.getIdentityZone().getId(), result.getIdentityZone().getConfig());

        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://sample.redirect");
        client.setClientSecret("Secret1@");
        MockMvcUtils.createClient(mockMvc, result.getZoneAdminToken(), client, result.getIdentityZone(), status().isCreated());
    }

    @Test
    void in_zone_client_write_failure_with_secret_requires_special_character() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        result.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 255, 0, 0, 0, 1, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, result.getIdentityZone().getId(), result.getIdentityZone().getConfig());

        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://sample.redirect");
        client.setClientSecret("secret");
        MockMvcUtils.createClient(mockMvc, result.getZoneAdminToken(), client, result.getIdentityZone(), status().isBadRequest());
    }

    @Test
    void in_zone_client_write_failure_with_secret_requires_digit() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        result.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 255, 0, 0, 1, 0, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, result.getIdentityZone().getId(), result.getIdentityZone().getConfig());

        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://sample.redirect");
        client.setClientSecret("secret");
        MockMvcUtils.createClient(mockMvc, result.getZoneAdminToken(), client, result.getIdentityZone(), status().isBadRequest());
    }

    @Test
    void in_zone_client_write_using_zones_dot_admin() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://some.redirect.url.com");
        client.setClientSecret("secret");
        MockMvcUtils.createClient(mockMvc, result.getZoneAdminToken(), client, result.getIdentityZone(), status().isCreated());
    }

    @Test
    void in_zone_client_write_using_zones_dot_clients_dot_admin() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        String id = result.getIdentityZone().getId();
        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "", "client_credentials", "zones." + id + ".clients.admin", "http://some.redirect.url.com");
        client.setClientSecret("secret");
        client = MockMvcUtils.createClient(mockMvc, adminToken, client);
        client.setClientSecret("secret");

        String zonesClientsAdminToken = MockMvcUtils.getClientOAuthAccessToken(mockMvc, client.getClientId(), client.getClientSecret(), "zones." + id + ".clients.admin");

        UaaClientDetails newclient = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://some.redirect.url.com");
        newclient.setClientSecret("secret");
        newclient = MockMvcUtils.createClient(mockMvc, zonesClientsAdminToken, newclient,
                result.getIdentityZone(), status().isCreated());

        MockMvcUtils.updateClient(mockMvc, zonesClientsAdminToken, newclient, result.getIdentityZone());
    }

    @Test
    void manageClientInOtherZone_Using_AdminUserTokenFromDefaultZone() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        String zoneId = result.getIdentityZone().getId();
        String clientId = generator.generate();

        setupAdminUserToken();

        UaaClientDetails client = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://some.redirect.url.com");
        client.setClientSecret("secret");
        UaaClientDetails createdClient = MockMvcUtils.createClient(mockMvc, adminUserToken, client,
                result.getIdentityZone(), status().isCreated());

        assertThat(createdClient.getClientId()).isEqualTo(client.getClientId());

        MockHttpServletRequestBuilder getClient = get("/oauth/clients/" + client.getClientId())
                .header("Authorization", "Bearer " + adminUserToken)
                .header("X-Identity-Zone-Id", zoneId)
                .accept(APPLICATION_JSON);
        MvcResult mvcResult = mockMvc.perform(getClient)
                .andExpect(status().isOk())
                .andReturn();
        UaaClientDetails clientDetails = JsonUtils.readValue(mvcResult.getResponse().getContentAsString(), UaaClientDetails.class);
        assertThat(clientDetails.getClientId()).isEqualTo(client.getClientId());

        clientDetails.setAuthorizedGrantTypes(Collections.singleton(GRANT_TYPE_AUTHORIZATION_CODE));
        MockHttpServletRequestBuilder updateClient = put("/oauth/clients/" + client.getClientId())
                .header("Authorization", "Bearer" + adminUserToken)
                .header("X-Identity-Zone-Id", zoneId)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clientDetails));
        mvcResult = mockMvc.perform(updateClient).andExpect(status().isOk()).andReturn();
        UaaClientDetails updatedClientDetails = JsonUtils.readValue(mvcResult.getResponse().getContentAsString(), UaaClientDetails.class);
        assertThat(updatedClientDetails.getClientId()).isEqualTo(client.getClientId());
        assertThat(updatedClientDetails.getAuthorizedGrantTypes()).contains(GRANT_TYPE_AUTHORIZATION_CODE);

        MockHttpServletRequestBuilder deleteClient = delete("/oauth/clients/" + client.getClientId())
                .header("Authorization", "Bearer" + adminUserToken)
                .header("X-Identity-Zone-Id", zoneId)
                .accept(APPLICATION_JSON);
        MvcResult deleteResult = mockMvc.perform(deleteClient).andExpect(status().isOk()).andReturn();
        UaaClientDetails deletedClientDetails = JsonUtils.readValue(deleteResult.getResponse().getContentAsString(), UaaClientDetails.class);
        assertThat(deletedClientDetails.getClientId()).isEqualTo(client.getClientId());
    }

    @Test
    void in_zone_client_read_using_zones_dot_clients_dot_admin() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        String id = result.getIdentityZone().getId();
        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "", "client_credentials", "zones." + id + ".clients.admin", "http://some.redirect.url.com");
        client.setClientSecret("secret");
        client = MockMvcUtils.createClient(mockMvc, adminToken, client);
        client.setClientSecret("secret");

        String zonesClientsAdminToken = MockMvcUtils.getClientOAuthAccessToken(mockMvc, client.getClientId(), client.getClientSecret(), "zones." + id + ".clients.admin");

        UaaClientDetails newclient = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://some.redirect.url.com");
        newclient.setClientSecret("secret");
        MockMvcUtils.createClient(mockMvc, zonesClientsAdminToken, newclient, result.getIdentityZone(), status().isCreated());
    }

    @Test
    void in_zone_client_read_using_zones_dot_clients_dot_read() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult result = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        String id = result.getIdentityZone().getId();
        String clientId = generator.generate();
        UaaClientDetails client = new UaaClientDetails(clientId, "", "", "client_credentials", "zones." + id + ".clients.read", "http://some.redirect.url.com");
        client.setClientSecret("secret");
        client = MockMvcUtils.createClient(mockMvc, adminToken, client);
        client.setClientSecret("secret");

        String zonesClientsReadToken = MockMvcUtils.getClientOAuthAccessToken(mockMvc, client.getClientId(), client.getClientSecret(), "zones." + id + ".clients.read");

        UaaClientDetails newclient = new UaaClientDetails(clientId, "", "openid", GRANT_TYPE_AUTHORIZATION_CODE, "", "http://some.redirect.url.com");
        newclient.setClientSecret("secret");
        MockMvcUtils.createClient(mockMvc, result.getZoneAdminToken(), newclient, result.getIdentityZone(), status().isCreated());

        MockMvcUtils.getClient(mockMvc, zonesClientsReadToken, newclient.getClientId(), result.getIdentityZone());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx", "/oauth/clients/tx/"})
    void createClientsTxClientCredentialsWithoutSecret(String url) throws Exception {
        UaaClientDetails[] details = createBaseClients(5, null, null);
        details[details.length - 1].setAuthorizedGrantTypes(StringUtils.commaDelimitedListToSet("client_credentials"));
        details[details.length - 1].setClientSecret(null);
        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(details));
        mockMvc.perform(createClientPost).andExpect(status().isCreated());
        for (ClientDetails client : details) {
            assertThat(getClient(client.getClientId())).isNotNull();
        }
        verify(mockApplicationEventPublisher, atLeast(5)).publishEvent(abstractUaaEventCaptor.capture());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx", "/oauth/clients/tx/"})
    void updateClientsTxSuccess(String url) throws Exception {
        int count = 5;
        UaaClientDetails[] details = new UaaClientDetails[count];
        for (int i = 0; i < details.length; i++) {
            details[i] = (UaaClientDetails) createClient(adminToken, null, SECRET, null);
            details[i].setRefreshTokenValiditySeconds(120);
        }
        MockHttpServletRequestBuilder updateClientPut = put(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(details));
        ResultActions result = mockMvc.perform(updateClientPut);
        result.andExpect(status().isOk());
        ClientDetails[] clients = clientArrayFromString(result.andReturn().getResponse().getContentAsString());
        for (ClientDetails client : clients) {
            assertThat(getClient(client.getClientId())).isNotNull();
            assertThat(client.getRefreshTokenValiditySeconds()).isEqualTo(Integer.valueOf(120));
        }
        //create and then update events
        verify(mockApplicationEventPublisher, times(count * 2)).publishEvent(abstractUaaEventCaptor.capture());
        int index = 0;
        for (AbstractUaaEvent event : abstractUaaEventCaptor.getAllValues()) {
            if (index < count) {
                assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientCreateSuccess);
            } else {
                assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientUpdateSuccess);
            }
            index++;
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx", "/oauth/clients/tx/"})
    void updateClientsTxInvalidId(String url) throws Exception {
        int count = 5;
        UaaClientDetails[] details = new UaaClientDetails[count];
        for (int i = 0; i < details.length; i++) {
            details[i] = (UaaClientDetails) createClient(adminToken, null, SECRET, null);
            details[i].setRefreshTokenValiditySeconds(120);
        }
        String firstId = details[0].getClientId();
        details[0].setClientId("unknown.client.id");

        MockHttpServletRequestBuilder updateClientPut = put(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(details));
        ResultActions result = mockMvc.perform(updateClientPut);
        result.andExpect(status().isNotFound());
        details[0].setClientId(firstId);
        for (ClientDetails client : details) {
            ClientDetails c = getClient(client.getClientId());
            assertThat(c).isNotNull();
            assertThat(c.getClientSecret()).isNull();
            assertThat(c.getRefreshTokenValiditySeconds()).isNull();
        }
        //create and then update events
        verify(mockApplicationEventPublisher, times(count)).publishEvent(abstractUaaEventCaptor.capture());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx/delete", "/oauth/clients/tx/delete/"})
    void deleteClientsTxSuccess(String url) throws Exception {
        int count = 5;
        UaaClientDetails[] details = new UaaClientDetails[count];
        for (int i = 0; i < details.length; i++) {
            details[i] = (UaaClientDetails) createClient(adminToken, null, SECRET, null);
        }
        MockHttpServletRequestBuilder deleteClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(details));
        ResultActions result = mockMvc.perform(deleteClientsPost);
        result.andExpect(status().isOk());
        for (ClientDetails client : details) {
            assertThat(getClient(client.getClientId())).isNull();
        }
        //create and then update events
        verify(mockApplicationEventPublisher, times(count * 2)).publishEvent(abstractUaaEventCaptor.capture());
        int index = 0;
        for (AbstractUaaEvent event : abstractUaaEventCaptor.getAllValues()) {
            if (index < count) {
                assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientCreateSuccess);
            } else {
                assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientDeleteSuccess);
            }
            index++;
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx/delete", "/oauth/clients/tx/delete/"})
    void deleteClientsTxRollbackInvalidId(String url) throws Exception {
        int count = 5;
        UaaClientDetails[] details = new UaaClientDetails[count];
        for (int i = 0; i < details.length; i++) {
            details[i] = (UaaClientDetails) createClient(adminToken, null, SECRET, null);
        }
        String firstId = details[0].getClientId();
        details[0].setClientId("unknown.client.id");

        MockHttpServletRequestBuilder deleteClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(details));
        ResultActions result = mockMvc.perform(deleteClientsPost);
        result.andExpect(status().isNotFound());
        details[0].setClientId(firstId);
        for (ClientDetails client : details) {
            ClientDetails c = getClient(client.getClientId());
            assertThat(c).isNotNull();
            assertThat(c.getClientSecret()).isNull();
            assertThat(c.getRefreshTokenValiditySeconds()).isNull();
        }
        verify(mockApplicationEventPublisher, times(count)).publishEvent(abstractUaaEventCaptor.capture());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx/modify", "/oauth/clients/tx/modify/"})
    void addUpdateDeleteClientsTxSuccess(String url) throws Exception {
        int count = 5;
        ClientDetailsModification[] details = new ClientDetailsModification[count * 3];
        for (int i = 0; i < count; i++) {
            details[i] = (ClientDetailsModification) createClient(adminToken, null, SECRET, null);
            details[i].setRefreshTokenValiditySeconds(120);
            details[i].setAction(ClientDetailsModification.UPDATE);
        }
        for (int i = count; i < (count * 2); i++) {
            details[i] = (ClientDetailsModification) createClient(adminToken, null, SECRET, null);
            details[i].setAction(ClientDetailsModification.DELETE);
        }
        for (int i = count * 2; i < (count * 3); i++) {
            details[i] = createBaseClient(null, SECRET, null);
            details[i].setAction(ClientDetailsModification.ADD);
        }

        MockHttpServletRequestBuilder modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(details));
        ResultActions result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isOk());

        for (int i = 0; i < count; i++) {
            ClientDetails c = getClient(details[i].getClientId());
            assertThat(c).isNotNull();
            assertThat(c.getRefreshTokenValiditySeconds()).isEqualTo(Integer.valueOf(120));

        }
        for (int i = count; i < (count * 2); i++) {
            ClientDetails c = getClient(details[i].getClientId());
            assertThat(c).isNull();
        }
        for (int i = count * 2; i < (count * 3); i++) {
            ClientDetails c = getClient(details[i].getClientId());
            assertThat(c).isNotNull();
            assertThat(c.getRefreshTokenValiditySeconds()).isNull();
        }
        verify(mockApplicationEventPublisher, times(count * 5)).publishEvent(abstractUaaEventCaptor.capture());
        int index = 0;
        for (AbstractUaaEvent event : abstractUaaEventCaptor.getAllValues()) {
            int swit = index / count;
            switch (swit) {
                case 0, 1, 4: {
                    //1-10 and 21-25 events are create
                    assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientCreateSuccess);
                    assertThat(event.getClass()).isEqualTo(ClientCreateEvent.class);
                    assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(details[index < 10 ? index : (index - count * 2)].getClientId());
                    break;
                }
                case 2: {
                    //the 11-15 events are update
                    assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientUpdateSuccess);
                    assertThat(event.getClass()).isEqualTo(ClientUpdateEvent.class);
                    assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(details[index - (count * 2)].getClientId());
                    break;
                }
                case 3: {
                    //the 16-20 events are deletes
                    assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientDeleteSuccess);
                    assertThat(event.getClass()).isEqualTo(ClientDeleteEvent.class);
                    assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(details[index - count * 2].getClientId());
                    break;
                }
            }
            index++;
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx/modify", "/oauth/clients/tx/modify/"})
    void addUpdateDeleteClientsTxDeleteUnsuccessfulRollback(String url) throws Exception {
        ClientDetailsModification[] details = new ClientDetailsModification[15];
        for (int i = 0; i < 5; i++) {
            details[i] = (ClientDetailsModification) createClient(adminToken, null, SECRET,
                    Collections.singleton("password"));
            details[i].setRefreshTokenValiditySeconds(120);
            details[i].setAction(ClientDetailsModification.UPDATE);
        }
        for (int i = 5; i < 10; i++) {
            details[i] = (ClientDetailsModification) createClient(adminToken, null, SECRET, null);
            details[i].setAction(ClientDetailsModification.DELETE);
        }
        for (int i = 10; i < 15; i++) {
            details[i] = createBaseClient(null, null, null);
            details[i].setAction(ClientDetailsModification.ADD);
        }

        String userToken = testClient.getUserOAuthAccessToken(
                details[0].getClientId(),
                "secret",
                testUser.getUserName(),
                TEST_PASSWORD,
                "oauth.approvals");
        addApprovals(userToken, details[0].getClientId());
        Approval[] approvals = getApprovals(details[0].getClientId());
        assertThat(approvals).hasSize(3);

        String deleteId = details[5].getClientId();
        details[5].setClientId("unknown.client.id");

        MockHttpServletRequestBuilder modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(details));
        ResultActions result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isNotFound());
        details[5].setClientId(deleteId);

        for (int i = 0; i < 5; i++) {
            ClientDetails c = getClient(details[i].getClientId());
            assertThat(c).isNotNull();
            assertThat(c.getRefreshTokenValiditySeconds()).isNull();

        }
        for (int i = 5; i < 10; i++) {
            ClientDetails c = getClient(details[i].getClientId());
            assertThat(c).isNotNull();
        }
        for (int i = 10; i < 15; i++) {
            ClientDetails c = getClient(details[i].getClientId());
            assertThat(c).isNull();
        }
        approvals = getApprovals(details[0].getClientId());
        assertThat(approvals).hasSize(3);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx/delete", "/oauth/clients/tx/delete/"})
    void approvalsAreDeleted(String url) throws Exception {
        ClientDetails details = createClient(adminToken, new RandomValueStringGenerator().generate(),
                SECRET, Collections.singleton("password"));
        String userToken = testClient.getUserOAuthAccessToken(
                details.getClientId(),
                "secret",
                testUser.getUserName(),
                TEST_PASSWORD,
                "oauth.approvals");
        Approval[] approvals = getApprovals(details.getClientId());
        assertThat(approvals).isEmpty();
        addApprovals(userToken, details.getClientId());
        approvals = getApprovals(details.getClientId());
        assertThat(approvals).hasSize(3);

        MockHttpServletRequestBuilder deleteClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(new ClientDetails[]{details}));
        ResultActions result = mockMvc.perform(deleteClientsPost);
        result.andExpect(status().isOk());

        ClientDetailsModification[] deleted = (ClientDetailsModification[]) arrayFromString(result.andReturn().getResponse().getContentAsString(), ClientDetailsModification[].class);
        assertThat(deleted[0].isApprovalsDeleted()).isTrue();
        verify(mockApplicationEventPublisher, times(2)).publishEvent(abstractUaaEventCaptor.capture());

        approvals = getApprovals(details.getClientId());
        assertThat(approvals).isEmpty();
    }

    @Test
    void approvalsAreDeleted2() throws Exception {
        ClientDetails details = createClient(adminToken, new RandomValueStringGenerator().generate(),
                SECRET, Collections.singleton("password"));
        String userToken = testClient.getUserOAuthAccessToken(
                details.getClientId(),
                "secret",
                testUser.getUserName(),
                TEST_PASSWORD,
                "oauth.approvals");
        Approval[] approvals = getApprovals(details.getClientId());
        assertThat(approvals).isEmpty();
        addApprovals(userToken, details.getClientId());
        approvals = getApprovals(details.getClientId());
        assertThat(approvals).hasSize(3);

        MockHttpServletRequestBuilder deleteClientsPost = delete("/oauth/clients/" + details.getClientId())
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON);
        ResultActions result = mockMvc.perform(deleteClientsPost);
        result.andExpect(status().isOk());

        ClientDetails approvalsClient = createApprovalsLoginClient(adminToken);
        String loginToken = testClient.getUserOAuthAccessToken(
                approvalsClient.getClientId(),
                "secret",
                testUser.getUserName(),
                TEST_PASSWORD,
                "oauth.approvals");

        approvals = getApprovals(details.getClientId());
        assertThat(approvals).isEmpty();
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx/modify", "/oauth/clients/tx/modify/"})
    void modifyApprovalsAreDeleted(String url) throws Exception {
        ClientDetails details = createClient(adminToken, new RandomValueStringGenerator().generate(),
                SECRET, Collections.singleton("password"));
        ((ClientDetailsModification) details).setAction(ClientDetailsModification.DELETE);
        String userToken = testClient.getUserOAuthAccessToken(
                details.getClientId(),
                "secret",
                testUser.getUserName(),
                TEST_PASSWORD,
                "oauth.approvals");
        Approval[] approvals = getApprovals(details.getClientId());
        assertThat(approvals).isEmpty();
        addApprovals(userToken, details.getClientId());
        approvals = getApprovals(details.getClientId());
        assertThat(approvals).hasSize(3);

        MockHttpServletRequestBuilder deleteClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(new ClientDetails[]{details}));
        ResultActions result = mockMvc.perform(deleteClientsPost);
        result.andExpect(status().isOk());
        ClientDetailsModification[] deleted = (ClientDetailsModification[]) arrayFromString(result.andReturn().getResponse().getContentAsString(), ClientDetailsModification[].class);
        assertThat(deleted[0].isApprovalsDeleted()).isTrue();
        verify(mockApplicationEventPublisher, times(2)).publishEvent(abstractUaaEventCaptor.capture());

        ClientDetails approvalsClient = createApprovalsLoginClient(adminToken);
        String loginToken = testClient.getUserOAuthAccessToken(
                approvalsClient.getClientId(),
                "secret",
                testUser.getUserName(),
                TEST_PASSWORD,
                "oauth.approvals");
        approvals = getApprovals(details.getClientId());
        assertThat(approvals).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({
            "/oauth/clients/tx/modify,/oauth/clients/tx/secret",
            "/oauth/clients/tx/modify/,/oauth/clients/tx/secret/"
    })
    void secretChangeTxApprovalsNotDeleted(String url, String secretUrl) throws Exception {
        int count = 3;
        //create clients
        ClientDetailsModification[] clients = createBaseClients(count, SECRET, Arrays.asList("client_credentials", "password"));
        for (ClientDetailsModification c : clients) {
            c.setAction(ClientDetailsModification.ADD);
        }
        MockHttpServletRequestBuilder modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clients));
        ResultActions result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isOk());

        //add approvals to the client
        for (ClientDetailsModification c : clients) {
            String userToken = testClient.getUserOAuthAccessToken(
                    c.getClientId(),
                    "secret",
                    testUser.getUserName(),
                    TEST_PASSWORD,
                    "oauth.approvals");
            addApprovals(userToken, c.getClientId());
        }

        //verify approvals to the client
        for (ClientDetailsModification c : clients) {
            String userToken = testClient.getUserOAuthAccessToken(
                    c.getClientId(),
                    "secret",
                    testUser.getUserName(),
                    TEST_PASSWORD,
                    "oauth.approvals");
            assertThat(getApprovals(c.getClientId())).hasSize(3);
        }

        //change the secret, and we know the old secret
        SecretChangeRequest[] srs = new SecretChangeRequest[clients.length];
        for (int i = 0; i < srs.length; i++) {
            srs[i] = new SecretChangeRequest();
            srs[i].setClientId(clients[i].getClientId());
            srs[i].setOldSecret(clients[i].getClientSecret());
            srs[i].setSecret("secret2");
        }
        modifyClientsPost = post(secretUrl)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(srs));
        result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isOk());

        clients = (ClientDetailsModification[]) arrayFromString(result.andReturn().getResponse().getContentAsString(), ClientDetailsModification[].class);

        //check that we still have approvals for each client
        ClientDetails approvalsClient = createApprovalsLoginClient(adminToken);

        for (ClientDetailsModification c : clients) {
            String loginToken = testClient.getUserOAuthAccessToken(
                    approvalsClient.getClientId(),
                    "secret",
                    testUser.getUserName(),
                    TEST_PASSWORD,
                    "oauth.approvals");
            assertThat(getApprovals(c.getClientId())).hasSize(3);
            assertThat(c.isApprovalsDeleted()).isFalse();
        }

    }

    @Nested
    @DefaultTestContext
    @ExtendWith(ZoneSeederExtension.class)
    class WithUserWithClientsSecret {
        private ZoneSeeder zoneSeeder;
        private String userAccessToken;
        private String oldPassword;
        private TestClient testClient;

        @BeforeEach
        void setup(ZoneSeeder zoneSeeder, @Autowired TestClient testClient) {
            this.testClient = testClient;
            this.zoneSeeder = zoneSeeder
                    .withDefaults()
                    .withClientWithImplicitPasswordRefreshTokenGrants("clientId", "clients.secret")
                    .withClientWithImplicitPasswordRefreshTokenGrants("foobar", "clients.secret")
                    .withUserWhoBelongsToGroups("ihaveclientssecret@example.invalid", Collections.singletonList("clients.secret"))
                    .afterSeeding(zs -> {
                        ScimUser userByEmail = zs.getUserByEmail("ihaveclientssecret@example.invalid");

                        ClientDetails client = zoneSeeder.getClientById("clientId");
                        oldPassword = zs.getPlainTextClientSecret(client);
                        userAccessToken = getAccessTokenForUser(
                                testClient,
                                userByEmail,
                                client,
                                oldPassword,
                                zs);
                    });
        }

        private String getAccessTokenForUser(
                final TestClient testClient,
                final ScimUser scimUser,
                final ClientDetails client,
                final String oldPassword,
                final ZoneSeeder zoneSeeder) throws Exception {

            return testClient.getUserOAuthAccessTokenForZone(
                    client.getClientId(),
                    oldPassword,
                    scimUser.getUserName(),
                    zoneSeeder.getPlainTextPassword(scimUser),
                    "clients.secret",
                    zoneSeeder.getIdentityZoneSubdomain());
        }

        @Test
        void changeClientIdSecret() throws Exception {
            SecretChangeRequest request = new SecretChangeRequest("clientId", oldPassword, "someothervalue");
            MockHttpServletRequestBuilder modifyClientsPost = put("/oauth/clients/clientId/secret")
                    .headers(zoneSeeder.getZoneSubdomainRequestHeader())
                    .with(httpBearer(userAccessToken))
                    .accept(APPLICATION_JSON)
                    .contentType(APPLICATION_JSON)
                    .content(JsonUtils.writeValueAsString(request));
            mockMvc.perform(modifyClientsPost)
                    .andExpect(status().isOk());
        }

        @Test
        void changeFoobarSecret() throws Exception {
            SecretChangeRequest request = new SecretChangeRequest("foobar", oldPassword, "someothervalue");
            MockHttpServletRequestBuilder modifyClientsPost = put("/oauth/clients/foobar/secret")
                    .headers(zoneSeeder.getZoneSubdomainRequestHeader())
                    .with(httpBearer(userAccessToken))
                    .accept(APPLICATION_JSON)
                    .contentType(APPLICATION_JSON)
                    .content(JsonUtils.writeValueAsString(request));
            mockMvc.perform(modifyClientsPost)
                    .andExpect(status().isBadRequest())
                    .andExpect(content().contentType(APPLICATION_JSON))
                    .andExpect(content().string("{\"error\":\"invalid_client\",\"error_description\":\"Bad request. Not permitted to change another client's secret\"}"));
        }

        @ParameterizedTest
        @ValueSource(strings = {"/oauth/clients/tx/secret", "/oauth/clients/tx/secret/"})
        void changeSecretTxRequiresAdmin(String url) throws Exception {
            SecretChangeRequest[] request = {new SecretChangeRequest("foobar", null, "someothervalue")};
            MockHttpServletRequestBuilder changeSecretTxPost = post(url)
                    .headers(zoneSeeder.getZoneSubdomainRequestHeader())
                    .with(httpBearer(userAccessToken))
                    .accept(APPLICATION_JSON)
                    .contentType(APPLICATION_JSON)
                    .content(JsonUtils.writeValueAsString(request));
            mockMvc.perform(changeSecretTxPost)
                    .andExpect(status().isForbidden());
        }

        @Test
        void txEndpointsRequireAdminForAnyMethod() throws Exception {
            MockHttpServletRequestBuilder changeSecretTxPatch = patch("/oauth/clients/tx/secret")
                    .headers(zoneSeeder.getZoneSubdomainRequestHeader())
                    .with(httpBearer(userAccessToken))
                    .accept(APPLICATION_JSON)
                    .contentType(APPLICATION_JSON)
                    .content("[]");
            mockMvc.perform(changeSecretTxPatch)
                    .andExpect(status().isForbidden());
        }

        @Test
        void updateRestrictedClientNamedSecretRequiresClientsWrite() throws Exception {
            UaaClientDetails client = new UaaClientDetails("secret", null, "openid", "client_credentials", null);
            MockHttpServletRequestBuilder updateRestrictedPut = put("/oauth/clients/restricted/secret")
                    .headers(zoneSeeder.getZoneSubdomainRequestHeader())
                    .with(httpBearer(userAccessToken))
                    .accept(APPLICATION_JSON)
                    .contentType(APPLICATION_JSON)
                    .content(JsonUtils.writeValueAsString(client));
            mockMvc.perform(updateRestrictedPut)
                    .andExpect(status().isForbidden());
        }
    }

    @Test
    void updateRestrictedClientNamedClientJwtRequiresClientsWrite() throws Exception {
        List<String> authorities = Collections.singletonList("clients.trust");
        ClientDetailsModification trustClient = createBaseClient(null, SECRET, Collections.singleton("client_credentials"), authorities, null);
        mockMvc.perform(post("/oauth/clients")
                        .header("Authorization", "Bearer " + adminToken)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(trustClient)))
                .andExpect(status().isCreated());
        String clientsTrustToken = testClient.getClientCredentialsOAuthAccessToken(trustClient.getClientId(), SECRET, "clients.trust");

        UaaClientDetails client = new UaaClientDetails("clientjwt", null, "openid", "client_credentials", null);
        MockHttpServletRequestBuilder updateRestrictedPut = put("/oauth/clients/restricted/clientjwt")
                .header("Authorization", "Bearer " + clientsTrustToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(updateRestrictedPut)
                .andExpect(status().isForbidden());
    }

    @ParameterizedTest
    @ValueSource(strings = {"secret", "clientjwt"})
    void updateRestrictedClientNamedSecretOrClientJwtWithClientsWrite(String clientId) throws Exception {
        ClientDetailsModification restrictedClient = createBaseClient(clientId, SECRET, Collections.singleton("client_credentials"), null, Collections.singletonList("openid"));
        mockMvc.perform(post("/oauth/clients/restricted")
                        .header("Authorization", "Bearer " + adminToken)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(restrictedClient)))
                .andExpect(status().isCreated());
        try {
            String clientsWriteToken = createClientAndGetToken("clients.write");
            mockMvc.perform(put("/oauth/clients/restricted/" + clientId)
                            .header("Authorization", "Bearer " + clientsWriteToken)
                            .accept(APPLICATION_JSON)
                            .contentType(APPLICATION_JSON)
                            .content(JsonUtils.writeValueAsString(restrictedClient)))
                    .andExpect(status().isOk());
        } finally {
            deleteClient(clientId);
        }
    }

    @Test
    void getMetadataOfClientNamedTxRequiresOnlyAuthentication() throws Exception {
        ClientDetailsModification txClient = createBaseClient("tx", SECRET, Collections.singleton("client_credentials"));
        mockMvc.perform(post("/oauth/clients")
                        .header("Authorization", "Bearer " + adminToken)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(txClient)))
                .andExpect(status().isCreated());
        try {
            String clientsReadToken = createClientAndGetToken("clients.read");
            mockMvc.perform(get("/oauth/clients/tx")
                            .header("Authorization", "Bearer " + clientsReadToken)
                            .accept(APPLICATION_JSON))
                    .andExpect(status().isOk());
            mockMvc.perform(get("/oauth/clients/tx/meta")
                            .header("Authorization", "Bearer " + clientsReadToken)
                            .accept(APPLICATION_JSON))
                    .andExpect(status().isOk());
        } finally {
            deleteClient("tx");
        }
    }

    @ParameterizedTest
    @CsvSource({"secret,clients.secret", "clientjwt,clients.trust"})
    void updateCredentialsOfClientNamedTxUsesSingleClientScopes(String endpoint, String scope) throws Exception {
        ClientDetailsModification txClient = createBaseClient("tx", SECRET, Collections.singleton("client_credentials"));
        mockMvc.perform(post("/oauth/clients")
                        .header("Authorization", "Bearer " + adminToken)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(txClient)))
                .andExpect(status().isCreated());
        try {
            String scopedToken = createClientAndGetToken(scope);
            // The token is authorized for this route, but cannot change another client's credentials.
            mockMvc.perform(put("/oauth/clients/tx/" + endpoint)
                            .header("Authorization", "Bearer " + scopedToken)
                            .accept(APPLICATION_JSON)
                            .contentType(APPLICATION_JSON)
                            .content("{}"))
                    .andExpect(status().isBadRequest());
        } finally {
            deleteClient("tx");
        }
    }

    private String createClientAndGetToken(String authority) throws Exception {
        ClientDetailsModification client = createBaseClient(null, SECRET, Collections.singleton("client_credentials"), Collections.singletonList(authority), Collections.singletonList("openid"));
        mockMvc.perform(post("/oauth/clients")
                        .header("Authorization", "Bearer " + adminToken)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(client)))
                .andExpect(status().isCreated());
        return testClient.getClientCredentialsOAuthAccessToken(client.getClientId(), SECRET, authority);
    }

    private void deleteClient(String clientId) throws Exception {
        mockMvc.perform(delete("/oauth/clients/" + clientId)
                        .header("Authorization", "Bearer " + adminToken)
                        .accept(APPLICATION_JSON))
                .andExpect(status().isOk());
    }

    @Test
    void secretChangeEvent() throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "uaa.admin,clients.secret");
        String id = "secretchangeevent";
        createClient(token, id, SECRET, Collections.singleton("client_credentials"));
        SecretChangeRequest request = new SecretChangeRequest(id, "secret", "newsecret");
        MockHttpServletRequestBuilder modifyClientsPost = put("/oauth/clients/" + id + "/secret")
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(request));
        mockMvc.perform(modifyClientsPost)
                .andExpect(status().isOk());
        verify(mockApplicationEventPublisher, times(2)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getClass()).isEqualTo(SecretChangeEvent.class);
        SecretChangeEvent event = (SecretChangeEvent) abstractUaaEventCaptor.getValue();
        assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(id);
    }

    @Test
    void addNewClientSecret() throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "uaa.admin,clients.secret");
        String id = generator.generate();
        ClientDetails client = createClient(token, id, SECRET, Collections.singleton("client_credentials"));
        SecretChangeRequest request = new SecretChangeRequest();
        request.setSecret("password2");
        request.setChangeMode(ADD);
        MockHttpServletResponse response = mockMvc.perform(put("/oauth/clients/{client_id}/secret", client.getClientId())
                        .header("Authorization", "Bearer " + token)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn().getResponse();

        ActionResult actionResult = JsonUtils.readValue(response.getContentAsString(), ActionResult.class);
        assertThat(actionResult.getStatus()).isEqualTo("ok");
        assertThat(actionResult.getMessage()).isEqualTo("Secret is added");

        verify(mockApplicationEventPublisher, times(2)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getClass()).isEqualTo(SecretChangeEvent.class);
        SecretChangeEvent event = (SecretChangeEvent) abstractUaaEventCaptor.getValue();
        assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(id);
    }

    @Test
    void addMoreThanTwoClientSecret() throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "uaa.admin,clients.secret");
        String id = generator.generate();
        ClientDetails client = createClient(token, id, SECRET, Collections.singleton("client_credentials"));
        SecretChangeRequest request = new SecretChangeRequest();
        request.setSecret("password2");
        request.setChangeMode(ADD);
        mockMvc.perform(put("/oauth/clients/{client_id}/secret", client.getClientId())
                        .header("Authorization", "Bearer " + token)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(request)))
                .andExpect(status().isOk());

        request.setSecret("password3");
        MockHttpServletResponse response = mockMvc.perform(put("/oauth/clients/{client_id}/secret", client.getClientId())
                        .header("Authorization", "Bearer " + token)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andReturn().getResponse();

        InvalidClientException invalidClientDetailsException = JsonUtils.readValue(response.getContentAsString(), InvalidClientException.class);
        assertThat(invalidClientDetailsException.getOAuth2ErrorCode()).isEqualTo("invalid_client");
        assertThat(invalidClientDetailsException.getMessage()).isEqualTo("client secret is either empty or client already has two secrets.");
        verify(mockApplicationEventPublisher, times(3)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getClass()).isEqualTo(SecretFailureEvent.class);
        SecretFailureEvent event = (SecretFailureEvent) abstractUaaEventCaptor.getValue();
        assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(id);
    }

    @Test
    void deleteClientSecret() throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "uaa.admin,clients.secret");
        String id = generator.generate();
        ClientDetails client = createClient(token, id, SECRET, Collections.singleton("client_credentials"));
        SecretChangeRequest request = new SecretChangeRequest();
        request.setSecret("password2");
        request.setChangeMode(ADD);
        mockMvc.perform(put("/oauth/clients/{client_id}/secret", client.getClientId())
                        .header("Authorization", "Bearer " + token)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(request)))
                .andExpect(status().isOk());

        request = new SecretChangeRequest();
        request.setChangeMode(DELETE);
        MockHttpServletResponse response = mockMvc.perform(put("/oauth/clients/{client_id}/secret", client.getClientId())
                        .header("Authorization", "Bearer " + token)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn().getResponse();

        ActionResult actionResult = JsonUtils.readValue(response.getContentAsString(), ActionResult.class);
        assertThat(actionResult).isNotNull();
        assertThat(actionResult.getStatus()).isEqualTo("ok");
        assertThat(actionResult.getMessage()).isEqualTo("Secret is deleted");

        verify(mockApplicationEventPublisher, times(3)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getClass()).isEqualTo(SecretChangeEvent.class);
        SecretChangeEvent event = (SecretChangeEvent) abstractUaaEventCaptor.getValue();
        assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(id);
    }

    @Test
    void deleteClientSecretForClientWithOneSecret() throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "uaa.admin,clients.secret");
        String id = generator.generate();
        ClientDetails client = createClient(token, id, SECRET, Collections.singleton("client_credentials"));

        SecretChangeRequest request = new SecretChangeRequest();
        request.setChangeMode(DELETE);
        MockHttpServletResponse response = mockMvc.perform(put("/oauth/clients/{client_id}/secret", client.getClientId())
                        .header("Authorization", "Bearer " + token)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andReturn().getResponse();

        InvalidClientException invalidClientDetailsException = JsonUtils.readValue(response.getContentAsString(), InvalidClientException.class);
        assertThat(invalidClientDetailsException.getOAuth2ErrorCode()).isEqualTo("invalid_client");
        assertThat(invalidClientDetailsException.getMessage()).isEqualTo("client secret is either empty or client has only one secret.");

        verify(mockApplicationEventPublisher, times(2)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getClass()).isEqualTo(SecretFailureEvent.class);
        SecretFailureEvent event = (SecretFailureEvent) abstractUaaEventCaptor.getValue();
        assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(id);
    }

    @Test
    void secretChangeUsingAdminClientToken() throws Exception {
        String adminToken = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "uaa.admin");
        String id = generator.generate();
        createClient(adminToken, id, SECRET, Collections.singleton("client_credentials"));
        SecretChangeRequest request = new SecretChangeRequest(id, null, "newsecret");

        MockHttpServletRequestBuilder modifySecret = put("/oauth/clients/" + id + "/secret")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(request));

        mockMvc.perform(modifySecret).andExpect(status().isOk());
    }

    @Test
    void secretChangeUsingClientAdminToken() throws Exception {
        String adminToken = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "clients.admin");
        String id = generator.generate();
        createClient(adminToken, id, SECRET, Collections.singleton("client_credentials"));
        SecretChangeRequest request = new SecretChangeRequest(id, null, "newersecret");

        MockHttpServletRequestBuilder modifySecret = put("/oauth/clients/" + id + "/secret")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(request));

        mockMvc.perform(modifySecret).andExpect(status().isOk());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void unsuccessfulSecretChangeEvent(String url) throws Exception {

        List<String> scopes = Arrays.asList("oauth.approvals", "clients.secret");
        UaaClientDetails client = createBaseClient(null, SECRET, Arrays.asList("password", "client_credentials"), scopes, scopes);
        MockHttpServletRequestBuilder createClientPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isCreated());

        String clientSecretToken = testClient.getClientCredentialsOAuthAccessToken(client.getClientId(), client.getClientSecret(), "clients.secret");

        SecretChangeRequest request = new SecretChangeRequest(client.getClientId(), "invalidsecret", "newsecret");
        MockHttpServletRequestBuilder modifyClientsPost = put("/oauth/clients/" + client.getClientId() + "/secret")
                .header("Authorization", "Bearer " + clientSecretToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(request));
        mockMvc.perform(modifyClientsPost)
                .andExpect(status().isBadRequest());
        verify(mockApplicationEventPublisher, times(2)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getClass()).isEqualTo(SecretFailureEvent.class);
        SecretFailureEvent event = (SecretFailureEvent) abstractUaaEventCaptor.getValue();
        assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(client.getClientId());
    }

    @ParameterizedTest
    @CsvSource({
            "/oauth/clients/tx/modify,secret",
            "/oauth/clients/tx/modify/,secret",
            "/oauth/clients/tx/modify,'update,secret'",
            "/oauth/clients/tx/modify/,'update,secret'"
    })
    void secretChangeModifyTxEnforcesSecretPolicy(String url, String action) throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult zone = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        zone.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(10, 255, 1, 0, 1, 0, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, zone.getIdentityZone().getId(), zone.getIdentityZone().getConfig());

        String compliantSecret = "Compliant1Secret";
        ClientDetailsModification client = createBaseClient(null, compliantSecret, Collections.singleton("client_credentials"));
        client.setAction(ClientDetailsModification.ADD);
        mockMvc.perform(post(url)
                        .header("Authorization", "Bearer " + zone.getZoneAdminToken())
                        .header(IdentityZoneSwitchingFilter.HEADER, zone.getIdentityZone().getId())
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(new ClientDetailsModification[]{client})))
                .andExpect(status().isOk());

        client.setClientSecret("a");
        client.setAction(action);
        mockMvc.perform(post(url)
                        .header("Authorization", "Bearer " + zone.getZoneAdminToken())
                        .header(IdentityZoneSwitchingFilter.HEADER, zone.getIdentityZone().getId())
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(new ClientDetailsModification[]{client})))
                .andExpect(status().isBadRequest());

        assertThat(testClient.getClientCredentialsOAuthAccessToken(client.getClientId(), compliantSecret, "", subdomain)).isNotBlank();
    }

    @ParameterizedTest
    @CsvSource({
            "/oauth/clients/tx/modify,secret",
            "/oauth/clients/tx/modify/,secret",
            "/oauth/clients/tx/modify,'update,secret'",
            "/oauth/clients/tx/modify/,'update,secret'"
    })
    void secretChangeModifyTxReportsSecretPolicyViolation(String url, String action) throws Exception {
        MockMvcUtils.IdentityZoneCreationResult zone = createZoneWithClientSecretPolicy();

        ClientDetailsModification client = createBaseClient(null, "Compliant1Secret", Collections.singleton("client_credentials"));
        client.setAction(ClientDetailsModification.ADD);
        modifyClientsTxInZone(url, zone, client).andExpect(status().isOk());

        client.setClientSecret("a");
        client.setAction(action);
        String errorBody = modifyClientsTxInZone(url, zone, client)
                .andExpect(status().isBadRequest())
                .andReturn().getResponse().getContentAsString();
        Map<String, Object> error = JsonUtils.readValue(errorBody, new TypeReference<>() {
        });
        assertThat(error).containsEntry("error", "invalid_client");
        assertThat((String) error.get("error_description")).contains("Client Secret must be at least 10 characters in length.");
    }

    @ParameterizedTest
    @CsvSource({
            "/oauth/clients/tx/modify,secret",
            "/oauth/clients/tx/modify/,secret",
            "/oauth/clients/tx/modify,'update,secret'",
            "/oauth/clients/tx/modify/,'update,secret'"
    })
    void secretChangeModifyTxAcceptsCompliantSecret(String url, String action) throws Exception {
        MockMvcUtils.IdentityZoneCreationResult zone = createZoneWithClientSecretPolicy();

        ClientDetailsModification client = createBaseClient(null, "Compliant1Secret", Collections.singleton("client_credentials"));
        client.setAction(ClientDetailsModification.ADD);
        modifyClientsTxInZone(url, zone, client).andExpect(status().isOk());

        String newSecret = "Another2Compliant";
        client.setClientSecret(newSecret);
        client.setAction(action);
        modifyClientsTxInZone(url, zone, client).andExpect(status().isOk());

        assertThat(testClient.getClientCredentialsOAuthAccessToken(client.getClientId(), newSecret, "", zone.getIdentityZone().getSubdomain())).isNotBlank();
    }

    @ParameterizedTest
    @CsvSource({
            "/oauth/clients/tx/modify,secret",
            "/oauth/clients/tx/modify/,secret",
            "/oauth/clients/tx/modify,'update,secret'",
            "/oauth/clients/tx/modify/,'update,secret'"
    })
    void secretChangeModifyTxAcceptsUnchangedSecretAddedBeforePolicy(String url, String action) throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult zone = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());

        String currentSecret = "weak";
        ClientDetailsModification client = createBaseClient(null, currentSecret, Collections.singleton("client_credentials"));
        client.setAction(ClientDetailsModification.ADD);
        modifyClientsTxInZone(url, zone, client).andExpect(status().isOk());

        zone.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(10, 255, 1, 0, 1, 0, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, zone.getIdentityZone().getId(), zone.getIdentityZone().getConfig());

        client.setAction(action);
        modifyClientsTxInZone(url, zone, client).andExpect(status().isOk());

        assertThat(testClient.getClientCredentialsOAuthAccessToken(client.getClientId(), currentSecret, "", subdomain)).isNotBlank();
    }

    private MockMvcUtils.IdentityZoneCreationResult createZoneWithClientSecretPolicy() throws Exception {
        String subdomain = generator.generate();
        MockMvcUtils.IdentityZoneCreationResult zone = MockMvcUtils.createOtherIdentityZoneAndReturnResult(subdomain, mockMvc, webApplicationContext, null, IdentityZoneHolder.getCurrentZoneId());
        zone.getIdentityZone().getConfig().setClientSecretPolicy(new ClientSecretPolicy(10, 255, 1, 0, 1, 0, 6));
        MockMvcUtils.setZoneConfiguration(webApplicationContext, zone.getIdentityZone().getId(), zone.getIdentityZone().getConfig());
        return zone;
    }

    private ResultActions modifyClientsTxInZone(String url, MockMvcUtils.IdentityZoneCreationResult zone, ClientDetailsModification client) throws Exception {
        return mockMvc.perform(post(url)
                .header("Authorization", "Bearer " + zone.getZoneAdminToken())
                .header(IdentityZoneSwitchingFilter.HEADER, zone.getIdentityZone().getId())
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(new ClientDetailsModification[]{client})));
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx/modify", "/oauth/clients/tx/modify/"})
    void secretChangeModifyTxApprovalsDeleted(String url) throws Exception {
        int count = 3;
        //create clients
        ClientDetailsModification[] clients = createBaseClients(count, SECRET, Arrays.asList("client_credentials", "password"));
        for (ClientDetailsModification c : clients) {
            c.setAction(ClientDetailsModification.ADD);
        }
        MockHttpServletRequestBuilder modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clients));
        ResultActions result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isOk());

        clients = (ClientDetailsModification[]) arrayFromString(result.andReturn().getResponse().getContentAsString(), ClientDetailsModification[].class);

        //add approvals to the client
        for (ClientDetailsModification c : clients) {
            String userToken = testClient.getUserOAuthAccessToken(
                    c.getClientId(),
                    "secret",
                    testUser.getUserName(),
                    TEST_PASSWORD,
                    "oauth.approvals");
            addApprovals(userToken, c.getClientId());
        }

        //verify approvals to the client
        for (ClientDetailsModification c : clients) {
            String userToken = testClient.getUserOAuthAccessToken(
                    c.getClientId(),
                    "secret",
                    testUser.getUserName(),
                    TEST_PASSWORD,
                    "oauth.approvals");
            assertThat(getApprovals(c.getClientId())).hasSize(3);
        }

        //change the secret, and we know don't the old secret
        for (ClientDetailsModification c : clients) {
            c.setClientSecret("secret2");
            c.setAction(ClientDetailsModification.UPDATE_SECRET);
        }
        modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clients));
        result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isOk());
        clients = (ClientDetailsModification[]) arrayFromString(result.andReturn().getResponse().getContentAsString(), ClientDetailsModification[].class);

        //check that we deleted approvals for each client
        for (ClientDetailsModification c : clients) {
            String userToken = testClient.getUserOAuthAccessToken(
                    c.getClientId(),
                    "secret2",
                    testUser.getUserName(),
                    TEST_PASSWORD,
                    "oauth.approvals");
            assertThat(getApprovals(c.getClientId())).isEmpty();
            assertThat(c.isApprovalsDeleted()).isTrue();
        }

        //verify(mockApplicationEventPublisher, times(count*3)).publishEvent(abstractUaaEventCaptor.capture());
        verify(mockApplicationEventPublisher, times(12)).publishEvent(abstractUaaEventCaptor.capture());
        int index = 0;
        for (AbstractUaaEvent event : abstractUaaEventCaptor.getAllValues()) {
            if (index < count) {
                assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientCreateSuccess);
            } else {
                int swit = index % 3;
                if (swit == 0) {
                    assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientUpdateSuccess);
                } else if (swit == 1) {
                    assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.SecretChangeSuccess);
                } else {
                    assertThat(event.getAuditEvent().getType()).isEqualTo(AuditEventType.ClientApprovalsDeleted);
                    assertThat(event.getClass()).isEqualTo(ClientApprovalsDeletedEvent.class);
                }
            }

            index++;
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx/modify", "/oauth/clients/tx/modify/"})
    void secretChangeModifyTxApprovalsNotDeleted(String url) throws Exception {
        //create clients
        ClientDetailsModification[] clients = createBaseClients(3, SECRET, Arrays.asList("client_credentials", "password"));
        for (ClientDetailsModification c : clients) {
            c.setAction(ClientDetailsModification.ADD);
        }
        MockHttpServletRequestBuilder modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clients));
        ResultActions result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isOk());

        clients = (ClientDetailsModification[]) arrayFromString(result.andReturn().getResponse().getContentAsString(), ClientDetailsModification[].class);

        //add approvals to the client
        for (ClientDetailsModification c : clients) {
            String userToken = testClient.getUserOAuthAccessToken(
                    c.getClientId(),
                    "secret",
                    testUser.getUserName(),
                    TEST_PASSWORD,
                    "oauth.approvals");
            addApprovals(userToken, c.getClientId());
        }

        //verify approvals to the client
        for (ClientDetailsModification c : clients) {
            String userToken = testClient.getUserOAuthAccessToken(
                    c.getClientId(),
                    "secret",
                    testUser.getUserName(),
                    TEST_PASSWORD,
                    "oauth.approvals");
            assertThat(getApprovals(c.getClientId())).hasSize(3);
        }

        //change the secret, and we know don't the old secret
        for (ClientDetailsModification c : clients) {
            c.setClientSecret("secret");
            c.setAction(ClientDetailsModification.UPDATE_SECRET);
        }
        modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clients));
        result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isOk());

        clients = (ClientDetailsModification[]) arrayFromString(result.andReturn().getResponse().getContentAsString(), ClientDetailsModification[].class);

        //check that we still have approvals for each client
        for (ClientDetailsModification c : clients) {
            assertThat(c.isApprovalsDeleted()).isFalse();
            String userToken = testClient.getUserOAuthAccessToken(
                    c.getClientId(),
                    "secret",
                    testUser.getUserName(),
                    TEST_PASSWORD,
                    "oauth.approvals");
            assertThat(getApprovals(c.getClientId())).hasSize(3);
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx/modify", "/oauth/clients/tx/modify/"})
    void clientsAdminPermissions(String url) throws Exception {
        ClientDetails adminsClient = createClientAdminsClient(adminToken);

        //create clients
        ClientDetailsModification[] clients = createBaseClients(3, SECRET, Arrays.asList("client_credentials", "refresh_token"));
        for (ClientDetailsModification c : clients) {
            c.setScope(Collections.singletonList("oauth.approvals"));
            c.setAction(ClientDetailsModification.ADD);
        }

        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.admin");

        MockHttpServletRequestBuilder modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clients));
        ResultActions result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isOk());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients/tx/modify", "/oauth/clients/tx/modify/"})
    void nonClientsAdminPermissions(String url) throws Exception {
        ClientDetails adminsClient = createReadWriteClient(adminToken);

        //create clients
        ClientDetailsModification[] clients = createBaseClients(3, SECRET, Arrays.asList("client_credentials", "refresh_token"));
        for (ClientDetailsModification c : clients) {
            c.setScope(Collections.singletonList("oauth.approvals"));
            c.setAction(ClientDetailsModification.ADD);
        }

        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.write");

        MockHttpServletRequestBuilder modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clients));
        ResultActions result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isForbidden());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void createAsAdminPermissions(String url) throws Exception {
        ClientDetails adminsClient = createClientAdminsClient(adminToken);

        //create clients
        ClientDetailsModification[] clients = createBaseClients(1, SECRET, Arrays.asList("client_credentials", "refresh_token"));
        for (ClientDetailsModification c : clients) {
            c.setScope(Collections.singletonList("oauth.approvals"));
            c.setAction(ClientDetailsModification.ADD);
        }

        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.admin");

        MockHttpServletRequestBuilder modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clients[0]));
        ResultActions result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isCreated());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void createAsReadPermissions(String url) throws Exception {
        ClientDetails adminsClient = createReadWriteClient(adminToken);

        //create clients
        ClientDetailsModification[] clients = createBaseClients(1, SECRET, Arrays.asList("client_credentials", "refresh_token"));
        for (ClientDetailsModification c : clients) {
            c.setScope(Collections.singletonList("oauth.approvals"));
            c.setAction(ClientDetailsModification.ADD);
        }

        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.read");

        MockHttpServletRequestBuilder modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clients[0]));
        ResultActions result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isForbidden());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void createAsWritePermissions(String url) throws Exception {
        ClientDetails adminsClient = createReadWriteClient(adminToken);

        //create clients
        ClientDetailsModification[] clients = createBaseClients(1, SECRET, Arrays.asList("client_credentials", "refresh_token"));
        for (ClientDetailsModification c : clients) {
            c.setScope(Collections.singletonList("oauth.approvals"));
            c.setAction(ClientDetailsModification.ADD);
        }

        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.write");

        MockHttpServletRequestBuilder modifyClientsPost = post(url)
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(clients[0]));
        ResultActions result = mockMvc.perform(modifyClientsPost);
        result.andExpect(status().isCreated());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/oauth/clients", "/oauth/clients/"})
    void getClientDetailsSortedByLastModified(String url) throws Exception {

        ClientDetails adminsClient = createReadWriteClient(adminToken);

        String token = testClient.getClientCredentialsOAuthAccessToken(

                adminsClient.getClientId(),
                "secret",
                "clients.read");

        MockHttpServletRequestBuilder get = get(url)
                .header("Authorization", "Bearer " + token)
                .param("sortBy", "lastmodified")
                .param("sortOrder", "descending")
                .accept(APPLICATION_JSON);

        MvcResult result = mockMvc.perform(get).andExpect(status().isOk()).andReturn();
        String body = result.getResponse().getContentAsString();

        Collection<UaaClientDetails> clientDetails = JsonUtils.readValue(body, new TypeReference<SearchResults<UaaClientDetails>>() {
        }).getResources();

        assertThat(clientDetails).isNotNull();

        Date lastDate = null;

        for (ClientDetails clientDetail : clientDetails) {
            assertThat(clientDetail.getAdditionalInformation()).containsKey("lastModified");

            Date currentDate = JsonUtils.convertValue(clientDetail.getAdditionalInformation().get("lastModified"), Date.class);

            if (lastDate != null) {
                assertThat(currentDate).isBeforeOrEqualTo(lastDate);
            }

            lastDate = currentDate;
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"[", "..client_id", "client_id,[?(@ =~ /.*/)]"})
    void getClients_withAttributeThatIsNotAPlainName_isBadRequest(String attributes) throws Exception {
        ClientDetails adminsClient = createReadWriteClient(adminToken);
        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.read");

        mockMvc.perform(get("/oauth/clients")
                        .header("Authorization", "Bearer " + token)
                        .param("attributes", attributes)
                        .accept(APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error_description").value("Invalid attributes: [" + attributes + "]"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"id,", ",", "client_id,,", ",client_id", "client_id,,scope"})
    void getClients_withEmptyAttributeName_isBadRequest(String attributes) throws Exception {
        ClientDetails adminsClient = createReadWriteClient(adminToken);
        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.read");

        mockMvc.perform(get("/oauth/clients")
                        .header("Authorization", "Bearer " + token)
                        .param("attributes", attributes)
                        .accept(APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error_description").value("Invalid attributes: [" + attributes + "]"));
    }

    @ParameterizedTest
    @ValueSource(strings = {"scope", "scope,authorities"})
    void getClients_withPlainAttributeNames_isOk(String attributes) throws Exception {
        ClientDetails adminsClient = createReadWriteClient(adminToken);
        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.read");

        MvcResult result = mockMvc.perform(get("/oauth/clients")
                        .header("Authorization", "Bearer " + token)
                        .param("attributes", attributes)
                        .accept(APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.resources[0].scope").isArray())
                .andReturn();

        SearchResults<Map<String, Object>> results = JsonUtils.readValue(result.getResponse().getContentAsString(), new TypeReference<>() { });
        assertThat(results.getResources().iterator().next()).containsOnlyKeys(attributes.split(","));
    }

    @Test
    void getClients_withEmptyAttributes_returnsFullResources() throws Exception {
        ClientDetails adminsClient = createReadWriteClient(adminToken);
        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.read");

        mockMvc.perform(get("/oauth/clients")
                        .header("Authorization", "Bearer " + token)
                        .param("attributes", "")
                        .accept(APPLICATION_JSON))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.resources[0].client_id").isString())
                .andExpect(jsonPath("$.resources[0].scope").isArray());
    }

    @Test
    void getClients_withInvalidFilter_isBadRequest() throws Exception {
        ClientDetails adminsClient = createReadWriteClient(adminToken);
        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.read");

        mockMvc.perform(get("/oauth/clients")
                        .header("Authorization", "Bearer " + token)
                        .param("filter", "client_id xx \"foo\"")
                        .accept(APPLICATION_JSON))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error_description").value("Invalid filter expression: [client_id xx &quot;foo&quot;] [client_id]"));
    }

    @Test
    void getClientsLargerThanMaxWhenCountParamIsProvided() throws Exception {
        for (int i = 0; i < 7; i++) {
            clientDetails.add(
                    createClient(
                            adminToken,
                            "testclient" + new RandomValueStringGenerator().generate(),
                            SECRET,
                            Collections.singleton("client_credentials")
                    )
            );
        }

        ClientDetails adminsClient = createReadWriteClient(adminToken);

        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.read");

        MockHttpServletRequestBuilder get = get("/oauth/clients")
                .header("Authorization", "Bearer " + token)
                .param("count", "7")
                .accept(APPLICATION_JSON);

        MvcResult result = mockMvc.perform(get).andExpect(status().isOk()).andReturn();
        String body = result.getResponse().getContentAsString();

        SearchResults<UaaClientDetails> clientDetailsSearchResults = JsonUtils.readValue(body, new TypeReference<SearchResults<UaaClientDetails>>() {
        });

        assertThat(clientDetailsSearchResults.getItemsPerPage()).isEqualTo(clientMaxCount);
        assertThat(clientDetailsSearchResults.getTotalResults()).isGreaterThan(6);
        assertThat(clientDetailsSearchResults.getStartIndex()).isOne();
        assertThat(clientDetailsSearchResults.getResources()).hasSize(clientMaxCount);
    }

    @Test
    void getClientsLargerThanMaxWhenNoCountParamIsProvided() throws Exception {
        int numOfClientsCreated = 7;
        for (int i = 0; i < numOfClientsCreated; i++) {
            clientDetails.add(
                    createClient(
                            adminToken,
                            "testclient" + new RandomValueStringGenerator().generate(),
                            SECRET,
                            Collections.singleton("client_credentials")
                    )
            );
        }

        ClientDetails adminsClient = createReadWriteClient(adminToken);

        String token = testClient.getClientCredentialsOAuthAccessToken(
                adminsClient.getClientId(),
                "secret",
                "clients.read");

        MockHttpServletRequestBuilder get = get("/oauth/clients")
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON);

        MvcResult result = mockMvc.perform(get).andExpect(status().isOk()).andReturn();
        String body = result.getResponse().getContentAsString();

        SearchResults<UaaClientDetails> clientDetailsSearchResults = JsonUtils.readValue(body, new TypeReference<SearchResults<UaaClientDetails>>() {
        });

        assertThat(clientDetailsSearchResults.getItemsPerPage()).isEqualTo(clientMaxCount);
        assertThat(clientDetailsSearchResults.getTotalResults()).isGreaterThan(numOfClientsCreated);
        assertThat(clientDetailsSearchResults.getStartIndex()).isOne();
        assertThat(clientDetailsSearchResults.getResources()).hasSize(clientMaxCount);
    }

    @Test
    void clientWithDotInID() throws Exception {
        createClient(adminToken, "testclient", SECRET, Collections.singleton("client_credentials"));
        ClientDetails detailsv2 = createClient(adminToken, "testclient.v2", SECRET,
                Collections.singleton("client_credentials"));
        assertThat(detailsv2.getClientId()).isEqualTo("testclient.v2");
    }

    @Test
    void putClientModifyAuthorities() throws Exception {
        ClientDetails client = createClient(adminToken, "testClientForModifyAuthorities",
                SECRET, Collections.singleton("client_credentials"));

        UaaClientDetails modified = new UaaClientDetails(client);
        modified.setAuthorities(Collections.singleton((GrantedAuthority) () -> "newAuthority"));

        MockHttpServletRequestBuilder put = put("/oauth/clients/" + client.getClientId())
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(modified));
        mockMvc.perform(put).andExpect(status().isOk()).andReturn();

        client = getClient(client.getClientId());
        assertThat(client.getAuthorities()).hasSize(1);
        GrantedAuthority authority = Iterables.get(client.getAuthorities(), 0);
        assertThat(authority.getAuthority()).isEqualTo("newAuthority");
    }

    @Test
    void putClientModifyAccessTokenValidity() throws Exception {
        ClientDetails client = createClient(adminToken, "testClientForModifyAccessTokenValidity",
                SECRET, Collections.singleton("client_credentials"));

        UaaClientDetails modified = new UaaClientDetails(client);
        modified.setAccessTokenValiditySeconds(73);

        MockHttpServletRequestBuilder put = put("/oauth/clients/" + client.getClientId())
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(modified));
        mockMvc.perform(put).andExpect(status().isOk()).andReturn();

        client = getClient(client.getClientId());
        assertThat(client.getAccessTokenValiditySeconds()).isEqualTo(73);
    }

    @Test
    void putClientModifyName() throws Exception {
        ClientDetails client = createClient(adminToken, "testClientForModifyName",
                SECRET, Collections.singleton("client_credentials"));

        Map<String, Object> requestBody = JsonUtils.readValue(JsonUtils.writeValueAsString(new UaaClientDetails(client)), new TypeReference<Map<String, Object>>() {
        });
        requestBody.put("name", "New Client Name");

        MockHttpServletRequestBuilder put = put("/oauth/clients/" + client.getClientId())
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(requestBody));
        mockMvc.perform(put).andExpect(status().isOk()).andReturn();

        MockHttpServletRequestBuilder getClient = get("/oauth/clients/" + client.getClientId())
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON);
        ResultActions result11 = mockMvc.perform(getClient);
        MockHttpServletResponse response = result11.andReturn().getResponse();
        Map<String, Object> map = JsonUtils.readValue(response.getContentAsString(), new TypeReference<Map<String, Object>>() {
        });
        assertThat(map).containsEntry("name", "New Client Name");

        ClientDetails result;
        int responseCode = response.getStatus();
        HttpStatus status = HttpStatus.valueOf(responseCode);
        String body = response.getContentAsString();
        if (status == HttpStatus.OK) {
            result = clientFromString(body);
        } else if (status == HttpStatus.NOT_FOUND) {
            result = null;
        } else {
            throw new InvalidClientDetailsException(status + " : " + body);
        }
        client = result;
        assertThat(client.getAdditionalInformation()).containsEntry("name", "New Client Name");
    }

    @Test
    void addNewClientJwtKeyUri() throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "uaa.admin,clients.secret");
        String id = generator.generate();
        ClientDetails client = createClient(token, id, SECRET, Collections.singleton("client_credentials"));
        ClientJwtChangeRequest request = new ClientJwtChangeRequest(null, null, null);
        request.setJsonWebKeyUri("http://localhost:8080/uaa/token_keys");
        request.setClientId("admin");
        request.setChangeMode(ClientJwtChangeRequest.ChangeMode.ADD);
        MockHttpServletResponse response = mockMvc.perform(put("/oauth/clients/{client_id}/clientjwt", client.getClientId())
                        .header("Authorization", "Bearer " + token)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn().getResponse();

        ActionResult actionResult = JsonUtils.readValue(response.getContentAsString(), ActionResult.class);
        assertThat(actionResult.getStatus()).isEqualTo("ok");
        assertThat(actionResult.getMessage()).isEqualTo("Client jwt configuration is added");

        verify(mockApplicationEventPublisher, times(2)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getClass()).isEqualTo(ClientJwtChangeEvent.class);
        ClientJwtChangeEvent event = (ClientJwtChangeEvent) abstractUaaEventCaptor.getValue();
        assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(id);
    }

    @Test
    void addNewClientJwtKeyUriButInvalidChange() throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "uaa.admin,clients.secret");
        String id = generator.generate();
        ClientDetails client = createClient(token, id, SECRET, Collections.singleton("client_credentials"));
        ClientJwtChangeRequest request = new ClientJwtChangeRequest(null, null, null);
        request.setJsonWebKeyUri("http://localhost:8080/uaa/token_keys");
        request.setClientId("admin");
        request.setChangeMode(ClientJwtChangeRequest.ChangeMode.ADD);
        MockHttpServletResponse response = mockMvc.perform(put("/oauth/clients/{client_id}/clientjwt", client.getClientId())
                        .header("Authorization", "Bearer " + token)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(request)))
                .andExpect(status().isOk())
                .andReturn().getResponse();

        ActionResult actionResult = JsonUtils.readValue(response.getContentAsString(), ActionResult.class);
        assertThat(actionResult.getStatus()).isEqualTo("ok");
        assertThat(actionResult.getMessage()).isEqualTo("Client jwt configuration is added");

        verify(mockApplicationEventPublisher, times(2)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getClass()).isEqualTo(ClientJwtChangeEvent.class);
        ClientJwtChangeEvent event = (ClientJwtChangeEvent) abstractUaaEventCaptor.getValue();
        assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(id);

        request = new ClientJwtChangeRequest("admin", null, "{\"keys\":[{\"kty\":\"RSA\",\"e\":\"AQAB\",\"use\":\"sig\",\"alg\":\"RS256\",\"n\":\"n\"}]}");
        request.setChangeMode(ClientJwtChangeRequest.ChangeMode.UPDATE);
        mockMvc.perform(put("/oauth/clients/{client_id}/clientjwt", client.getClientId())
                        .header("Authorization", "Bearer " + token)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andReturn().getResponse();

        verify(mockApplicationEventPublisher, times(3)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getClass()).isEqualTo(ClientJwtFailureEvent.class);
        ClientJwtFailureEvent eventUpdate = (ClientJwtFailureEvent) abstractUaaEventCaptor.getValue();
        assertThat(eventUpdate.getAuditEvent().getPrincipalId()).isEqualTo(client.getClientId());
    }

    @Test
    void invalidClientJwtKeyUri() throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken(
                testAccounts.getAdminClientId(),
                testAccounts.getAdminClientSecret(),
                "uaa.admin,clients.secret");
        String id = generator.generate();
        ClientDetails client = createClient(token, id, SECRET, Collections.singleton("client_credentials"));
        ClientJwtChangeRequest request = new ClientJwtChangeRequest(null, null, null);
        request.setJsonWebKeyUri("no uri");
        request.setClientId("admin");
        request.setChangeMode(ClientJwtChangeRequest.ChangeMode.ADD);
        mockMvc.perform(put("/oauth/clients/{client_id}/clientjwt", client.getClientId())
                        .header("Authorization", "Bearer " + token)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(request)))
                .andExpect(status().isBadRequest())
                .andReturn().getResponse();

        verify(mockApplicationEventPublisher, times(2)).publishEvent(abstractUaaEventCaptor.capture());
        assertThat(abstractUaaEventCaptor.getValue().getClass()).isEqualTo(ClientJwtFailureEvent.class);
        ClientJwtFailureEvent event = (ClientJwtFailureEvent) abstractUaaEventCaptor.getValue();
        assertThat(event.getAuditEvent().getPrincipalId()).isEqualTo(client.getClientId());
    }

    private UaaClientDetails createClient(List<String> authorities) throws Exception {
        String clientId = generator.generate().toLowerCase();
        List<String> scopes = Arrays.asList("foo", "bar", "oauth.approvals");
        ClientDetailsModification client = createBaseClient(clientId, SECRET, Collections.singleton("client_credentials"), authorities, scopes);
        MockHttpServletRequestBuilder createClientPost = post("/oauth/clients")
                .header("Authorization", "Bearer " + adminUserToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        ResultActions createResult = mockMvc.perform(createClientPost).andExpect(status().isCreated());
        return JsonUtils.readValue(createResult.andReturn().getResponse().getContentAsString(), UaaClientDetails.class);
    }

    private ClientMetadata obtainClientMetadata(String clientId) throws Exception {
        MockHttpServletRequestBuilder getClientMetadata = get("/oauth/clients/" + clientId + "/meta")
                .header("Authorization", "Bearer " + adminUserToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON);
        ResultActions getResult = mockMvc.perform(getClientMetadata).andExpect(status().isOk());
        return JsonUtils.readValue(getResult.andReturn().getResponse().getContentAsString(), ClientMetadata.class);
    }

    private Approval[] getApprovals(String clientId) {
        return jdbcApprovalStore.getApprovalsForClient(clientId, IdentityZoneHolder.get().getId()).toArray(new Approval[0]);
    }

    private void setupAdminUserToken() throws Exception {
        HttpServletResponse mockResponse = mock(HttpServletResponse.class);

        SearchResults<Map<String, Object>> marissa = (SearchResults<Map<String, Object>>) scimUserEndpoints.findUsers("id,userName", "userName eq \"" + testUser.getUserName() + "\"", "userName", "asc", 0, 1);
        String marissaId = (String) marissa.getResources().getFirst().get("id");

        //add marissa to uaa.admin
        SearchResults<Map<String, Object>> uaaAdmin = (SearchResults<Map<String, Object>>) scimGroupEndpoints.listGroups("id,displayName", "displayName eq \"uaa.admin\"", "displayName", "asc", 1, 1);
        String groupId = (String) uaaAdmin.getResources().getFirst().get("id");
        ScimGroup group = scimGroupEndpoints.getGroup(groupId, mockResponse);
        ScimGroupMember gm = new ScimGroupMember(marissaId, ScimGroupMember.Type.USER);
        group.getMembers().add(gm);
        scimGroupEndpoints.updateGroup(group, groupId, String.valueOf(group.getVersion()), mockResponse);

        //add marissa to clients.write
        uaaAdmin = (SearchResults<Map<String, Object>>) scimGroupEndpoints.listGroups("id,displayName", "displayName eq \"clients.write\"", "displayName", "asc", 1, 1);
        groupId = (String) uaaAdmin.getResources().getFirst().get("id");
        group = scimGroupEndpoints.getGroup(groupId, mockResponse);
        gm = new ScimGroupMember(marissaId, ScimGroupMember.Type.USER);
        group.getMembers().add(gm);
        scimGroupEndpoints.updateGroup(group, groupId, String.valueOf(group.getVersion()), mockResponse);

        //add marissa to clients.read
        uaaAdmin = (SearchResults<Map<String, Object>>) scimGroupEndpoints.listGroups("id,displayName", "displayName eq \"clients.read\"", "displayName", "asc", 1, 1);
        groupId = (String) uaaAdmin.getResources().getFirst().get("id");
        group = scimGroupEndpoints.getGroup(groupId, mockResponse);
        gm = new ScimGroupMember(marissaId, ScimGroupMember.Type.USER);
        group.getMembers().add(gm);
        scimGroupEndpoints.updateGroup(group, groupId, String.valueOf(group.getVersion()), mockResponse);

        ClientDetails adminClient = createAdminClient(adminToken);

        adminUserToken = testClient.getUserOAuthAccessToken(adminClient.getClientId(),
                "secret",
                testUser.getUserName(),
                TEST_PASSWORD,
                "uaa.admin");
    }

    private void addApprovals(String token, String clientId) throws Exception {
        Date oneMinuteAgo = new Date(System.currentTimeMillis() - 60000);
        Date expiresAt = new Date(System.currentTimeMillis() + 60000);
        Approval[] approvals = new Approval[]{
                new Approval()
                        .setUserId(null)
                        .setClientId(clientId)
                        .setScope("cloud_controller.read")
                        .setExpiresAt(expiresAt)
                        .setStatus(ApprovalStatus.APPROVED)
                        .setLastUpdatedAt(oneMinuteAgo),
                new Approval()
                        .setUserId(null)
                        .setClientId(clientId)
                        .setScope("openid")
                        .setExpiresAt(expiresAt)
                        .setStatus(ApprovalStatus.APPROVED)
                        .setLastUpdatedAt(oneMinuteAgo),
                new Approval()
                        .setUserId(null)
                        .setClientId(clientId)
                        .setScope("password.write")
                        .setExpiresAt(expiresAt)
                        .setStatus(ApprovalStatus.APPROVED)
                        .setLastUpdatedAt(oneMinuteAgo)};

        MockHttpServletRequestBuilder put = put("/approvals/" + clientId)
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(approvals));
        mockMvc.perform(put).andExpect(status().isOk());
    }

    private ClientDetailsModification createBaseClient(String id, String clientSecret, Collection<String> grantTypes, List<String> authorities, List<String> scopes) {
        if (id == null) {
            id = new RandomValueStringGenerator().generate();
        }
        if (grantTypes == null) {
            grantTypes = Collections.singleton("client_credentials");
        }
        ClientDetailsModification client = new ClientDetailsModification();
        client.setClientId(id);
        client.setScope(scopes);
        client.setAuthorizedGrantTypes(grantTypes);
        if (authorities != null) {
            client.setAuthorities(AuthorityUtils.commaSeparatedStringToAuthorityList(String.join(",", authorities)));
        }
        client.setClientSecret(clientSecret);
        Map<String, Object> additionalInformation = new HashMap<>();
        additionalInformation.put("foo", "bar");
        additionalInformation.put("name", "Client " + id);
        client.setAdditionalInformation(additionalInformation);
        client.setRegisteredRedirectUri(Collections.singleton("http://some.redirect.url.com"));
        return client;
    }

    protected ClientDetails createClient(String token, String id, String clientSecret, Collection<String> grantTypes) throws Exception {
        UaaClientDetails client = createBaseClient(id, clientSecret, grantTypes);
        MockHttpServletRequestBuilder createClientPost = post("/oauth/clients")
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isCreated());
        return getClient(client.getClientId());
    }

    private ClientDetails createClientAdminsClient(String token) throws Exception {
        List<String> scopes = Arrays.asList("oauth.approvals", "clients.admin");
        UaaClientDetails client = createBaseClient(null, SECRET, Arrays.asList("password", "client_credentials"), scopes, scopes);
        MockHttpServletRequestBuilder createClientPost = post("/oauth/clients")
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isCreated());
        return getClient(client.getClientId());
    }

    private ClientDetails createReadWriteClient(String token) throws Exception {
        List<String> scopes = Arrays.asList("oauth.approvals", "clients.read", "clients.write");
        UaaClientDetails client = createBaseClient(null, SECRET, Arrays.asList("password", "client_credentials"), scopes, scopes);
        MockHttpServletRequestBuilder createClientPost = post("/oauth/clients")
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isCreated());
        return getClient(client.getClientId());
    }

    private ClientDetails createAdminClient(String token) throws Exception {
        List<String> scopes = Arrays.asList("uaa.admin", "oauth.approvals", "clients.read", "clients.write");
        UaaClientDetails client = createBaseClient(null, SECRET, Arrays.asList("password", "client_credentials"), scopes, scopes);

        MockHttpServletRequestBuilder createClientPost = post("/oauth/clients")
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isCreated());
        return getClient(client.getClientId());
    }

    private ClientDetailsModification createBaseClient(String id, String clientSecret, Collection<String> grantTypes) {
        return createBaseClient(id, clientSecret, grantTypes, Collections.singletonList("uaa.none"), Arrays.asList("foo", "bar", "oauth.approvals"));
    }

    private ClientDetailsModification[] createBaseClients(int length, String clientSecret, Collection<String> grantTypes) {
        ClientDetailsModification[] result = new ClientDetailsModification[length];
        for (int i = 0; i < result.length; i++) {
            result[i] = createBaseClient(null, clientSecret, grantTypes);
        }
        return result;
    }

    private ClientDetails getClient(String id) throws Exception {
        MockHttpServletRequestBuilder getClient = get("/oauth/clients/" + id)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON);
        ResultActions result = mockMvc.perform(getClient);
        MockHttpServletResponse response = result.andReturn().getResponse();
        int responseCode = response.getStatus();
        HttpStatus status = HttpStatus.valueOf(responseCode);
        String body = response.getContentAsString();
        if (status == HttpStatus.OK) {
            return clientFromString(body);
        } else if (status == HttpStatus.NOT_FOUND) {
            return null;
        } else {
            throw new InvalidClientDetailsException(status + " : " + body);
        }
    }

    private ClientDetails createApprovalsLoginClient(String token) throws Exception {
        List<String> scopes = Arrays.asList("uaa.admin", "oauth.approvals", "oauth.login");
        UaaClientDetails client = createBaseClient(null, SECRET, Arrays.asList("password", "client_credentials"), scopes, scopes);

        MockHttpServletRequestBuilder createClientPost = post("/oauth/clients")
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        mockMvc.perform(createClientPost).andExpect(status().isCreated());
        return getClient(client.getClientId());
    }

    private static final String CLIENT_JWT_CONFIG_WITH_ONE_KEY = "{\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"new-key\",\"alg\":\"RS256\",\"n\":\"u_A1S-WoVAnHlNQ_1HJmOPBVxIdy1uSNsp5JUF5N4KtOjir9EgG9HhCFRwz48ykEukrgaK4ofyy_wRXSUJKW7Q\"}]}}";
    private static final String JWK_KEY_1 = "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"key-1\",\"alg\":\"RS256\",\"n\":\"u_A1S-WoVAnHlNQ_1HJmOPBVxIdy1uSNsp5JUF5N4KtOjir9EgG9HhCFRwz48ykEukrgaK4ofyy_wRXSUJKW7Q\"}";
    private static final String JWK_KEY_1_DIFFERENT_VALUE = "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"key-1\",\"alg\":\"RS256\",\"n\":\"new\"}";
    private static final String JWK_KEY_2 = JWK_KEY_1.replace("key-1", "key-2");

    private enum JwtConfigRoute {
        CLIENT_JWT_CONFIG_PROPERTY,
        JWT_CREDS_ADDITIONAL_INFORMATION
    }

    private UaaClientDetails clientBody(String id, JwtConfigRoute route) throws Exception {
        UaaClientDetails body = new UaaClientDetails(getClient(id));
        body.setClientSecret(null);
        body.setScope(List.of("uaa.none"));
        if (route == JwtConfigRoute.CLIENT_JWT_CONFIG_PROPERTY) {
            body.setClientJwtConfig(CLIENT_JWT_CONFIG_WITH_ONE_KEY);
        } else if (route == JwtConfigRoute.JWT_CREDS_ADDITIONAL_INFORMATION) {
            body.addAdditionalInformation(ClientJwtConfiguration.JWT_CREDS,
                    List.of(Map.of("sub", "added-subject", "iss", "https://added-issuer.example.com")));
        }
        return body;
    }

    private String storedClientJwtConfig(String clientId) {
        return webApplicationContext.getBean(JdbcTemplate.class).queryForObject(
                "select client_jwt_config from oauth_client_details where client_id=? and identity_zone_id='uaa'", String.class, clientId);
    }

    private ClientDetails createClientWithoutJwtConfig(String id) throws Exception {
        UaaClientDetails body = new UaaClientDetails(id, null, "uaa.none", "client_credentials", "uaa.none");
        body.setClientSecret(SECRET);
        mockMvc.perform(post("/oauth/clients")
                        .header("Authorization", "Bearer " + adminToken)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(body)))
                .andExpect(status().isCreated());
        return getClient(id);
    }

    private org.springframework.test.web.servlet.ResultActions updateClient(String token, String id, UaaClientDetails body) throws Exception {
        return mockMvc.perform(put("/oauth/clients/" + id)
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(body)));
    }

    private String clientsWriteOnlyToken() throws Exception {
        return testClient.getClientCredentialsOAuthAccessToken(testAccounts.getAdminClientId(), testAccounts.getAdminClientSecret(), "clients.write");
    }

    // Changing the keys a client authenticates with has its own endpoint, PUT /oauth/clients/{id}/clientjwt,
    // for callers with clients.trust (or admin). A caller with only clients.write must not be able to add a jwt
    // configuration through the general update, neither as the client_jwt_config property nor as jwt_creds in the
    // additional information. The update succeeds, and the value is ignored.
    @ParameterizedTest
    @EnumSource(JwtConfigRoute.class)
    void update_by_a_caller_with_only_clients_write_does_not_add_a_client_jwt_configuration(JwtConfigRoute route) throws Exception {
        String id = generator.generate();
        createClientWithoutJwtConfig(id);

        updateClient(clientsWriteOnlyToken(), id, clientBody(id, route)).andExpect(status().isOk());

        assertThat(String.valueOf(storedClientJwtConfig(id))).as("stored client_jwt_config").doesNotContain("new-key", "added-subject");
    }

    // A client_jwt_config that is not valid JSON is rejected with 400, also for a caller whose value would be ignored.
    @Test
    void update_by_a_caller_with_only_clients_write_with_a_malformed_client_jwt_config_is_rejected() throws Exception {
        String id = generator.generate();
        createClientWithoutJwtConfig(id);
        UaaClientDetails body = clientBody(id, null);
        body.setClientJwtConfig("not json");

        updateClient(clientsWriteOnlyToken(), id, body).andExpect(status().isBadRequest());

        assertThat(storedClientJwtConfig(id)).isNull();
    }

    // Guard: an admin caller can still set the jwt configuration
    // through the general update.
    @ParameterizedTest
    @EnumSource(JwtConfigRoute.class)
    void update_by_an_admin_still_adds_a_client_jwt_configuration(JwtConfigRoute route) throws Exception {
        String id = generator.generate();
        createClientWithoutJwtConfig(id);

        updateClient(adminToken, id, clientBody(id, route)).andExpect(status().isOk());

        assertThat(storedClientJwtConfig(id)).as("stored client_jwt_config").containsAnyOf("new-key", "added-subject");
    }

    // Guard: an update without any jwt configuration, from a caller
    // with only clients.write, leaves the stored configuration in place.
    @Test
    void update_by_a_caller_with_only_clients_write_keeps_the_stored_client_jwt_configuration_when_none_is_sent() throws Exception {
        String id = generator.generate();
        createClientWithoutJwtConfig(id);
        updateClient(adminToken, id, clientBody(id, JwtConfigRoute.CLIENT_JWT_CONFIG_PROPERTY)).andExpect(status().isOk());
        String before = storedClientJwtConfig(id);

        updateClient(clientsWriteOnlyToken(), id, clientBody(id, null)).andExpect(status().isOk());

        assertThat(storedClientJwtConfig(id)).isEqualTo(before);
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void update_by_a_caller_with_only_clients_write_preserves_raw_stored_jwt_configuration(boolean sendConfiguration) throws Exception {
        String id = generator.generate();
        createClientWithoutJwtConfig(id);
        UaaClientDetails body = clientBody(id, sendConfiguration ? JwtConfigRoute.CLIENT_JWT_CONFIG_PROPERTY : null);
        body.setAccessTokenValiditySeconds(73);
        String stored = "{ \"unknown\": true, \"jwks\":{\"keys\":[" + JWK_KEY_1 + "," + JWK_KEY_1_DIFFERENT_VALUE + "]}}";
        webApplicationContext.getBean(JdbcTemplate.class).update(
                "update oauth_client_details set client_jwt_config=? where client_id=? and identity_zone_id='uaa'", stored, id);

        updateClient(clientsWriteOnlyToken(), id, body)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.client_jwt_config").value(stored))
                .andExpect(jsonPath("$.access_token_validity").value(73))
                .andExpect(jsonPath("$.client_secret").doesNotExist());

        assertThat(storedClientJwtConfig(id)).isEqualTo(stored);
    }

    @ParameterizedTest
    @CsvSource({"CLIENT_JWT_CONFIG_PROPERTY,false", "CLIENT_JWT_CONFIG_PROPERTY,true",
            "JWT_CREDS_ADDITIONAL_INFORMATION,false", "JWT_CREDS_ADDITIONAL_INFORMATION,true"})
    void update_by_a_caller_with_only_clients_write_succeeds_with_unreadable_stored_jwt_configuration(JwtConfigRoute route, boolean malformedJson) throws Exception {
        String id = generator.generate();
        createClientWithoutJwtConfig(id);
        UaaClientDetails body = clientBody(id, route);
        body.setAccessTokenValiditySeconds(73);
        String stored = malformedJson ? "not json" : "{\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"unreadable\"}]}}";
        webApplicationContext.getBean(JdbcTemplate.class).update(
                "update oauth_client_details set client_jwt_config=? where client_id=? and identity_zone_id='uaa'", stored, id);

        updateClient(clientsWriteOnlyToken(), id, body)
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.client_jwt_config").value(stored))
                .andExpect(jsonPath("$.access_token_validity").value(73))
                .andExpect(jsonPath("$.client_secret").doesNotExist())
                .andExpect(jsonPath("$.jwks").doesNotExist())
                .andExpect(jsonPath("$.jwks_uri").doesNotExist())
                .andExpect(jsonPath("$.jwt_creds").doesNotExist());

        assertThat(storedClientJwtConfig(id)).isEqualTo(stored);
    }

    // On create, the documented jwks_uri and jwks fields are validated, which rejects for example a
    // jwks_uri with http on a host other than localhost. The raw client_jwt_config property must be held to the same
    // rules.
    @Test
    void create_with_a_raw_client_jwt_config_is_validated_like_the_jwks_uri_field() throws Exception {
        String id = generator.generate();
        UaaClientDetails body = new UaaClientDetails(id, null, null, "client_credentials", "uaa.none");
        body.setClientSecret(SECRET);
        body.setClientJwtConfig("{\"jwks_uri\":\"http://any.domain.net/openid/jwks-uri\"}");

        mockMvc.perform(post("/oauth/clients")
                        .header("Authorization", "Bearer " + adminToken)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(body)))
                .andExpect(status().isBadRequest());
    }

    private static String rawConfigWithRepeatedKid(boolean differentKeys) {
        return "{\"jwks\":{\"keys\":[" + JWK_KEY_1 + "," + (differentKeys ? JWK_KEY_1_DIFFERENT_VALUE : JWK_KEY_1) + "]}}";
    }

    // The raw client_jwt_config property is held to the duplicate kid rule of the jwks field: a key set that repeats a
    // kid is rejected on create, for different keys and for the same key repeated.
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void create_with_a_raw_client_jwt_config_that_repeats_a_kid_is_rejected(boolean differentKeys) throws Exception {
        UaaClientDetails body = new UaaClientDetails(generator.generate(), null, null, "client_credentials", "uaa.none");
        body.setClientSecret(SECRET);
        body.setClientJwtConfig(rawConfigWithRepeatedKid(differentKeys));

        mockMvc.perform(post("/oauth/clients")
                        .header("Authorization", "Bearer " + adminToken)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(body)))
                .andExpect(status().isBadRequest());
    }

    // The client_jwt_config can also be sent in the additionalInformation of the request, as a JSON string or as an
    // object. The request body has to carry it under additionalInformation: a top-level client_jwt_config is the
    // property above.
    private org.springframework.test.web.servlet.ResultActions postClientWithNestedClientJwtConfig(String id, String clientJwtConfig, boolean asMap) throws Exception {
        UaaClientDetails client = new UaaClientDetails(id, null, null, "client_credentials", "uaa.none");
        client.setClientSecret(SECRET);
        Map<String, Object> body = JsonUtils.readValue(JsonUtils.writeValueAsString(client), Map.class);
        body.put("additionalInformation", Map.of("client_jwt_config", asMap ? JsonUtils.readValue(clientJwtConfig, Map.class) : clientJwtConfig));
        return mockMvc.perform(post("/oauth/clients")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(body)));
    }

    // That nested client_jwt_config is held to the same duplicate kid rule on create.
    @ParameterizedTest
    @CsvSource({"true,true", "true,false", "false,true", "false,false"})
    void create_with_a_nested_client_jwt_config_that_repeats_a_kid_is_rejected(boolean asMap, boolean differentKeys) throws Exception {
        postClientWithNestedClientJwtConfig(generator.generate(), rawConfigWithRepeatedKid(differentKeys), asMap)
                .andExpect(status().isBadRequest());
    }

    // ... and validated like the jwks_uri field.
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void create_with_a_nested_client_jwt_config_is_validated_like_the_jwks_uri_field(boolean asMap) throws Exception {
        postClientWithNestedClientJwtConfig(generator.generate(), "{\"jwks_uri\":\"http://any.domain.net/openid/jwks-uri\"}", asMap)
                .andExpect(status().isBadRequest());
    }

    // Guard: a nested key set with distinct kids is still stored, with both keys.
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void create_with_a_nested_client_jwt_config_with_distinct_kids_stores_both_keys(boolean asMap) throws Exception {
        String id = generator.generate();

        postClientWithNestedClientJwtConfig(id, "{\"jwks\":{\"keys\":[" + JWK_KEY_1 + "," + JWK_KEY_2 + "]}}", asMap)
                .andExpect(status().isCreated());

        assertThat(storedClientJwtConfig(id)).contains("key-1", "key-2");
    }

    // The same on an update by a caller who may change the jwt configuration: the request is rejected and the stored
    // configuration stays as it was.
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void update_by_an_admin_with_a_raw_client_jwt_config_that_repeats_a_kid_is_rejected(boolean differentKeys) throws Exception {
        String id = generator.generate();
        createClientWithoutJwtConfig(id);
        UaaClientDetails body = clientBody(id, null);
        body.setClientJwtConfig(rawConfigWithRepeatedKid(differentKeys));

        updateClient(adminToken, id, body).andExpect(status().isBadRequest());

        assertThat(storedClientJwtConfig(id)).isNull();
    }

    // Guard: a client created before the rule can have a repeated kid in its stored client_jwt_config. A caller that
    // reads the client and writes it back sends that value unchanged, and the update keeps working.
    @Test
    void update_with_the_stored_client_jwt_config_sent_back_unchanged_works_when_it_repeats_a_kid() throws Exception {
        String id = generator.generate();
        createClientWithoutJwtConfig(id);
        String stored = rawConfigWithRepeatedKid(true);
        webApplicationContext.getBean(JdbcTemplate.class).update(
                "update oauth_client_details set client_jwt_config=? where client_id=? and identity_zone_id='uaa'", stored, id);
        UaaClientDetails body = clientBody(id, null);
        body.setClientJwtConfig(stored);

        updateClient(adminToken, id, body).andExpect(status().isOk());
    }

    private org.springframework.test.web.servlet.ResultActions addClientJwtKeys(String id, String jwkSet) throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken(testAccounts.getAdminClientId(), testAccounts.getAdminClientSecret(), "uaa.admin,clients.secret");
        ClientJwtChangeRequest request = new ClientJwtChangeRequest(null, null, jwkSet);
        request.setClientId("admin");
        request.setChangeMode(ClientJwtChangeRequest.ChangeMode.ADD);
        return mockMvc.perform(put("/oauth/clients/{client_id}/clientjwt", id)
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(request)));
    }

    // A JWK set with two keys that have the same kid is rejected with a 400 (the duplicate kid rule), for
    // different keys and for the same key repeated.
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void add_client_jwt_keys_with_a_duplicate_kid_is_rejected(boolean differentKeys) throws Exception {
        String id = generator.generate();
        createClientWithoutJwtConfig(id);
        String second = differentKeys ? JWK_KEY_1_DIFFERENT_VALUE : JWK_KEY_1;

        addClientJwtKeys(id, "{\"keys\":[" + JWK_KEY_1 + "," + second + "]}").andExpect(status().isBadRequest());
    }

    // Guard: a key set with distinct kids is accepted and both keys
    // are stored.
    @Test
    void add_client_jwt_keys_with_distinct_kids_keeps_both_keys() throws Exception {
        String id = generator.generate();
        createClientWithoutJwtConfig(id);

        addClientJwtKeys(id, "{\"keys\":[" + JWK_KEY_1 + "," + JWK_KEY_2 + "]}").andExpect(status().isOk());

        assertThat(storedClientJwtConfig(id)).contains("key-1", "key-2");
    }
}
