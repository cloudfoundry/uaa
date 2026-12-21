package org.cloudfoundry.identity.uaa.zone;

import org.assertj.core.api.InstanceOfAssertFactories;
import org.cloudfoundry.identity.uaa.annotations.WithDatabaseContext;
import org.cloudfoundry.identity.uaa.audit.event.EntityDeletedEvent;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthentication;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthenticationTestFactory;
import org.cloudfoundry.identity.uaa.client.ClientJwtConfiguration;
import org.cloudfoundry.identity.uaa.client.InvalidClientDetailsException;
import org.cloudfoundry.identity.uaa.client.UaaClient;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.extensions.profiles.EnabledIfProfile;
import org.cloudfoundry.identity.uaa.oauth.UaaOauth2Authentication;
import org.cloudfoundry.identity.uaa.oauth.client.ClientConstants;
import org.cloudfoundry.identity.uaa.oauth.client.ClientJwtCredential;
import org.cloudfoundry.identity.uaa.oauth.client.ClientSecretMetadata;
import org.cloudfoundry.identity.uaa.oauth.provider.AuthorizationRequest;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.cloudfoundry.identity.uaa.oauth.provider.OAuth2Authentication;
import org.cloudfoundry.identity.uaa.provider.ClientAlreadyExistsException;
import org.cloudfoundry.identity.uaa.provider.NoSuchClientException;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.DataAccessResourceFailureException;
import org.springframework.dao.OptimisticLockingFailureException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.RowMapper;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.StringUtils;

import java.sql.Timestamp;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.Iterator;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.IntStream;

import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.client.ClientJwtConfiguration.JWT_CREDS;
import static org.cloudfoundry.identity.uaa.oauth.client.ClientConstants.REQUIRED_USER_GROUPS;
import static org.cloudfoundry.identity.uaa.oauth.client.ClientDetailsModification.SECRET;
import static org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService.DEFAULT_DELETE_STATEMENT;
import static org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService.UPDATE_UNCHANGED_CLIENT_JWT_STATE_BYTE_EXACT_STATEMENT;
import static org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService.UPDATE_UNCHANGED_CLIENT_JWT_STATE_HSQLDB_STATEMENT;
import static org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService.UPDATE_UNCHANGED_CLIENT_JWT_STATE_STATEMENT;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@WithDatabaseContext
class MultitenantJdbcClientDetailsServiceTests {
    private MultitenantJdbcClientDetailsService service;

    private static final String SELECT_SQL = "select client_id, client_secret, client_jwt_config, resource_ids, scope, authorized_grant_types, web_server_redirect_uri, authorities, access_token_validity, refresh_token_validity, lastmodified, required_user_groups from oauth_client_details where client_id=?";

    private static final String INSERT_SQL = "insert into oauth_client_details (client_id, client_secret, client_jwt_config, resource_ids, scope, authorized_grant_types, web_server_redirect_uri, authorities, access_token_validity, refresh_token_validity, autoapprove, identity_zone_id, lastmodified, required_user_groups) values (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?,?,?)";

    private AlphanumericRandomValueStringGenerator randomValueStringGenerator;

    private String dbRequestedUserGroups = "uaa.user,uaa.something";
    private UaaClientDetails baseClientDetails;
    private JdbcTemplate spyJdbcTemplate;
    private NamedParameterJdbcTemplate spyNamedJdbcTemplate;
    private IdentityZoneManager mockIdentityZoneManager;
    private String currentZoneId;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private NamedParameterJdbcTemplate namedJdbcTemplate;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @BeforeEach
    void setup() {
        randomValueStringGenerator = new AlphanumericRandomValueStringGenerator();
        jdbcTemplate.update("DELETE FROM oauth_client_details");
        SecurityContextHolder.getContext().setAuthentication(mock(Authentication.class));
        spyNamedJdbcTemplate = spy(namedJdbcTemplate);
        spyJdbcTemplate = spy(jdbcTemplate);
        mockIdentityZoneManager = mock(IdentityZoneManager.class);
        currentZoneId = "currentZoneId-" + randomValueStringGenerator.generate();
        when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(currentZoneId);
        when(spyNamedJdbcTemplate.getJdbcTemplate()).thenReturn(spyJdbcTemplate);
        service = spy(new MultitenantJdbcClientDetailsService(spyNamedJdbcTemplate, mockIdentityZoneManager, passwordEncoder));

        baseClientDetails = new UaaClientDetails();
        String clientId = "client-with-id-" + new AlphanumericRandomValueStringGenerator(36).generate();
        baseClientDetails.setClientId(clientId);
    }

    @Test
    void eventCallsDeleteMethod() {
        ClientDetails client = addClientToDb(randomValueStringGenerator.generate(), service);
        service.onApplicationEvent(new EntityDeletedEvent<>(client, mock(UaaAuthentication.class), currentZoneId));
        verify(service, times(1)).deleteByClient(eq(client.getClientId()), eq(currentZoneId));
    }

    @Test
    void deleteByClientId() {
        //this test ensures that one method calls the other, rather than having its own implementation
        for (String zoneId : Arrays.asList(OriginKeys.UAA, "zone1", "other-zone")) {
            when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(zoneId);
            try {
                service.removeClientDetails("some-client-id");
            } catch (Exception _) {
                // ignore
            }
            verify(service, times(1)).deleteByClient(eq("some-client-id"), eq(zoneId));
            reset(service);
        }
    }

    @Test
    void deleteByClientRespectsZoneIdParam() {
        //this test ensures that one method calls the other, rather than having its own implementation
        for (String zoneId : Arrays.asList(OriginKeys.UAA, "zone1", "other-zone")) {
            reset(service);
            reset(spyJdbcTemplate);
            doReturn(1).when(spyJdbcTemplate).update(anyString(), anyString(), anyString());
            when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(zoneId);
            try {
                service.deleteByClient("some-client-id", "zone-id");
            } catch (Exception _) {
                // ignore
            }
            verify(service, times(1)).deleteByClient(eq("some-client-id"), eq("zone-id"));
            verify(spyJdbcTemplate, times(1)).update(DEFAULT_DELETE_STATEMENT, "some-client-id", "zone-id");
        }
    }

    @Test
    void deleteByClientIdAndZone() {
        List<ClientDetails> defaultZoneClients = new LinkedList<>();
        addClientsInCurrentZone(defaultZoneClients, 5);
        for (String zoneId : Arrays.asList(OriginKeys.UAA, "zone1", "other-zone")) {
            when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(zoneId);

            List<ClientDetails> clients = new LinkedList<>();
            addClientsInCurrentZone(clients, 10);
            assertThat(countClientsInZone(zoneId, jdbcTemplate)).isEqualTo(clients.size());


            clients.removeIf(
                    client -> {
                        assertThat(service.deleteByClient(client.getClientId(), zoneId)).as("We deleted exactly one row").isOne();
                        assertThat(countClientsInZone(zoneId, jdbcTemplate)).as("Our client count decreased by 1").isEqualTo((clients.size() - 1));
                        assertThat(clientExists(client.getClientId(), zoneId, jdbcTemplate)).as("Client " + client.getClientId() + " was deleted.").isFalse();
                        return true;
                    });

            assertThat(clients).isEmpty();
            assertThat(countClientsInZone(zoneId, jdbcTemplate)).isZero();
        }
    }

    private void addClientsInCurrentZone(List<ClientDetails> clients, int count) {
        for (int i = 0; i < count; i++) {
            clients.add(addClientToDb(i + "-" + randomValueStringGenerator.generate(), service));
        }
    }

    @Test
    void canDeleteZoneClients() {
        String id = randomValueStringGenerator.generate();
        for (String zoneId : Arrays.asList(OriginKeys.UAA, "other-zone")) {
            when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(zoneId);
            addClientToDb(id, service);
            assertThat(countClientsInZone(zoneId, jdbcTemplate)).isOne();
        }

        IdentityZone mockIdentityZone = mock(IdentityZone.class);
        when(mockIdentityZone.getId()).thenReturn("other-zone");
        service.onApplicationEvent(new EntityDeletedEvent<>(mockIdentityZone, null, currentZoneId));
        assertThat(countClientsInZone("other-zone", jdbcTemplate)).isZero();
    }

    @Test
    void cannotDeleteUaaZoneClients() {
        String clientId = randomValueStringGenerator.generate();
        String zoneId = OriginKeys.UAA;
        when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(zoneId);
        addClientToDb(clientId, service);
        assertThat(countClientsInZone(zoneId, jdbcTemplate)).isOne();

        IdentityZone mockIdentityZone = mock(IdentityZone.class);
        when(mockIdentityZone.isUaa()).thenReturn(true);

        service.onApplicationEvent(new EntityDeletedEvent<>(mockIdentityZone, null, currentZoneId));
        assertThat(countClientsInZone(zoneId, jdbcTemplate)).isOne();
    }

    @Test
    void loadingClientForNonExistingClientId() {
        assertThatThrownBy(() -> service.loadClientByClientId("nonExistingClientId")).asInstanceOf(InstanceOfAssertFactories.throwable(NoSuchClientException.class));
    }

    @Test
    void loadingClientIdWithNoDetails() {
        int rowsInserted = jdbcTemplate.update(INSERT_SQL,
                "clientIdWithNoDetails", null, null,
                null, null, null, null, null, null, null,
                null, currentZoneId,
                new Timestamp(System.currentTimeMillis()),
                dbRequestedUserGroups
        );

        assertThat(rowsInserted).isOne();

        ClientDetails clientDetails = service
                .loadClientByClientId("clientIdWithNoDetails");

        assertThat(clientDetails.getClientId()).isEqualTo("clientIdWithNoDetails");
        assertThat(clientDetails.isSecretRequired()).isFalse();
        assertThat(clientDetails.getClientSecret()).isNull();
        assertThat(clientDetails.isScoped()).isFalse();
        assertThat(clientDetails.getScope()).isEmpty();
        assertThat(clientDetails.getAuthorizedGrantTypes()).hasSize(2);
        assertThat(clientDetails.getRegisteredRedirectUri()).isNull();
        assertThat(clientDetails.getAuthorities()).isEmpty();
        assertThat(clientDetails.getAccessTokenValiditySeconds()).isNull();
    }

    @Test
    void loadingClientIdWithAdditionalInformation() {

        long time = System.currentTimeMillis();
        time = time - (time % 1000);
        Timestamp lastModifiedDate = new Timestamp(time);

        jdbcTemplate.update(INSERT_SQL,
                "clientIdWithAddInfo", null, null,
                null, null, null, null, null, null, null,
                null, currentZoneId, lastModifiedDate,
                dbRequestedUserGroups);
        jdbcTemplate
                .update("update oauth_client_details set additional_information=? where client_id=?",
                        "{\"foo\":\"bar\"}", "clientIdWithAddInfo");

        ClientDetails clientDetails = service
                .loadClientByClientId("clientIdWithAddInfo");

        assertThat(clientDetails.getClientId()).isEqualTo("clientIdWithAddInfo");

        Map<String, Object> additionalInfoMap = new HashMap<>();
        additionalInfoMap.put("foo", "bar");
        additionalInfoMap.put("lastModified", lastModifiedDate);
        additionalInfoMap.put(REQUIRED_USER_GROUPS, StringUtils.commaDelimitedListToSet(dbRequestedUserGroups));

        assertThat(clientDetails.getAdditionalInformation()).containsEntry("lastModified", lastModifiedDate).containsExactlyInAnyOrderEntriesOf(additionalInfoMap);
    }

    @Test
    void autoApproveOnlyReturnedInField_andNotInAdditionalInfo() {
        Timestamp lastModifiedDate = new Timestamp(System.currentTimeMillis());

        String clientId = "client-with-autoapprove";
        jdbcTemplate.update(INSERT_SQL, clientId, null, null,
                null, null, null, null, null, null, null, "foo.read", currentZoneId, lastModifiedDate, dbRequestedUserGroups);
        jdbcTemplate
                .update("update oauth_client_details set additional_information=? where client_id=?",
                        "{\"autoapprove\":[\"bar.read\"]}", clientId);
        UaaClientDetails clientDetails = (UaaClientDetails) service
                .loadClientByClientId(clientId);

        assertThat(clientDetails.getClientId()).isEqualTo(clientId);
        assertThat(clientDetails.getAdditionalInformation()).doesNotContainKey(ClientConstants.AUTO_APPROVE);
        assertThat(clientDetails.getAutoApproveScopes()).contains("foo.read", "bar.read");

        jdbcTemplate
                .update("update oauth_client_details set additional_information=? where client_id=?",
                        "{\"autoapprove\":true}", clientId);
        clientDetails = (UaaClientDetails) service
                .loadClientByClientId(clientId);
        assertThat(clientDetails.getAdditionalInformation()).doesNotContainKey(ClientConstants.AUTO_APPROVE);
        assertThat(clientDetails.getAutoApproveScopes()).contains("true");
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void keepsLegacyAutoApprovalWhenColumnCannotRepresentIt(boolean exceedsColumnLength) {
        String scope = exceedsColumnLength ? "approved." + "x".repeat(1024) : "approved,scope";
        UaaClientDetails client = new UaaClientDetails();
        client.setClientId("legacy-client-approvals");
        client.addAdditionalInformation(ClientConstants.AUTO_APPROVE, List.of(scope));

        service.addClientDetails(client, currentZoneId);

        UaaClientDetails loaded = (UaaClientDetails) service.loadClientByClientId(client.getClientId(), currentZoneId);
        assertThat(loaded.getAutoApproveScopes()).containsExactly(scope);
        assertThat(loaded.getAdditionalInformation()).doesNotContainKey(ClientConstants.AUTO_APPROVE);
        assertThat(jdbcTemplate.queryForObject(
                "select autoapprove from oauth_client_details where client_id = ? and identity_zone_id = ?",
                String.class, client.getClientId(), currentZoneId)).isEmpty();
    }

    @Test
    void storesOversizedTypedApprovalInMetadataWithoutLosingIt() {
        String scope = "approved." + "x".repeat(1024);
        UaaClientDetails client = new UaaClientDetails();
        client.setClientId("oversized-typed-approvals");
        client.setScope(List.of(scope));
        client.setAutoApproveScopes(List.of(scope));

        service.addClientDetails(client, currentZoneId);

        UaaClientDetails loaded = (UaaClientDetails) service.loadClientByClientId(client.getClientId(), currentZoneId);
        assertThat(loaded.getAutoApproveScopes()).containsExactly(scope);
        assertThat(loaded.getAdditionalInformation()).doesNotContainKey(ClientConstants.AUTO_APPROVE);
        assertThat(jdbcTemplate.queryForObject(
                "select autoapprove from oauth_client_details where client_id = ? and identity_zone_id = ?",
                String.class, client.getClientId(), currentZoneId)).isEmpty();
    }

    @Test
    void preservesSplitApprovalStorageWhenMergedScopesDoNotFit() {
        String typedScope = "typed." + "x".repeat(900);
        String legacyScope = "legacy." + "y".repeat(200);
        String description = "d".repeat(3800);
        UaaClientDetails client = new UaaClientDetails();
        client.setClientId("split-client-approvals");
        client.setScope(List.of(typedScope));
        client.setAutoApproveScopes(List.of(typedScope));
        client.setAdditionalInformation(Map.of(ClientConstants.AUTO_APPROVE, List.of(legacyScope), "description", description));

        service.addClientDetails(client, currentZoneId);

        UaaClientDetails loaded = (UaaClientDetails) service.loadClientByClientId(client.getClientId(), currentZoneId);
        assertThat(loaded.getAutoApproveScopes()).containsExactlyInAnyOrder(typedScope, legacyScope);
        assertThat(loaded.getAdditionalInformation()).containsEntry("description", description)
                .doesNotContainKey(ClientConstants.AUTO_APPROVE);
    }

    @Test
    void loadingClientIdWithSingleDetails() {
        jdbcTemplate.update(INSERT_SQL,
                "clientIdWithSingleDetails",
                "mySecret",
                "myClientJwtConfig",
                "myResource",
                "myScope",
                "myAuthorizedGrantType",
                "myRedirectUri",
                "myAuthority", 100, 200, "true",
                currentZoneId,
                new Timestamp(System.currentTimeMillis()),
                dbRequestedUserGroups);

        ClientDetails clientDetails = service
                .loadClientByClientId("clientIdWithSingleDetails");

        assertThat(clientDetails)
                .isInstanceOf(UaaClientDetails.class);

        UaaClientDetails uaaUaaClientDetails = (UaaClientDetails) clientDetails;
        assertThat(uaaUaaClientDetails.getClientId()).isEqualTo("clientIdWithSingleDetails");
        assertThat(uaaUaaClientDetails.isSecretRequired()).isTrue();
        assertThat(uaaUaaClientDetails.getClientSecret()).isEqualTo("mySecret");
        assertThat(uaaUaaClientDetails.isScoped()).isTrue();
        assertThat(uaaUaaClientDetails.getScope()).hasSize(1);
        assertThat(uaaUaaClientDetails.getScope().iterator().next()).isEqualTo("myScope");
        assertThat(uaaUaaClientDetails.getResourceIds()).hasSize(1);
        assertThat(uaaUaaClientDetails.getResourceIds().iterator().next()).isEqualTo("myResource");
        assertThat(uaaUaaClientDetails.getAuthorizedGrantTypes()).hasSize(1);
        assertThat(uaaUaaClientDetails.getAuthorizedGrantTypes().iterator().next()).isEqualTo("myAuthorizedGrantType");
        assertThat(uaaUaaClientDetails.getRegisteredRedirectUri().iterator().next()).isEqualTo("myRedirectUri");
        assertThat(uaaUaaClientDetails.getAuthorities()).hasSize(1);
        assertThat(uaaUaaClientDetails.getAuthorities().iterator().next().getAuthority()).isEqualTo("myAuthority");
        assertThat(uaaUaaClientDetails.getAccessTokenValiditySeconds()).isEqualTo(Integer.valueOf(100));
        assertThat(uaaUaaClientDetails.getRefreshTokenValiditySeconds()).isEqualTo(Integer.valueOf(200));
    }

    @Test
    void loadGroupsGeneratesEmptyCollection() {
        for (String s : Arrays.asList(null, "")) {
            String clientId = "clientId-" + new AlphanumericRandomValueStringGenerator().generate();
            jdbcTemplate.update(INSERT_SQL,
                    clientId,
                    "mySecret",
                    "myClientJwtConfig",
                    "myResource",
                    "myScope",
                    "myAuthorizedGrantType",
                    "myRedirectUri",
                    "myAuthority",
                    100,
                    200,
                    "true",
                    currentZoneId,
                    new Timestamp(System.currentTimeMillis()),
                    s);
            ClientDetails updatedClient = service.loadClientByClientId(clientId);
            Object userGroups = updatedClient.getAdditionalInformation().get(REQUIRED_USER_GROUPS);
            assertThat(userGroups)
                    .isInstanceOf(Collection.class);
            assertThat(((Collection) userGroups)).isEmpty();
        }
    }

    @Test
    void additionalInformationDoesNotOverrideUserGroupColumn() {
        String[] groups = {"group1", "group2"};
        List<String> requiredGroups = Arrays.asList(groups);
        baseClientDetails.addAdditionalInformation(REQUIRED_USER_GROUPS, requiredGroups);
        service.addClientDetails(baseClientDetails);
        assertThat(jdbcTemplate.update("UPDATE oauth_client_details SET additional_information = ? WHERE client_id = ?", JsonUtils.writeValueAsString(baseClientDetails.getAdditionalInformation()), baseClientDetails.getClientId())).isOne();
        assertThat(jdbcTemplate.update("UPDATE oauth_client_details SET required_user_groups = ? WHERE client_id = ?", "group1,group2,group3", baseClientDetails.getClientId())).isOne();
        ClientDetails updateClient = service.loadClientByClientId(baseClientDetails.getClientId());
        assertThat((Collection<String>) updateClient.getAdditionalInformation().get(REQUIRED_USER_GROUPS)).containsExactlyInAnyOrder("group1", "group2", "group3");
    }

    @Test
    void createSetsRequiredUserGroups() {
        String[] groups = {"group1", "group2"};
        List<String> requiredGroups = Arrays.asList(groups);
        baseClientDetails.addAdditionalInformation(REQUIRED_USER_GROUPS, requiredGroups);
        service.addClientDetails(baseClientDetails);
        validateRequiredGroups(baseClientDetails.getClientId(), jdbcTemplate, groups);

        groups = new String[]{"group1", "group2", "group3"};
        requiredGroups = Arrays.asList(groups);
        baseClientDetails.addAdditionalInformation(REQUIRED_USER_GROUPS, requiredGroups);
        service.updateClientDetails(baseClientDetails);
        validateRequiredGroups(baseClientDetails.getClientId(), jdbcTemplate, groups);
    }

    @Test
    void loadingClientIdWithMultipleDetails() {
        jdbcTemplate.update(INSERT_SQL,
                "clientIdWithMultipleDetails",
                "mySecret",
                "myClientJwtConfig",
                "myResource1,myResource2",
                "myScope1,myScope2",
                "myAuthorizedGrantType1,myAuthorizedGrantType2",
                "myRedirectUri1,myRedirectUri2",
                "myAuthority1,myAuthority2",
                100,
                200,
                "read,write",
                currentZoneId,
                new Timestamp(System.currentTimeMillis()),
                dbRequestedUserGroups);

        ClientDetails clientDetails = service
                .loadClientByClientId("clientIdWithMultipleDetails");

        assertThat(clientDetails.getAdditionalInformation()).isNotNull();
        Object requiredUserGroups = clientDetails.getAdditionalInformation().get(REQUIRED_USER_GROUPS);
        assertThat(requiredUserGroups).isInstanceOf(Collection.class);
        assertThat((Collection<String>) requiredUserGroups).containsExactlyInAnyOrder("uaa.user", "uaa.something");

        assertThat(clientDetails.getClientId()).isEqualTo("clientIdWithMultipleDetails");
        assertThat(clientDetails.isSecretRequired()).isTrue();
        assertThat(clientDetails.getClientSecret()).isEqualTo("mySecret");
        assertThat(clientDetails.isScoped()).isTrue();
        assertThat(clientDetails.getResourceIds()).hasSize(2);
        Iterator<String> resourceIds = clientDetails.getResourceIds()
                .iterator();
        assertThat(resourceIds.next()).isEqualTo("myResource1");
        assertThat(resourceIds.next()).isEqualTo("myResource2");
        assertThat(clientDetails.getScope()).hasSize(2);
        Iterator<String> scope = clientDetails.getScope().iterator();
        assertThat(scope.next()).isEqualTo("myScope1");
        assertThat(scope.next()).isEqualTo("myScope2");
        assertThat(clientDetails.getAuthorizedGrantTypes()).hasSize(2);
        Iterator<String> grantTypes = clientDetails.getAuthorizedGrantTypes()
                .iterator();
        assertThat(grantTypes.next()).isEqualTo("myAuthorizedGrantType1");
        assertThat(grantTypes.next()).isEqualTo("myAuthorizedGrantType2");
        assertThat(clientDetails.getRegisteredRedirectUri()).hasSize(2);
        Iterator<String> redirectUris = clientDetails
                .getRegisteredRedirectUri().iterator();
        assertThat(redirectUris.next()).isEqualTo("myRedirectUri1");
        assertThat(redirectUris.next()).isEqualTo("myRedirectUri2");
        assertThat(clientDetails.getAuthorities()).hasSize(2);
        Iterator<GrantedAuthority> authorities = clientDetails.getAuthorities()
                .iterator();
        assertThat(authorities.next().getAuthority()).isEqualTo("myAuthority1");
        assertThat(authorities.next().getAuthority()).isEqualTo("myAuthority2");
        assertThat(clientDetails.getAccessTokenValiditySeconds()).isEqualTo(Integer.valueOf(100));
        assertThat(clientDetails.getRefreshTokenValiditySeconds()).isEqualTo(Integer.valueOf(200));
        assertThat(clientDetails.isAutoApprove("read")).isTrue();
    }

    @Test
    void addClientWithNoDetails() {

        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("addedClientIdWithNoDetails");

        service.addClientDetails(clientDetails);

        Map<String, Object> map = jdbcTemplate.queryForMap(SELECT_SQL,
                "addedClientIdWithNoDetails");

        assertThat(map).containsEntry("client_id", "addedClientIdWithNoDetails")
                .containsEntry("client_secret", null);
    }

    @Test
    void addClientWithSalt() {
        String id = "addedClientIdWithSalt";
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId(id);
        clientDetails.setClientSecret("secret");
        clientDetails.addAdditionalInformation(ClientConstants.TOKEN_SALT, "salt");
        service.addClientDetails(clientDetails);
        clientDetails = (UaaClientDetails) service.loadClientByClientId(id);
        assertThat(clientDetails).isNotNull();
        assertThat(clientDetails.getAdditionalInformation()).containsEntry(ClientConstants.TOKEN_SALT, "salt");

        clientDetails.addAdditionalInformation(ClientConstants.TOKEN_SALT, "newsalt");
        service.updateClientDetails(clientDetails);
        clientDetails = (UaaClientDetails) service.loadClientByClientId(id);
        assertThat(clientDetails).isNotNull();
        assertThat(clientDetails.getAdditionalInformation()).containsEntry(ClientConstants.TOKEN_SALT, "newsalt");
    }

    @Test
    void insertDuplicateClient() {

        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("duplicateClientIdWithNoDetails");

        service.addClientDetails(clientDetails);
        assertThatThrownBy(() -> service.addClientDetails(clientDetails)).asInstanceOf(InstanceOfAssertFactories.throwable(ClientAlreadyExistsException.class));
    }

    @Test
    void updateClientSecret() {
        final String newClientSecret = "newClientSecret-" + randomValueStringGenerator.generate();
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("newClientIdWithNoDetails");
        service.addClientDetails(clientDetails);
        service.updateClientSecret(clientDetails.getClientId(), newClientSecret);

        Map<String, Object> map = jdbcTemplate.queryForMap(SELECT_SQL,
                "newClientIdWithNoDetails");

        assertThat(map).containsEntry("client_id", "newClientIdWithNoDetails")
                .containsKey("client_secret");
        assertThat(passwordEncoder.matches(newClientSecret, (String) map.get("client_secret"))).isTrue();
    }

    @Test
    void deleteClientSecret() {
        String clientId = "client_id_test_delete";
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId(clientId);
        clientDetails.setClientSecret(SECRET);
        service.addClientDetails(clientDetails);
        service.addClientSecret(clientId, "new_secret", currentZoneId);

        Map<String, Object> map = jdbcTemplate.queryForMap(SELECT_SQL, clientId);
        String clientSecretBeforeDelete = (String) map.get("client_secret");
        assertThat(clientSecretBeforeDelete).isNotNull();
        assertThat(clientSecretBeforeDelete.split(" ")).hasSize(2);
        service.deleteClientSecret(clientId, currentZoneId);

        map = jdbcTemplate.queryForMap(SELECT_SQL, clientId);
        String clientSecret = (String) map.get("client_secret");
        assertThat(clientSecret).isNotNull();
        assertThat(clientSecret.split(" ")).hasSize(1);
        assertThat(clientSecret).isEqualTo(clientSecretBeforeDelete.split(" ")[1]);
    }

    @Nested
    class SecretMetadata {
        private String clientId;

        @BeforeEach
        void createClient() {
            clientId = baseClientDetails.getClientId();
            baseClientDetails.setClientSecret("first-secret");
            service.addClientDetails(baseClientDetails, currentZoneId);
        }

        @Test
        void tracksCreationAdditionDeletionAndReplacement() {
            ClientSecretMetadata first = metadata().getFirst();
            assertThat(UUID.fromString(first.id()).version()).isEqualTo(4);
            assertThat(first.activatedAt()).isBetween(System.currentTimeMillis() - 60_000, System.currentTimeMillis());
            Object lastModified = service.loadClientByClientId(clientId, currentZoneId).getAdditionalInformation().get("lastModified");

            service.addClientSecret(clientId, "second-secret", currentZoneId);
            List<ClientSecretMetadata> both = metadata();
            assertThat(both).hasSize(2).startsWith(first);
            ClientSecretMetadata second = both.get(1);
            assertThat(second.id()).isNotEqualTo(first.id());
            assertThat(second.activatedAt()).isNotNull();

            service.deleteClientSecret(clientId, currentZoneId);
            assertThat(metadata()).containsExactly(second);
            assertThat(passwordEncoder.matches("second-secret", service.loadClientByClientId(clientId, currentZoneId).getClientSecret())).isTrue();

            service.updateClientSecret(clientId, "replacement", currentZoneId);
            assertThat(metadata()).singleElement().satisfies(replacement -> {
                assertThat(replacement.id()).isNotIn(first.id(), second.id());
                assertThat(replacement.activatedAt()).isNotNull();
            });
            assertThat(service.loadClientByClientId(clientId, currentZoneId).getAdditionalInformation()).containsEntry("lastModified", lastModified);
            assertThat(new MultitenantJdbcClientDetailsService(namedJdbcTemplate, mockIdentityZoneManager, passwordEncoder)
                    .getClientSecretMetadata(clientId, currentZoneId)).isEqualTo(metadata());
        }

        @Test
        void reapplyingAnActiveSecretPreservesItsIdentityAndAge() {
            service.addClientSecret(clientId, "second-secret", currentZoneId);
            ClientSecretMetadata second = metadata().get(1);
            service.updateClientSecret(clientId, "second-secret", currentZoneId);
            assertThat(metadata()).containsExactly(second);
        }

        @Test
        void replacementCanRepairAnUnsupportedStoredEncoding() {
            jdbcTemplate.update("update oauth_client_details set client_secret = ? where client_id = ?", "{unsupported}invalid", clientId);
            service.updateClientSecret(clientId, "replacement", currentZoneId);
            assertThat(metadata()).singleElement().satisfies(value -> assertThat(value.activatedAt()).isNotNull());
            assertThat(passwordEncoder.matches("replacement", service.loadClientByClientId(clientId, currentZoneId).getClientSecret())).isTrue();
        }

        @Test
        void ordinaryClientUpdatesCannotReplaceSecretMetadata() {
            List<ClientSecretMetadata> before = metadata();
            baseClientDetails.addAdditionalInformation("client_secret_metadata", List.of(Map.of("id", "forged", "activated_at", 1)));
            baseClientDetails.setScope(List.of("new-scope"));
            service.updateClientDetails(baseClientDetails, currentZoneId);
            assertThat(metadata()).isEqualTo(before);
        }

        @ParameterizedTest
        @ValueSource(ints = {1, 2})
        void legacySecretsHaveStableIdsAndExplicitUnknownActivationTimes(int count) {
            if (count == 2) {
                service.addClientSecret(clientId, "second-secret", currentZoneId);
            }
            jdbcTemplate.update("update oauth_client_details set client_secret_metadata = null where client_id = ? and identity_zone_id = ?",
                    clientId, currentZoneId);
            List<ClientSecretMetadata> legacy = metadata();
            assertThat(legacy).hasSize(count).allSatisfy(value -> {
                assertThat(value.id()).isNotBlank();
                assertThat(value.activatedAt()).isNull();
                assertThat(JsonUtils.readValueAsMap(JsonUtils.writeValueAsString(value)))
                        .containsOnlyKeys("id", "activated_at").containsEntry("activated_at", null);
            });
            assertThat(metadata()).isEqualTo(legacy);
            if (count == 1) {
                service.addClientSecret(clientId, "second-secret", currentZoneId);
                assertThat(metadata()).hasSize(2).startsWith(legacy.getFirst());
            } else {
                service.deleteClientSecret(clientId, currentZoneId);
                assertThat(metadata()).containsExactly(legacy.get(1));
            }
        }

        @ParameterizedTest
        @NullAndEmptySource
        void clientsWithoutSecretsHaveEmptyMetadata(String storedSecret) {
            jdbcTemplate.update("update oauth_client_details set client_secret = ?, client_secret_metadata = null where client_id = ? and identity_zone_id = ?",
                    storedSecret, clientId, currentZoneId);
            assertThat(metadata()).isEmpty();
            assertThat(service.loadClientByClientId(clientId, currentZoneId).getClientSecret()).isEqualTo(storedSecret);
            service.addClientSecret(clientId, "new-secret", currentZoneId);
            assertThat(metadata()).singleElement().satisfies(value -> assertThat(value.activatedAt()).isNotNull());
        }

        @Test
        void removingAllSecretsClearsMetadata() {
            service.updateClientSecret(clientId, null, currentZoneId);
            assertThat(metadata()).isEmpty();
        }

        @Test
        void metadataIsIsolatedByIdentityZone() {
            service.addClientDetails(baseClientDetails, "other-zone");
            List<ClientSecretMetadata> other = service.getClientSecretMetadata(clientId, "other-zone");
            assertThat(other).isNotEqualTo(metadata());
            service.updateClientSecret(clientId, "replacement", currentZoneId);
            assertThat(service.getClientSecretMetadata(clientId, "other-zone")).isEqualTo(other);
            assertThatThrownBy(() -> service.getClientSecretMetadata(clientId, "missing-zone"))
                    .isInstanceOf(NoSuchClientException.class);
        }

        @Test
        void failedChangesLeaveSecretsAndMetadataTogether() {
            List<ClientSecretMetadata> single = metadata();
            assertThatThrownBy(() -> service.deleteClientSecret(clientId, currentZoneId)).isInstanceOf(InvalidClientDetailsException.class);
            assertThat(metadata()).isEqualTo(single);
            service.addClientSecret(clientId, "second-secret", currentZoneId);
            List<ClientSecretMetadata> both = metadata();
            assertThatThrownBy(() -> service.addClientSecret(clientId, "third-secret", currentZoneId)).isInstanceOf(InvalidClientDetailsException.class);
            assertThat(metadata()).isEqualTo(both);
        }

        @Test
        void concurrentAdditionCannotOverwriteAnotherSecretOrExceedTheLimit() {
            var concurrentService = new MultitenantJdbcClientDetailsService(namedJdbcTemplate, mockIdentityZoneManager, passwordEncoder);
            beforeFirstSecretWrite(() -> concurrentService.addClientSecret(clientId, "concurrent-secret", currentZoneId));
            assertThatThrownBy(() -> service.addClientSecret(clientId, "losing-secret", currentZoneId))
                    .isInstanceOf(InvalidClientDetailsException.class);
            assertThat(metadata()).hasSize(2);
            assertThat(passwordEncoder.matches("concurrent-secret", service.loadClientByClientId(clientId, currentZoneId).getClientSecret().split(" ")[1])).isTrue();
        }

        @Test
        @EnabledIfProfile("mysql")
        void transactionalRotationUsesCurrentSecretsAfterAnEarlierSnapshot() {
            TransactionTemplate transaction = new TransactionTemplate(transactionManager);
            transaction.setIsolationLevel(TransactionDefinition.ISOLATION_REPEATABLE_READ);
            TransactionTemplate concurrentTransaction = new TransactionTemplate(transactionManager);
            concurrentTransaction.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);

            ClientSecretMetadata retained = transaction.execute(_ -> {
                // Batch endpoints retrieve the client before changing its secrets, establishing a snapshot.
                service.loadClientByClientId(clientId, currentZoneId);
                ClientSecretMetadata concurrent = concurrentTransaction.execute(_ -> {
                    service.updateClientSecret(clientId, "concurrent-secret", currentZoneId);
                    return metadata().getFirst();
                });
                service.addClientSecret(clientId, "second-secret", currentZoneId);
                return concurrent;
            });

            assertThat(metadata()).hasSize(2).startsWith(retained);
            String[] hashes = service.loadClientByClientId(clientId, currentZoneId).getClientSecret().split(" ");
            assertThat(passwordEncoder.matches("concurrent-secret", hashes[0])).isTrue();
            assertThat(passwordEncoder.matches("second-secret", hashes[1])).isTrue();
        }

        @Test
        void legacyInitializationDoesNotRestoreASecretChangedByAnOlderNode() {
            jdbcTemplate.update("update oauth_client_details set client_secret_metadata = null where client_id = ?", clientId);
            String replacement = passwordEncoder.encode("older-node-replacement");
            beforeFirstSecretWrite(() -> jdbcTemplate.update("update oauth_client_details set client_secret = ? where client_id = ?", replacement, clientId));
            assertThat(metadata()).singleElement().satisfies(value -> assertThat(value.activatedAt()).isNull());
            assertThat(service.loadClientByClientId(clientId, currentZoneId).getClientSecret()).isEqualTo(replacement);
        }

        @Test
        void legacyInitializationComparesEncodedSecretsCaseSensitively() {
            jdbcTemplate.update("update oauth_client_details set client_secret = ?, client_secret_metadata = null where client_id = ?", "CaseSensitive", clientId);
            beforeFirstSecretWrite(() -> jdbcTemplate.update("update oauth_client_details set client_secret = ? where client_id = ?", "casesensitive", clientId));
            assertThat(metadata()).hasSize(1);
            assertThat(service.loadClientByClientId(clientId, currentZoneId).getClientSecret()).isEqualTo("casesensitive");
        }

        @Test
        void metadataFollowsRetainedSecretWhenAnOlderNodeDeletesTheFirst() {
            service.addClientSecret(clientId, "second-secret", currentZoneId);
            ClientSecretMetadata second = metadata().get(1);
            String encoded = service.loadClientByClientId(clientId, currentZoneId).getClientSecret().split(" ")[1];
            jdbcTemplate.update("update oauth_client_details set client_secret = ? where client_id = ?", encoded, clientId);
            assertThat(metadata()).containsExactly(second);
        }

        @Test
        void identicalEncodedSecretsKeepDistinctStableIdentifiers() {
            // Empty passwords use a deterministic {noop} sentinel rather than salted bcrypt.
            service.updateClientSecret(clientId, "", currentZoneId);
            ClientSecretMetadata first = metadata().getFirst();
            service.addClientSecret(clientId, "", currentZoneId);
            List<ClientSecretMetadata> both = metadata();
            assertThat(both).hasSize(2).startsWith(first);
            assertThat(both.get(1).id()).isNotEqualTo(first.id());
            assertThat(metadata()).isEqualTo(both);
            service.deleteClientSecret(clientId, currentZoneId);
            assertThat(metadata()).containsExactly(both.get(1));
        }

        @Test
        void replacingAPairOfIdenticalSecretsPreservesBothIdentifiers() {
            service.updateClientSecret(clientId, "", currentZoneId);
            service.addClientSecret(clientId, "", currentZoneId);
            List<ClientSecretMetadata> before = metadata();

            service.replaceClientSecrets(clientId, List.of("", ""), currentZoneId);

            assertThat(metadata()).isEqualTo(before);
        }

        @ParameterizedTest
        @CsvSource({
                "ADD,false,1234", "ADD,false,",
                "REPLACE,false,1234", "REPLACE,false,",
                "REPLACE,true,1234", "REPLACE,true,"
        })
        void duplicateSecretsInheritActivationHistory(String operation, boolean existingPair, Long activatedAt) {
            setActivationTimes(activatedAt);
            ClientSecretMetadata original = metadata().getFirst();
            if (existingPair) {
                service.addClientSecret(clientId, "second-secret", currentZoneId);
            }

            if ("ADD".equals(operation)) {
                service.addClientSecret(clientId, "first-secret", currentZoneId);
            } else {
                service.replaceClientSecrets(clientId, List.of("first-secret", "first-secret"), currentZoneId);
            }

            List<ClientSecretMetadata> both = metadata();
            assertThat(both).hasSize(2).startsWith(original)
                    .allSatisfy(value -> assertThat(value.activatedAt()).isEqualTo(activatedAt));
            assertThat(both.get(1).id()).isNotEqualTo(original.id());
            service.deleteClientSecret(clientId, currentZoneId);
            assertThat(metadata()).containsExactly(both.get(1));
            assertThat(passwordEncoder.matches("first-secret", service.loadClientByClientId(clientId, currentZoneId).getClientSecret())).isTrue();
        }

        @ParameterizedTest
        @CsvSource({
                "100,200,100,true", "200,100,100,true", ",200,,true", "200,,,true",
                "100,200,100,false", "200,100,100,false", ",200,,false", "200,,,false"
        })
        void replacementInheritsOldestOrUnknownAgeAcrossAllMatches(Long firstAge, Long secondAge, Long expectedAge, boolean pair) {
            service.addClientSecret(clientId, "first-secret", currentZoneId);
            setActivationTimes(firstAge, secondAge);
            List<ClientSecretMetadata> before = metadata();

            service.replaceClientSecrets(clientId, pair ? List.of("first-secret", "first-secret") : List.of("first-secret"), currentZoneId);

            List<ClientSecretMetadata> after = metadata();
            assertThat(after).extracting(ClientSecretMetadata::id)
                    .containsExactlyElementsOf(before.subList(0, pair ? 2 : 1).stream().map(ClientSecretMetadata::id).toList());
            assertThat(after).allSatisfy(value -> assertThat(value.activatedAt()).isEqualTo(expectedAge));
            if (pair) {
                service.deleteClientSecret(clientId, currentZoneId);
                assertThat(metadata()).containsExactly(after.get(1));
            }
        }

        @Test
        void newDuplicatePairHasOneActivationTimeAndDistinctIdentifiers() {
            service.replaceClientSecrets(clientId, List.of("new-secret", "new-secret"), currentZoneId);

            List<ClientSecretMetadata> both = metadata();
            assertThat(both).hasSize(2);
            assertThat(both.getFirst().activatedAt()).isNotNull().isEqualTo(both.get(1).activatedAt());
            assertThat(both.getFirst().id()).isNotEqualTo(both.get(1).id());
            service.replaceClientSecrets(clientId, List.of("new-secret", "new-secret"), currentZoneId);
            assertThat(metadata()).isEqualTo(both);
        }

        @ParameterizedTest
        @ValueSource(booleans = {false, true})
        void duplicateHistoryIsRecomputedAfterAConcurrentSecretChange(boolean replacePair) {
            String replacement = passwordEncoder.encode("concurrent-secret");
            beforeFirstSecretWrite(() -> jdbcTemplate.update(
                    "update oauth_client_details set client_secret = ? where client_id = ? and identity_zone_id = ?",
                    replacement, clientId, currentZoneId));

            if (replacePair) {
                service.replaceClientSecrets(clientId, List.of("concurrent-secret", "concurrent-secret"), currentZoneId);
            } else {
                service.addClientSecret(clientId, "concurrent-secret", currentZoneId);
            }

            assertThat(metadata()).hasSize(2).allSatisfy(value -> assertThat(value.activatedAt()).isNull());
            service.deleteClientSecret(clientId, currentZoneId);
            assertThat(metadata()).singleElement().satisfies(value -> assertThat(value.activatedAt()).isNull());
        }

        @Test
        void replacingWithTooManySecretsLeavesTheExistingStateIntact() {
            List<ClientSecretMetadata> before = metadata();

            assertThatThrownBy(() -> service.replaceClientSecrets(clientId, List.of("one", "two", "three"), currentZoneId))
                    .isInstanceOf(InvalidClientDetailsException.class);

            assertThat(metadata()).isEqualTo(before);
            assertThat(passwordEncoder.matches("first-secret", service.loadClientByClientId(clientId, currentZoneId).getClientSecret())).isTrue();
        }

        @Test
        void concurrentLegacyReadsReturnTheSamePersistedIdentifiers() {
            jdbcTemplate.update("update oauth_client_details set client_secret_metadata = null where client_id = ?", clientId);
            var concurrentService = new MultitenantJdbcClientDetailsService(namedJdbcTemplate, mockIdentityZoneManager, passwordEncoder);
            var otherRead = new java.util.concurrent.atomic.AtomicReference<List<ClientSecretMetadata>>();
            beforeFirstSecretWrite(() -> otherRead.set(concurrentService.getClientSecretMetadata(clientId, currentZoneId)));
            assertThat(metadata()).isEqualTo(otherRead.get());
        }

        @ParameterizedTest
        @ValueSource(booleans = {false, true})
        void separateConnectionsSerializeConcurrentAdditions(boolean transactional) throws Exception {
            ClientSecretMetadata original = metadata().getFirst();
            var reads = new CyclicBarrier(2);
            var firstService = synchronizedSecretReader(reads, transactional);
            var secondService = synchronizedSecretReader(reads, transactional);

            try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
                var first = executor.submit(() -> addConcurrentSecret(firstService, "first-contender", transactional));
                var second = executor.submit(() -> addConcurrentSecret(secondService, "second-contender", transactional));
                boolean firstWon = first.get(20, SECONDS);
                boolean secondWon = second.get(20, SECONDS);

                assertThat(List.of(firstWon, secondWon)).containsExactlyInAnyOrder(true, false);
                assertThat(metadata()).hasSize(2).startsWith(original);
                String[] hashes = service.loadClientByClientId(clientId, currentZoneId).getClientSecret().split(" ");
                assertThat(hashes).hasSize(2);
                assertThat(passwordEncoder.matches("first-secret", hashes[0])).isTrue();
                assertThat(passwordEncoder.matches(firstWon ? "first-contender" : "second-contender", hashes[1])).isTrue();
                assertThat(storedSecretState().get("secret_version")).isEqualTo(1L);
            }
        }

        @Test
        void separateConnectionsPersistOneSetOfLegacyIdentifiers() throws Exception {
            jdbcTemplate.update("update oauth_client_details set client_secret_metadata = null where client_id = ? and identity_zone_id = ?",
                    clientId, currentZoneId);
            String originalHash = service.loadClientByClientId(clientId, currentZoneId).getClientSecret();
            var reads = new CyclicBarrier(2);
            var firstService = synchronizedSecretReader(reads, false);
            var secondService = synchronizedSecretReader(reads, false);

            try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
                var first = executor.submit(() -> firstService.getClientSecretMetadata(clientId, currentZoneId));
                var second = executor.submit(() -> secondService.getClientSecretMetadata(clientId, currentZoneId));
                List<ClientSecretMetadata> firstResult = first.get(20, SECONDS);
                assertThat(second.get(20, SECONDS)).isEqualTo(firstResult);
                assertThat(metadata()).isEqualTo(firstResult).singleElement()
                        .satisfies(value -> assertThat(value.activatedAt()).isNull());
                assertThat(storedSecretState()).containsEntry("client_secret", originalHash)
                        .containsEntry("secret_version", 1L);
            }
        }

        @ParameterizedTest
        @ValueSource(booleans = {false, true})
        void transactionKeepsSecretHashesMetadataAndVersionTogether(boolean rollback) {
            Map<String, Object> before = storedSecretState();
            List<ClientSecretMetadata> replacement = new TransactionTemplate(transactionManager).execute(status -> {
                service.replaceClientSecrets(clientId, List.of("replacement-one", "replacement-two"), currentZoneId);
                List<ClientSecretMetadata> changed = metadata();
                assertThat(changed).hasSize(2);
                if (rollback) {
                    status.setRollbackOnly();
                }
                return changed;
            });

            if (rollback) {
                assertThat(storedSecretState()).isEqualTo(before);
            } else {
                assertThat(metadata()).isEqualTo(replacement);
                String[] hashes = service.loadClientByClientId(clientId, currentZoneId).getClientSecret().split(" ");
                assertThat(hashes).hasSize(2);
                assertThat(passwordEncoder.matches("replacement-one", hashes[0])).isTrue();
                assertThat(passwordEncoder.matches("replacement-two", hashes[1])).isTrue();
                assertThat(storedSecretState().get("secret_version")).isEqualTo(1L);
            }
        }

        private Map<String, Object> storedSecretState() {
            return jdbcTemplate.queryForMap("""
                    select client_secret, client_secret_metadata, secret_version from oauth_client_details
                    where client_id = ? and identity_zone_id = ?""", clientId, currentZoneId);
        }

        private boolean addConcurrentSecret(MultitenantJdbcClientDetailsService contender, String secret, boolean transactional) {
            try {
                if (transactional) {
                    var transaction = new TransactionTemplate(transactionManager);
                    transaction.setTimeout(10);
                    transaction.executeWithoutResult(_ -> contender.addClientSecret(clientId, secret, currentZoneId));
                } else {
                    contender.addClientSecret(clientId, secret, currentZoneId);
                }
                return true;
            } catch (InvalidClientDetailsException _) {
                return false;
            }
        }

        private MultitenantJdbcClientDetailsService synchronizedSecretReader(CyclicBarrier reads, boolean transactional) {
            var template = spy(new JdbcTemplate(jdbcTemplate.getDataSource()));
            template.setQueryTimeout(10);
            var firstRead = new AtomicBoolean(true);
            doAnswer(invocation -> {
                boolean synchronize = firstRead.getAndSet(false);
                // Locking reads must meet before SELECT FOR UPDATE; autocommit writers must read the same snapshot.
                if (synchronize && transactional) {
                    reads.await(10, SECONDS);
                }
                Object result = invocation.callRealMethod();
                if (synchronize && !transactional) {
                    reads.await(10, SECONDS);
                }
                return result;
            }).when(template).queryForObject(argThat(sql -> sql != null && sql.contains("select client_secret, client_secret_metadata")),
                    any(RowMapper.class), any(Object[].class));
            return new MultitenantJdbcClientDetailsService(new NamedParameterJdbcTemplate(template), mockIdentityZoneManager, passwordEncoder);
        }

        @Test
        void addingBcryptEncoderPrefixPreservesMetadata() {
            List<ClientSecretMetadata> before = metadata();
            String encoded = service.loadClientByClientId(clientId, currentZoneId).getClientSecret();
            jdbcTemplate.update("update oauth_client_details set client_secret = ? where client_id = ?", "{bcrypt}" + encoded, clientId);
            assertThat(metadata()).isEqualTo(before);
            assertThat(service.loadClientByClientId(clientId, currentZoneId).getClientSecret()).isEqualTo("{bcrypt}" + encoded);
        }

        @Test
        void repeatedConcurrentChangesFailWithoutPartialWrites() {
            List<ClientSecretMetadata> before = metadata();
            doReturn(0).when(spyJdbcTemplate).update(argThat(sql -> sql != null && sql.contains("secret_version = secret_version + 1")), any(Object[].class));
            assertThatThrownBy(() -> service.updateClientSecret(clientId, "replacement", currentZoneId))
                    .isInstanceOf(OptimisticLockingFailureException.class);
            assertThat(metadata()).isEqualTo(before);
            assertThat(passwordEncoder.matches("first-secret", service.loadClientByClientId(clientId, currentZoneId).getClientSecret())).isTrue();
        }

        private List<ClientSecretMetadata> metadata() {
            return service.getClientSecretMetadata(clientId, currentZoneId);
        }

        private void setActivationTimes(Long... activatedAt) {
            List<ClientSecretMetadata> before = metadata();
            String[] hashes = service.loadClientByClientId(clientId, currentZoneId).getClientSecret().split(" ");
            List<Map<String, Object>> stored = IntStream.range(0, activatedAt.length)
                    .mapToObj(i -> Map.<String, Object>of("encodedSecret", hashes[i],
                            "metadata", new ClientSecretMetadata(before.get(i).id(), activatedAt[i])))
                    .toList();
            jdbcTemplate.update("update oauth_client_details set client_secret_metadata = ? where client_id = ? and identity_zone_id = ?",
                    JsonUtils.writeValueAsString(stored), clientId, currentZoneId);
        }

        private void beforeFirstSecretWrite(Runnable change) {
            AtomicBoolean firstWrite = new AtomicBoolean(true);
            doAnswer(invocation -> {
                if (firstWrite.getAndSet(false)) {
                    change.run();
                }
                return invocation.callRealMethod();
            }).when(spyJdbcTemplate).update(argThat(sql -> sql != null && sql.contains("secret_version = secret_version + 1")), any(Object[].class));
        }
    }

    @Test
    void updateClientJwt() {
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("newClientIdWithNoDetails");
        service.addClientDetails(clientDetails);
        service.addClientJwtConfig(clientDetails.getClientId(), "https://1.1.1.1/token_keys", currentZoneId, true);

        Map<String, Object> map = jdbcTemplate.queryForMap(SELECT_SQL,
                "newClientIdWithNoDetails");

        assertThat(map).containsEntry("client_id", "newClientIdWithNoDetails")
                .containsKey("client_jwt_config");
        assertThat((String) map.get("client_jwt_config")).isEqualTo("{\"jwks_uri\":\"https://1.1.1.1/token_keys\"}");
    }

    @Test
    void updateFederatedClientJwt() {
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("newClientIdWithNoDetails");
        service.addClientDetails(clientDetails);
        service.addClientJwtCredential(clientDetails.getClientId(), new ClientJwtCredential("subject", "issuer", null), currentZoneId, true);

        Map<String, Object> map = jdbcTemplate.queryForMap(SELECT_SQL,
                "newClientIdWithNoDetails");

        assertThat(map).containsEntry("client_id", "newClientIdWithNoDetails")
                .containsKey("client_jwt_config")
                .containsEntry("client_jwt_config", "{\"jwt_creds\":[{\"sub\":\"subject\",\"iss\":\"issuer\"}]}");
    }

    @Test
    void deleteFederatedClientJwt() {
        String clientId = "client_id_test_delete";
        ClientJwtCredential jwtCredential = new ClientJwtCredential("subject", "issuer", "audience");
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId(clientId);
        service.addClientDetails(clientDetails);
        service.addClientJwtCredential(clientDetails.getClientId(), jwtCredential, currentZoneId, true);

        Map<String, Object> map = jdbcTemplate.queryForMap(SELECT_SQL, clientId);
        assertThat(map).containsKey("client_jwt_config")
                .containsEntry("client_jwt_config", "{\"jwt_creds\":[{\"sub\":\"subject\",\"iss\":\"issuer\",\"aud\":\"audience\"}]}");
        service.deleteClientJwtCredential(clientId, jwtCredential, currentZoneId);

        map = jdbcTemplate.queryForMap(SELECT_SQL, clientId);
        assertThat(map).containsEntry("client_jwt_config", null)
                .doesNotContainValue("client_jwt_config");
    }

    // Older UAA versions kept federated credentials as jwt_creds in the additional information: as a list or a JSON
    // string at the top level, or nested in a client_jwt_config map. They are still in effect (see UaaClient).
    private enum OlderJwtCreds {
        TOP_LEVEL_LIST,
        TOP_LEVEL_STRING,
        NESTED_IN_CLIENT_JWT_CONFIG;

        Map<String, Object> additionalInformation(String... issuers) {
            List<Map<String, Object>> credentials = Arrays.stream(issuers).map(issuer -> Map.<String, Object>of("iss", issuer, "sub", "subject")).toList();
            Map<String, Object> additionalInformation = new HashMap<>(Map.of("name", "kept"));
            switch (this) {
                case TOP_LEVEL_LIST -> additionalInformation.put(JWT_CREDS, credentials);
                case TOP_LEVEL_STRING -> additionalInformation.put(JWT_CREDS, JsonUtils.writeValueAsString(credentials));
                case NESTED_IN_CLIENT_JWT_CONFIG -> additionalInformation.put("client_jwt_config", Map.of(JWT_CREDS, credentials));
            }
            return additionalInformation;
        }

        Object storedCredentials(Map<String, Object> additionalInformation) {
            return this == NESTED_IN_CLIENT_JWT_CONFIG ?
                    ((Map<?, ?>) additionalInformation.get("client_jwt_config")).get(JWT_CREDS) : additionalInformation.get(JWT_CREDS);
        }
    }

    // A delete removes the credential from the older form too; the other credentials keep their form, and the other
    // fields stay.
    @ParameterizedTest
    @EnumSource(OlderJwtCreds.class)
    void deleteFederatedClientJwtAlsoRemovesItFromTheAdditionalInformation(OlderJwtCreds form) {
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId,
                form.additionalInformation("https://one.example.com", "https://two.example.com"));

        service.deleteClientJwtCredential(clientId, new ClientJwtCredential("subject", "https://one.example.com", null), currentZoneId);

        assertThat(issuersInEffect(clientId, currentZoneId)).containsExactly("https://two.example.com");
        Map<String, Object> stored = JsonUtils.readValueAsMap(storedAdditionalInformation(clientId, currentZoneId));
        assertThat(stored).containsEntry("name", "kept");
        assertThat(form.storedCredentials(stored)).isInstanceOf(form == OlderJwtCreds.TOP_LEVEL_STRING ? String.class : List.class);
    }

    @ParameterizedTest
    @EnumSource(OlderJwtCreds.class)
    void deleteFederatedClientJwtRemovesTheLastCredentialFromTheAdditionalInformation(OlderJwtCreds form) {
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId,
                form.additionalInformation("https://one.example.com"));

        service.deleteClientJwtCredential(clientId, new ClientJwtCredential("subject", "https://one.example.com", null), currentZoneId);

        assertThat(issuersInEffect(clientId, currentZoneId)).isEmpty();
        assertThat(JsonUtils.readValueAsMap(storedAdditionalInformation(clientId, currentZoneId)))
                .containsEntry("name", "kept")
                .doesNotContainKeys(JWT_CREDS, "client_jwt_config");
    }

    // Guard: additional information that does not contain the credential is not written, it stays as stored.
    @Test
    void deleteFederatedClientJwtKeepsAdditionalInformationWithoutTheCredentialAsStored() {
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId, Map.of());
        String stored = "{ \"name\" : \"kept\", \"jwt_creds\" : [ {\"iss\":\"https://two.example.com\",\"sub\":\"subject\"} ] }";
        assertThat(jdbcTemplate.update("update oauth_client_details set additional_information = ? where client_id = ? and identity_zone_id = ?",
                stored, clientId, currentZoneId)).isOne();

        service.deleteClientJwtCredential(clientId, new ClientJwtCredential("subject", "https://one.example.com", null), currentZoneId);

        assertThat(storedAdditionalInformation(clientId, currentZoneId)).isEqualTo(stored);
    }

    // Guard: a client with the same id in another zone keeps its additional information.
    @Test
    void deleteFederatedClientJwtChangesTheAdditionalInformationInTheZoneOfTheClientOnly() {
        String otherZoneId = "otherZoneId-" + randomValueStringGenerator.generate();
        Map<String, Object> additionalInformation = OlderJwtCreds.TOP_LEVEL_LIST.additionalInformation("https://one.example.com");
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId, additionalInformation);
        addClientWithAdditionalInformation(clientId, otherZoneId, additionalInformation);
        String otherZoneBefore = storedAdditionalInformation(clientId, otherZoneId);

        service.deleteClientJwtCredential(clientId, new ClientJwtCredential("subject", "https://one.example.com", null), currentZoneId);

        assertThat(issuersInEffect(clientId, currentZoneId)).isEmpty();
        assertThat(storedAdditionalInformation(clientId, otherZoneId)).isEqualTo(otherZoneBefore);
        assertThat(issuersInEffect(clientId, otherZoneId)).containsExactly("https://one.example.com");
    }

    // A case/accent-only change must invalidate the snapshot too, including on case-insensitive MySQL columns.
    // The retry removes the credential while keeping the concurrently changed name.
    @ParameterizedTest
    @CsvSource({"Client, CLIENT", "Client, Cliént"})
    void deleteFederatedClientJwtKeepsAConcurrentChangeThatDiffersOnlyByCaseOrAccents(String before, String after) {
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId,
                Map.of("name", before, JWT_CREDS, List.of(Map.of("iss", "https://one.example.com", "sub", "subject"))));
        String concurrentlyChanged = storedAdditionalInformation(clientId, currentZoneId).replace(before, after);
        assertThat(concurrentlyChanged).isNotEqualTo(storedAdditionalInformation(clientId, currentZoneId));
        beforeFirstJwtStateWrite(() -> {
            assertThat(jdbcTemplate.update("update oauth_client_details set additional_information = ? where client_id = ? and identity_zone_id = ?",
                    concurrentlyChanged, clientId, currentZoneId)).isOne();
        });

        service.deleteClientJwtCredential(clientId, new ClientJwtCredential("subject", "https://one.example.com", null), currentZoneId);

        assertThat(JsonUtils.readValueAsMap(storedAdditionalInformation(clientId, currentZoneId)))
                .containsEntry("name", after).doesNotContainKey(JWT_CREDS);
        assertThat(issuersInEffect(clientId, currentZoneId)).isEmpty();
    }

    @ParameterizedTest
    @CsvSource({"Client, CLIENT", "Client, Cliént"})
    void deleteFederatedClientJwtKeepsAConcurrentJwtConfigChangeThatDiffersOnlyByCaseOrAccents(String before, String after) {
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId,
                OlderJwtCreds.TOP_LEVEL_LIST.additionalInformation("https://one.example.com"));
        ClientJwtConfiguration config = new ClientJwtConfiguration(List.of(
                new ClientJwtCredential("subject", "https://one.example.com", null),
                new ClientJwtCredential(before, "https://kept.example.com", null)));
        String storedConfig = JsonUtils.writeValueAsString(config);
        service.updateClientJwtConfig(clientId, storedConfig, currentZoneId);
        beforeFirstJwtStateWrite(() -> service.updateClientJwtConfig(clientId, storedConfig.replace(before, after), currentZoneId));

        service.deleteClientJwtCredential(clientId, new ClientJwtCredential("subject", "https://one.example.com", null), currentZoneId);

        assertThat(ClientJwtConfiguration.readValue(storedClientJwtConfig(clientId)).getClientJwtCredentials())
                .containsExactly(new ClientJwtCredential(after, "https://kept.example.com", null));
        assertThat(issuersInEffect(clientId, currentZoneId)).containsExactly("https://kept.example.com");
    }

    // The second delete completes after the first one has read both stores but before it attempts its write.
    // A stale write must retry both stores together, keeping both deletions and the unrelated credential/URI.
    @ParameterizedTest
    @EnumSource(OlderJwtCreds.class)
    void concurrentFederatedDeletesRemoveBothCredentialsFromBothStores(OlderJwtCreds form) {
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId,
                form.additionalInformation("https://one.example.com", "https://two.example.com", "https://kept.example.com"));
        ClientJwtConfiguration config = new ClientJwtConfiguration(List.of(
                new ClientJwtCredential("subject", "https://one.example.com", null),
                new ClientJwtCredential("subject", "https://two.example.com", null),
                new ClientJwtCredential("subject", "https://kept.example.com", null)));
        config.setJwksUri("https://keys.example.com/token_keys");
        service.updateClientJwtConfig(clientId, JsonUtils.writeValueAsString(config), currentZoneId);
        beforeFirstJwtStateWrite(() -> service.deleteClientJwtCredential(clientId,
                new ClientJwtCredential("subject", "https://two.example.com", null), currentZoneId));

        service.deleteClientJwtCredential(clientId, new ClientJwtCredential("subject", "https://one.example.com", null), currentZoneId);

        assertThat(issuersInEffect(clientId, currentZoneId)).containsExactly("https://kept.example.com");
        ClientJwtConfiguration storedConfig = ClientJwtConfiguration.readValue(storedClientJwtConfig(clientId));
        assertThat(storedConfig.getJwksUri()).isEqualTo("https://keys.example.com/token_keys");
        assertThat(storedConfig.getClientJwtCredentials()).extracting(ClientJwtCredential::getIssuer)
                .containsExactly("https://kept.example.com");
        Map<String, Object> additionalInformation = JsonUtils.readValueAsMap(storedAdditionalInformation(clientId, currentZoneId));
        assertThat(additionalInformation).containsEntry("name", "kept");
        assertThat(ClientJwtConfiguration.fromJwtCredsValue(form.storedCredentials(additionalInformation)).getClientJwtCredentials())
                .extracting(ClientJwtCredential::getIssuer).containsExactly("https://kept.example.com");
    }

    @ParameterizedTest
    @NullAndEmptySource
    @ValueSource(strings = {"null", "{ \"name\" : \"kept\" }"})
    void deleteFederatedClientJwtPreservesAdditionalInformationWithoutLegacyCredentials(String additionalInformation) {
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId, Map.of());
        jdbcTemplate.update("update oauth_client_details set additional_information = ? where client_id = ? and identity_zone_id = ?",
                additionalInformation, clientId, currentZoneId);
        ClientJwtCredential credential = new ClientJwtCredential("subject", "https://one.example.com", null);
        service.addClientJwtCredential(clientId, credential, currentZoneId, false);

        service.deleteClientJwtCredential(clientId, credential, currentZoneId);
        service.deleteClientJwtCredential(clientId, credential, currentZoneId);

        assertThat(storedClientJwtConfig(clientId)).isNull();
        assertThat(storedAdditionalInformation(clientId, currentZoneId)).isEqualTo(additionalInformation);
    }

    @Test
    void deleteFederatedClientJwtReportsAClientRemovedAfterTheRead() {
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId,
                OlderJwtCreds.TOP_LEVEL_LIST.additionalInformation("https://one.example.com"));
        beforeFirstJwtStateWrite(() -> service.removeClientDetails(clientId, currentZoneId));

        assertThatThrownBy(() -> service.deleteClientJwtCredential(clientId,
                new ClientJwtCredential("subject", "https://one.example.com", null), currentZoneId))
                .isInstanceOf(NoSuchClientException.class);
    }

    @Test
    void deleteFederatedClientJwtExhaustsConflictsWithoutPartiallyDeletingCredentials() {
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId,
                OlderJwtCreds.TOP_LEVEL_LIST.additionalInformation("https://one.example.com"));
        ClientJwtCredential credential = new ClientJwtCredential("subject", "https://one.example.com", null);
        service.addClientJwtCredential(clientId, credential, currentZoneId, false);
        String configBefore = storedClientJwtConfig(clientId);
        String additionalBefore = storedAdditionalInformation(clientId, currentZoneId);
        doReturn(0).when(spyJdbcTemplate).update(argThat(MultitenantJdbcClientDetailsServiceTests::isJwtStateUpdate), any(Object[].class));

        assertThatThrownBy(() -> service.deleteClientJwtCredential(clientId, credential, currentZoneId))
                .isInstanceOf(OptimisticLockingFailureException.class).hasMessageContaining("retry");

        verify(spyJdbcTemplate, times(5)).update(argThat(MultitenantJdbcClientDetailsServiceTests::isJwtStateUpdate), any(Object[].class));
        assertThat(storedClientJwtConfig(clientId)).isEqualTo(configBefore);
        assertThat(storedAdditionalInformation(clientId, currentZoneId)).isEqualTo(additionalBefore);
    }

    @Test
    void deleteFederatedClientJwtWriteFailureDoesNotPartiallyDeleteCredentials() {
        String clientId = addClientWithAdditionalInformation(baseClientDetails.getClientId(), currentZoneId,
                OlderJwtCreds.TOP_LEVEL_LIST.additionalInformation("https://one.example.com"));
        ClientJwtCredential credential = new ClientJwtCredential("subject", "https://one.example.com", null);
        service.addClientJwtCredential(clientId, credential, currentZoneId, false);
        String configBefore = storedClientJwtConfig(clientId);
        String additionalBefore = storedAdditionalInformation(clientId, currentZoneId);
        doThrow(new DataAccessResourceFailureException("Database unavailable")).when(spyJdbcTemplate)
                .update(argThat(MultitenantJdbcClientDetailsServiceTests::isJwtStateUpdate), any(Object[].class));

        assertThatThrownBy(() -> service.deleteClientJwtCredential(clientId, credential, currentZoneId))
                .isInstanceOf(DataAccessResourceFailureException.class);

        assertThat(storedClientJwtConfig(clientId)).isEqualTo(configBefore);
        assertThat(storedAdditionalInformation(clientId, currentZoneId)).isEqualTo(additionalBefore);
    }

    private static boolean isJwtStateUpdate(String sql) {
        return UPDATE_UNCHANGED_CLIENT_JWT_STATE_STATEMENT.equals(sql)
                || UPDATE_UNCHANGED_CLIENT_JWT_STATE_HSQLDB_STATEMENT.equals(sql)
                || UPDATE_UNCHANGED_CLIENT_JWT_STATE_BYTE_EXACT_STATEMENT.equals(sql);
    }

    private void beforeFirstJwtStateWrite(Runnable concurrentChange) {
        AtomicBoolean firstWrite = new AtomicBoolean(true);
        doAnswer(invocation -> {
            if (firstWrite.getAndSet(false)) {
                concurrentChange.run();
            }
            return invocation.callRealMethod();
        }).when(spyJdbcTemplate).update(argThat(MultitenantJdbcClientDetailsServiceTests::isJwtStateUpdate), any(Object[].class));
    }

    private String storedClientJwtConfig(String clientId) {
        return jdbcTemplate.queryForObject("select client_jwt_config from oauth_client_details where client_id = ? and identity_zone_id = ?",
                String.class, clientId, currentZoneId);
    }

    // MySQL/MariaDB need byte-exact comparison and HSQLDB needs a CLOB cast. Each gets a complete constant.
    @ParameterizedTest
    @CsvSource({"MySQL, MYSQL", "MariaDB, MYSQL", "PostgreSQL, STANDARD", "HSQL Database Engine, HSQLDB", "Other, STANDARD"})
    void theUnchangedJwtStateUsesTheDatabaseSpecificStatement(String databaseProductName, String dialect) {
        String expected = switch (dialect) {
            case "MYSQL" -> UPDATE_UNCHANGED_CLIENT_JWT_STATE_BYTE_EXACT_STATEMENT;
            case "HSQLDB" -> UPDATE_UNCHANGED_CLIENT_JWT_STATE_HSQLDB_STATEMENT;
            default -> UPDATE_UNCHANGED_CLIENT_JWT_STATE_STATEMENT;
        };
        assertThat(MultitenantJdbcClientDetailsService.updateUnchangedClientJwtStateStatementFor(databaseProductName))
                .isSameAs(expected);
    }

    @Test
    void theUnchangedJwtStateIsComparedByTheStandardStatementWithoutADatabaseProductName() {
        assertThat(MultitenantJdbcClientDetailsService.updateUnchangedClientJwtStateStatementFor(null))
                .isSameAs(UPDATE_UNCHANGED_CLIENT_JWT_STATE_STATEMENT);
    }

    // Written as older UAA versions stored it.
    private String addClientWithAdditionalInformation(String clientId, String zoneId, Map<String, Object> additionalInformation) {
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId(clientId);
        service.addClientDetails(clientDetails, zoneId);
        assertThat(jdbcTemplate.update("update oauth_client_details set additional_information = ? where client_id = ? and identity_zone_id = ?",
                JsonUtils.writeValueAsString(additionalInformation), clientId, zoneId)).isOne();
        return clientId;
    }

    private String storedAdditionalInformation(String clientId, String zoneId) {
        return jdbcTemplate.queryForObject("select additional_information from oauth_client_details where client_id = ? and identity_zone_id = ?",
                String.class, clientId, zoneId);
    }

    // The federated credentials that client authentication uses.
    private List<String> issuersInEffect(String clientId, String zoneId) {
        UaaClientDetails details = (UaaClientDetails) service.loadClientByClientId(clientId, zoneId);
        ClientJwtConfiguration inEffect = new UaaClient(details.getClientId(), details.getClientSecret(), details.getAuthorities(),
                new HashMap<>(details.getAdditionalInformation()), details.getClientJwtConfig()).getClientJwtConfiguration();
        return inEffect.getClientJwtCredentials() == null ? List.of() :
                inEffect.getClientJwtCredentials().stream().map(ClientJwtCredential::getIssuer).toList();
    }

    @Test
    void deleteClientSecretForInvalidClient() {
        assertThatThrownBy(() -> service.deleteClientSecret("invalid_client_id", currentZoneId))
                .isInstanceOf(NoSuchClientException.class)
                .hasMessageContaining("No client with requested id: invalid_client_id");
    }

    @Test
    void updateClientJwtConfig() {
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("newClientIdWithClientJwtConfig");
        clientDetails.setClientJwtConfig("small");
        service.addClientDetails(clientDetails, mockIdentityZoneManager.getCurrentIdentityZoneId());

        Map<String, Object> map = jdbcTemplate.queryForMap(SELECT_SQL,
                "newClientIdWithClientJwtConfig");
        assertThat((String) map.get("client_jwt_config")).isEqualTo("small");

        service.updateClientJwtConfig(clientDetails.getClientId(), "any json web key config", mockIdentityZoneManager.getCurrentIdentityZoneId());

        map = jdbcTemplate.queryForMap(SELECT_SQL,
                "newClientIdWithClientJwtConfig");

        assertThat(map).containsEntry("client_id", "newClientIdWithClientJwtConfig")
                .containsKey("client_jwt_config");
        assertThat((String) map.get("client_jwt_config")).isEqualTo("any json web key config");
    }

    @Test
    void updateClientRedirectURI() {

        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("newClientIdWithNoDetails");

        service.addClientDetails(clientDetails);

        String[] redirectURI = {"http://localhost:8080",
                "http://localhost:9090"};
        clientDetails.setRegisteredRedirectUri(new HashSet<>(Arrays
                .asList(redirectURI)));

        service.updateClientDetails(clientDetails);

        Map<String, Object> map = jdbcTemplate.queryForMap(SELECT_SQL,
                "newClientIdWithNoDetails");

        assertThat(map).containsEntry("client_id", "newClientIdWithNoDetails")
                .containsKey("web_server_redirect_uri")
                .containsEntry("web_server_redirect_uri", "http://localhost:8080,http://localhost:9090");
    }

    @Test
    void updateNonExistentClient() {

        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("nosuchClientIdWithNoDetails");

        assertThatThrownBy(() -> service.updateClientDetails(clientDetails)).asInstanceOf(InstanceOfAssertFactories.throwable(NoSuchClientException.class));
    }

    @Test
    void removeClient() {

        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("deletedClientIdWithNoDetails");

        service.addClientDetails(clientDetails);
        service.removeClientDetails(clientDetails.getClientId());

        int count = jdbcTemplate.queryForObject(
                "select count(*) from oauth_client_details where client_id=?",
                Integer.class, "deletedClientIdWithNoDetails");
        assertThat(count).isZero();
    }

    @Test
    void removeNonExistentClient() {

        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("nosuchClientIdWithNoDetails");

        assertThatThrownBy(() -> service.removeClientDetails(clientDetails.getClientId())).asInstanceOf(InstanceOfAssertFactories.throwable(NoSuchClientException.class));
    }

    @Test
    void findClients() {

        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("aclient");

        service.addClientDetails(clientDetails);
        int count = service.listClientDetails().size();
        assertThat(count).isOne();
    }

    @Test
    void loadingClientInOtherZoneFromOtherZone() {
        when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn("other-zone");

        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("clientInOtherZone");
        service.addClientDetails(clientDetails);
        assertThat(service.loadClientByClientId("clientInOtherZone")).isNotNull();
    }

    @Test
    void loadingClientInOtherZoneFromDefaultZoneFails() {
        when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn("other-zone");
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("clientInOtherZone");
        service.addClientDetails(clientDetails);
        when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(IdentityZone.getUaaZoneId());
        assertThatThrownBy(() -> service.loadClientByClientId("clientInOtherZone")).asInstanceOf(InstanceOfAssertFactories.throwable(NoSuchClientException.class));
    }

    @Test
    void addingClientToOtherIdentityZoneShouldHaveOtherIdentityZoneId() {
        when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn("other-zone");
        UaaClientDetails clientDetails = new UaaClientDetails();
        String clientId = "clientInOtherZone";
        clientDetails.setClientId(clientId);
        service.addClientDetails(clientDetails);
        String identityZoneId = jdbcTemplate.queryForObject("select identity_zone_id from oauth_client_details where client_id = ?", String.class, clientId);
        assertThat(identityZoneId.trim()).isEqualTo("other-zone");
    }

    @Test
    void addingClientToDefaultZoneShouldHaveDefaultZoneId() {
        when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(IdentityZone.getUaaZoneId());
        UaaClientDetails clientDetails = new UaaClientDetails();
        String clientId = "clientInDefaultZone";
        clientDetails.setClientId(clientId);
        service.addClientDetails(clientDetails);
        String identityZoneId = jdbcTemplate.queryForObject("select identity_zone_id from oauth_client_details where client_id = ?", String.class, clientId);
        assertThat(identityZoneId.trim()).isEqualTo(IdentityZone.getUaaZoneId());
    }

    @Test
    void createdByIdInCaseOfUser() {
        String userId = "4097895b-ebc1-4732-b6e5-2c33dd2c7cd1";
        Authentication oldAuth = authenticateAsUserAndReturnOldAuth(userId);

        UaaClientDetails clientDetails = new UaaClientDetails();
        String clientId = "clientInDefaultZone";
        clientDetails.setClientId(clientId);
        service.addClientDetails(clientDetails);

        assertThat(service.getCreatedByForClientAndZone(clientId, currentZoneId)).isEqualTo(userId);

        //Restore context
        SecurityContextHolder.getContext().setAuthentication(oldAuth);
    }

    @Test
    void createdByIdInCaseOfClient() {
        String userId = "4097895b-ebc1-4732-b6e5-2c33dd2c7cd1";
        Authentication oldAuth = authenticateAsUserAndReturnOldAuth(userId);

        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId("client1");
        service.addClientDetails(clientDetails);

        authenticateAsClient(currentZoneId);

        clientDetails = new UaaClientDetails();
        String clientId = "client2";
        clientDetails.setClientId(clientId);
        service.addClientDetails(clientDetails);

        assertThat(service.getCreatedByForClientAndZone(clientId, currentZoneId)).isEqualTo(userId);

        //Restore context
        SecurityContextHolder.getContext().setAuthentication(oldAuth);
    }

    @Test
    void nullCreatedById() {
        String client1 = "client1";
        String client2 = "client2";

        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId(client1);
        service.addClientDetails(clientDetails);
        assertThat(service.getCreatedByForClientAndZone(client1, currentZoneId)).isNull();

        authenticateAsClient(currentZoneId);

        clientDetails = new UaaClientDetails();
        clientDetails.setClientId(client2);
        service.addClientDetails(clientDetails);

        assertThat(service.getCreatedByForClientAndZone(client2, currentZoneId)).isNull();
    }

    private static void validateRequiredGroups(String clientId, JdbcTemplate jdbcTemplate, String... expectedGroups) {
        String requiredUserGroups = jdbcTemplate.queryForObject("select required_user_groups from oauth_client_details where client_id = ?", String.class, clientId);
        assertThat(requiredUserGroups).isNotNull();
        Collection<String> savedGroups = StringUtils.commaDelimitedListToSet(requiredUserGroups);
        assertThat(savedGroups).containsExactlyInAnyOrder(expectedGroups);
        String additionalInformation = jdbcTemplate.queryForObject("select additional_information from oauth_client_details where client_id = ?", String.class, clientId);
        for (String s : expectedGroups) {
            assertThat(additionalInformation).doesNotContain(s);
        }
    }

    private static int countClientsInZone(String zoneId, JdbcTemplate jdbcTemplate) {
        return jdbcTemplate.queryForObject("select count(*) from oauth_client_details where identity_zone_id=?", Integer.class, new Object[]{zoneId});
    }

    private static boolean clientExists(String clientId, String zoneId, JdbcTemplate jdbcTemplate) {
        return jdbcTemplate.queryForObject("select count(*) from oauth_client_details where client_id = ? and identity_zone_id=?", Integer.class, new Object[]{clientId, zoneId}) == 1;
    }

    private static ClientDetails addClientToDb(String clientId, MultitenantJdbcClientDetailsService service) {
        UaaClientDetails clientDetails = new UaaClientDetails();
        clientDetails.setClientId(clientId);
        clientDetails.setClientSecret("secret");
        service.addClientDetails(clientDetails);
        return service.loadClientByClientId(clientId);
    }

    private static Authentication authenticateAsUserAndReturnOldAuth(String userId) {
        Authentication authentication = new OAuth2Authentication(new AuthorizationRequest("client",
                Collections.singletonList("read")).createOAuth2Request(), UaaAuthenticationTestFactory.getAuthentication(userId, "joe",
                "joe@test.org"));
        Authentication currentAuth = SecurityContextHolder.getContext().getAuthentication();
        SecurityContextHolder.getContext().setAuthentication(authentication);
        return currentAuth;
    }

    private static void authenticateAsClient(final String currentZoneId) {
        UaaOauth2Authentication authentication = mock(UaaOauth2Authentication.class);
        when(authentication.getZoneId()).thenReturn(currentZoneId);
        when(authentication.getPrincipal()).thenReturn("client1");
        SecurityContextHolder.getContext().setAuthentication(authentication);
    }
}
