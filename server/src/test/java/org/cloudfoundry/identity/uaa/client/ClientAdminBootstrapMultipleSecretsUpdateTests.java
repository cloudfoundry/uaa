package org.cloudfoundry.identity.uaa.client;

import org.cloudfoundry.identity.uaa.annotations.WithDatabaseContext;
import org.cloudfoundry.identity.uaa.oauth.common.util.RandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.oauth.client.ClientSecretMetadata;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.cloudfoundry.identity.uaa.util.beans.BackwardsCompatibleDelegatingPasswordEncoder;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@WithDatabaseContext
class ClientAdminBootstrapMultipleSecretsUpdateTests {

    @Autowired
    private JdbcTemplate jdbcTemplate;
    @Autowired
    private NamedParameterJdbcTemplate namedJdbcTemplate;
    private String autoApproveId;
    private String allowPublicId;

    private Map<String, Map<String, Object>> clients;

    @BeforeEach
    void setUpClientAdminTests() {
        RandomValueStringGenerator randomValueStringGenerator = new RandomValueStringGenerator();
        autoApproveId = "autoapprove-" + randomValueStringGenerator.generate().toLowerCase();
        allowPublicId = "public-" + randomValueStringGenerator.generate().toLowerCase();
        clients = new HashMap<>();
    }

    @Test
    void passwordHashFirstSecretDidNotChangeButSecondIsNullDuringBootstrap() throws Exception {
        /* use bcrypt password encoder because this is used in real */
        PasswordEncoder encoder = new BackwardsCompatibleDelegatingPasswordEncoder(new BCryptPasswordEncoder(10));
        IdentityZoneManager mockIdentityZoneManager = mock(IdentityZoneManager.class);
        when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(IdentityZone.getUaaZoneId());
        MultitenantJdbcClientDetailsService localJdbcClientDetailsService = new MultitenantJdbcClientDetailsService(namedJdbcTemplate, mockIdentityZoneManager, encoder);
        ClientMetadataProvisioning localMetadataProvisioning = new JdbcClientMetadataProvisioning(localJdbcClientDetailsService, jdbcTemplate);
        ClientAdminBootstrap localAdminBootstrap = new ClientAdminBootstrap(
                encoder,
                localJdbcClientDetailsService,
                localMetadataProvisioning,
                true,
                clients,
                Collections.singleton(autoApproveId),
                Collections.emptySet(),
                null,
                Collections.singleton(allowPublicId));

        /* setup first a client with 2 secrets */
        Map<String, Object> map = ClientAdminBootstrapTests.createClientMap("foo");
        map.put("secret", Arrays.asList("bar", "bar"));
        ClientDetails created = ClientAdminBootstrapTests.doSimpleTest(map, localAdminBootstrap, localJdbcClientDetailsService, clients);
        ClientAdminBootstrapTests.assertSet((String) map.get("redirect-uri"), null, created.getRegisteredRedirectUri(), String.class);
        ClientDetails details = localJdbcClientDetailsService.loadClientByClientId("foo");
        assertThat(details.getClientSecret()).as("Secret database field expected to have a space, since we have 2 secrets.").contains(" ");
        assertThat(encoder.matches("bar", details.getClientSecret().split(" ")[0])).as("First secret should match bar").isTrue();

        /* update now client but provide only one secret to admin bootstrap */
        ClientAdminBootstrapTests.doSimpleTest(ClientAdminBootstrapTests.createClientMap("foo"), localAdminBootstrap, localJdbcClientDetailsService, clients);
        assertThat(details.getClientSecret()).as("Secret database field expected to have a space, since we have 2 secrets.").contains(" ");
        assertThat(encoder.matches("bar", details.getClientSecret().split(" ")[0])).as("First secret should match bar").isTrue();
    }

    @ParameterizedTest
    @CsvSource({"replacement,second,1,1", "second,first,0,1", "second,first,1,0", "first,replacement,0,0"})
    void bootstrapRotationPreservesRetainedSecretMetadata(String first, String second, int retainedIndex, int originalIndex) {
        PasswordEncoder encoder = new BackwardsCompatibleDelegatingPasswordEncoder(new BCryptPasswordEncoder(4));
        IdentityZoneManager zoneManager = mock(IdentityZoneManager.class);
        MultitenantJdbcClientDetailsService service = new MultitenantJdbcClientDetailsService(namedJdbcTemplate, zoneManager, encoder);
        String clientId = UUID.randomUUID().toString();
        String zoneId = IdentityZone.getUaaZoneId();
        Map<String, Object> config = new HashMap<>(Map.of(
                "authorized-grant-types", "client_credentials", "secret", List.of("first", "second")));
        clients.put(clientId, config);
        ClientAdminBootstrap bootstrap = new ClientAdminBootstrap(encoder, service,
                new JdbcClientMetadataProvisioning(service, jdbcTemplate), true, clients,
                Collections.emptySet(), Collections.emptySet(), jdbcTemplate, Collections.emptySet());

        try {
            bootstrap.afterPropertiesSet();
            List<ClientSecretMetadata> before = service.getClientSecretMetadata(clientId, zoneId);
            config.put("secret", List.of(first, second));
            bootstrap.afterPropertiesSet();

            List<ClientSecretMetadata> after = service.getClientSecretMetadata(clientId, zoneId);
            assertThat(after).hasSize(2);
            assertThat(after.get(retainedIndex)).isEqualTo(before.get(originalIndex));
            String[] hashes = service.loadClientByClientId(clientId, zoneId).getClientSecret().split(" ");
            assertThat(encoder.matches(first, hashes[0])).isTrue();
            assertThat(encoder.matches(second, hashes[1])).isTrue();
            bootstrap.afterPropertiesSet();
            assertThat(service.getClientSecretMetadata(clientId, zoneId)).isEqualTo(after);
        } finally {
            service.removeClientDetails(clientId, zoneId);
        }
    }
}
