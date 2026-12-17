package org.cloudfoundry.identity.uaa.db;

import org.cloudfoundry.identity.uaa.oauth.client.ClientSecretMetadata;
import org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.flywaydb.core.Flyway;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;

class ClientSecretMetadataMigrationTests extends DbMigrationIntegrationTestParent {

    @Autowired
    private PasswordEncoder passwordEncoder;

    @ParameterizedTest
    @CsvSource({"0,false", "0,true", "1,false", "2,false"})
    void upgradePreservesLegacySecretsAndSupportsOlderWriters(int count, boolean empty) {
        Flyway.configure().configuration(flyway.getConfiguration()).target("4.115").load().migrate();
        String first = passwordEncoder.encode("first-secret");
        String second = passwordEncoder.encode("second-secret");
        String encoded = count == 0 ? (empty ? "" : null) : count == 1 ? first : first + " " + second;
        String clientId = "legacy-client";
        String zoneId = "legacy-zone";
        jdbcTemplate.update("insert into oauth_client_details (client_id, identity_zone_id, client_secret) values (?, ?, ?)",
                clientId, zoneId, encoded);

        flyway.migrate();
        assertThat(jdbcTemplate.queryForMap("""
                select client_secret, client_secret_metadata, secret_version from oauth_client_details
                where client_id = ? and identity_zone_id = ?""", clientId, zoneId))
                .containsEntry("client_secret", encoded)
                .containsEntry("client_secret_metadata", null)
                .containsEntry("secret_version", 0L);

        var service = newService();
        List<ClientSecretMetadata> backfilled = service.getClientSecretMetadata(clientId, zoneId);
        assertThat(backfilled).hasSize(count).allSatisfy(value -> {
            assertThat(value.id()).isNotBlank();
            assertThat(value.activatedAt()).isNull();
        });
        assertThat(newService().getClientSecretMetadata(clientId, zoneId)).isEqualTo(backfilled);
        assertThat(service.loadClientByClientId(clientId, zoneId).getClientSecret()).isEqualTo(encoded);

        // A node running the old schema contract omits both newly added columns on insert/update.
        jdbcTemplate.update("insert into oauth_client_details (client_id, identity_zone_id, client_secret) values (?, ?, ?)",
                "old-node-client", zoneId, first);
        assertThat(service.getClientSecretMetadata("old-node-client", zoneId)).singleElement()
                .satisfies(value -> assertThat(value.activatedAt()).isNull());
        jdbcTemplate.update("update oauth_client_details set client_secret = ? where client_id = ? and identity_zone_id = ?",
                second, clientId, zoneId);
        List<ClientSecretMetadata> reconciled = service.getClientSecretMetadata(clientId, zoneId);
        assertThat(reconciled).singleElement().satisfies(value -> assertThat(value.activatedAt()).isNull());
        if (count == 2) {
            assertThat(reconciled).containsExactly(backfilled.get(1));
        }
        assertThat(service.loadClientByClientId(clientId, zoneId).getClientSecret()).isEqualTo(second);

        service.addClientSecret(clientId, "new-secret", zoneId);
        assertThat(service.getClientSecretMetadata(clientId, zoneId)).hasSize(2).startsWith(reconciled.getFirst());
        String[] hashes = service.loadClientByClientId(clientId, zoneId).getClientSecret().split(" ");
        assertThat(passwordEncoder.matches("second-secret", hashes[0])).isTrue();
        assertThat(passwordEncoder.matches("new-secret", hashes[1])).isTrue();
        assertThat(flyway.migrate().migrationsExecuted).isZero();
    }

    private MultitenantJdbcClientDetailsService newService() {
        return new MultitenantJdbcClientDetailsService(new NamedParameterJdbcTemplate(jdbcTemplate),
                mock(IdentityZoneManager.class), passwordEncoder);
    }
}
