package org.cloudfoundry.identity.uaa.client.event;

import org.cloudfoundry.identity.uaa.audit.AuditEvent;
import org.cloudfoundry.identity.uaa.client.TlsClientAuthConfiguration;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import tools.jackson.core.type.TypeReference;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Client create/update audit records must say which audiences the client may request, because that is
 * what an allowed-resource change alters. Only that setting is added: certificate material and the rest
 * of {@code additionalInformation} stay out of the audit record.
 */
class ClientAdminEventMtlsAuditDataTest {

    private static final Authentication ADMIN = new UsernamePasswordAuthenticationToken("admin", null, List.of());

    @Test
    void createRecordsTheReferencedPolicy() {
        UaaClientDetails client = mtlsClient(Map.of(
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, "cf-workload-federation"));

        assertThat(data(new ClientCreateEvent(client, ADMIN, "uaa").getAuditEvent())).isEqualTo(Map.of(
                "scopes", List.of("uaa.none"),
                "authorities", List.of("uaa.resource"),
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, "cf-workload-federation"));
    }

    @Test
    void updateRecordsAnInlineAllowList() {
        UaaClientDetails client = mtlsClient(Map.of(
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://sts.amazonaws.com")));

        assertThat(data(new ClientUpdateEvent(client, ADMIN, "uaa").getAuditEvent())).isEqualTo(Map.of(
                "scopes", List.of("uaa.none"),
                "authorities", List.of("uaa.resource"),
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://sts.amazonaws.com")));
    }

    @Test
    void clientWithoutAllowedResourcesKeepsTheExistingRecordShape() {
        UaaClientDetails client = mtlsClient(Map.of());

        assertThat(data(new ClientCreateEvent(client, ADMIN, "uaa").getAuditEvent())).isEqualTo(Map.of(
                "scopes", List.of("uaa.none"),
                "authorities", List.of("uaa.resource")));
    }

    @Test
    void certificateMaterialAndOtherSettingsAreNotCopied() {
        UaaClientDetails client = mtlsClient(Map.of(
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_CA, "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----",
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_SUBJECT_DN, "CN=workload",
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, "p"));

        Map<String, Object> data = data(new ClientCreateEvent(client, ADMIN, "uaa").getAuditEvent());

        assertThat(data).containsOnlyKeys("scopes", "authorities",
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF);
    }

    private static UaaClientDetails mtlsClient(Map<String, Object> additionalInformation) {
        UaaClientDetails client = new UaaClientDetails("workload", "", "uaa.none", "client_credentials", "uaa.resource");
        client.setAdditionalInformation(additionalInformation);
        return client;
    }

    private static Map<String, Object> data(AuditEvent audit) {
        return JsonUtils.readValue(audit.getData(), new TypeReference<Map<String, Object>>() {});
    }
}
