package org.cloudfoundry.identity.uaa.oauth.tls.event;

import org.cloudfoundry.identity.uaa.audit.AuditEvent;
import org.cloudfoundry.identity.uaa.audit.AuditEventType;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import tools.jackson.core.type.TypeReference;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;

class MtlsResourcePoliciesModifiedEventTest {

    @Test
    void recordsEveryChangeAgainstTheModifiedZone() {
        IdentityZone zone = new IdentityZone();
        zone.setId("tenant-zone");
        MtlsResourcePolicyChanges changes = MtlsResourcePolicyChanges.between(
                Map.of("changed", List.of("https://old.example.com"), "gone", List.of("https://gone.example.com")),
                Map.of("changed", List.of("https://new.example.com"), "new", List.of("https://added.example.com")));

        AuditEvent audit = new MtlsResourcePoliciesModifiedEvent(zone, changes,
                new UsernamePasswordAuthenticationToken("admin", null, List.of()), "uaa").getAuditEvent();

        assertThat(audit.getType()).isEqualTo(AuditEventType.MtlsResourcePoliciesModified);
        assertThat(audit.getPrincipalId()).isEqualTo("tenant-zone");
        assertThat(audit.getIdentityZoneId())
                .as("filed under the caller's zone, like IdentityZoneModifiedEvent; the modified zone is in the data")
                .isEqualTo("uaa");
        assertThat(data(audit)).isEqualTo(Map.of(
                "zone_id", "tenant-zone",
                "added", Map.of("new", List.of("https://added.example.com")),
                "removed", Map.of("gone", List.of("https://gone.example.com")),
                "modified", Map.of("changed", Map.of(
                        "added", List.of("https://new.example.com"),
                        "removed", List.of("https://old.example.com")))));
    }

    @Test
    void omitsEmptySections() {
        IdentityZone zone = new IdentityZone();
        zone.setId("z");
        MtlsResourcePolicyChanges onlyAdded = MtlsResourcePolicyChanges.between(
                Map.of(), Map.of("p", List.of("https://a.example.com")));

        AuditEvent audit = new MtlsResourcePoliciesModifiedEvent(zone, onlyAdded,
                new UsernamePasswordAuthenticationToken("admin", null, List.of()), "uaa").getAuditEvent();

        assertThat(data(audit)).isEqualTo(Map.of(
                "zone_id", "z",
                "added", Map.of("p", List.of("https://a.example.com"))));
    }

    @Test
    void aModifiedPolicyThatOnlyGainedResourcesHasNoRemovedKey() {
        IdentityZone zone = new IdentityZone();
        zone.setId("z");
        MtlsResourcePolicyChanges grew = MtlsResourcePolicyChanges.between(
                Map.of("p", List.of("https://a.example.com")),
                Map.of("p", List.of("https://a.example.com", "https://b.example.com")));

        AuditEvent audit = new MtlsResourcePoliciesModifiedEvent(zone, grew,
                new UsernamePasswordAuthenticationToken("admin", null, List.of()), "uaa").getAuditEvent();

        assertThat(data(audit)).isEqualTo(Map.of(
                "zone_id", "z",
                "modified", Map.of("p", Map.of("added", List.of("https://b.example.com")))));
    }

    private static Map<String, Object> data(AuditEvent audit) {
        return JsonUtils.readValue(audit.getData(), new TypeReference<Map<String, Object>>() {});
    }
}
