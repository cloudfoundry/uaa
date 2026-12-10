package org.cloudfoundry.identity.uaa.oauth.tls.event;

import org.cloudfoundry.identity.uaa.audit.AuditEvent;
import org.cloudfoundry.identity.uaa.audit.AuditEventType;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourceAuthorizationEvent.Reason;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import tools.jackson.core.type.TypeReference;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class MtlsResourceAuthorizationEventTest {

    private static final Authentication CLIENT =
            new UsernamePasswordAuthenticationToken("workload", null, List.of());
    private static final String RESOURCE = "https://sts.amazonaws.com";

    @Test
    void grantFromInlineListNamesTheResourceAndItsSource() {
        AuditEvent audit = MtlsResourceAuthorizationEvent.granted("workload", RESOURCE, null, CLIENT, "zone-a")
                .getAuditEvent();

        assertThat(audit.getType()).isEqualTo(AuditEventType.MtlsResourceAuthorizationSuccess);
        assertThat(audit.getPrincipalId()).isEqualTo("workload");
        assertThat(audit.getIdentityZoneId()).isEqualTo("zone-a");
        assertThat(data(audit)).isEqualTo(Map.of("resource", RESOURCE, "allowed_by", "inline"));
    }

    @Test
    void grantFromPolicyNamesThePolicy() {
        AuditEvent audit = MtlsResourceAuthorizationEvent.granted("workload", RESOURCE, "cf-workload-federation",
                CLIENT, "zone-a").getAuditEvent();

        assertThat(data(audit)).isEqualTo(Map.of(
                "resource", RESOURCE, "allowed_by", "policy", "policy", "cf-workload-federation"));
    }

    @ParameterizedTest
    @EnumSource(Reason.class)
    void everyDenialCarriesItsStableReasonCode(Reason reason) {
        AuditEvent audit = MtlsResourceAuthorizationEvent.denied("workload", RESOURCE, reason, "p", CLIENT, "zone-a")
                .getAuditEvent();

        assertThat(audit.getType()).isEqualTo(AuditEventType.MtlsResourceAuthorizationFailure);
        assertThat(audit.getPrincipalId()).isEqualTo("workload");
        assertThat(data(audit)).isEqualTo(Map.of("resource", RESOURCE, "reason", reason.code(), "policy", "p"));
    }

    @Test
    void reasonCodesAreStable() {
        // These strings are what operators alert on; renaming one is a breaking change.
        assertThat(Reason.RESOURCE_NOT_PERMITTED.code()).isEqualTo("resource_not_permitted");
        assertThat(Reason.ALLOWED_RESOURCES_UNRESOLVED.code()).isEqualTo("allowed_resources_unresolved");
        assertThat(Reason.INVALID_RESOURCE.code()).isEqualTo("invalid_resource");
        assertThat(Reason.MULTIPLE_RESOURCES.code()).isEqualTo("multiple_resources");
        assertThat(Reason.GRANT_TYPE_NOT_PERMITTED.code()).isEqualTo("grant_type_not_permitted");
    }

    @Test
    void denialWithoutAPolicyOmitsThePolicyKey() {
        AuditEvent audit = MtlsResourceAuthorizationEvent.denied("workload", RESOURCE, Reason.RESOURCE_NOT_PERMITTED,
                null, CLIENT, "zone-a").getAuditEvent();

        assertThat(data(audit)).isEqualTo(Map.of("resource", RESOURCE, "reason", "resource_not_permitted"));
    }

    @Test
    void aDenialMustHaveAReason() {
        assertThatThrownBy(() -> MtlsResourceAuthorizationEvent.denied("workload", RESOURCE, null, null, CLIENT, "z"))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("a denial must have a reason");
    }

    @Test
    void longResourceIsTruncatedSoAClientCannotInflateTheAuditLog() {
        String longResource = "https://example.com/" + "a".repeat(5_000);

        AuditEvent audit = MtlsResourceAuthorizationEvent.denied("workload", longResource,
                Reason.RESOURCE_NOT_PERMITTED, null, CLIENT, "z").getAuditEvent();

        String recorded = (String) data(audit).get("resource");
        assertThat(recorded).hasSize(MtlsResourceAuthorizationEvent.MAX_RESOURCE_LENGTH
                + MtlsResourceAuthorizationEvent.TRUNCATION_MARKER.length());
        assertThat(recorded).isEqualTo(longResource.substring(0, MtlsResourceAuthorizationEvent.MAX_RESOURCE_LENGTH)
                + MtlsResourceAuthorizationEvent.TRUNCATION_MARKER);
    }

    @Test
    void resourceAtTheLimitIsKeptWhole() {
        String exact = "https://example.com/" + "a".repeat(MtlsResourceAuthorizationEvent.MAX_RESOURCE_LENGTH - 20);
        assertThat(exact).hasSize(MtlsResourceAuthorizationEvent.MAX_RESOURCE_LENGTH);

        AuditEvent audit = MtlsResourceAuthorizationEvent.denied("workload", exact,
                Reason.RESOURCE_NOT_PERMITTED, null, CLIENT, "z").getAuditEvent();

        assertThat(data(audit).get("resource")).isEqualTo(exact);
    }

    @Test
    void controlCharactersCannotForgeAnAuditLine() {
        String injected = "https://example.com/\nUserAuthenticationSuccess ('forged')";

        AuditEvent audit = MtlsResourceAuthorizationEvent.denied("workload", injected,
                Reason.INVALID_RESOURCE, null, CLIENT, "z").getAuditEvent();

        assertThat(audit.getData()).doesNotContain("\n");
        assertThat(data(audit).get("resource")).as("round-trips exactly").isEqualTo(injected);
    }

    @Test
    void unknownClientStillProducesARecord() {
        AuditEvent audit = MtlsResourceAuthorizationEvent.denied(null, RESOURCE, Reason.MULTIPLE_RESOURCES,
                null, null, "z").getAuditEvent();

        assertThat(audit.getType()).isEqualTo(AuditEventType.MtlsResourceAuthorizationFailure);
        assertThat(audit.getPrincipalId()).isNull();
    }

    private static Map<String, Object> data(AuditEvent audit) {
        return JsonUtils.readValue(audit.getData(), new TypeReference<Map<String, Object>>() {});
    }
}
