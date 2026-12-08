package org.cloudfoundry.identity.uaa.oauth.tls.event;

import org.cloudfoundry.identity.uaa.audit.AuditEvent;
import org.cloudfoundry.identity.uaa.audit.AuditEventType;
import org.cloudfoundry.identity.uaa.audit.event.AbstractUaaEvent;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.util.UaaStringUtils;
import org.springframework.security.core.Authentication;

import java.io.Serial;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Records the outcome of an RFC 8707 {@code resource} request at the mTLS token endpoint, after the
 * client has authenticated.
 *
 * <p>Without it the audit trail could not answer the questions the feature raises. {@code
 * TokenIssuedEvent} records only scopes, so nothing showed that a token was issued for a given
 * audience or which allow-list permitted it -- and once that allow-list can be a named policy shared
 * by many clients and changed without touching any of them, "which policy, as it stood at that
 * moment" is the only way to reconstruct why a token was issued. A refused request produced no record
 * at all, because the client's authentication had already succeeded and been audited as such.
 *
 * <p>A success is recorded where the audience is actually written into the token; a refusal where it
 * is decided. A single request produces at most one of either. The requested resource is
 * attacker-influenced, so it is truncated to {@value #MAX_RESOURCE_LENGTH} characters, and like all
 * audit data it is JSON-encoded, which escapes control characters.
 */
public class MtlsResourceAuthorizationEvent extends AbstractUaaEvent {

    @Serial
    private static final long serialVersionUID = 4137045261927351102L;

    public static final int MAX_RESOURCE_LENGTH = 256;
    static final String TRUNCATION_MARKER = "...";

    /** Why a resource request was refused. The codes are stable and appear in audit records. */
    public enum Reason {
        /** The client's allow-list resolved, and does not contain the requested resource. */
        RESOURCE_NOT_PERMITTED("resource_not_permitted"),
        /** The allow-list could not be resolved: e.g. the referenced policy does not exist. */
        ALLOWED_RESOURCES_UNRESOLVED("allowed_resources_unresolved"),
        /** The resource is not an absolute URI without a fragment (RFC 8707 section 2). */
        INVALID_RESOURCE("invalid_resource"),
        /** More than one resource parameter was sent. */
        MULTIPLE_RESOURCES("multiple_resources"),
        /** A resource was requested with a grant other than client_credentials. */
        GRANT_TYPE_NOT_PERMITTED("grant_type_not_permitted");

        private final String code;

        Reason(String code) {
            this.code = code;
        }

        public String code() {
            return code;
        }
    }

    private final String clientId;
    private final String resource;
    private final String policy;
    private final Reason reason;

    private MtlsResourceAuthorizationEvent(String clientId, String resource, String policy, Reason reason,
            Authentication authentication, String zoneId) {
        super(clientId == null ? "unknown" : clientId, authentication, zoneId);
        this.clientId = clientId;
        this.resource = truncate(resource);
        this.policy = policy;
        this.reason = reason;
    }

    /** {@code policy} is the referenced policy's name, or {@code null} for an inline allow-list. */
    public static MtlsResourceAuthorizationEvent granted(String clientId, String resource, String policy,
            Authentication authentication, String zoneId) {
        return new MtlsResourceAuthorizationEvent(clientId, resource, policy, null, authentication, zoneId);
    }

    /** {@code policy} is the referenced policy's name when the client references one, otherwise {@code null}. */
    public static MtlsResourceAuthorizationEvent denied(String clientId, String resource, Reason reason,
            String policy, Authentication authentication, String zoneId) {
        if (reason == null) {
            throw new IllegalArgumentException("a denial must have a reason");
        }
        return new MtlsResourceAuthorizationEvent(clientId, resource, policy, reason, authentication, zoneId);
    }

    public boolean isGranted() {
        return reason == null;
    }

    public String getClientId() {
        return clientId;
    }

    public String getResource() {
        return resource;
    }

    public String getPolicy() {
        return policy;
    }

    public Reason getReason() {
        return reason;
    }

    @Override
    public AuditEvent getAuditEvent() {
        Map<String, Object> data = new LinkedHashMap<>();
        if (resource != null) {
            data.put("resource", resource);
        }
        if (isGranted()) {
            data.put("allowed_by", policy == null ? "inline" : "policy");
        } else {
            data.put("reason", reason.code());
        }
        if (policy != null) {
            data.put("policy", policy);
        }
        return createAuditRecord(clientId,
                isGranted() ? AuditEventType.MtlsResourceAuthorizationSuccess
                        : AuditEventType.MtlsResourceAuthorizationFailure,
                getOrigin(getAuthentication()), JsonUtils.writeValueAsString(data));
    }

    /**
     * The DEBUG line for a refusal. The client receives the same {@code invalid_target} whatever the
     * reason, so this is what lets an operator tell the cases apart. It names the reason, the client
     * and, when the client references one, the policy -- control characters replaced, so a stored
     * value cannot forge a log line. It deliberately leaves out the requested resource: that is
     * caller-supplied and may carry a query string with anything in it. The audit record keeps it.
     */
    public String denialLogMessage() {
        if (isGranted()) {
            throw new IllegalStateException("not a denial");
        }
        StringBuilder message = new StringBuilder("mTLS resource request refused: reason=")
                .append(reason.code())
                .append(", client_id=")
                .append(clientId == null ? "unknown" : forLog(clientId));
        if (policy != null) {
            message.append(", policy=").append(forLog(policy));
        }
        return message.toString();
    }

    private static String forLog(String value) {
        return UaaStringUtils.getCleanedUserControlString(truncate(value));
    }

    static String truncate(String value) {
        if (value == null || value.length() <= MAX_RESOURCE_LENGTH) {
            return value;
        }
        return value.substring(0, MAX_RESOURCE_LENGTH) + TRUNCATION_MARKER;
    }
}
