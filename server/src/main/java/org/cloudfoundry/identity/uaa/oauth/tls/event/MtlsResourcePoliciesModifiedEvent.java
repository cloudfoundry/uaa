package org.cloudfoundry.identity.uaa.oauth.tls.event;

import org.cloudfoundry.identity.uaa.audit.AuditEvent;
import org.cloudfoundry.identity.uaa.audit.AuditEventType;
import org.cloudfoundry.identity.uaa.audit.event.AbstractUaaEvent;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.springframework.security.core.Authentication;

import java.io.Serial;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Records a change to a zone's named mTLS allowed-resource policies.
 *
 * <p>{@code IdentityZoneModifiedEvent} records only the zone's id and subdomain. That is not enough
 * for these policies: one write to a zone's configuration changes which audiences every client
 * referencing a policy can obtain, and without this record nothing shows what was granted or taken
 * away, by whom, or when. It is published alongside the zone event, only when the policies actually
 * changed, and for changes from every source -- the identity-zone API and the {@code
 * uaa.mtls.resource_policies} configuration applied at startup alike.
 *
 * <p>The audit data names the modified zone and lists, per policy, exactly what changed. Sections
 * with nothing in them are omitted. Policy names and resource URIs are configuration, not secrets.
 */
public class MtlsResourcePoliciesModifiedEvent extends AbstractUaaEvent {

    @Serial
    private static final long serialVersionUID = 4137045261927351101L;

    private final String modifiedZoneId;
    private final transient MtlsResourcePolicyChanges changes;

    public MtlsResourcePoliciesModifiedEvent(IdentityZone zone, MtlsResourcePolicyChanges changes,
            Authentication authentication, String zoneId) {
        super(zone, authentication, zoneId);
        this.modifiedZoneId = zone.getId();
        this.changes = changes;
    }

    /** For the zone just written, attributed to the caller in the current security context. */
    public static MtlsResourcePoliciesModifiedEvent of(IdentityZone zone, MtlsResourcePolicyChanges changes) {
        return new MtlsResourcePoliciesModifiedEvent(zone, changes, getContextAuthentication(),
                IdentityZoneHolder.getCurrentZoneId());
    }

    public String getModifiedZoneId() {
        return modifiedZoneId;
    }

    public MtlsResourcePolicyChanges getChanges() {
        return changes;
    }

    @Override
    public AuditEvent getAuditEvent() {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("zone_id", modifiedZoneId);
        if (!changes.added().isEmpty()) {
            data.put("added", changes.added());
        }
        if (!changes.removed().isEmpty()) {
            data.put("removed", changes.removed());
        }
        if (!changes.modified().isEmpty()) {
            Map<String, Object> modified = new LinkedHashMap<>();
            changes.modified().forEach((name, delta) -> {
                Map<String, Object> entry = new LinkedHashMap<>();
                if (!delta.added().isEmpty()) {
                    entry.put("added", delta.added());
                }
                if (!delta.removed().isEmpty()) {
                    entry.put("removed", delta.removed());
                }
                modified.put(name, entry);
            });
            data.put("modified", modified);
        }
        return createAuditRecord(modifiedZoneId, AuditEventType.MtlsResourcePoliciesModified,
                getOrigin(getAuthentication()), JsonUtils.writeValueAsString(data));
    }
}
