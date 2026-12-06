package org.cloudfoundry.identity.uaa.cbom;

import org.cloudfoundry.identity.uaa.audit.AuditEvent;
import org.cloudfoundry.identity.uaa.audit.AuditEventType;
import org.cloudfoundry.identity.uaa.audit.event.AbstractUaaEvent;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.springframework.security.core.Authentication;

import java.io.Serial;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * Audit record that someone read the CBOM. It names who read it and how many entries it held, never what they were.
 */
public class CryptoInventoryReadEvent extends AbstractUaaEvent {

    @Serial
    private static final long serialVersionUID = 4466253530947461318L;

    private final int componentCount;

    public CryptoInventoryReadEvent(Authentication authentication, String zoneId, int componentCount) {
        super(authentication, zoneId);
        this.componentCount = componentCount;
    }

    @Override
    public AuditEvent getAuditEvent() {
        Map<String, Object> data = new LinkedHashMap<>();
        data.put("components", componentCount);
        Authentication authentication = getAuthentication();
        String principal = authentication == null ? null : authentication.getName();
        return createAuditRecord(principal, AuditEventType.CryptoInventoryRead, getOrigin(authentication),
                JsonUtils.writeValueAsString(data));
    }

    public int getComponentCount() {
        return componentCount;
    }
}
