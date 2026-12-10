package org.cloudfoundry.identity.uaa.cbom;

import org.cloudfoundry.identity.uaa.UaaProperties;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.CacheControl;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.Map;

/**
 * {@code GET /cbom}: the Cryptography Bill of Materials of this UAA, in CycloneDX 1.7 JSON.
 *
 * <p>For platform operators only. It is off unless {@code uaa.cbom.enabled} is true, answers only in the default
 * zone, and needs a {@code uaa.admin} token issued by the default zone ({@link CbomSecurityConfiguration}). Anywhere
 * else it answers 404, as if it did not exist. Every read is audited ({@link CryptoInventoryReadEvent}) and the
 * response must not be cached.
 */
@RestController
public class CbomEndpoint {

    public static final String PATH = "/cbom";
    public static final String CYCLONEDX_JSON_VALUE = "application/vnd.cyclonedx+json;version=" + CbomGenerator.SPEC_VERSION;

    private final CbomGenerator generator;
    private final UaaProperties.Cbom properties;
    private final IdentityZoneManager identityZoneManager;
    private final ApplicationEventPublisher eventPublisher;

    public CbomEndpoint(
            CbomGenerator generator,
            UaaProperties.Cbom properties,
            @Qualifier("identityZoneManager") IdentityZoneManager identityZoneManager,
            ApplicationEventPublisher eventPublisher) {
        this.generator = generator;
        this.properties = properties;
        this.identityZoneManager = identityZoneManager;
        this.eventPublisher = eventPublisher;
    }

    @GetMapping(value = PATH, produces = {CYCLONEDX_JSON_VALUE, MediaType.APPLICATION_JSON_VALUE})
    public ResponseEntity<String> cbom(Authentication authentication) {
        if (!properties.enabled() || !identityZoneManager.isCurrentZoneUaa()) {
            return ResponseEntity.notFound().build();
        }
        Map<String, Object> bom = generator.generate();
        int componentCount = bom.get("components") instanceof List<?> components ? components.size() : 0;
        eventPublisher.publishEvent(new CryptoInventoryReadEvent(authentication, IdentityZone.getUaaZoneId(), componentCount));
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(JsonUtils.writeValueAsString(bom));
    }
}
