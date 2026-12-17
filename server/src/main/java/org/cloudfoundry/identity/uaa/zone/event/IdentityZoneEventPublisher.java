package org.cloudfoundry.identity.uaa.zone.event;

import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourcePoliciesModifiedEvent;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourcePolicyChanges;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.springframework.context.ApplicationEvent;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.ApplicationEventPublisherAware;
import org.springframework.stereotype.Component;

@Component("identityZoneEventPublisher")
public class IdentityZoneEventPublisher implements ApplicationEventPublisherAware {
    private ApplicationEventPublisher publisher;

    @Override
    public void setApplicationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
        this.publisher = applicationEventPublisher;
    }

    public void identityZoneCreated(IdentityZone identityZone) {
        publish(IdentityZoneModifiedEvent.identityZoneCreated(identityZone));
    }

    public void identityZoneModified(IdentityZone identityZone) {
        publish(IdentityZoneModifiedEvent.identityZoneModified(identityZone));
    }

    /**
     * Published in addition to {@link #identityZoneModified}, and only when the zone's named mTLS
     * allowed-resource policies changed: that event records only the zone's id and subdomain.
     */
    public void mtlsResourcePoliciesModified(IdentityZone identityZone, MtlsResourcePolicyChanges changes) {
        publish(MtlsResourcePoliciesModifiedEvent.of(identityZone, changes));
    }

    public void publish(ApplicationEvent event) {
        if (publisher != null) {
            publisher.publishEvent(event);
        }
    }
}