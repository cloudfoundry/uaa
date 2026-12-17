package org.cloudfoundry.identity.uaa.zone.beans;

import org.aspectj.lang.ProceedingJoinPoint;
import org.aspectj.lang.annotation.AfterReturning;
import org.aspectj.lang.annotation.Around;
import org.aspectj.lang.annotation.Aspect;
import org.aspectj.lang.annotation.Before;
import org.cloudfoundry.identity.uaa.client.event.ClientAdminEventPublisher;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourcePolicyChanges;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.zone.DenyAccessToUaaAdvice;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneConfiguration;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneProvisioning;
import org.cloudfoundry.identity.uaa.zone.MtlsResourcePolicy;
import org.cloudfoundry.identity.uaa.zone.ZoneDoesNotExistsException;
import org.cloudfoundry.identity.uaa.zone.event.IdentityProviderEventPublisher;
import org.cloudfoundry.identity.uaa.zone.event.IdentityZoneEventPublisher;
import org.springframework.stereotype.Component;

import java.util.List;
import java.util.Map;

@Aspect
@Component
class IdentityZoneAopConfig {

    private final IdentityZoneEventPublisher identityZoneEventPublisher;
    private final DenyAccessToUaaAdvice denyAccessToUaaAdvice;
    private final ClientAdminEventPublisher clientAdminEventPublisher;
    private final IdentityProviderEventPublisher idpEventPublisher;

    public IdentityZoneAopConfig(IdentityZoneEventPublisher identityZoneEventPublisher, DenyAccessToUaaAdvice denyAccessToUaaAdvice, ClientAdminEventPublisher clientAdminEventPublisher, IdentityProviderEventPublisher idpEventPublisher) {
        this.identityZoneEventPublisher = identityZoneEventPublisher;
        this.denyAccessToUaaAdvice = denyAccessToUaaAdvice;
        this.clientAdminEventPublisher = clientAdminEventPublisher;
        this.idpEventPublisher = idpEventPublisher;
    }

    @AfterReturning(pointcut = "execution(* org.cloudfoundry.identity.uaa.zone.JdbcIdentityZoneProvisioning.create(..))", returning = "identityZone")
    public void identityZoneCreated(IdentityZone identityZone) {
        identityZoneEventPublisher.identityZoneCreated(identityZone);
        // A zone created with named mTLS allowed-resource policies grants audiences from the moment it
        // exists; record which. In this advice rather than its own so it always follows the zone event.
        publishIfChanged(identityZone, Map.of());
    }

    @AfterReturning(pointcut = "execution(* org.cloudfoundry.identity.uaa.zone.JdbcIdentityZoneProvisioning.update(..))", returning = "identityZone")
    public void identityZoneModified(IdentityZone identityZone) {
        identityZoneEventPublisher.identityZoneModified(identityZone);
    }

    /**
     * Compares the zone's named mTLS allowed-resource policies as stored before and after the update,
     * so the record says what was granted and taken away, and nothing is recorded when they did not
     * change. Every write of a zone's configuration goes through here: the identity-zone API, and the
     * {@code uaa.mtls.resource_policies} configuration applied to the default zone at startup. Runs
     * outside {@link #identityZoneModified} (around advice takes precedence), so the zone event is
     * published first.
     */
    @Around(value = "execution(* org.cloudfoundry.identity.uaa.zone.JdbcIdentityZoneProvisioning.update(..)) && args(identityZone)")
    public Object mtlsResourcePoliciesModified(ProceedingJoinPoint joinPoint, IdentityZone identityZone) throws Throwable {
        Map<String, List<String>> before = storedPolicies(joinPoint.getTarget(), identityZone);
        Object result = joinPoint.proceed();
        if (result instanceof IdentityZone updated) {
            publishIfChanged(updated, before);
        }
        return result;
    }

    private void publishIfChanged(IdentityZone zone, Map<String, List<String>> before) {
        if (zone == null) {
            return;
        }
        MtlsResourcePolicyChanges changes = MtlsResourcePolicyChanges.between(
                before, MtlsResourcePolicyChanges.snapshot(policiesOf(zone)));
        if (!changes.isEmpty()) {
            identityZoneEventPublisher.mtlsResourcePoliciesModified(zone, changes);
        }
    }

    /** Read from the unadvised target, so this lookup is not itself intercepted. */
    private static Map<String, List<String>> storedPolicies(Object target, IdentityZone identityZone) {
        if (!(target instanceof IdentityZoneProvisioning provisioning) || identityZone == null || identityZone.getId() == null) {
            return Map.of();
        }
        try {
            return MtlsResourcePolicyChanges.snapshot(policiesOf(provisioning.retrieveIgnoreActiveFlag(identityZone.getId().trim())));
        } catch (ZoneDoesNotExistsException e) {
            return Map.of();
        }
    }

    private static Map<String, MtlsResourcePolicy> policiesOf(IdentityZone zone) {
        IdentityZoneConfiguration config = zone == null ? null : zone.getConfig();
        return config == null || config.getMtls() == null ? null : config.getMtls().getResourcePolicies();
    }

    @Before(value = "execution(* org.cloudfoundry.identity.uaa.zone.IdentityZoneEndpoints.updateIdentityZone(..)) && args(identityZone,identityZoneId)", argNames = "identityZone,identityZoneId")
    public void endpointsUpdateCheckZone(IdentityZone identityZone, String identityZoneId) {
        denyAccessToUaaAdvice.checkIdentityZone(identityZone);
        denyAccessToUaaAdvice.checkIdentityZoneId(identityZoneId);
    }

    @Before(value = "execution(* org.cloudfoundry.identity.uaa.zone.IdentityZoneEndpoints.createClient(..)) && args(identityZoneId,*)", argNames = "identityZoneId")
    public void endpointCreateClient(String identityZoneId) {
        denyAccessToUaaAdvice.checkIdentityZoneId(identityZoneId);
    }

    @Before(value = "execution(* org.cloudfoundry.identity.uaa.zone.IdentityZoneEndpoints.deleteClient(..)) && args(identityZoneId,*)", argNames = "identityZoneId")
    public void endpointDeleteClient(String identityZoneId) {
        denyAccessToUaaAdvice.checkIdentityZoneId(identityZoneId);
    }

    @AfterReturning(pointcut = "execution(* org.cloudfoundry.identity.uaa.zone.IdentityZoneEndpointClientRegistrationService.createClient(..))", returning = "client")
    public void clientCreated(ClientDetails client) {
        clientAdminEventPublisher.create(client);
    }

    @Around(value = "execution(* org.cloudfoundry.identity.uaa.zone.IdentityZoneEndpointClientRegistrationService.deleteClient(..)) && args(clientId)")
    public ClientDetails clientDeleted(ProceedingJoinPoint joinPoint, String clientId) throws Throwable {
        return clientAdminEventPublisher.delete(joinPoint, clientId);
    }

    @AfterReturning(pointcut = "execution(* org.cloudfoundry.identity.uaa.provider.IdentityProviderProvisioning+.create(..))", returning = "identityProvider")
    public void idpCreated(IdentityProvider identityProvider) {
        idpEventPublisher.idpCreated(identityProvider);
    }

    @AfterReturning(pointcut = "execution(* org.cloudfoundry.identity.uaa.provider.IdentityProviderProvisioning+.update(..))", returning = "identityProvider")
    public void idpModified(IdentityProvider identityProvider) {
        idpEventPublisher.idpModified(identityProvider);
    }

}