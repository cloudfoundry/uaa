package org.cloudfoundry.identity.uaa.oauth.tls;

import org.cloudfoundry.identity.uaa.client.TlsClientAuthConfiguration;
import org.cloudfoundry.identity.uaa.client.InvalidClientDetailsException;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.constants.ClientAuthentication;
import org.cloudfoundry.identity.uaa.oauth.UaaTokenEnhancer;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidTargetException;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetailsService;
import org.cloudfoundry.identity.uaa.oauth.provider.OAuth2Authentication;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourceAuthorizationEvent;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourceAuthorizationEvent.Reason;
import org.cloudfoundry.identity.uaa.util.UaaSecurityContextUtils;
import org.cloudfoundry.identity.uaa.zone.MtlsResourcePolicy;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.context.ApplicationEventPublisherAware;
import org.springframework.stereotype.Component;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_CLIENT_CREDENTIALS;

/**
 * A {@link UaaTokenEnhancer} that enriches access tokens with claims derived from the
 * mTLS client certificate presented during the {@code /oauth/mtls/token} flow.
 *
 * <p>When a client configured with {@code tls-client-auth} authenticates, this enhancer:
 * <ul>
 *   <li>Maps certificate subject fields (CN, OU, O) to JWT claims as configured per-client.</li>
 *   <li>Adds a {@code cnf.x5t#S256} confirmation claim (RFC 8705 §3.1).</li>
 * </ul>
 *
 * <p>Spring auto-wires this bean into
 * {@link org.cloudfoundry.identity.uaa.oauth.UaaTokenServices#setUaaTokenEnhancers} via
 * {@code @Autowired(required = false)}.
 *
 * <p>Always registered. Runtime deployment and zone policy determines whether it contributes
 * claims, and refuses mTLS token issuance when either switch is off.
 */
@Component
public class MtlsClaimsEnhancer implements UaaTokenEnhancer, ApplicationEventPublisherAware {

    private static final Logger logger = LoggerFactory.getLogger(MtlsClaimsEnhancer.class);

    private static final Pattern PLACEHOLDER = Pattern.compile("\\{([^}]++)\\}");

    /**
     * Bounds template length before it reaches {@link #PLACEHOLDER}'s regex -- see
     * {@link org.cloudfoundry.identity.uaa.client.ClientAdminEndpointsValidator}'s
     * {@code MAX_TEMPLATE_LENGTH} javadoc for the full rationale (same value, duplicated here
     * because the two classes are in different packages/modules; kept in sync by convention,
     * same as {@code PLACEHOLDER} itself). This guard is defense-in-depth for clients configured
     * via the BOSH-flat-config bootstrap path ({@link #loadTlsConfig}), which bypasses
     * ClientAdminEndpointsValidator's admin-API-time validation entirely.
     */
    static final int MAX_TEMPLATE_LENGTH = 256;

    private final TlsClientAuthentication tlsClientAuthentication;
    private final ClientDetailsService clientDetailsService;
    private final IdentityZoneManager identityZoneManager;
    private ApplicationEventPublisher eventPublisher;

    @Autowired
    public MtlsClaimsEnhancer(
            TlsClientAuthentication tlsClientAuthentication,
            ClientDetailsService clientDetailsService,
            IdentityZoneManager identityZoneManager) {
        this.tlsClientAuthentication = tlsClientAuthentication;
        this.clientDetailsService = clientDetailsService;
        this.identityZoneManager = identityZoneManager;
    }

    /**
     * The certificate-identity {@code sub} and {@code aud} (from {@code tls-client-auth-sub-template},
     * {@code tls-client-auth-aud-templates} and the RFC 8707 {@code resource} parameter) are the point of this
     * enhancer, so they must survive UAA's own defaults. Nothing else this enhancer returns needs to: every other
     * name is either a custom claim or is rejected as reserved before it is ever returned.
     */
    @Override
    public Set<String> getLateOverrideClaims() {
        return Set.of("sub", "aud");
    }

    @Override
    public boolean isEnabled() {
        return tlsClientAuthentication.isMtlsEnabled();
    }

    /**
     * Only contributes at {@code /oauth/mtls/token}, which never returns a refresh token, so it must not switch on the
     * refresh-claim copy for every other client in a zone that enables mTLS.
     */
    @Override
    public boolean contributesToRefreshedTokens() {
        return false;
    }

    /**
     * Not used — all enrichment is performed in {@link #enhance}.
     */
    @Override
    public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
        return Map.of();
    }

    /**
     * Returns a map of additional top-level JWT claims derived from the client certificate.
     * Returns an empty map when no certificate is present on the request, or when the client
     * did not actually authenticate via {@code tls_client_auth} (e.g. a client with both a
     * secret and TLS config configured that authenticated via {@code client_secret_basic} on
     * the mTLS alias) — the certificate mapped onto the request in that case was never
     * validated by {@link TlsClientAuthentication#validateClientCert}, so it must not be
     * trusted as a source of identity claims.
     */
    @Override
    public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
        if (!isEnabled()) {
            if (ClientAuthentication.TLS_CLIENT_AUTH.equals(
                    UaaSecurityContextUtils.getClientAuthenticationMethod(authentication))) {
                throw new InvalidClientDetailsException("mTLS is disabled for this identity zone or deployment");
            }
            return Map.of();
        }
        // Cheap presence-only check (no trust decision, no database lookup) -- avoids resolving the
        // client's TlsClientAuthConfiguration at all when there is clearly nothing to process.
        if (!tlsClientAuthentication.hasCertificateFromRequest()) {
            return new HashMap<>();
        }

        if (!ClientAuthentication.TLS_CLIENT_AUTH.equals(
                UaaSecurityContextUtils.getClientAuthenticationMethod(authentication))) {
            return new HashMap<>();
        }

        String clientId = authentication.getOAuth2Request().getClientId();
        UaaClientDetails clientDetails = (UaaClientDetails) clientDetailsService.loadClientByClientId(clientId);

        // The typed field if one is set, otherwise the flat configuration in additionalInformation.
        // Clients loaded from the database carry it in additionalInformation, so that is the path
        // that matters in practice.
        // The client lookup above is deliberately unguarded: a failure propagates and fails the
        // whole token request (see enhancePropagatesExceptionWhenClientDetailsLookupFails).
        TlsClientAuthConfiguration config = clientDetails.getTlsClientAuthConfiguration();
        if (config == null) {
            config = loadTlsConfig(clientDetails.getAdditionalInformation());
        }
        // This request authenticated as tls_client_auth, so the client has a configuration and a
        // certificate. Failing to find either now must not quietly produce a token without cnf: that
        // would be a bearer token issued to a request that proved possession of a certificate.
        if (!TlsClientAuthConfiguration.isConfigured(config)) {
            throw new IllegalStateException("client_id=" + clientId + " authenticated with tls_client_auth but its "
                    + "tls-client-auth configuration cannot be resolved; refusing to issue an unbound token");
        }

        // Now do the real, per-client trust decision: only a certificate validated against *this
        // client's* tls-client-auth-trusted-proxy-ca is used from here on.
        X509Certificate cert = tlsClientAuthentication.getCertificateFromRequest(config);
        if (cert == null) {
            throw new IllegalStateException("client_id=" + clientId + " authenticated with tls_client_auth but no "
                    + "client certificate can be resolved for this request; refusing to issue an unbound token");
        }

        // PHASE 1 — extract cert subject fields into vars (keyed by claim name)
        Map<String, String> vars = tlsClientAuthentication.extractClaimMappingValues(cert, config);

        // PHASE 2 — build JWT claims: dot-notation → nested object; flat → top-level
        Map<String, Object> result = new HashMap<>();
        Map<String, Map<String, Object>> nestedClaims = new HashMap<>();
        for (Map.Entry<String, String> entry : vars.entrySet()) {
            String key   = entry.getKey();
            String value = entry.getValue();
            // ClientAdminEndpointsValidator rejects these at configuration time; this is the
            // defense-in-depth half for clients persisted before that check existed and for the
            // BOSH oauth.clients bootstrap path, which does not run admin-API validation.
            if (TlsClientAuthConfiguration.isReservedClaimName(key)) {
                continue;
            }
            // Only a single dot level is supported.
            // A key like "cf.app.id" would produce parent="cf", child="app.id" (not deeper nesting).
            int dotIdx = key.indexOf('.');
            if (dotIdx > 0 && dotIdx < key.length() - 1) {
                String parent = key.substring(0, dotIdx);
                String child  = key.substring(dotIdx + 1);
                nestedClaims.computeIfAbsent(parent, k -> new HashMap<>()).put(child, value);
            } else {
                result.put(key, value);
            }
        }
        // Nested maps overwrite any flat claim that shares the same parent key
        result.putAll(nestedClaims);

        // cnf.x5t#S256 (RFC 8705 §3.1 confirmation claim) only for a client that registered
        // tls_client_certificate_bound_access_tokens=true (§3.4; default false). Authenticating with a
        // certificate does not by itself require a bound token (§1). The policy is read from the client's
        // registration only -- never from the token request or a claim template.
        if (isBoundAccessTokens(clientDetails.getAdditionalInformation(), clientId)) {
            result.put("cnf", Map.of("x5t#S256", thumbprint(cert, clientId)));
        }

        // PHASE 3 — template rendering for sub and aud
        if (config.getSubTemplate() != null) {
            String rendered = renderTemplate(config.getSubTemplate(), vars);
            if (rendered != null) {
                result.put("sub", rendered);
            }
        }

        // RFC 8707 resource indicator, if the request named one.
        //
        // UaaTokenEndpoint.enforceResourceIndicator is the primary check, but the allow-list is
        // enforced here as well so that the guarantee does not depend on which handler a request was
        // routed to. The controller is not the only way into the granter: Spring also maps
        // /oauth/mtls/token/oauth/token to TokenEndpoint's inherited handler, which reaches token
        // issuance without the controller's grant-type restriction or allow-list. MtlsEndpointAvailabilityFilter
        // refuses that route, and this check means the guarantee does not rest on that alone.
        //
        // A resource that is not permitted fails the whole token request rather than quietly falling
        // back to the default audience: an aud the caller did not ask for is indistinguishable, to
        // that caller, from the one it did -- and the fail-closed choice matches the cnf computation
        // below, which throws rather than issue an unbound token.
        String resource = authentication.getOAuth2Request().getRequestParameters()
                .get(TlsClientAuthConfiguration.RESOURCE_PARAMETER);
        if (resource != null && !resource.isBlank()) {
            String policy = MtlsResourcePolicies.referencedPolicyName(config);
            List<String> allowedResources;
            try {
                Map<String, MtlsResourcePolicy> policies = identityZoneManager
                        .getCurrentIdentityZone().getConfig().getMtls().getResourcePolicies();
                allowedResources = MtlsResourcePolicies.resolve(config, policies);
            } catch (RuntimeException e) {
                throw deny(authentication, clientId, resource, Reason.ALLOWED_RESOURCES_UNRESOLVED, policy);
            }
            boolean workloadGrant = GRANT_TYPE_CLIENT_CREDENTIALS.equals(
                    authentication.getOAuth2Request().getGrantType());
            if (!workloadGrant) {
                throw deny(authentication, clientId, resource, Reason.GRANT_TYPE_NOT_PERMITTED, policy);
            }
            if (allowedResources == null || !allowedResources.contains(resource)) {
                throw deny(authentication, clientId, resource, Reason.RESOURCE_NOT_PERMITTED, policy);
            }
            result.put("aud", List.of(resource));
            // Recorded where the audience is written, with the policy as it resolved at this moment: a
            // named policy is shared and can change later without touching this client.
            publish(MtlsResourceAuthorizationEvent.granted(
                    clientId, resource, policy, authentication, identityZoneManager.getCurrentIdentityZoneId()));
        } else if (config.getAudTemplates() != null && !config.getAudTemplates().isEmpty()) {
            List<String> audList = new ArrayList<>();
            for (String tmpl : config.getAudTemplates()) {
                // Legacy persisted clients can contain null entries created before validation.
                if (tmpl == null) {
                    continue;
                }
                String rendered = renderTemplate(tmpl, vars);
                if (rendered != null) {
                    audList.add(rendered);
                }
            }
            if (!audList.isEmpty()) {
                result.put("aud", audList);
            }
        }

        return result;
    }

    /**
     * The refusal reaches the client as the generic {@code invalid_target}; the audit record and the
     * DEBUG line carry the reason. See {@link MtlsResourceAuthorizationEvent#denialLogMessage()} for what
     * the log line leaves out.
     */
    private InvalidTargetException deny(OAuth2Authentication authentication, String clientId, String resource,
            Reason reason, String policy) {
        MtlsResourceAuthorizationEvent event = MtlsResourceAuthorizationEvent.denied(
                clientId, resource, reason, policy, authentication, identityZoneManager.getCurrentIdentityZoneId());
        if (logger.isDebugEnabled()) {
            logger.debug(event.denialLogMessage());
        }
        publish(event);
        return new InvalidTargetException(
                "client_id=" + clientId + " is not authorized to request the given resource");
    }

    private void publish(MtlsResourceAuthorizationEvent event) {
        if (eventPublisher != null) {
            eventPublisher.publishEvent(event);
        }
    }

    @Override
    public void setApplicationEventPublisher(ApplicationEventPublisher applicationEventPublisher) {
        this.eventPublisher = applicationEventPublisher;
    }

    private static boolean isBoundAccessTokens(Map<String, Object> info, String clientId) {
        Object raw = info == null ? null : info.get(TlsClientAuthConfiguration.TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS);
        Boolean bound = TlsClientAuthConfiguration.parseBoundAccessTokens(raw);
        if (bound == null) {
            // Registration validation refuses this; reaching it means stored data that bypassed it. Fail closed
            // to the stricter profile rather than guess that the operator wanted bearer tokens.
            throw new IllegalStateException("client_id=" + clientId + " has an invalid "
                    + TlsClientAuthConfiguration.TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS
                    + "; refusing to issue a token");
        }
        return bound;
    }

    private static String thumbprint(X509Certificate cert, String clientId) {
        try {
            byte[] sha256 = MessageDigest.getInstance("SHA-256").digest(cert.getEncoded());
            return Base64.getUrlEncoder().withoutPadding().encodeToString(sha256);
        } catch (CertificateEncodingException | NoSuchAlgorithmException e) {
            // Fail closed: an already-validated peer certificate should always be re-encodable,
            // and SHA-256 is a guaranteed JCE algorithm, so this is practically impossible. If it
            // ever happens, we must not silently issue an unbound bearer token in place of a
            // certificate-bound (RFC 8705 §3.1) one -- fail the whole token request instead (same
            // fail-closed choice as an unguarded client-details lookup failure above).
            throw new IllegalStateException(
                    "Failed to compute cnf.x5t#S256 confirmation claim for client_id="
                            + clientId + ": " + e.getMessage(), e);
        }
    }

    /**
     * Renders a template string by substituting all {@code {varName}} placeholders
     * from {@code vars}. Returns {@code null} if any placeholder has no corresponding
     * value in {@code vars} (the whole template is then dropped by the caller).
     *
     * <p>Variable names may contain dots (e.g. {@code {cf.org}}); dots inside braces
     * are treated as part of the name, not as path separators.
     *
     * <p>Returns {@code null} without attempting to match if {@code template} exceeds
     * {@link #MAX_TEMPLATE_LENGTH}, or if it contains no placeholder at all, treating both the same
     * as an unresolvable template (silently dropped by the caller) rather than a hard failure -- a
     * hard failure here would break every future token request for a client with a pre-existing,
     * already-persisted template of either shape.
     */
    private String renderTemplate(String template, Map<String, String> vars) {
        if (template.length() > MAX_TEMPLATE_LENGTH) {
            return null;
        }
        // A template with no placeholder renders to itself -- a constant the certificate had no part
        // in producing. Dropped here as well as rejected in ClientAdminEndpointsValidator, for
        // clients persisted before that check and for the bootstrap path that bypasses it. Dropped
        // rather than thrown for the same reason as the length guard above: a hard failure would
        // break every future token request for a client already carrying such a template.
        if (!PLACEHOLDER.matcher(template).find()) {
            return null;
        }
        StringBuilder sb = new StringBuilder();
        Matcher m = PLACEHOLDER.matcher(template);
        while (m.find()) {
            String varName = m.group(1);
            String value   = vars.get(varName);
            if (value == null) {
                return null;  // unresolved placeholder → caller should drop this template
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(value));
        }
        m.appendTail(sb);
        return sb.toString();
    }

    /**
     * Builds a {@link TlsClientAuthConfiguration} from the client's {@code additionalInformation} map.
     * Reads the documented flat configuration from a DB-loaded client's additional information.
     */
    private static TlsClientAuthConfiguration loadTlsConfig(Map<String, Object> info) {
        if (info == null) {
            return null;
        }
        for (String inlineKey : List.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_CA,
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_TRUSTED_PROXY_CA,
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_TRUSTED_PROXY_SUBJECT_DN)) {
            if (info.containsKey(inlineKey)
                    && !(info.get(inlineKey) instanceof String pem && !pem.isBlank())) {
                return null;
            }
        }
        try {
            return TlsClientAuthConfigurationReader.read(info);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
