/*
 * *****************************************************************************
 * Cloud Foundry
 * Copyright (c) [2009-2016] Pivotal Software, Inc. All Rights Reserved.
 * <p>
 * This product is licensed to you under the Apache License, Version 2.0 (the "License").
 * You may not use this product except in compliance with the License.
 * <p>
 * This product includes a number of subcomponents with
 * separate copyright notices and license terms. Your use of these
 * subcomponents is subject to the terms and conditions of the
 * subcomponent's license, as noted in the LICENSE file.
 *******************************************************************************/

package org.cloudfoundry.identity.uaa.provider.oauth;

import tools.jackson.core.type.TypeReference;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jwt.JWTClaimsSet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;
import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.Getter;
import lombok.extern.slf4j.Slf4j;
import org.apache.commons.lang3.ObjectUtils;
import org.cloudfoundry.identity.uaa.authentication.AbstractClientParametersAuthenticationFilter;
import org.cloudfoundry.identity.uaa.authentication.ProviderConfigurationException;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthentication;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthenticationDetails;
import org.cloudfoundry.identity.uaa.authentication.UaaLoginHint;
import org.cloudfoundry.identity.uaa.authentication.event.IdentityProviderAuthenticationFailureEvent;
import org.cloudfoundry.identity.uaa.authentication.manager.ExternalGroupAuthorizationEvent;
import org.cloudfoundry.identity.uaa.authentication.manager.ExternalLoginAuthenticationManager;
import org.cloudfoundry.identity.uaa.authentication.manager.InvitedUserAuthenticatedEvent;
import org.cloudfoundry.identity.uaa.client.UaaClient;
import org.cloudfoundry.identity.uaa.constants.ClientAuthentication;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.login.Prompt;
import org.cloudfoundry.identity.uaa.oauth.KeyInfo;
import org.cloudfoundry.identity.uaa.oauth.AdminTokenNetworkPolicy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.access.AccessDeniedException;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoService;
import org.cloudfoundry.identity.uaa.oauth.TokenEndpointBuilder;
import org.cloudfoundry.identity.uaa.oauth.client.ClientConstants;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidTokenException;
import org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKey;
import org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKeyHelper;
import org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKeySet;
import org.cloudfoundry.identity.uaa.oauth.jwt.ChainedSignatureVerifier;
import org.cloudfoundry.identity.uaa.oauth.jwt.Jwt;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtClientAuthentication;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtHelper;
import org.cloudfoundry.identity.uaa.oauth.jwt.SignatureVerifier;
import org.cloudfoundry.identity.uaa.oauth.jwt.UaaMacSigner;
import org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants;
import org.cloudfoundry.identity.uaa.provider.AbstractExternalOAuthIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.AbstractExternalOAuthIdentityProviderDefinition.OAuthGroupMappingMode;
import org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.IdentityProviderProvisioning;
import org.cloudfoundry.identity.uaa.impl.config.RestTemplateConfig;
import org.cloudfoundry.identity.uaa.security.IdpOutboundTrustCache;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.RawExternalOAuthIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.user.UaaUser;
import org.cloudfoundry.identity.uaa.user.UaaUserPrototype;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.util.JwtTokenSignedByThisUAA;
import org.cloudfoundry.identity.uaa.util.LinkedMaskingMultiValueMap;
import org.cloudfoundry.identity.uaa.util.SessionUtils;
import org.cloudfoundry.identity.uaa.util.UaaStringUtils;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.dao.IncorrectResultSizeDataAccessException;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.util.StringUtils;
import org.springframework.web.client.HttpClientErrorException;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.net.URI;
import java.net.URISyntaxException;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.text.ParseException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collection;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;

import static java.util.Collections.emptyList;
import static java.util.Collections.singletonList;
import static java.util.Collections.singletonMap;
import static java.util.Objects.isNull;
import static java.util.stream.Collectors.toSet;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.OAUTH20;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.SUB;
import static org.cloudfoundry.identity.uaa.oauth.token.CompositeToken.ID_TOKEN;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_AUTHORIZATION_CODE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_JWT_BEARER;
import static org.cloudfoundry.identity.uaa.provider.AbstractExternalOAuthIdentityProviderDefinition.OAuthGroupMappingMode.AS_SCOPES;
import static org.cloudfoundry.identity.uaa.provider.AbstractExternalOAuthIdentityProviderDefinition.OAuthGroupMappingMode.EXPLICITLY_MAPPED;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.EMAIL_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.EMAIL_VERIFIED_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.FAMILY_NAME_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.GIVEN_NAME_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.GROUP_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.PHONE_NUMBER_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.USER_NAME_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.util.JwtTokenSignedByThisUAA.buildIdTokenValidator;
import static org.cloudfoundry.identity.uaa.util.UaaHttpRequestUtils.getInvitationOrigin;
import static org.cloudfoundry.identity.uaa.util.UaaHttpRequestUtils.getInvitedUserId;
import static org.cloudfoundry.identity.uaa.util.UaaHttpRequestUtils.isAcceptedInvitationAuthentication;
import static org.cloudfoundry.identity.uaa.util.UaaStringUtils.retainAllMatches;
import static org.springframework.http.HttpMethod.GET;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.util.StringUtils.hasLength;
import static org.springframework.util.StringUtils.hasText;

@Slf4j
public class ExternalOAuthAuthenticationManager extends ExternalLoginAuthenticationManager<ExternalOAuthAuthenticationManager.AuthenticationData> {

    private final RestTemplate trustingRestTemplate;
    private final RestTemplate nonTrustingRestTemplate;
    private final OidcMetadataFetcher oidcMetadataFetcher;
    private final TokenEndpointBuilder tokenEndpointBuilder;
    @Getter
    private final KeyInfoService keyInfoService;
    private final IdentityZoneManager identityZoneManager;
    private final boolean externalGroupsFromMappedAuthorities;
    private final IdpOutboundTrustCache trustCache;
    private final RestTemplateConfig restTemplateConfig;
    private AdminTokenNetworkPolicy adminTokenNetworkPolicy = AdminTokenNetworkPolicy.disabled();

    @Autowired
    public void setAdminTokenNetworkPolicy(AdminTokenNetworkPolicy policy) {
        Objects.requireNonNull(policy, "Administrative token network policy is required");
        this.adminTokenNetworkPolicy = policy;
    }

    public ExternalOAuthAuthenticationManager(
            IdentityProviderProvisioning providerProvisioning,
            IdentityZoneManager identityZoneManager,
            RestTemplate trustingRestTemplate,
            RestTemplate nonTrustingRestTemplate,
            TokenEndpointBuilder tokenEndpointBuilder,
            KeyInfoService keyInfoService,
            OidcMetadataFetcher oidcMetadataFetcher,
            boolean externalGroupsFromMappedAuthorities
    ) {
        this(providerProvisioning, identityZoneManager, trustingRestTemplate, nonTrustingRestTemplate,
                tokenEndpointBuilder, keyInfoService, oidcMetadataFetcher, externalGroupsFromMappedAuthorities,
                new IdpOutboundTrustCache(), RestTemplateConfig.createDefaults());
    }

    public ExternalOAuthAuthenticationManager(
            IdentityProviderProvisioning providerProvisioning,
            IdentityZoneManager identityZoneManager,
            RestTemplate trustingRestTemplate,
            RestTemplate nonTrustingRestTemplate,
            TokenEndpointBuilder tokenEndpointBuilder,
            KeyInfoService keyInfoService,
            OidcMetadataFetcher oidcMetadataFetcher,
            boolean externalGroupsFromMappedAuthorities,
            IdpOutboundTrustCache trustCache,
            RestTemplateConfig restTemplateConfig
    ) {
        super(providerProvisioning);
        this.identityZoneManager = identityZoneManager;
        this.trustingRestTemplate = trustingRestTemplate;
        this.nonTrustingRestTemplate = nonTrustingRestTemplate;
        this.tokenEndpointBuilder = tokenEndpointBuilder;
        this.keyInfoService = keyInfoService;
        this.oidcMetadataFetcher = oidcMetadataFetcher;
        this.externalGroupsFromMappedAuthorities = externalGroupsFromMappedAuthorities;
        this.trustCache = trustCache;
        this.restTemplateConfig = restTemplateConfig;
    }

    /**
     * Resolve the IdP trust for the received ID token:
     * <ol>
     *  <li>if an IdP trust exists with idp.config.issuer equal to the "iss" claim of the token, return it</li>
     *  <li>if the ID token is issued by UAA (e.g., when exchanging an ID token issued by UAA in a JWT bearer flow),
     *  build a trust entry containing the issuer and origin key and return it</li>
     *  <li>else: throw exception</li>
     * </ol>
     */
    public IdentityProvider resolveOriginProvider(String idToken) throws AuthenticationException {
        try {
            // determine value of issuer claim
            Map<String, Object> claims = parseClaimsFromIdTokenString(idToken);
            String issuer = (String) claims.get(ClaimConstants.ISS);
            if (!hasLength(issuer)) {
                throw new InsufficientAuthenticationException("Issuer is missing in id_token");
            }

            // 1. Check if there is an IdP with the 'iss' claim value equal to the 'issuer' field in its configuration
            try {
                return retrieveRegisteredIdentityProviderByIssuer(issuer);
            } catch (IncorrectResultSizeDataAccessException _) {
                logger.debug("No registered identity provider found for given issuer. Checking for uaa.");
            }

            // 2. If not, check if the token was issued by UAA (the issuer is the token endpoint of the current zone)
            if (idTokenWasIssuedByTheUaa(issuer)) {
                //3. If yes, handle origin correctly
                String originKey = (String) claims.get(ClaimConstants.ORIGIN);
                if (hasLength(originKey)) {
                    // build an "artificial" IdP configuration that has the token endpoint of the current zone as issuer
                    return buildInternalUaaIdpConfig(issuer, originKey);
                }
            }
            //All other cases: throw Exception
            throw new InsufficientAuthenticationException("Unable to map issuer, %s , to a single registered provider".formatted(issuer));
        } catch (IllegalArgumentException | JsonUtils.JsonUtilException _) {
            throw new InsufficientAuthenticationException("Unable to decode expected id_token");
        }
    }

    public IdentityProvider retrieveRegisteredIdentityProviderByIssuer(String issuer) {
        return ((ExternalOAuthProviderConfigurator) getProviderProvisioning()).retrieveByIssuer(issuer, identityZoneManager.getCurrentIdentityZoneId());
    }

    private Map<String, Object> parseClaimsFromIdTokenString(String idToken) {
        String claimsString = JwtHelper.decode(Optional.ofNullable(idToken).orElse("")).getClaims();
        return JsonUtils.readValue(claimsString, new TypeReference<>() {
        });
    }

    public boolean idTokenWasIssuedByTheUaa(String issuer) {
        return issuer.equals(tokenEndpointBuilder.getTokenEndpoint(identityZoneManager.getCurrentIdentityZone()));
    }

    private IdentityProvider buildInternalUaaIdpConfig(String issuer, String originKey) {
        OIDCIdentityProviderDefinition uaaOidcProviderConfig = new OIDCIdentityProviderDefinition();
        uaaOidcProviderConfig.setIssuer(issuer);
        Map<String, Object> userNameMapping = singletonMap(USER_NAME_ATTRIBUTE_NAME, USER_NAME_ATTRIBUTE_NAME);
        uaaOidcProviderConfig.setAttributeMappings(userNameMapping);
        IdentityProvider<OIDCIdentityProviderDefinition> uaaIdp = new IdentityProvider<>();
        uaaIdp.setOriginKey(originKey);
        uaaIdp.setConfig(uaaOidcProviderConfig);
        return uaaIdp;
    }

    @Override
    protected AuthenticationData getExternalAuthenticationDetails(final Authentication authentication) {
        final ExternalOAuthCodeToken codeToken = (ExternalOAuthCodeToken) authentication;

        // When the caller supplies an explicit origin (interactive browser callback: /login/callback/{origin}),
        // bind the presented id_token to that IdP's relying party (audience), for both self-referencing
        // (UAA-issued) and external issuers.
        // When origin is omitted (JWT Bearer/password-grant token exchange), the relying-party audience binding
        // is skipped for both: the token was minted for another client/purpose and the calling client has
        // already authenticated to /oauth/token directly.
        final boolean enforceRelyingPartyAudience = hasLength(codeToken.getOrigin());

        IdentityProvider provider = null;
        if (!hasLength(codeToken.getOrigin())) {
            provider = resolveOriginProvider(codeToken.getIdToken());
            codeToken.setOrigin(provider.getOriginKey());
        }

        final String origin = codeToken.getOrigin();

        if (provider == null) {
            try {
                provider = getProviderProvisioning().retrieveByOrigin(origin, identityZoneManager.getCurrentIdentityZoneId());
            } catch (EmptyResultDataAccessException _) {
                logger.info("No provider found for given origin");
                throw new InsufficientAuthenticationException("Could not resolve identity provider with given origin.");
            }
        }

        if (provider != null && provider.getConfig() instanceof AbstractExternalOAuthIdentityProviderDefinition config) {
            final AuthenticationData authenticationData = new AuthenticationData();
            authenticationData.setOrigin(origin);

            final Map<String, Object> claims = getClaimsFromToken(codeToken, provider, enforceRelyingPartyAudience);

            if (claims == null) {
                return null;
            }
            authenticationData.setClaims(claims);

            final Map<String, Object> attributeMappings = config.getAttributeMappings();

            /* determine the username according to the claim configured in the "user_name" attribute mapping
             * or fallback to the "sub" claim */
            final String userNameAttributePrefix = (String) attributeMappings.get(USER_NAME_ATTRIBUTE_NAME);
            final String username;
            if (hasText(userNameAttributePrefix)) {
                username = getMappedClaim(userNameAttributePrefix, USER_NAME_ATTRIBUTE_NAME, claims);
                logger.debug("Extracted username for claim: {} and username is: {}", userNameAttributePrefix, username);
            } else {
                username = getMappedClaim(null, SUB, claims);
                logger.debug("Extracted username for claim: {} and username is: {}", SUB, username);
            }
            if (!hasText(username)) {
                throw new InsufficientAuthenticationException("Unable to map claim to a username");
            }
            authenticationData.setUsername(username);

            // determine the external groups according to the claim configured in the "external_groups" attribute mapping
            List<SimpleGrantedAuthority> externalAuthorities = extractExternalOAuthUserAuthorities(attributeMappings, claims);

            /* apply allowlist if configured in the IdP
             * IMPORTANT: the allowlist is applied to the external groups, not the internal ones */
            externalAuthorities = filterOidcAuthorities(config, externalAuthorities);

            // evaluate group mapping according to the configured mode
            final OAuthGroupMappingMode groupMappingMode = Optional.ofNullable(config.getGroupMappingMode())
                    .orElse(EXPLICITLY_MAPPED);
            final List<SimpleGrantedAuthority> authorities = mapExternalGroups(groupMappingMode, externalAuthorities, codeToken.getOrigin());

            // set external and internal authorities and attribute mappings in authentication data
            authenticationData.setAuthorities(authorities);
            authenticationData.setExternalAuthorities(externalAuthorities);
            authenticationData.setAttributeMappings(new HashMap<>(attributeMappings));

            return authenticationData;
        }
        logger.debug("No identity provider found for origin:{} and zone:{}", origin, identityZoneManager.getCurrentIdentityZoneId());
        return null;
    }

    /**
     * Filter the external authorities based on the allowlist (potentially) configured in the IdP.
     *
     * @param idpConfig the IdP configuration (containing the allowlist)
     * @param externalAuthorities the external authorities extracted from the IdP token
     * @return the filtered external authorities
     */
    private static List<SimpleGrantedAuthority> filterOidcAuthorities(
            final ExternalIdentityProviderDefinition idpConfig,
            final List<SimpleGrantedAuthority> externalAuthorities
    ) {
        final List<String> allowlist = Optional.of(idpConfig.getExternalGroupsWhitelist()).orElse(emptyList());
        if (allowlist.isEmpty()) {
            // no or empty allowlist configured in IdP -> allow all groups
            return externalAuthorities;
        }

        final Set<String> authorities = externalAuthorities.stream().map(GrantedAuthority::getAuthority).collect(toSet());

        // intersect the external groups with the allowlist
        final Set<String> filteredAuthorities = retainAllMatches(authorities, allowlist);

        if (ObjectUtils.isNotEmpty(filteredAuthorities)) {
            log.debug("White listed external OIDC groups:'{}'", filteredAuthorities);
        }

        return filteredAuthorities.stream().map(SimpleGrantedAuthority::new).toList();
    }

    @Override
    protected void populateAuthenticationAttributes(UaaAuthentication authentication, Authentication request, AuthenticationData authenticationData) {
        Map<String, Object> claims = authenticationData.getClaims();
        if (claims != null) {
            if (claims.get("amr") != null) {
                final Collection<String> amrClaims = (Collection<String>) claims.get("amr");
                if (authentication.getAuthenticationMethods() == null) {
                    authentication.setAuthenticationMethods(new HashSet<>(amrClaims));
                } else {
                    authentication.getAuthenticationMethods().addAll(amrClaims);
                }
            }

            Object acr = claims.get(ClaimConstants.ACR);
            if (acr != null) {
                switch (acr) {
                    case Map acrMap -> {
                        Object values = acrMap.get("values");
                        switch (values) {
                            case Collection collection -> authentication.setAuthContextClassRef(new HashSet<>(collection));
                            case String[] strings -> authentication.setAuthContextClassRef(new HashSet<>(Arrays.asList(strings)));
                            case null, default -> log.debug("Unrecognized ACR claim[{}] for user_id: {}", values, authentication.getPrincipal().getId());
                        }
                    }
                    case String string -> authentication.setAuthContextClassRef(new HashSet<>(singletonList(string)));
                    case null, default -> log.debug("Unrecognized ACR claim[{}] for user_id: {}", acr, authentication.getPrincipal().getId());
                }
            }

            /* determine the user attributes from the IdP token according to the attribute mappings configured in the
             * IdP (must have the prefix "user.attribute.") */
            MultiValueMap<String, String> userAttributes = new LinkedMultiValueMap<>();
            log.debug("Mapping ExternalOAuth custom attributes");
            for (Map.Entry<String, Object> entry : authenticationData.getAttributeMappings().entrySet()) {
                final String uaaAttribute = entry.getKey();
                final Object externalIdpClaim = entry.getValue();
                if (uaaAttribute.startsWith(USER_ATTRIBUTE_PREFIX) && externalIdpClaim != null) {
                    String key = uaaAttribute.substring(USER_ATTRIBUTE_PREFIX.length());
                    Object values = claims.get(entry.getValue());
                    if (values != null) {
                        log.debug("Mapped ExternalOAuth attribute {} to {}", key, values);
                        switch (values) {
                            case List list -> {
                                List<String> strings = list.stream()
                                        .map(object -> Objects.toString(object, null))
                                        .toList();
                                userAttributes.put(key, strings);
                            }
                            case String string -> userAttributes.put(key, singletonList(string));
                            case null, default -> userAttributes.put(key, singletonList(values.toString()));
                        }
                    }
                }
            }
            authentication.setUserAttributes(userAttributes);

            List<SimpleGrantedAuthority> authoritiesForExternalGroups = externalGroupsFromMappedAuthorities
                    ? authenticationData.getAuthorities()
                    : authenticationData.getExternalAuthorities();
            authentication.setExternalGroups(
                    Optional.ofNullable(authoritiesForExternalGroups)
                            .orElse(emptyList())
                            .stream()
                            .map(GrantedAuthority::getAuthority)
                            .collect(toSet())
            );
        }
        if (authentication.getAuthenticationMethods() == null) {
            authentication.setAuthenticationMethods(new HashSet<>());
        }
        authentication.getAuthenticationMethods().add("oauth");
        ExternalOAuthCodeToken externalOAuthCodeToken = (ExternalOAuthCodeToken) request;
        if (externalOAuthCodeToken.getIdToken() != null) {
            authentication.setIdpIdToken(externalOAuthCodeToken.getIdToken());
        }

        // delegate to parent method -> persists user attributes and external groups if configured
        super.populateAuthenticationAttributes(authentication, request, authenticationData);
    }

    @Override
    protected List<String> getExternalUserAuthorities(UserDetails request, AuthenticationData authenticationData) {
        return new LinkedList<>();
    }

    @Override
    protected UaaUser getUser(Authentication request, AuthenticationData authenticationData) {
        if (authenticationData != null) {

            String emailClaim = (String) authenticationData.getAttributeMappings().get(EMAIL_ATTRIBUTE_NAME);
            String givenNameClaim = (String) authenticationData.getAttributeMappings().get(GIVEN_NAME_ATTRIBUTE_NAME);
            String familyNameClaim = (String) authenticationData.getAttributeMappings().get(FAMILY_NAME_ATTRIBUTE_NAME);
            String phoneClaim = (String) authenticationData.getAttributeMappings().get(PHONE_NUMBER_ATTRIBUTE_NAME);
            Object emailVerifiedClaim = authenticationData.getAttributeMappings().get(EMAIL_VERIFIED_ATTRIBUTE_NAME);

            Map<String, Object> claims = authenticationData.getClaims();

            String username = authenticationData.getUsername();
            String givenName = getMappedClaim(givenNameClaim, "given_name", claims);
            String familyName = getMappedClaim(familyNameClaim, "family_name", claims);
            String phoneNumber = getMappedClaim(phoneClaim, "phone_number", claims);
            String email = getMappedClaim(emailClaim, "email", claims);
            Object verifiedObj = claims.get(emailVerifiedClaim == null ? "email_verified" : emailVerifiedClaim);
            boolean verified = verifiedObj instanceof Boolean b ? b : false;

            if (!StringUtils.hasText(email)) {
                email = generateEmailIfNullOrEmpty(username, authenticationData.getOrigin());
            }

            log.debug("Returning user data for username:{}, email:{}", username, email);

            return new UaaUser(
                    new UaaUserPrototype()
                            .withEmail(email)
                            .withGivenName(givenName)
                            .withFamilyName(familyName)
                            .withPhoneNumber(phoneNumber)
                            .withModified(new Date())
                            .withUsername(username)
                            .withPassword("")
                            .withAuthorities(authenticationData.getAuthorities())
                            .withCreated(new Date())
                            .withOrigin(authenticationData.getOrigin())
                            .withExternalId((String) authenticationData.getClaims().get(SUB))
                            .withVerified(verified)
                            .withZoneId(identityZoneManager.getCurrentIdentityZoneId())
                            .withSalt(null)
                            .withPasswordLastModified(null));
        }
        log.debug("Authenticate data is missing, unable to return user");
        return null;
    }

    private String getMappedClaim(String externalName, String internalName, Map<String, Object> claims) {
        String claimName = isNull(externalName) ? internalName : externalName;
        Object claimObject = claims.get(claimName);

        if (isNull(claimObject)) {
            return null;
        }
        if (claimObject instanceof String string) {
            return string;
        }
        if (claimObject instanceof Collection<?> collection) {
            Set<String> entry = collection.stream().filter(String.class::isInstance).map(String.class::cast).collect(toSet());
            if (entry.size() == 1) {
                return entry.stream().findFirst().orElse(null);
            } else if (entry.isEmpty()) {
                return null;
            } else {
                log.warn("Claim mapping for {} attribute is ambiguous. ({}) ", claimName, entry.size());
                throw new BadCredentialsException("Claim mapping for " + internalName + " attribute is ambiguous");
            }
        }
        log.warn("Claim attribute {} cannot be mapped because of invalid type {} ", claimName, claimObject.getClass().getSimpleName());
        throw new BadCredentialsException("External token attribute " + claimName + " cannot be mapped to user attribute " + internalName);
    }

    private List<SimpleGrantedAuthority> extractExternalOAuthUserAuthorities(Map<String, Object> attributeMappings, Map<String, Object> claims) {
        // determine the claims that are configured to contain the groups in the token obtained from the IdP
        List<String> groupNames = new LinkedList<>();
        if (attributeMappings.get(GROUP_ATTRIBUTE_NAME) instanceof String string) {
            groupNames.add(string);
        } else if (attributeMappings.get(GROUP_ATTRIBUTE_NAME) instanceof Collection collection) {
            groupNames.addAll(collection);
        }
        log.debug("Extracting ExternalOAuth group names:{}", groupNames);

        // extract the values from the claims
        Set<String> scopes = new HashSet<>();
        for (String g : groupNames) {
            Object roles = claims.get(g);
            if (roles instanceof String string) {
                scopes.addAll(Arrays.asList(string.split(",")));
            } else if (roles instanceof Collection collection) {
                scopes.addAll(collection);
            }
        }

        return scopes.stream().map(SimpleGrantedAuthority::new).toList();
    }

    @Override
    protected UaaUser userAuthenticated(Authentication request, UaaUser userFromRequest, UaaUser userFromDb, AuthenticationData authenticationData) {
        boolean userModified = false;
        boolean isInvitationAcceptance = isAcceptedInvitationAuthentication();
        String email = userFromRequest.getEmail();
        log.debug("ExternalOAuth user authenticated:{}", email);
        if (isInvitationAcceptance) {
            if (!Objects.equals(authenticationData.getOrigin(), getInvitationOrigin())) {
                throw new BadCredentialsException("OAuth identity provider does not match the invited identity provider.");
            }
            String invitedUserId = getInvitedUserId();
            log.debug("ExternalOAuth user accepted invitation, user_id:{}", invitedUserId);
            userFromDb = new UaaUser(getUserDatabase().retrieveUserPrototypeById(invitedUserId));
            if (email != null && !email.equalsIgnoreCase(userFromDb.getEmail())) {
                throw new BadCredentialsException("OAuth User email mismatch. Authenticated email doesn't match invited email.");
            }

            publish(new InvitedUserAuthenticatedEvent(userFromDb));
            userFromDb = new UaaUser(getUserDatabase().retrieveUserPrototypeById(invitedUserId));
        }

        boolean isRegisteredIdpAuthentication = isRegisteredIdpAuthentication(request);

        //we must check and see if the email address has changed between authentications
        if (haveUserAttributesChanged(userFromDb, userFromRequest) && isRegisteredIdpAuthentication) {
            log.debug("User attributed have changed, updating them.");
            userFromDb = userFromDb.modifyAttributes(email,
                            userFromRequest.getGivenName(),
                            userFromRequest.getFamilyName(),
                            userFromRequest.getPhoneNumber(),
                            userFromRequest.getExternalId(),
                            userFromDb.isVerified() || userFromRequest.isVerified())
                    .modifyUsername(userFromRequest.getUsername());
            userModified = true;
        }

        if (isRegisteredIdpAuthentication) {
            ExternalGroupAuthorizationEvent event = new ExternalGroupAuthorizationEvent(userFromDb, userModified, userFromRequest.getAuthorities(), true);
            publish(event);
        }
        return getUserDatabase().retrieveUserById(userFromDb.getId());
    }

    private boolean isRegisteredIdpAuthentication(Authentication request) {
        String idToken = ((ExternalOAuthCodeToken) request).getIdToken();
        if (idToken == null) {
            return true;
        }
        Map<String, Object> claims = parseClaimsFromIdTokenString(idToken);
        String issuer = (String) claims.get(ClaimConstants.ISS);
        if (idTokenWasIssuedByTheUaa(issuer)) {
            try {
                // check if the UAA Identity Zone is registered as an external Idp of itself
                retrieveRegisteredIdentityProviderByIssuer(issuer);
                return true;
            } catch (IncorrectResultSizeDataAccessException _) {
                return false;
            }
        } else {
            return true;
        }
    }

    @Override
    protected boolean isAddNewShadowUser(final String origin) {
        IdentityProvider<?> provider = getProviderProvisioning().retrieveByOrigin(origin, identityZoneManager.getCurrentIdentityZoneId());
        if (provider.getConfig() instanceof AbstractExternalOAuthIdentityProviderDefinition<?> config) {
            return config.isAddShadowUserOnLogin();
        }
        return false;
    }

    public RestTemplate getRestTemplate(IdentityProvider<?> identityProvider) {
        AbstractExternalOAuthIdentityProviderDefinition<?> config =
                (AbstractExternalOAuthIdentityProviderDefinition<?>) identityProvider.getConfig();
        return trustCache.resolveRestTemplate(identityProvider.getId(), config.getCaCertificates(), config.isSkipSslValidation(),
                restTemplateConfig.timeout, restTemplateConfig.timeout, restTemplateConfig, trustingRestTemplate, nonTrustingRestTemplate);
    }

    protected String getResponseType(AbstractExternalOAuthIdentityProviderDefinition config) {
        if (RawExternalOAuthIdentityProviderDefinition.class.isAssignableFrom(config.getClass())) {
            if ("signed_request".equals(config.getResponseType())) {
                return "signed_request";
            } else if ("code".equals(config.getResponseType())) {
                return "code";
            } else {
                return "token";
            }
        } else if (OIDCIdentityProviderDefinition.class.isAssignableFrom(config.getClass())) {
            return ID_TOKEN;
        } else {
            throw new IllegalArgumentException("Unknown type for provider.");
        }
    }

    protected <T extends AbstractExternalOAuthIdentityProviderDefinition<T>> Map<String, Object> getClaimsFromToken(
            ExternalOAuthCodeToken codeToken,
            final IdentityProvider<T> identityProvider
    ) {
        return getClaimsFromToken(codeToken, identityProvider, true);
    }

    protected <T extends AbstractExternalOAuthIdentityProviderDefinition<T>> Map<String, Object> getClaimsFromToken(
            ExternalOAuthCodeToken codeToken,
            final IdentityProvider<T> identityProvider,
            final boolean enforceRelyingPartyAudience
    ) {
        String tokenFieldName = getTokenFieldName(identityProvider.getConfig());
        String token = getTokenFromCode(codeToken, identityProvider);
        if ("access_token".equals(tokenFieldName) && token != null && OAUTH20.equals(identityProvider.getType())) {
            codeToken.setAccessToken(token);
        } else {
            codeToken.setIdToken(token);
        }
        return getClaimsFromToken(token, identityProvider, enforceRelyingPartyAudience);
    }

    protected <T extends AbstractExternalOAuthIdentityProviderDefinition<T>> Map<String, Object> getClaimsFromToken(
            String idToken,
            final IdentityProvider<T> identityProvider
    ) {
        return getClaimsFromToken(idToken, identityProvider, true);
    }

    protected <T extends AbstractExternalOAuthIdentityProviderDefinition<T>> Map<String, Object> getClaimsFromToken(
            String idToken,
            final IdentityProvider<T> identityProvider,
            final boolean enforceRelyingPartyAudience
    ) {
        log.debug("Extracting claims from id_token");
        if (idToken == null) {
            log.debug("id_token is null, no claims returned.");
            return null;
        }

        final T config = identityProvider.getConfig();

        if ("signed_request".equals(config.getResponseType())) {
            String secret = config.getRelyingPartySecret();
            if (log.isDebugEnabled()) {
                log.debug("Validating signed_request: {}", UaaStringUtils.getCleanedUserControlString(idToken));
            }
            //split request into signature and data
            String[] signedRequests = idToken.split("\\.", 2);
            //parse signature
            String signature = signedRequests[0];
            //parse data and convert to json object
            String data = signedRequests[1];
            Map<String, Object> jsonData;
            try {
                jsonData = JsonUtils.readValue(new String(Base64.getUrlDecoder().decode(data), StandardCharsets.UTF_8), new TypeReference<>() {
                });
                //check signature algorithm
                final var algorithm = Optional.ofNullable(jsonData)
                        .map(it -> it.get("algorithm"))
                        .orElse(null);
                if (!"HMAC-SHA256".equals(algorithm)) {
                    log.debug("Missing or unknown algorithm was used to sign request! No claims returned.");
                    return null;
                }
                // check if data is signed correctly using constant-time comparison
                try {
                    byte[] expectedMac = Base64.getUrlDecoder().decode(hmacSignAndEncode(signedRequests[1], secret));
                    byte[] suppliedMac = Base64.getUrlDecoder().decode(signature);
                    if (!MessageDigest.isEqual(expectedMac, suppliedMac)) {
                        log.debug("Signature is not correct, possibly the data was tampered with! No claims returned.");
                        return null;
                    }
                } catch (Exception _) {
                    log.debug("Failed to validate signature due to encoding or computation error! No claims returned.");
                    return null;
                }
                return jsonData;
            } catch (Exception e) {
                log.error("Exception", e);
                return null;
            }
        } else if ("code".equals(config.getResponseType())
                && RawExternalOAuthIdentityProviderDefinition.class.isAssignableFrom(config.getClass())
                && config.getUserInfoUrl() != null) {
            RawExternalOAuthIdentityProviderDefinition narrowedConfig = (RawExternalOAuthIdentityProviderDefinition) config;

            HttpHeaders headers = new HttpHeaders();
            headers.add("Authorization", "Bearer " + idToken);
            headers.add("Accept", "application/json");

            URI requestUri;
            HttpEntity<Object> requestEntity = new HttpEntity<>(headers);
            try {
                requestUri = narrowedConfig.getUserInfoUrl().toURI();
            } catch (URISyntaxException exc) {
                log.error("Invalid user info URI configured: <{}>", narrowedConfig.getUserInfoUrl(), exc);
                return null;
            }

            log.debug("Performing token check with url:{}", requestUri);
            ResponseEntity<Map<String, Object>> responseEntity =
                    getRestTemplate(identityProvider)
                            .exchange(requestUri, GET, requestEntity,
                                    new ParameterizedTypeReference<>() {
                                    }
                            );
            log.debug("Request completed with status:{}", responseEntity.getStatusCode());
            return responseEntity.getBody();
        } else {
            JwtTokenSignedByThisUAA jwtToken = validateToken(idToken, config, enforceRelyingPartyAudience);
            log.debug("Decoding id_token");
            Jwt decodeIdToken = jwtToken.getJwt();
            log.debug("Deserializing id_token claims");

            Map<String, Object> claims = JsonUtils.readValue(decodeIdToken.getClaims(), new TypeReference<>() {
            });
            
            if (config instanceof OIDCIdentityProviderDefinition) {
                String nonceKey = SessionUtils.nonceParameterAttributeKeyForIdp(identityProvider.getOriginKey());
                String expectedNonce = getSessionValue(nonceKey);
                if (StringUtils.hasText(expectedNonce)) {
                    Object tokenNonceObj = claims.get("nonce");
                    String tokenNonce = tokenNonceObj instanceof String ? (String) tokenNonceObj : null;
                    if (!expectedNonce.equals(tokenNonce)) {
                        throw new InvalidTokenException("ID token nonce does not match session nonce");
                    }
                    clearSessionValue(nonceKey);
                }
            }
            
            return claims;
        }
    }

    protected String hmacSignAndEncode(String data, String key) {
        try {
            UaaMacSigner macSigner = new UaaMacSigner(key);
            return macSigner.sign(new JWSHeader(JWSAlgorithm.HS256), data.getBytes(StandardCharsets.UTF_8)).toString();
        } catch (JOSEException e) {
            throw new IllegalArgumentException(e);
        }
    }

    /**
     * Resolves the registered identity provider from the token's {@code iss} claim,
     * verifies the JWT signature against that provider's keys, and checks expiry.
     *
     * <p>Intended for callers (e.g. {@code TokenExchangeGranter}) that need independent
     * verification of a {@code subject_token} without going through the full authentication
     * pipeline. Like other machine-to-machine token-exchange flows, this is exempt from the
     * relying-party audience check (see {@link #getExternalAuthenticationDetails}).
     *
     * @param idToken the JWT to verify
     * @return the verified and expiry-checked {@link JWTClaimsSet}
     * @throws InsufficientAuthenticationException if the issuer cannot be mapped to a registered provider
     * @throws InvalidTokenException               if the signature or expiry checks fail
     * @throws AccessDeniedException               if administrative subject-token use is prohibited
     */
    public JWTClaimsSet verifySubjectToken(String idToken) {
        IdentityProvider provider = resolveOriginProvider(idToken);
        if (!(provider.getConfig() instanceof AbstractExternalOAuthIdentityProviderDefinition config)) {
            throw new InsufficientAuthenticationException("Unable to map issuer to a registered OAuth/OIDC provider");
        }
        try {
            return validateToken(idToken, config, false).getJwt().getClaimSet();
        } catch (InvalidTokenException | AccessDeniedException e) {
            throw e;
        } catch (RuntimeException e) {
            throw new InvalidTokenException("Unable to verify subject_token", e);
        }
    }

    private JwtTokenSignedByThisUAA validateToken(
            String idToken,
            AbstractExternalOAuthIdentityProviderDefinition config,
            boolean enforceRelyingPartyAudience
    ) {
        log.debug("Validating id_token");

        JwtTokenSignedByThisUAA jwtToken;

        if (tokenEndpointBuilder.getTokenEndpoint(identityZoneManager.getCurrentIdentityZone()).equals(config.getIssuer())) {
            List<SignatureVerifier> signatureVerifiers = getTokenKeyForUaaOrigin();
            // the token must be issued by this zone: a zone without keys of its own verifies with the keys of the
            // default zone, so the signature alone does not tell which zone issued the token
            jwtToken = buildIdTokenValidator(idToken, new ChainedSignatureVerifier(signatureVerifiers), keyInfoService)
                    .checkIssuer(config.getIssuer());
            if (enforceRelyingPartyAudience && hasText(config.getRelyingPartyId())) {
                // an explicitly registered self-referencing OIDC IdP must still bind the id_token
                // to its own relying party for an interactive login, otherwise any token signed by
                // this UAA instance (issued to any client, for any purpose) would be accepted as
                // this IdP's id_token. Machine-to-machine token exchanges (JWT Bearer grant,
                // password grant with an id_token) are exempt: they already authenticate the
                // calling client to /oauth/token directly, and deliberately chain tokens minted for
                // other clients in the same zone/origin.
                jwtToken.checkAudience(config.getRelyingPartyId());
            }
        } else {
            JsonWebKeySet<JsonWebKey> tokenKeyFromOAuth = getTokenKeyFromOAuth(config);
            jwtToken = buildIdTokenValidator(idToken, new ChainedSignatureVerifier(tokenKeyFromOAuth), keyInfoService)
                    .checkIssuer(!hasLength(config.getIssuer()) ? config.getTokenUrl().toString() : config.getIssuer());
            if (enforceRelyingPartyAudience && hasText(config.getRelyingPartyId())) {
                // same machine-to-machine exemption as the self-referencing branch above: an
                // externally-issued token presented to the interactive callback
                // (/login/callback/{origin}) must still be bound to this IdP's own relying party,
                // but a JWT Bearer grant, password grant with an id_token, or token exchange
                // deliberately presents a token minted for another client/purpose and already
                // authenticates the calling client to /oauth/token directly.
                jwtToken.checkAudience(config.getRelyingPartyId());
            }
        }
        jwtToken.checkExpiry();
        // Assertions and exchange subject tokens are credentials, even when output scopes are ordinary.
        // This validation path is not used for introspection subjects.
        adminTokenNetworkPolicy.checkClaims(JsonUtils.readValueAsMap(jwtToken.getJwt().getClaims()));
        return jwtToken;
    }

    protected List<SignatureVerifier> getTokenKeyForUaaOrigin() {
        Map<String, KeyInfo> keys = keyInfoService.getKeys();
        return keys.values().stream()
                .map(KeyInfo::getVerifier)
                .toList();
    }

    public JsonWebKeySet<JsonWebKey> getTokenKeyFromOAuth(AbstractExternalOAuthIdentityProviderDefinition config) {

        String tokenKey = config.getTokenKey();
        if (StringUtils.hasText(tokenKey)) {
            return JsonWebKeyHelper.parseConfiguration(tokenKey);
        }
        try {
            return oidcMetadataFetcher.fetchWebKeySet(config);
        } catch (OidcMetadataFetchingException e) {
            throw new InvalidTokenException(e.getMessage(), e);
        }
    }

    /**
     * Same keys as {@link #getTokenKeyFromOAuth(AbstractExternalOAuthIdentityProviderDefinition)} as a Nimbus
     * {@link JWKSet}, reusing the instance parsed when the remote key set was cached.
     */
    public JWKSet getJwkSetFromOAuth(AbstractExternalOAuthIdentityProviderDefinition config) throws ParseException {
        String tokenKey = config.getTokenKey();
        if (StringUtils.hasText(tokenKey)) {
            return JWKSet.parse(JsonWebKeyHelper.parseConfiguration(tokenKey).getKeySetMap());
        }
        try {
            return oidcMetadataFetcher.fetchJwkSet(config);
        } catch (OidcMetadataFetchingException e) {
            throw new InvalidTokenException(e.getMessage(), e);
        }
    }

    protected <T extends AbstractExternalOAuthIdentityProviderDefinition<T>> String getTokenFromCode(
            ExternalOAuthCodeToken codeToken,
            final IdentityProvider<T> provider
    ) {
        final T config = provider.getConfig();

        if (StringUtils.hasText(codeToken.getIdToken()) && ID_TOKEN.equals(getResponseType(config))) {
            log.debug("ExternalOAuthCodeToken contains id_token, not exchanging code.");
            return codeToken.getIdToken();
        }
        if (StringUtils.hasText(codeToken.getSignedRequest()) && "signed_request".equals(getResponseType(config))) {
            log.debug("ExternalOAuthCodeToken contains signed_request, not exchanging code.");
            return codeToken.getSignedRequest();
        }
        MultiValueMap<String, String> body = new LinkedMaskingMultiValueMap<>("code", "client_secret", "client_assertion");
        body.add("grant_type", GRANT_TYPE_AUTHORIZATION_CODE);
        body.add("response_type", getResponseType(config)); // not required by the Oauth 2.0 standard in this 'Access Token Request'
        body.add("code", codeToken.getCode());
        body.add("redirect_uri", codeToken.getRedirectUrl());
        // NOTE: the "state" body parameter is optional. We also are in
        // trouble here about how to obtain the correct 'httpSession' to use.
        // body.add("state", SessionUtils.getStateParam(RequestContextHolder...httpSession, SessionUtils.stateParameterAttributeKeyForIdp(codeToken.getOrigin())))

        log.debug("Adding new client_id and client_secret for token exchange");
        body.add("client_id", config.getRelyingPartyId());

        if (config instanceof OIDCIdentityProviderDefinition oidcIdentityProviderDefinition && oidcIdentityProviderDefinition.getAdditionalAuthzParameters() != null) {
            for (Map.Entry<String, String> entry : oidcIdentityProviderDefinition.getAdditionalAuthzParameters().entrySet()) {
                body.add(entry.getKey(), entry.getValue());
            }
        }

        HttpHeaders headers = new HttpHeaders();

        // no client-secret, switch to PKCE
        // https://docs.spring.io/spring-security/site/docs/5.3.1.RELEASE/reference/html5/#initiating-the-authorization-request
        if (config.getRelyingPartySecret() == null) {
            // no secret but jwtClientAuthentication
            if (config instanceof OIDCIdentityProviderDefinition oidcDefinition && ClientAuthentication.PRIVATE_KEY_JWT.equals(
                    ClientAuthentication.getCalculatedMethod(config.getAuthMethod(), false, oidcDefinition.getJwtClientAuthentication() != null))) {

                /* ensure that the dynamic lookup of the cert and/or key for private key JWT works for an alias IdP in a
                 * custom IdZ */
                final boolean allowDynamicValueLookupInCustomZone = hasText(provider.getAliasZid()) && hasText(provider.getAliasId());
                body = new JwtClientAuthentication(keyInfoService).getClientAuthenticationParameters(
                        body,
                        oidcDefinition,
                        allowDynamicValueLookupInCustomZone
                );
            }
        } else {
            if (config.isClientAuthInBody()) {
                body.add("client_secret", config.getRelyingPartySecret());
            } else {
                String clientAuthHeader = getClientAuthHeader(config);
                headers.add("Authorization", clientAuthHeader);
            }
        }
        if (ExternalOAuthProviderConfigurator.isPkceNeeded(config)) {
            // if session is expired or other issues in retrieving code_verifier, then flow fails with 401, which is expected
            body.add("code_verifier", getSessionValue(SessionUtils.codeVerifierParameterAttributeKeyForIdp(codeToken.getOrigin())));
        }
        headers.add("Accept", "application/json");

        URI requestUri;
        HttpEntity requestEntity = new HttpEntity<>(body, headers);
        try {
            requestUri = config.getTokenUrl().toURI();
        } catch (URISyntaxException e) {
            log.error("Invalid URI configured:{}", config.getTokenUrl(), e);
            return null;
        }

        log.debug("Performing token exchange with url:{} and request:{}", requestUri, body);
        // A configuration that skips SSL/TLS validation requires clobbering the rest template request factory
        // setup by the bean initializer.
        ResponseEntity<Map<String, String>> responseEntity =
                getRestTemplate(provider)
                        .exchange(requestUri,
                                HttpMethod.POST,
                                requestEntity,
                                new ParameterizedTypeReference<>() {
                                }
                        );
        log.debug("Request completed with status:{}", responseEntity.getStatusCode());
        return Optional.ofNullable(responseEntity.getBody()).map(resBody -> resBody.get(getTokenFieldName(config))).orElse(UaaStringUtils.EMPTY_STRING);
    }

    /**
     * Determine the mapped groups according to the group mapping mode configured in the IdP.
     */
    private List<SimpleGrantedAuthority> mapExternalGroups(
            final OAuthGroupMappingMode groupMappingMode,
            final List<SimpleGrantedAuthority> externalAuthorities,
            final String originKey
    ) {
        if (groupMappingMode == AS_SCOPES) {
            // propagate the external groups directly as scopes to the UAA token
            return new LinkedList<>(externalAuthorities);
        }

        // evaluate the external group mappings configured for the IdP
        return evaluateExternalGroupMappings(originKey, externalAuthorities);
    }

    private String getSessionValue(String value) {
        try {
            ServletRequestAttributes attr = (ServletRequestAttributes) RequestContextHolder.currentRequestAttributes();
            return (String) SessionUtils.getStateParam(attr.getRequest().getSession(false), value);
        } catch (Exception e) {
            log.warn("Failed to get session value for {}", value, e);
            return "";
        }
    }

    private void clearSessionValue(String value) {
        try {
            ServletRequestAttributes attr = (ServletRequestAttributes) RequestContextHolder.currentRequestAttributes();
            HttpSession session = attr.getRequest().getSession(false);
            if (session != null) {
                session.removeAttribute(value);
            }
        } catch (Exception e) {
            log.warn("Failed to clear session value for {}", value, e);
        }
    }

    private String getClientAuthHeader(AbstractExternalOAuthIdentityProviderDefinition config) {
        String clientAuth = Base64.getEncoder().encodeToString((config.getRelyingPartyId() + ":" + config.getRelyingPartySecret()).getBytes(StandardCharsets.UTF_8));
        return "Basic " + clientAuth;
    }

    private String getTokenFieldName(AbstractExternalOAuthIdentityProviderDefinition config) {
        String responseType = getResponseType(config);
        if ("code".equals(responseType) || "token".equals(responseType)) {
            return "access_token"; // Oauth 2.0
        }
        return responseType;
    }

    protected void fetchMetadataAndUpdateDefinition(OIDCIdentityProviderDefinition definition) {
        try {
            oidcMetadataFetcher.fetchMetadataAndUpdateDefinition(definition);
        } catch (OidcMetadataFetchingException e) {
            log.warn("OidcMetadataFetchingException", e);
        }
    }

    public IdentityProvider<OIDCIdentityProviderDefinition> getOidcProxyIdpForTokenExchange(HttpServletRequest request) {
        return retrieveTokenExchangeIdp(UaaLoginHint.parseRequestParameter(request.getParameter("login_hint")), getAllowedProviders());
    }

    public List<String> getAllowedProviders() {
        Authentication clientAuth = SecurityContextHolder.getContext().getAuthentication();
        if (clientAuth == null) {
            throw new BadCredentialsException("No client authentication found.");
        }
        return clientAuth.getPrincipal() instanceof UaaClient uaaClient && uaaClient.getAdditionalInformation() != null ?
            (List<String>) uaaClient.getAdditionalInformation().get(ClientConstants.ALLOWED_PROVIDERS) : null;
    }

    private IdentityProvider<OIDCIdentityProviderDefinition> retrieveTokenExchangeIdp(UaaLoginHint loginHint, List<String> allowedProviders) {
        String useOrigin = loginHint != null && loginHint.getOrigin() != null ? loginHint.getOrigin() : null;
        if (useOrigin != null) {
            try {
                IdentityProvider<?> retrievedByOrigin = getProviderProvisioning().retrieveByOrigin(useOrigin, identityZoneManager.getCurrentIdentityZoneId());
                if (retrievedByOrigin != null && retrievedByOrigin.isActive() && retrievedByOrigin.getOriginKey().equals(useOrigin)
                        && providerSupportsTokenExchange(retrievedByOrigin)
                        && (allowedProviders == null || allowedProviders.contains(useOrigin))) {
                    return (IdentityProvider<OIDCIdentityProviderDefinition>) retrievedByOrigin;
                }
            } catch (EmptyResultDataAccessException _) {
                // ignore
            }
        }
        return null;
    }

    private boolean providerSupportsTokenExchange(IdentityProvider provider) {
        if (OriginKeys.OIDC10.equals(provider.getType()) && provider.getConfig() instanceof OIDCIdentityProviderDefinition oidcProviderDefinition) {
            return Optional.ofNullable(oidcProviderDefinition.isTokenExchangeEnabled()).orElse(false);
        }
        return false;
    }

    public String oidcJwtBearerGrant(UaaAuthenticationDetails details,
                                     IdentityProvider<OIDCIdentityProviderDefinition> identityProvider,
                                     String assertion) {
        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        params.add("assertion", assertion);
        try {
            return oauthTokenRequest(details, identityProvider, GRANT_TYPE_JWT_BEARER, params);
        } catch (HttpClientErrorException e) {
            UsernamePasswordAuthenticationToken authenticationToken = new UsernamePasswordAuthenticationToken(identityProvider.getOriginKey(), assertion);
            authenticationToken.setDetails(details);
            publish(new IdentityProviderAuthenticationFailureEvent(authenticationToken, "jwt-bearer-proxy: " + identityProvider.getOriginKey(), OriginKeys.OIDC10, identityZoneManager.getCurrentIdentityZoneId()));
            throw new BadCredentialsException(e.getResponseBodyAsString(), e);
        }
    }

    public String oauthTokenRequest(UaaAuthenticationDetails details, final IdentityProvider<OIDCIdentityProviderDefinition> identityProvider,
                                String grantType, MultiValueMap<String, String> additionalParameters) {
        final OIDCIdentityProviderDefinition config = identityProvider.getConfig();

        //Token per RestCall
        URL tokenUrl = config.getTokenUrl();
        String clientId = config.getRelyingPartyId();
        String clientSecret = config.getRelyingPartySecret();
        if (clientId == null) {
            throw new ProviderConfigurationException("External OpenID Connect provider configuration is missing relyingPartyId.");
        }
        if (clientSecret == null && config.getJwtClientAuthentication() == null && config.getAuthMethod() == null) {
            throw new ProviderConfigurationException("External OpenID Connect provider configuration is missing relyingPartySecret, jwtClientAuthentication or authMethod.");
        }
        if (tokenUrl == null) {
            fetchMetadataAndUpdateDefinition(config);
            tokenUrl = Optional.ofNullable(config.getTokenUrl()).orElseThrow(() -> new ProviderConfigurationException("External OpenID Connect metadata is missing after discovery update."));
        }
        String calcAuthMethod = ClientAuthentication.getCalculatedMethod(config.getAuthMethod(), clientSecret != null, config.getJwtClientAuthentication() != null);
        RestTemplate rt = getRestTemplate(identityProvider);

        HttpHeaders headers = new HttpHeaders();
        headers.setAccept(singletonList(APPLICATION_JSON));
        headers.setContentType(MediaType.APPLICATION_FORM_URLENCODED);
        MultiValueMap<String, String> params = new LinkedMultiValueMap<>(additionalParameters);

        if (ClientAuthentication.PRIVATE_KEY_JWT.equals(calcAuthMethod)) {
            /* ensure that the dynamic lookup of the cert and/or key for private key JWT works for an alias IdP in a
             * custom IdZ */
            final boolean allowDynamicValueLookupInCustomZone = hasText(identityProvider.getAliasZid()) && hasText(identityProvider.getAliasId());
            params = new JwtClientAuthentication(getKeyInfoService())
                    .getClientAuthenticationParameters(params, config, allowDynamicValueLookupInCustomZone);
        } else if (ClientAuthentication.secretNeeded(calcAuthMethod)) {
            String auth = clientId + ":" + clientSecret;
            headers.add("Authorization", "Basic " + Base64.getEncoder().encodeToString(auth.getBytes(StandardCharsets.UTF_8)));
        } else {
            params.add(AbstractClientParametersAuthenticationFilter.CLIENT_ID, clientId);
        }
        if (config.isSetForwardHeader() && details != null) {
            if (details.getOrigin() != null) {
                headers.add("X-Forwarded-For", details.getOrigin());
            }
        }
        params.add("grant_type", grantType);
        params.add("response_type", ID_TOKEN);
        if (ObjectUtils.isNotEmpty(config.getScopes())) {
            params.add("scope", String.join(" ", config.getScopes()));
        }

        List<Prompt> prompts = config.getPrompts();
        List<String> promptsToInclude = new ArrayList<>();
        if (prompts != null) {
            for (Prompt prompt : prompts) {
                if ("username".equals(prompt.getName()) || "password".equals(prompt.getName()) || "passcode".equals(prompt.getName())) {
                    continue;
                }
                promptsToInclude.add(prompt.getName());
            }
        }
        if (details != null) {
            for (String prompt : promptsToInclude) {
                String[] values = details.getParameterMap().get(prompt);
                if (values == null || values.length != 1 || !hasText(values[0])) {
                    continue; //No single value given, skip this parameter
                }
                params.add(prompt, values[0]);
            }
        }


        HttpEntity<MultiValueMap<String, String>> request = new HttpEntity<>(params, headers);
        String idToken = null;
        ResponseEntity<Map<String, String>> tokenResponse = rt.exchange(tokenUrl.toString(), HttpMethod.POST, request, new ParameterizedTypeReference<>() {});

        if (tokenResponse.hasBody()) {
            Map<String, String> body = tokenResponse.getBody();
            idToken = body != null ? body.get(ID_TOKEN) : null;
        }
        return idToken;
    }

    @Data
    @EqualsAndHashCode(callSuper = true)
    protected static class AuthenticationData extends ExternalAuthenticationDetails {
        private Map<String, Object> claims;
        private String username;

        /**
         * The internal authorities after group mapping has been applied.
         */
        private List<SimpleGrantedAuthority> authorities;

        /**
         * The external authorities as provided in the IdP token, before group mapping and after the group allowlist
         * is applied.
         */
        private List<SimpleGrantedAuthority> externalAuthorities;

        /**
         * The attribute mappings configured in the IdP that was used for authentication.
         */
        private Map<String, Object> attributeMappings;
    }
}
