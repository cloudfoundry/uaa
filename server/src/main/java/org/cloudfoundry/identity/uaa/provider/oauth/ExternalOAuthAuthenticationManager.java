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

import com.fasterxml.jackson.core.type.TypeReference;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import org.apache.commons.codec.binary.Base64;
import org.apache.commons.lang3.ObjectUtils;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthentication;
import org.cloudfoundry.identity.uaa.authentication.manager.ExternalGroupAuthorizationEvent;
import org.cloudfoundry.identity.uaa.authentication.manager.ExternalLoginAuthenticationManager;
import org.cloudfoundry.identity.uaa.authentication.manager.InvitedUserAuthenticatedEvent;
import org.cloudfoundry.identity.uaa.constants.ClientAuthentication;
import org.cloudfoundry.identity.uaa.oauth.KeyInfo;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoService;
import org.cloudfoundry.identity.uaa.oauth.TokenEndpointBuilder;
import org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKey;
import org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKeyHelper;
import org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKeySet;
import org.cloudfoundry.identity.uaa.oauth.jwt.ChainedSignatureVerifier;
import org.cloudfoundry.identity.uaa.oauth.jwt.SignatureVerifier;
import org.cloudfoundry.identity.uaa.oauth.jwt.Jwt;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtClientAuthentication;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtHelper;
import org.cloudfoundry.identity.uaa.oauth.jwt.UaaMacSigner;
import org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants;
import org.cloudfoundry.identity.uaa.provider.AbstractExternalOAuthIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.IdentityProviderProvisioning;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.RawExternalOAuthIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.user.UaaUser;
import org.cloudfoundry.identity.uaa.user.UaaUserPrototype;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.util.JwtTokenSignedByThisUAA;
import org.cloudfoundry.identity.uaa.util.LinkedMaskingMultiValueMap;
import org.cloudfoundry.identity.uaa.util.SessionUtils;
import org.cloudfoundry.identity.uaa.util.UaaStringUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.core.ParameterizedTypeReference;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.dao.IncorrectResultSizeDataAccessException;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidTokenException;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import org.springframework.util.StringUtils;
import org.springframework.web.client.RestTemplate;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import javax.servlet.http.HttpSession;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Collectors;

import static java.util.Collections.emptyList;
import static java.util.Objects.isNull;
import static java.util.Optional.of;
import static java.util.Optional.ofNullable;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.OAUTH20;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.SUB;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_AUTHORIZATION_CODE;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.EMAIL_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.EMAIL_VERIFIED_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.FAMILY_NAME_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.GIVEN_NAME_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.GROUP_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.PHONE_NUMBER_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.USER_NAME_ATTRIBUTE_NAME;
import static org.cloudfoundry.identity.uaa.util.JwtTokenSignedByThisUAA.buildIdTokenValidator;
import static org.cloudfoundry.identity.uaa.util.UaaHttpRequestUtils.isAcceptedInvitationAuthentication;
import static org.cloudfoundry.identity.uaa.util.UaaStringUtils.retainAllMatches;
import static org.springframework.http.HttpMethod.GET;
import static org.springframework.util.StringUtils.hasText;
import static org.springframework.util.StringUtils.isEmpty;

public class ExternalOAuthAuthenticationManager extends ExternalLoginAuthenticationManager<ExternalOAuthAuthenticationManager.AuthenticationData> {

    public static Logger logger = LoggerFactory.getLogger(ExternalOAuthAuthenticationManager.class);

    private final RestTemplate trustingRestTemplate;
    private final RestTemplate nonTrustingRestTemplate;
    private final OidcMetadataFetcher oidcMetadataFetcher;
    private TokenEndpointBuilder tokenEndpointBuilder;
    private KeyInfoService keyInfoService;

    //origin is per thread during execution
    private final ThreadLocal<String> origin = ThreadLocal.withInitial(() -> "unknown");

    public ExternalOAuthAuthenticationManager(IdentityProviderProvisioning providerProvisioning,
                                              RestTemplate trustingRestTemplate,
                                              RestTemplate nonTrustingRestTemplate,
                                              TokenEndpointBuilder tokenEndpointBuilder,
                                              KeyInfoService keyInfoService,
                                              OidcMetadataFetcher oidcMetadataFetcher) {
        super(providerProvisioning);
        this.trustingRestTemplate = trustingRestTemplate;
        this.nonTrustingRestTemplate = nonTrustingRestTemplate;
        this.tokenEndpointBuilder = tokenEndpointBuilder;
        this.keyInfoService = keyInfoService;
        this.oidcMetadataFetcher = oidcMetadataFetcher;
    }

    @Override
    public String getOrigin() {
        //origin is per thread during execution
        return origin.get();
    }

    @Override
    public void setOrigin(String origin) {
        this.origin.set(origin);
    }

    public IdentityProvider resolveOriginProvider(String idToken) throws AuthenticationException {
        try {
            Map<String, Object> claims = parseClaimsFromIdTokenString(idToken);
            String issuer = (String) claims.get(ClaimConstants.ISS);
            if (isEmpty(issuer)) {
                throw new InsufficientAuthenticationException("Issuer is missing in id_token");
            }
            //1. Check if issuer is registered provider
            try {
                return retrieveRegisteredIdentityProviderByIssuer(issuer);
            } catch (IncorrectResultSizeDataAccessException x) {
                logger.debug("No registered identity provider found for given issuer. Checking for uaa.");
            }
            //2. If not, check if issuer is self
            if (idTokenWasIssuedByTheUaa(issuer)) {
                //3. If yes, handle origin correctly
                String originKey = (String) claims.get(ClaimConstants.ORIGIN);
                if (!isEmpty(originKey)) {
                    return buildInternalUaaIdpConfig(issuer, originKey);
                }
            }
            //All other cases: throw Exception
            throw new InsufficientAuthenticationException(String.format("Unable to map issuer, %s , to a single registered provider", issuer));
        } catch (IllegalArgumentException | JsonUtils.JsonUtilException x) {
            throw new InsufficientAuthenticationException("Unable to decode expected id_token");
        }
    }

    public IdentityProvider retrieveRegisteredIdentityProviderByIssuer(String issuer) {
        return ((ExternalOAuthProviderConfigurator) getProviderProvisioning()).retrieveByIssuer(issuer, IdentityZoneHolder.get().getId());
    }

    private Map<String, Object> parseClaimsFromIdTokenString(String idToken) {
        String claimsString = JwtHelper.decode(ofNullable(idToken).orElse("")).getClaims();
        return JsonUtils.readValue(claimsString, new TypeReference<Map<String, Object>>() {});
    }

    public boolean idTokenWasIssuedByTheUaa(String issuer) {
        return issuer.equals(tokenEndpointBuilder.getTokenEndpoint(IdentityZoneHolder.get()));
    }

    private IdentityProvider buildInternalUaaIdpConfig(String issuer, String originKey) {
        OIDCIdentityProviderDefinition uaaOidcProviderConfig = new OIDCIdentityProviderDefinition();
        uaaOidcProviderConfig.setIssuer(issuer);
        Map<String, Object> userNameMapping = Collections.singletonMap(USER_NAME_ATTRIBUTE_NAME, USER_NAME_ATTRIBUTE_NAME);
        uaaOidcProviderConfig.setAttributeMappings(userNameMapping);
        IdentityProvider<OIDCIdentityProviderDefinition> uaaIdp = new IdentityProvider<>();
        uaaIdp.setOriginKey(originKey);
        uaaIdp.setConfig(uaaOidcProviderConfig);
        return uaaIdp;
    }

    @Override
    public AuthenticationData getExternalAuthenticationDetails(Authentication authentication) {
        IdentityProvider provider = null;
        ExternalOAuthCodeToken codeToken = (ExternalOAuthCodeToken) authentication;

        // When the caller supplies an explicit origin (interactive browser callback: /login/callback/{origin}),
        // bind the presented id_token to that IdP's relying party (audience).
        // When origin is omitted (JWT Bearer/password-grant token exchange), skip the relying-party audience
        // binding for self-referencing (UAA-issued) tokens to allow the intended token-chaining behavior.
        boolean enforceRelyingPartyAudience = !isEmpty(codeToken.getOrigin());

        if (isEmpty(codeToken.getOrigin())) {
            provider = resolveOriginProvider(codeToken.getIdToken());
            codeToken.setOrigin(provider.getOriginKey());
        }

        setOrigin(codeToken.getOrigin());
        if (provider == null) {
            try {
                provider = getProviderProvisioning().retrieveByOrigin(getOrigin(), IdentityZoneHolder.get().getId());
            } catch (EmptyResultDataAccessException e) {
                logger.info("No provider found for given origin");
                throw new InsufficientAuthenticationException("Could not resolve identity provider with given origin.");
            }
        }

        if (provider != null && provider.getConfig() instanceof AbstractExternalOAuthIdentityProviderDefinition config) {
            AuthenticationData authenticationData = new AuthenticationData();

            Map<String, Object> claims = getClaimsFromToken(codeToken, provider, enforceRelyingPartyAudience);

            if (claims == null) {
                return null;
            }
            authenticationData.setClaims(claims);

            Map<String, Object> attributeMappings = config.getAttributeMappings();

            String userNameAttributePrefix = (String) attributeMappings.get(USER_NAME_ATTRIBUTE_NAME);
            String username;
            if (hasText(userNameAttributePrefix)) {
                username = getMappedClaim(userNameAttributePrefix, USER_NAME_ATTRIBUTE_NAME, claims);
                logger.debug(String.format("Extracted username for claim: %s and username is: %s", userNameAttributePrefix, username));
            } else {
                username = getMappedClaim(null, SUB, claims);
                logger.debug(String.format("Extracted username for claim: %s and username is: %s", SUB, username));
            }
            if (!hasText(username)) {
                throw new InsufficientAuthenticationException("Unable to map claim to a username");
            }

            authenticationData.setUsername(username);

            List<SimpleGrantedAuthority> oidcAuthorities = extractExternalOAuthUserAuthorities(attributeMappings, claims);
            oidcAuthorities = filterOidcAuthorities(config, oidcAuthorities);
            List<? extends GrantedAuthority> authorities;
            AbstractExternalOAuthIdentityProviderDefinition.OAuthGroupMappingMode groupMappingMode = config.getGroupMappingMode() != null ?
                 config.getGroupMappingMode() : AbstractExternalOAuthIdentityProviderDefinition.OAuthGroupMappingMode.EXPLICITLY_MAPPED;
            switch (groupMappingMode) {
                case AS_SCOPES:
                    authorities = new LinkedList<>(oidcAuthorities);
                    break;
                case EXPLICITLY_MAPPED:
                default:
                    authorities = mapAuthorities(codeToken.getOrigin(), oidcAuthorities);
                    break;
            }
            authenticationData.setAuthorities(authorities); //the filter should apply to external authorities - not internal
            authenticationData.setExternalAuthorities(oidcAuthorities);
            ofNullable(attributeMappings).ifPresent(map -> authenticationData.setAttributeMappings(new HashMap<>(map)));
            return authenticationData;
        }
        logger.debug("No identity provider found for origin:"+getOrigin()+" and zone:"+IdentityZoneHolder.get().getId());
        return null;
    }

    private static List<? extends GrantedAuthority> filterOidcAuthorities(AbstractExternalOAuthIdentityProviderDefinition<? extends ExternalIdentityProviderDefinition> definition, List<? extends GrantedAuthority> oidcAuthorities) {
        List<String> whiteList = of(definition.getExternalGroupsWhitelist()).orElse(emptyList());
        if (whiteList.isEmpty()) {
            return oidcAuthorities;
        } else {
            Set<String> authorities = oidcAuthorities.stream().map(s -> s.getAuthority()).collect(Collectors.toSet());
            Set<String> result = retainAllMatches(authorities, whiteList);
            if (ObjectUtils.isNotEmpty(result)) {
                logger.debug(String.format("White listed external OIDC groups:'%s'", result));
            }
            return result.stream().map(SimpleGrantedAuthority::new).toList();
        }
    }

    @Override
    protected void populateAuthenticationAttributes(UaaAuthentication authentication, Authentication request, AuthenticationData authenticationData) {
        Map<String, Object> claims = authenticationData.getClaims();
        if (claims != null) {
            if (claims.get("amr") != null) {
                if (authentication.getAuthenticationMethods()==null) {
                    authentication.setAuthenticationMethods(new HashSet<>((Collection<String>) claims.get("amr")));
                } else {
                    authentication.getAuthenticationMethods().addAll((Collection<String>) claims.get("amr"));
                }
            }

            Object acr = claims.get(ClaimConstants.ACR);
            if (acr != null) {
                if (acr instanceof Map acrMap) {
                    Object values = acrMap.get("values");
                    if (values instanceof Collection collection) {
                        authentication.setAuthContextClassRef(new HashSet<>(collection));
                    } else if (values instanceof String[] strings) {
                        authentication.setAuthContextClassRef(new HashSet<>(Arrays.asList(strings)));
                    } else {
                        logger.debug("Unrecognized ACR claim[{}] for user_id: {}", values, authentication.getPrincipal().getId());
                    }
                } else if (acr instanceof String string) {
                    authentication.setAuthContextClassRef(new HashSet<>(Collections.singletonList(string)));
                } else {
                    logger.debug("Unrecognized ACR claim[{}] for user_id: {}", acr, authentication.getPrincipal().getId());
                }
            }
            MultiValueMap<String, String> userAttributes = new LinkedMultiValueMap<>();
            logger.debug("Mapping ExternalOAuth custom attributes");
            for (Map.Entry<String, Object> entry : authenticationData.getAttributeMappings().entrySet()) {
                if (entry.getKey().startsWith(USER_ATTRIBUTE_PREFIX) && entry.getValue() != null) {
                    String key = entry.getKey().substring(USER_ATTRIBUTE_PREFIX.length());
                    Object values = claims.get(entry.getValue());
                    if (values != null) {
                        logger.debug("Mapped ExternalOAuth attribute {} to {}", key, values);
                        if (values instanceof List list) {
                            List<String> strings = (List<String>) list.stream()
                                .map(object -> Objects.toString(object, null))
                                .toList();
                            userAttributes.put(key, strings);
                        } else if (values instanceof String string) {
                            userAttributes.put(key, Collections.singletonList(string));
                        } else {
                            userAttributes.put(key, Collections.singletonList(values.toString()));
                        }
                    }
                }
            }
            authentication.setUserAttributes(userAttributes);
            authentication.setExternalGroups(
                ofNullable(
                        authenticationData.getExternalAuthorities()
                )
                .orElse(emptyList())
                .stream()
                .map(GrantedAuthority::getAuthority)
                .collect(Collectors.toSet())
            );
        }
        if (authentication.getAuthenticationMethods()==null) {
            authentication.setAuthenticationMethods(new HashSet<>());
        }
        authentication.getAuthenticationMethods().add("oauth");
        ExternalOAuthCodeToken externalOAuthCodeToken = (ExternalOAuthCodeToken) request;
        if (externalOAuthCodeToken.getIdToken() != null) {
        	authentication.setIdpIdToken(externalOAuthCodeToken.getIdToken());
        }
        super.populateAuthenticationAttributes(authentication, request, authenticationData);
    }

    @Override
    protected List<String> getExternalUserAuthorities(UserDetails request) {
        return super.getExternalUserAuthorities(request);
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
            String givenName =  getMappedClaim(givenNameClaim, "given_name", claims);
            String familyName = getMappedClaim(familyNameClaim, "family_name", claims);
            String phoneNumber = getMappedClaim(phoneClaim, "phone_number", claims);
            String email = getMappedClaim(emailClaim, "email",claims);
            Object verifiedObj = claims.get(emailVerifiedClaim == null ? "email_verified" : emailVerifiedClaim);
            boolean verified =  verifiedObj instanceof Boolean ? (Boolean)verifiedObj: false;

            if (!StringUtils.hasText(email)) {
                email = generateEmailIfNullOrEmpty(username);
            }

            logger.debug(String.format("Returning user data for username:%s, email:%s", username, email));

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
                    .withOrigin(getOrigin())
                    .withExternalId((String) authenticationData.getClaims().get(SUB))
                    .withVerified(verified)
                    .withZoneId(IdentityZoneHolder.get().getId())
                    .withSalt(null)
                    .withPasswordLastModified(null));
        }
        logger.debug("Authenticate data is missing, unable to return user");
        return null;
    }

    private String getMappedClaim(String externalName, String internalName, Map<String, Object> claims) {
        String claimName = isNull(externalName) ? internalName : externalName;
        Object claimObject = claims.get(claimName);

        if (isNull(claimObject)) {
            return null;
        }
        if (claimObject instanceof String) {
            return (String) claimObject;
        }
        if (claimObject instanceof Collection) {
            Set<String> entry = ((Collection<?>) claimObject).stream().filter(String.class::isInstance).map(String.class::cast).collect(Collectors.toSet());
            if (entry.size() == 1 ) {
                return entry.stream().collect(Collectors.toList()).get(0);
            } else if (entry.isEmpty()) {
                return null;
            } else {
                logger.warn("Claim mapping for {} attribute is ambiguous. ({}) ", claimName, entry.size());
                throw new BadCredentialsException("Claim mapping for " + internalName + " attribute is ambiguous");
            }
        }
        logger.warn("Claim attribute {} cannot be mapped because of invalid type {} ", claimName, claimObject.getClass().getSimpleName());
        throw new BadCredentialsException("External token attribute " + claimName + " cannot be mapped to user attribute " + internalName);
    }

    private List<SimpleGrantedAuthority> extractExternalOAuthUserAuthorities(Map<String, Object> attributeMappings, Map<String, Object> claims) {
        List<String> groupNames = new LinkedList<>();
        if (attributeMappings.get(GROUP_ATTRIBUTE_NAME) instanceof String string) {
            groupNames.add(string);
        } else if (attributeMappings.get(GROUP_ATTRIBUTE_NAME) instanceof Collection collection) {
            groupNames.addAll(collection);
        }
        logger.debug("Extracting ExternalOAuth group names:"+groupNames);

        Set<String> scopes = new HashSet<>();
        for (String g : groupNames) {
            Object roles = claims.get(g);
            if (roles instanceof String string) {
                scopes.addAll(Arrays.asList(string.split(",")));
            } else if (roles instanceof Collection collection) {
                scopes.addAll(collection);
            }
        }

        List<SimpleGrantedAuthority> authorities = new ArrayList<>();
        for (String scope : scopes) {
            authorities.add(new SimpleGrantedAuthority(scope));
        }

        return authorities;
    }

    @Override
    protected UaaUser userAuthenticated(Authentication request, UaaUser userFromRequest, UaaUser userFromDb) {
        boolean userModified = false;
        boolean is_invitation_acceptance = isAcceptedInvitationAuthentication();
        String email = userFromRequest.getEmail();
        logger.debug("ExternalOAuth user authenticated:"+email);
        if (is_invitation_acceptance) {
            String invitedUserId = (String) RequestContextHolder.currentRequestAttributes().getAttribute("user_id", RequestAttributes.SCOPE_SESSION);
            logger.debug("ExternalOAuth user accepted invitation, user_id:"+invitedUserId);
            userFromDb = new UaaUser(getUserDatabase().retrieveUserPrototypeById(invitedUserId));
            if (email != null) {
                if (!email.equalsIgnoreCase(userFromDb.getEmail())) {
                    throw new BadCredentialsException("OAuth User email mismatch. Authenticated email doesn't match invited email.");
                }
            }
            publish(new InvitedUserAuthenticatedEvent(userFromDb));
            userFromDb = new UaaUser(getUserDatabase().retrieveUserPrototypeById(invitedUserId));
        }

        boolean isRegisteredIdpAuthentication = isRegisteredIdpAuthentication(request);

        //we must check and see if the email address has changed between authentications
        if (haveUserAttributesChanged(userFromDb, userFromRequest) && isRegisteredIdpAuthentication) {
            logger.debug("User attributed have changed, updating them.");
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
            } catch (IncorrectResultSizeDataAccessException e) {
                return false;
            }
        } else {
            return true;
        }
    }

    @Override
    protected boolean isAddNewShadowUser() {
        if (!super.isAddNewShadowUser()) {
            return false;
        }
        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> provider = getProviderProvisioning().retrieveByOrigin(getOrigin(), IdentityZoneHolder.get().getId());
        return provider.getConfig().isAddShadowUserOnLogin();
    }

    public RestTemplate getRestTemplate(AbstractExternalOAuthIdentityProviderDefinition config) {
        if (config.isSkipSslValidation()) {
            return trustingRestTemplate;
        } else {
            return nonTrustingRestTemplate;
        }
    }

    protected String getResponseType(AbstractExternalOAuthIdentityProviderDefinition config) {
        if (RawExternalOAuthIdentityProviderDefinition.class.isAssignableFrom(config.getClass())) {
            if ("signed_request".equals(config.getResponseType()))
                return "signed_request";
            else if ("code".equals(config.getResponseType()))
                return "code";
            else
                return "token";
        } else if (OIDCIdentityProviderDefinition.class.isAssignableFrom(config.getClass())) {
            return "id_token";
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
        logger.debug("Extracting claims from id_token");
        if (idToken == null) {
            logger.debug("id_token is null, no claims returned.");
            return null;
        }

        final T config = identityProvider.getConfig();

        if ("signed_request".equals(config.getResponseType())) {
            String secret = config.getRelyingPartySecret();
            logger.debug("Validating signed_request: {}", UaaStringUtils.getCleanedUserControlString(idToken));
            //split request into signature and data
            String[] signedRequests = idToken.split("\\.", 2);
            //parse signature
            String signature = signedRequests[0];
            //parse data and convert to json object
            String data = signedRequests[1];
            Map<String, Object> jsonData = null;
            try {
                jsonData = JsonUtils.readValue(new String(Base64.decodeBase64(data), StandardCharsets.UTF_8), new TypeReference<Map<String,Object>>() {});
                //check signature algorithm
                if(!jsonData.get("algorithm").equals("HMAC-SHA256")) {
                    logger.debug("Unknown algorithm was used to sign request! No claims returned.");
                    return null;
                }
                //check if data is signed correctly
                if(!hmacSignAndEncode(signedRequests[1], secret).equals(signature)) {
                    logger.debug("Signature is not correct, possibly the data was tampered with! No claims returned.");
                    return null;
                }
                //logger.debug("Deserializing id_token claims: " + decodeIdToken.getClaims());
                return jsonData;
            } catch (Exception e) {
                logger.error("Exception", e);
                return null;
            }
        } else if ("code".equals(config.getResponseType())
                && RawExternalOAuthIdentityProviderDefinition.class.isAssignableFrom(config.getClass())
                && ((RawExternalOAuthIdentityProviderDefinition) config).getUserInfoUrl() != null) {
            RawExternalOAuthIdentityProviderDefinition narrowedConfig = (RawExternalOAuthIdentityProviderDefinition) config;

            HttpHeaders headers = new HttpHeaders();
            headers.add("Authorization", "Bearer " + idToken);
            headers.add("Accept", "application/json");

            URI requestUri;
            HttpEntity<Object> requestEntity = new HttpEntity<>(headers);
            try {
                requestUri = narrowedConfig.getUserInfoUrl().toURI();
            } catch (URISyntaxException exc) {
                logger.error("Invalid user info URI configured: <" + narrowedConfig.getUserInfoUrl() + ">", exc);
                return null;
            }

            logger.debug(String.format("Performing token check with url:%s", requestUri));
            ResponseEntity<Map<String, Object>> responseEntity =
                getRestTemplate(config)
                    .exchange(requestUri, GET, requestEntity,
                              new ParameterizedTypeReference<Map<String, Object>>() {
                              }
                    );
            logger.debug(String.format("Request completed with status:%s", responseEntity.getStatusCode()));
            return responseEntity.getBody();
        } else {
            JwtTokenSignedByThisUAA jwtToken = validateToken(idToken, config, enforceRelyingPartyAudience);
            logger.debug("Decoding id_token");
            Jwt decodeIdToken = jwtToken.getJwt();
            logger.debug("Deserializing id_token claims");

            Map<String, Object> claims = JsonUtils.readValue(decodeIdToken.getClaims(), new TypeReference<Map<String, Object>>() {});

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

    private JwtTokenSignedByThisUAA validateToken(
            String idToken,
            AbstractExternalOAuthIdentityProviderDefinition config,
            boolean enforceRelyingPartyAudience
    ) {
        logger.debug("Validating id_token");

        JwtTokenSignedByThisUAA jwtToken;

        if (tokenEndpointBuilder.getTokenEndpoint(IdentityZoneHolder.get()).equals(config.getIssuer())) {
            List<SignatureVerifier> signatureVerifiers = getTokenKeyForUaaOrigin();
            jwtToken = buildIdTokenValidator(idToken, new ChainedSignatureVerifier(signatureVerifiers), keyInfoService);
            if (enforceRelyingPartyAudience && hasText(config.getRelyingPartyId())) {
                // an explicitly registered self-referencing OIDC IdP must still bind the id_token
                // to its own relying party for an interactive login, otherwise any token signed by
                // this UAA instance (issued to any client, for any purpose) would be accepted as
                // this IdP's id_token. Machine-to-machine token exchanges (JWT Bearer grant,
                // password grant with an id_token) are exempt: they already authenticate the
                // calling client to /oauth/token directly.
                jwtToken.checkAudience(config.getRelyingPartyId());
            }
        } else {
            JsonWebKeySet<JsonWebKey> tokenKeyFromOAuth = getTokenKeyFromOAuth(config);
            jwtToken = buildIdTokenValidator(idToken, new ChainedSignatureVerifier(tokenKeyFromOAuth), keyInfoService)
                .checkIssuer((isEmpty(config.getIssuer()) ? config.getTokenUrl().toString() : config.getIssuer()))
                .checkAudience(config.getRelyingPartyId());
        }
        return jwtToken.checkExpiry();
    }

    protected List<SignatureVerifier> getTokenKeyForUaaOrigin() {
        Map<String, KeyInfo> keys = keyInfoService.getKeys();
        return keys.values().stream()
          .map(i -> i.getVerifier())
          .collect(Collectors.toList());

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

    protected <T extends AbstractExternalOAuthIdentityProviderDefinition<T>> String getTokenFromCode(
            ExternalOAuthCodeToken codeToken,
            final IdentityProvider<T> provider
    ) {
        final T config = provider.getConfig();

        if (StringUtils.hasText(codeToken.getIdToken()) && "id_token".equals(getResponseType(config))) {
            logger.debug("ExternalOAuthCodeToken contains id_token, not exchanging code.");
            return codeToken.getIdToken();
        }
        if (StringUtils.hasText(codeToken.getSignedRequest()) && "signed_request".equals(getResponseType(config))) {
            logger.debug("ExternalOAuthCodeToken contains signed_request, not exchanging code.");
            return codeToken.getSignedRequest();
        }
        MultiValueMap<String, String> body = new LinkedMaskingMultiValueMap<>("code", "client_secret");
        body.add("grant_type", GRANT_TYPE_AUTHORIZATION_CODE);
        body.add("response_type", getResponseType(config)); // not required by the Oauth 2.0 standard in this 'Access Token Request'
        body.add("code", codeToken.getCode());
        body.add("redirect_uri", codeToken.getRedirectUrl());
        // NOTE: the "state" body parameter is optional. We also are in
        // trouble here about how to obtain the correct 'httpSession' to use.
//         body.add("state", SessionUtils.getStateParam(RequestContextHolder...httpSession, SessionUtils.stateParameterAttributeKeyForIdp(codeToken.getOrigin())));

        logger.debug("Adding new client_id and client_secret for token exchange");
        body.add("client_id", config.getRelyingPartyId());

        if (config instanceof OIDCIdentityProviderDefinition) {
            OIDCIdentityProviderDefinition oidcIdentityProviderDefinition = (OIDCIdentityProviderDefinition) config;
            if (oidcIdentityProviderDefinition.getAdditionalAuthzParameters() != null){
                for (Map.Entry<String, String> entry : oidcIdentityProviderDefinition.getAdditionalAuthzParameters().entrySet()) {
                    body.add(entry.getKey(), entry.getValue());
                }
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
                        (OIDCIdentityProviderDefinition) config,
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
            // if session is expired or other issues in retrieven code_verifier, then flow fails with 401, which is expected
            body.add("code_verifier", getSessionValue(SessionUtils.codeVerifierParameterAttributeKeyForIdp(codeToken.getOrigin())));
        }
        headers.add("Accept", "application/json");

        URI requestUri;
        HttpEntity requestEntity = new HttpEntity<>(body, headers);
        try {
            requestUri = config.getTokenUrl().toURI();
        } catch (URISyntaxException e) {
            logger.error("Invalid URI configured:"+config.getTokenUrl(), e);
            return null;
        }

        logger.debug(String.format("Performing token exchange with url:%s and request:%s", requestUri, body));
        // A configuration that skips SSL/TLS validation requires clobbering the rest template request factory
        // setup by the bean initializer.
        ResponseEntity<Map<String, String>> responseEntity =
            getRestTemplate(config)
                .exchange(requestUri,
                          HttpMethod.POST,
                          requestEntity,
                          new ParameterizedTypeReference<Map<String, String>>() {
                          }
                );
        logger.debug(String.format("Request completed with status:%s", responseEntity.getStatusCode()));
        return responseEntity.getBody() != null ? responseEntity.getBody().get(getTokenFieldName(config)) : UaaStringUtils.EMPTY_STRING;
    }

    private String getSessionValue(String value) {
        try {
            ServletRequestAttributes attr = (ServletRequestAttributes) RequestContextHolder.currentRequestAttributes();
            return (String) SessionUtils.getStateParam(attr.getRequest().getSession(false), value);
        } catch (Exception e) {
            logger.warn("Exception", e);
            return (String)"";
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
            logger.warn("Failed to clear session value for {}", value, e);
        }
    }

    private String getClientAuthHeader(AbstractExternalOAuthIdentityProviderDefinition config) {
        String clientAuth = new String(Base64.encodeBase64((config.getRelyingPartyId() + ":" + config.getRelyingPartySecret()).getBytes()));
        return "Basic " + clientAuth;
    }

    private String getTokenFieldName(AbstractExternalOAuthIdentityProviderDefinition config) {
        String responseType = getResponseType(config);
        if ("code".equals(responseType) || "token".equals(responseType)) {
            return "access_token"; // Oauth 2.0
        }
        return responseType;
    }

    public void setTokenEndpointBuilder(TokenEndpointBuilder tokenEndpointBuilder) {
        this.tokenEndpointBuilder = tokenEndpointBuilder;
    }

    public KeyInfoService getKeyInfoService() {
        return keyInfoService;
    }

    protected static class AuthenticationData {

        private Map<String, Object> claims;
        private String username;
        private List<? extends GrantedAuthority> authorities;
        private List<SimpleGrantedAuthority> externalAuthorities;
        private Map<String, Object> attributeMappings;

        public Map<String, Object> getAttributeMappings() {
            return attributeMappings;
        }

        public void setAttributeMappings(Map<String, Object> attributeMappings) {
            this.attributeMappings = attributeMappings;
        }

        public void setClaims(Map<String, Object> claims) {
            this.claims = claims;
        }

        public Map<String, Object> getClaims() {
            return claims;
        }

        public void setUsername(String username) {
            this.username = username;
        }

        public String getUsername() {
            return username;
        }

        public List<? extends GrantedAuthority> getAuthorities() {
            return authorities;
        }

        public void setAuthorities(List<? extends GrantedAuthority> authorities) {
            this.authorities = authorities;
        }

        public List<SimpleGrantedAuthority> getExternalAuthorities() {
            return externalAuthorities;
        }

        public void setExternalAuthorities(List<SimpleGrantedAuthority> externalAuthorities) {
            this.externalAuthorities = externalAuthorities;
        }
    }
}
