package com.broadcom.tanzu.uaa.token;

import com.fasterxml.jackson.core.type.TypeReference;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoService;
import org.cloudfoundry.identity.uaa.oauth.TokenEndpointBuilder;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidGrantException;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtHelper;
import org.cloudfoundry.identity.uaa.provider.AbstractIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.IdentityProviderProvisioning;
import org.cloudfoundry.identity.uaa.provider.oauth.ExternalOAuthCodeToken;
import org.cloudfoundry.identity.uaa.provider.oauth.OidcMetadataFetcher;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.web.client.RestTemplate;

import java.util.Map;
import java.util.stream.Collectors;

import static java.util.Optional.ofNullable;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.SUBJECT_TOKEN_TYPE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.TOKEN_TYPE_ID;
import static org.springframework.util.StringUtils.hasText;

public class TokenExchangeAuthenticationManager extends ExternalOAuthAuthenticationManager {
    public static final String CONFIG_ORIGIN_OVERRIDE = "origin_override";

    public TokenExchangeAuthenticationManager(
            IdentityProviderProvisioning providerProvisioning,
            RestTemplate trustingRestTemplate,
            RestTemplate nonTrustingRestTemplate,
            TokenEndpointBuilder tokenEndpointBuilder,
            KeyInfoService keyInfoService,
            OidcMetadataFetcher oidcMetadataFetcher
    ) {
        super(
                providerProvisioning,
                trustingRestTemplate,
                nonTrustingRestTemplate,
                tokenEndpointBuilder,
                keyInfoService,
                oidcMetadataFetcher
        );
    }

    @Override
    public AuthenticationData getExternalAuthenticationDetails(Authentication authentication) {
        ExternalOAuthCodeToken codeToken = (ExternalOAuthCodeToken) authentication;
        IdentityProvider provider = resolveOriginProvider(codeToken.getIdToken());

        codeToken.setOrigin(provider.getOriginKey());
        String currentOrigin = codeToken.getOrigin();
        String desiredOrigin = getOriginOverrideIfChanged(currentOrigin, codeToken);
        String[] subjectTokenTypes = codeToken.getUaaAuthenticationDetails().getParameterMap().get(SUBJECT_TOKEN_TYPE);
        if (subjectTokenTypes ==null || subjectTokenTypes.length == 0) {
            throw new InvalidGrantException("Missing subject_token_type");
        }
        String groupMapOrigin = TOKEN_TYPE_ID.equals(subjectTokenTypes[0]) ? desiredOrigin : currentOrigin;
        AuthenticationData authenticationData = super.getExternalAuthenticationDetails(authentication, provider, groupMapOrigin);

        if (!desiredOrigin.equals(currentOrigin)) {
            if (logger.isDebugEnabled()) {
                logger.debug(
                        String.format(
                                "User origin and groups have been rewritten for user '%s' " +
                                        "from origin='%s' to new origin='%s' using group map origin='%s'" +
                                        "internal groups='%s' and external groups='%s'",
                                authenticationData.getUsername(),
                                currentOrigin,
                                desiredOrigin,
                                groupMapOrigin,
                                authenticationData.getAuthorities().stream().map(GrantedAuthority::getAuthority).collect(Collectors.toSet()),
                                authenticationData.getExternalAuthorities().stream().map(SimpleGrantedAuthority::getAuthority).collect(Collectors.toSet())
                        )
                );
            }
            //set the new origin for user creation
            this.setOrigin(desiredOrigin);
        }

        return authenticationData;
    }

    protected String mapOrigin(
            ExternalOAuthCodeToken codeToken,
            Map<String, String> overrideConfig) {
        String tokenOrigin = findOriginClaim(codeToken.getIdToken());
        String newUserOrigin = overrideConfig.get(tokenOrigin);
        if (!hasText(newUserOrigin)) {
            throw new InsufficientAuthenticationException("Missing origin override mapping for token origin:" + tokenOrigin);
        }
        return newUserOrigin;
    }

    public String getOriginOverrideIfChanged(
            String currentOrigin,
            ExternalOAuthCodeToken codeToken
    ) {
        String desiredOrigin = currentOrigin;
        try {
            IdentityProvider provider = getProviderProvisioning()
                    .retrieveByOrigin(currentOrigin, IdentityZoneHolder.get().getId());
            AbstractIdentityProviderDefinition config = provider.getConfig();
            Map<String, Object> additionalConfiguration = config.getAdditionalConfiguration();
            if (additionalConfiguration == null || !additionalConfiguration.containsKey(CONFIG_ORIGIN_OVERRIDE)
            ) {
                //no origin override. return the existing origin
                return desiredOrigin;
            } else {
                //retrieve the origin.override parameter
                Map<String, String> overrideOrigin = (Map<String, String>) additionalConfiguration.get(CONFIG_ORIGIN_OVERRIDE);
                desiredOrigin = mapOrigin(codeToken, overrideOrigin);
                //ensure the override provider actually exists
                getProviderProvisioning().retrieveByOrigin(desiredOrigin, IdentityZoneHolder.get().getId());
            }
            return desiredOrigin;
        } catch (EmptyResultDataAccessException e) {
            logger.info("No provider found for given origin");
            throw new InsufficientAuthenticationException(
                    String.format("Could not resolve override identity provider with given origin of [%s]", desiredOrigin)
            );
        }
    }

    protected String findOriginClaim(String idToken) {
        String claimsString = JwtHelper.decode(ofNullable(idToken).orElse("")).getClaims();
        Map<String, Object> claims = JsonUtils.readValue(claimsString, new TypeReference<>() {
        });
        claims = ofNullable(claims).orElse(Map.of());
        String origin = (String) claims.get(OriginKeys.ORIGIN);
        if (!hasText(origin)) {
            throw new InsufficientAuthenticationException("Incoming token is missing 'origin' claim.");
        }
        return origin;
    }

    @Override
    public Authentication authenticate(Authentication authentication) {
        ExternalOAuthCodeToken token = (ExternalOAuthCodeToken) authentication;
        if (token.getIdToken() == null) {
            token = new ExternalOAuthCodeToken(
                    token.getCode(),
                    token.getOrigin(),
                    token.getRedirectUrl(),
                    token.getAccessToken(),
                    token.getAccessToken(),
                    token.getSignedRequest(),
                    token.getUaaAuthenticationDetails()
            );
        }
        return super.authenticate(token);
    }
}
