package org.cloudfoundry.identity.uaa.oauth.jwt;

import com.nimbusds.jose.Algorithm;
import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.BadJWSException;
import com.nimbusds.jose.proc.JWSKeySelector;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.proc.BadJWTException;
import com.nimbusds.jwt.proc.ConfigurableJWTProcessor;
import com.nimbusds.jwt.proc.DefaultJWTClaimsVerifier;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import org.cloudfoundry.identity.uaa.client.ClientJwtConfiguration;
import org.cloudfoundry.identity.uaa.oauth.KeyInfo;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoBuilder;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoService;
import org.cloudfoundry.identity.uaa.oauth.beans.ApplicationContextProvider;
import org.cloudfoundry.identity.uaa.oauth.client.ClientJwtCredential;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidTokenException;
import org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants;
import org.cloudfoundry.identity.uaa.oauth.token.Claims;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.oauth.ExternalOAuthAuthenticationManager;
import org.cloudfoundry.identity.uaa.provider.oauth.OidcMetadataFetcher;
import org.cloudfoundry.identity.uaa.provider.oauth.OidcMetadataFetchingException;
import org.cloudfoundry.identity.uaa.util.UaaStringUtils;
import org.cloudfoundry.identity.uaa.util.UaaUrlUtils;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManagerImpl;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.context.ApplicationContext;
import org.springframework.dao.DataRetrievalFailureException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.util.MultiValueMap;
import org.springframework.util.ObjectUtils;
import org.springframework.web.util.UriComponentsBuilder;

import java.net.MalformedURLException;
import java.net.URISyntaxException;
import java.text.ParseException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.cloudfoundry.identity.uaa.util.UaaStringUtils.getCleanedUserControlString;
import static org.cloudfoundry.identity.uaa.util.UaaStringUtils.isNotEmpty;

public class JwtClientAuthentication {

    public static final String GRANT_TYPE = "urn:ietf:params:oauth:client-assertion-type:jwt-bearer";
    public static final String CLIENT_ASSERTION = "client_assertion";
    public static final String CLIENT_ASSERTION_TYPE = "client_assertion_type";
    private static final Logger log = LoggerFactory.getLogger(JwtClientAuthentication.class);
    // the options of jwtClientAuthentication that are read for the client assertion
    private static final List<String> OPTIONS = List.of("kid", "key", "cert", "alg", "sub", "iss", "aud");
    // the options of the signing key, the only ones that can reference a property
    private static final List<String> REFERENCEABLE_OPTIONS = List.of("kid", "key", "cert", "alg");
    private static final List<String> REFERENCEABLE_PROPERTY_PREFIXES = List.of("jwt.client.", "global.jwk.");
    private static final Pattern PEM_PRIVATE_KEY = Pattern.compile("-----BEGIN [A-Z ]*PRIVATE KEY-----");
    private static final Pattern DYNAMIC_VALUE_PARAMETER_PATTERN = Pattern.compile("^\\$\\{(?<name>[\\w.\\-]++)(:++(?<default>[\\w:./=+\\-]++)*+)?}$");

    // no signature check with invalid algorithms
    private static final Set<Algorithm> NOT_SUPPORTED_ALGORITHMS = Set.of(Algorithm.NONE, JWSAlgorithm.HS256, JWSAlgorithm.HS384, JWSAlgorithm.HS512);
    private static final Set<String> JWT_RFC7523_CLAIMS = Set.of(ClaimConstants.ISS, ClaimConstants.SUB, ClaimConstants.AUD,
            ClaimConstants.EXPIRY_IN_SECONDS);
    private static final Set<String> JWT_OIDC_CLAIMS = Set.of(ClaimConstants.ISS, ClaimConstants.SUB, ClaimConstants.AUD,
            ClaimConstants.EXPIRY_IN_SECONDS, ClaimConstants.JTI);

    private final KeyInfoService keyInfoService;
    private final OidcMetadataFetcher oidcMetadataFetcher;
    private final ExternalOAuthAuthenticationManager externalOAuthAuthenticationManager;

    public JwtClientAuthentication(
            KeyInfoService keyInfoService) {
        this(keyInfoService, null, null);
    }

    public JwtClientAuthentication(KeyInfoService keyInfoService, OidcMetadataFetcher oidcMetadataFetcher, ExternalOAuthAuthenticationManager externalOAuthAuthenticationManager) {
        this.keyInfoService = keyInfoService;
        this.oidcMetadataFetcher = oidcMetadataFetcher;
        this.externalOAuthAuthenticationManager = externalOAuthAuthenticationManager;
    }

    public String getClientAssertion(final OIDCIdentityProviderDefinition config) {
        return getClientAssertion(config, false);
    }

    public String getClientAssertion(
            OIDCIdentityProviderDefinition config,
            final boolean allowDynamicValueLookupInCustomZone
    ) {
        HashMap<String, String> jwtClientConfiguration = Optional.ofNullable(getJwtClientConfigurationElements(config.getJwtClientAuthentication())).orElse(new HashMap<>());
        String relyingPartyId = config.getRelyingPartyId();
        failForReferencesNotAllowedInTheSigningKey(jwtClientConfiguration, relyingPartyId);
        String subject = readJwtClientOption("sub", jwtClientConfiguration.get("sub"), relyingPartyId, allowDynamicValueLookupInCustomZone, relyingPartyId);
        String issuer = readJwtClientOption("iss", jwtClientConfiguration.get("iss"), relyingPartyId, allowDynamicValueLookupInCustomZone, relyingPartyId);
        String audience = readJwtClientOption("aud", jwtClientConfiguration.get("aud"), config.getTokenUrl().toString(), allowDynamicValueLookupInCustomZone, relyingPartyId);
        String kid = readJwtClientOption("kid", jwtClientConfiguration.get("kid"), keyInfoService.getActiveKey().keyId(), allowDynamicValueLookupInCustomZone, relyingPartyId);
        Claims claims = new Claims();
        claims.setAud(Collections.singletonList(audience));
        claims.setSub(subject);
        claims.setIss(issuer);
        claims.setJti(UUID.randomUUID().toString().replace("-", ""));
        Instant now = Instant.now();
        claims.setIat((int) now.minusSeconds(60).getEpochSecond());
        claims.setExp(now.plusSeconds(240).getEpochSecond());
        KeyInfo signingKeyInfo = loadKeyInfo(keyInfoService, jwtClientConfiguration, kid, allowDynamicValueLookupInCustomZone, relyingPartyId);
        return signingKeyInfo.verifierCertificate().isPresent() ?
                JwtHelper.encodePlusX5t(claims.getClaimMap(), signingKeyInfo, signingKeyInfo.verifierCertificate().orElseThrow()).getEncoded() :
                JwtHelper.encode(claims.getClaimMap(), signingKeyInfo).getEncoded();
    }

    public MultiValueMap<String, String> getClientAuthenticationParameters(
            final MultiValueMap<String, String> params,
            final OIDCIdentityProviderDefinition config
    ) {
        return getClientAuthenticationParameters(params, config, false);
    }

    public MultiValueMap<String, String> getClientAuthenticationParameters(
            MultiValueMap<String, String> params,
            OIDCIdentityProviderDefinition config,
            final boolean allowDynamicValueLookupInCustomZone
    ) {
        if (Objects.isNull(config) || Objects.isNull(getJwtClientConfigurationElements(config.getJwtClientAuthentication()))) {
            return params;
        }
        if (!params.containsKey("client_id")) {
            params.add("client_id", config.getRelyingPartyId());
        }
        params.add(CLIENT_ASSERTION_TYPE, GRANT_TYPE);
        params.add(CLIENT_ASSERTION, getClientAssertion(config, allowDynamicValueLookupInCustomZone));
        return params;
    }

    private static HashMap<String, String> getJwtClientConfigurationElements(Object jwtClientAuthentication) {
        HashMap<String, String> jwtClientConfiguration = null;
        if (jwtClientAuthentication instanceof Boolean boolean1 && boolean1) {
            jwtClientConfiguration = new HashMap<>();
        } else if (jwtClientAuthentication instanceof HashMap) {
            jwtClientConfiguration = (HashMap<String, String>) jwtClientAuthentication;
        }
        return jwtClientConfiguration;
    }

    public boolean validateClientJwt(Map<String, String[]> requestParameters, ClientJwtConfiguration clientJwtConfiguration, String clientId) {
        if (GRANT_TYPE.equals(UaaStringUtils.getSafeParameterValue(requestParameters.get(CLIENT_ASSERTION_TYPE)))) {
            try {
                String clientAssertion = UaaStringUtils.getSafeParameterValue(requestParameters.get(CLIENT_ASSERTION));
                JWT clientJWT = parseClientAssertion(clientAssertion);
                JWTClaimsSet clientClaims = getJWTClaimsSet(clientJWT);
                // Check if OIDC compliant client_assertion: client_id (from request) == sub (client_assertion) == iss (client_assertion)
                if (clientId.equals(getClientIdOidcAssertion(clientClaims))) {
                    // Validate token according to private_key_jwt with OIDC
                    return clientId.equals(validateClientJWToken(clientJWT, oidcMetadataFetcher == null ? new JWKSet() :
                                    oidcMetadataFetcher.fetchJwkSet(clientJwtConfiguration),
                            JWT_OIDC_CLAIMS, clientId, clientId, keyInfoService.getTokenEndpointUrl()).getSubject());
                } else {
                    // Check if we found trust for private_key_jwt with RFC 7523. We allow client_id (from request) != sub (client_assertion)
                    ClientJwtCredential jwtFederation = getClientJwtFederation(clientJwtConfiguration, clientClaims);
                    if (jwtFederation != null) {
                        return validateFederatedClientJWT(clientJWT, clientClaims, jwtFederation);
                    }
                    throw new BadCredentialsException("Wrong client_assertion");
                }
            } catch (ParseException | URISyntaxException | InvalidTokenException | OidcMetadataFetchingException e) {
                throw new BadCredentialsException("Bad client_assertion", e);
            }
        }
        return false;
    }

    private static ClientJwtCredential getClientJwtFederation(ClientJwtConfiguration clientJwtConfiguration,
                                                              JWTClaimsSet clientClaims) {
        if (clientJwtConfiguration.getClientJwtCredentials() == null) {
            return null;
        }
        // The issuer is never pattern matched: it selects the key set the assertion is verified
        // against, so it is checked first and always verbatim.
        // Several credentials may match, in no stable order. One that names the asserted audience
        // must decide before one without, which expects the token endpoint instead; within either
        // group every candidate verifies identically, so the order no longer affects the outcome.
        return clientJwtConfiguration.getClientJwtCredentials().stream()
                .filter(e -> e.getIssuer().equals(clientClaims.getIssuer()))
                .filter(e -> e.matchesSubject(clientClaims.getSubject()))
                .filter(e -> isAudienceSupported(e.getAudience(), clientClaims.getAudience()))
                .min(Comparator.comparing((ClientJwtCredential e) -> e.getAudience() == null)
                        .thenComparing(ClientJwtCredential::isSubjectPattern))
                .orElse(null);
    }

    private static boolean isAudienceSupported(String audience, List<String> audList) {
        return audience == null || ObjectUtils.isEmpty(audList) || audList.contains(audience);
    }

    private static JWT parseClientAssertion(String clientAssertion) throws ParseException {
        return JWTParser.parse(clientAssertion);
    }

    private static JWTClaimsSet getJWTClaimsSet(JWT clientJWT) throws ParseException {
        return clientJWT != null ? clientJWT.getJWTClaimsSet() : null;
    }

    private static String getClientIdOidcAssertion(JWTClaimsSet clientToken) {
        if (clientToken != null && clientToken.getSubject() != null && clientToken.getIssuer() != null &&
                clientToken.getSubject().equals(clientToken.getIssuer()) && clientToken.getAudience() != null && clientToken.getJWTID() != null &&
                clientToken.getExpirationTime() != null) {
            // required claims, e.g. https://openid.net/specs/openid-connect-core-1_0.html#ClientAuthentication
            return clientToken.getSubject();
        }
        return null;
    }

    public static String getClientIdOidcAssertion(String clientAssertion) {
        try {
            return getClientIdOidcAssertion(getJWTClaimsSet(parseClientAssertion(clientAssertion)));
        } catch (ParseException e) {
            throw new BadCredentialsException("Bad client_assertion", e);
        }
    }

    // Validate federated client with RFC 7523
    private boolean validateFederatedClientJWT(JWT jwtAssertion, JWTClaimsSet clientClaims, ClientJwtCredential jwtFederation) throws OidcMetadataFetchingException, ParseException {
        try {
            JWKSet jwkSet = retrieveJwkSet(clientClaims);
            String expectedAud = Optional.ofNullable(jwtFederation.getAudience()).orElse(keyInfoService.getTokenEndpointUrl());
            // For a pattern credential the authorisation decision was already taken in
            // getClientJwtFederation, so bind the verifier to the subject actually asserted.
            // The assertion is still only accepted once its signature verifies against the key
            // set of the configured issuer, and 'sub' remains a required claim.
            String expectedSub = jwtFederation.isSubjectPattern() ? clientClaims.getSubject() : jwtFederation.getSubject();
            return validateClientJWToken(jwtAssertion, jwkSet, JWT_RFC7523_CLAIMS, expectedSub, jwtFederation.getIssuer(), expectedAud) != null;
        } catch (MalformedURLException | IllegalArgumentException | URISyntaxException _) {
            return false;
        }
    }

    private JWKSet getUaaJWKSet() throws ParseException {
        Map<String, KeyInfo> keyInfoMap = keyInfoService.getKeys();
        List<JWK> jwkList = new ArrayList<>(keyInfoMap.size());
        for (KeyInfo entry : keyInfoMap.values()) {
            jwkList.add(JWK.parse(entry.getJwkMap()));
        }
        return new JWKSet(jwkList);
    }

    private JWKSet getTrustedJwksSet(String issuer) throws OidcMetadataFetchingException, ParseException, MalformedURLException {
        OIDCIdentityProviderDefinition def = null;
        try {
            IdentityProvider<?> idp = externalOAuthAuthenticationManager.retrieveRegisteredIdentityProviderByIssuer(issuer);
            if (idp.getConfig() instanceof OIDCIdentityProviderDefinition oidcDefinition) {
                def = oidcDefinition;
            }
        } catch (DataRetrievalFailureException _) {
            // ignore, but retrieve trust by OIDC compliant issuer
        }
        if (def == null) {
            def = new OIDCIdentityProviderDefinition();
            def.setIssuer(issuer);
            def.setSkipSslValidation(false);
            // Allow only OIDC compliant issuer and create from it the so-called discovery URL, e.g., https://openid.net/specs/openid-connect-discovery-1_0.html
            if (!UaaUrlUtils.isUrl(issuer)) {
                throw new MalformedURLException(issuer + " is not a valid HTTP URL");
            }
            def.setDiscoveryUrl(UriComponentsBuilder.fromUriString(issuer).scheme("https").path("/.well-known/openid-configuration").build().toUri().toURL());
            oidcMetadataFetcher.fetchMetadataAndUpdateDefinition(def);
        }
        // fetch JSON Web Key Set now from trusted OIDCIdentityProviderDefinition or online
        return externalOAuthAuthenticationManager.getJwkSetFromOAuth(def);
    }

    private JWKSet retrieveJwkSet(JWTClaimsSet clientClaims) throws MalformedURLException, OidcMetadataFetchingException, ParseException {
        if (externalOAuthAuthenticationManager.idTokenWasIssuedByTheUaa(clientClaims.getIssuer())) {
            return getUaaJWKSet();
        } else {
            return getTrustedJwksSet(clientClaims.getIssuer());
        }
    }

    private JWTClaimsSet validateClientJWToken(JWT jwtAssertion, JWKSet jwkSet, Set<String> requiredClaims, String expectedSub, String expectIss, String expectedAud) {
        if (Optional.ofNullable(jwkSet).orElse(new JWKSet()).isEmpty()) {
            throw new BadCredentialsException("Bad empty jwk_set");
        }
        Algorithm algorithm = jwtAssertion.getHeader().getAlgorithm();
        if (!(algorithm instanceof JWSAlgorithm) || NOT_SUPPORTED_ALGORITHMS.contains(algorithm)) {
            throw new BadCredentialsException("Bad client_assertion algorithm");
        }
        JWKSource<SecurityContext> keySource = new ImmutableJWKSet<>(jwkSet);
        JWSKeySelector<SecurityContext> keySelector = new JWSVerificationKeySelector<>((JWSAlgorithm) algorithm, keySource);
        ConfigurableJWTProcessor<SecurityContext> jwtProcessor = new DefaultJWTProcessor<>();
        jwtProcessor.setJWSKeySelector(keySelector);

        JWTClaimsSet.Builder claimSetBuilder = new JWTClaimsSet.Builder().issuer(expectIss).subject(expectedSub);
        jwtProcessor.setJWTClaimsSetVerifier(new DefaultJWTClaimsVerifier<>(expectedAud, claimSetBuilder.build(), requiredClaims));

        try {
            return jwtProcessor.process(jwtAssertion, null);
        } catch (BadJWSException | BadJWTException jwtException) { // signature failed
            throw new BadCredentialsException("Unauthorized client_assertion", jwtException);
        } catch (BadJOSEException | JOSEException e) { // key resolution, structure of JWT failed
            throw new BadCredentialsException("Untrusted client_assertion", e);
        }
    }

    private static KeyInfo loadKeyInfo(
            KeyInfoService keyInfoService,
            HashMap<String, String> jwtClientConfiguration,
            String kid,
            final boolean allowDynamicValueLookupInCustomZone,
            String relyingPartyId
    ) {
        KeyInfo keyInfo;
        String signingKey = readJwtClientOption("key", jwtClientConfiguration.get("key"), null, allowDynamicValueLookupInCustomZone, relyingPartyId);
        if (signingKey == null) {
            keyInfo = Optional.ofNullable(keyInfoService.getKey(kid)).orElseThrow(() -> new BadCredentialsException("Missing requested signing key"));
        } else {
            String signingAlg = readJwtClientOption("alg", jwtClientConfiguration.get("alg"), JWSAlgorithm.RS256.getName(), allowDynamicValueLookupInCustomZone, relyingPartyId);
            String signingCert = readJwtClientOption("cert", jwtClientConfiguration.get("cert"), null, allowDynamicValueLookupInCustomZone, relyingPartyId);
            keyInfo = KeyInfoBuilder.build(kid, signingKey, UaaStringUtils.DEFAULT_UAA_URL, signingAlg, signingCert);
        }
        return keyInfo;
    }

    private static String readJwtClientOption(
            String option,
            String jwtClientOption,
            String defaultOption,
            final boolean allowDynamicValueLookupInCustomZone,
            String relyingPartyId
    ) {
        if (!isNotEmpty(jwtClientOption)) {
            return defaultOption;
        }
        // check if dynamic value means, a reference to another section in uaa yaml is defined
        Matcher matcher = getDynamicValueMatcher(jwtClientOption);
        if (!matcher.find()) {
            return jwtClientOption;
        }
        String propertyName = matcher.group("name");
        if (!isReferenceAllowed(option, propertyName)) {
            if (REFERENCEABLE_OPTIONS.contains(option)) {
                throw referenceNotAllowed(option, propertyName, relyingPartyId);
            }
            // sub, iss and aud keep their default
            logReferenceNotAllowed(option, propertyName, relyingPartyId);
            return defaultOption;
        }
        String referencedValue = getDynamicValue(matcher, allowDynamicValueLookupInCustomZone);
        if (referencedValue == null) {
            return getDefaultValue(matcher);
        }
        if ("key".equals(option) && !isPemPrivateKey(referencedValue)) {
            // any other value would be used as an HMAC secret
            log.warn("jwtClientAuthentication option [key] of the identity provider with relying party id [{}] in zone [{}] references the property [{}], which is not a PEM private key",
                    getCleanedUserControlString(relyingPartyId), new IdentityZoneManagerImpl().getCurrentIdentityZoneId(), propertyName);
            throw new BadCredentialsException("jwtClientAuthentication option [key] does not reference a PEM private key");
        }
        return referencedValue;
    }

    /**
     * kid, key, cert and alg describe the signing key. A reference that is not allowed in any of them makes the client
     * assertion fail, as a missing property does, also in an option that is not used (cert and alg are only used
     * together with key). Only the names in string values are checked here; no property is read.
     */
    private static void failForReferencesNotAllowedInTheSigningKey(Map<?, ?> jwtClientConfiguration, String relyingPartyId) {
        for (String option : REFERENCEABLE_OPTIONS) {
            if (jwtClientConfiguration.get(option) instanceof String value && isNotEmpty(value)) {
                Matcher matcher = getDynamicValueMatcher(value);
                if (matcher.find() && !isReferenceAllowed(option, matcher.group("name"))) {
                    throw referenceNotAllowed(option, matcher.group("name"), relyingPartyId);
                }
            }
        }
    }

    private static BadCredentialsException referenceNotAllowed(String option, String propertyName, String relyingPartyId) {
        logReferenceNotAllowed(option, propertyName, relyingPartyId);
        return new BadCredentialsException("jwtClientAuthentication option [%s] has a reference that is not allowed".formatted(option));
    }

    private static void logReferenceNotAllowed(String option, String propertyName, String relyingPartyId) {
        log.warn("jwtClientAuthentication option [{}] of the identity provider with relying party id [{}] in zone [{}] has a reference to the property [{}] that is not allowed",
                option, getCleanedUserControlString(relyingPartyId), new IdentityZoneManagerImpl().getCurrentIdentityZoneId(), propertyName);
    }

    // The key is used as an asymmetric key only if it starts with a PEM header (see KeyInfo); it must hold a private key.
    private static boolean isPemPrivateKey(String value) {
        String trimmed = value.trim();
        return trimmed.startsWith("-----BEGIN") && PEM_PRIVATE_KEY.matcher(trimmed).find();
    }

    /**
     * A reference ({@code ${name}}) is only read for the options of the signing key (kid, key, cert and alg), and only
     * from a property whose name starts with {@code jwt.client.} or {@code global.jwk.} and whose last name segment is
     * the option itself (for example {@code jwt.client.key} for {@code key}). The claims sub, iss and aud are never read
     * from a reference.
     */
    private static boolean isReferenceAllowed(String option, String propertyName) {
        return REFERENCEABLE_OPTIONS.contains(option)
                && propertyName != null
                && REFERENCEABLE_PROPERTY_PREFIXES.stream().anyMatch(propertyName::startsWith)
                && option.equals(propertyName.substring(propertyName.lastIndexOf('.') + 1));
    }

    /**
     * Returns the options of the given jwtClientAuthentication configuration that reference a property that is not
     * allowed: a reference is allowed only for kid, key, cert and alg, to a property whose name starts with
     * {@code jwt.client.} or {@code global.jwk.} and ends with the option name. Only the options that are read for the
     * client assertion are checked; other entries are not used.
     */
    public static List<String> getOptionsWithReferenceNotAllowed(Object jwtClientAuthentication) {
        List<String> options = new ArrayList<>();
        if (jwtClientAuthentication instanceof Map<?, ?> configuration) {
            for (String option : OPTIONS) {
                if (configuration.get(option) instanceof String value) {
                    Matcher matcher = getDynamicValueMatcher(value);
                    if (matcher.find() && !isReferenceAllowed(option, matcher.group("name"))) {
                        options.add(option);
                    }
                }
            }
        }
        return options;
    }

    private static Matcher getDynamicValueMatcher(String value) {
        return DYNAMIC_VALUE_PARAMETER_PATTERN.matcher(value);
    }

    private static String getDynamicValue(Matcher m, final boolean allowLookupInCustomZone) {
        ApplicationContext applicationContext = ApplicationContextProvider.getApplicationContext();
        /* return a reference from application environment only if in default zone */
        final boolean isLookupAllowedInCurrentZone = new IdentityZoneManagerImpl().isCurrentZoneUaa() || allowLookupInCustomZone;
        if (applicationContext == null || !isLookupAllowedInCurrentZone) {
            return null;
        }
        return Optional.ofNullable(applicationContext.getEnvironment().getProperty(m.group("name"))).orElseThrow(() -> new BadCredentialsException("Missing referenced signing entry"));
    }

    private static String getDefaultValue(Matcher m) {
        return m.group("default");
    }
}
