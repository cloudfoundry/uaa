package org.cloudfoundry.identity.uaa.oauth.jwt;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.JWSSigner;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.RSASSAVerifier;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.X509CertUtils;
import com.nimbusds.jwt.JWT;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.JWTParser;
import com.nimbusds.jwt.SignedJWT;
import org.cloudfoundry.identity.uaa.client.ClientJwtConfiguration;
import org.cloudfoundry.identity.uaa.oauth.KeyInfo;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoBuilder;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoService;
import org.cloudfoundry.identity.uaa.oauth.beans.ApplicationContextProvider;
import org.cloudfoundry.identity.uaa.oauth.client.ClientJwtCredential;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.SamlIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.oauth.ExternalOAuthAuthenticationManager;
import org.cloudfoundry.identity.uaa.provider.oauth.OidcMetadataFetcher;
import org.cloudfoundry.identity.uaa.provider.oauth.OidcMetadataFetchingException;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManagerImpl;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.MockedStatic;
import org.springframework.context.ApplicationContext;
import org.springframework.core.env.Environment;
import org.springframework.dao.IncorrectResultSizeDataAccessException;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;

import java.net.MalformedURLException;
import java.net.URI;
import java.text.ParseException;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Collections;
import java.util.Date;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.CALLS_REAL_METHODS;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.mockStatic;
import static org.mockito.Mockito.when;

class JwtClientAuthenticationTest {

    private static final String KEY_ID = "tokenKeyId";
    private static final String EXTERNAL_ISSUER = "http://external-issuer";
    private static final String INVALID_CLIENT_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJqdGkiOiJjYmEyZmRlN2ZkYTg0YzMzYTdkZDQ5MWVmMzljZWY5NiIsImF1ZCI6WyJodHRwOi8vbG9jYWxob3N0OjgwODAvdWFhL29hdXRoL3Rva2VuIl0sInN1YiI6ImlkZW50aXR5IiwiaXNzIjoic29tZVRoaW5nIn0.HLXpsPJw0SvF8DcGmmifzJJLxX4hmfwILAtAFedk48c";
    private static final String INVALID_CLIENT_ALG = "eyJhbGciOiJIUzI1NiIsImtpZCI6InRva2VuS2V5SWQiLCJ0eXAiOiJKV1QifQ.eyJleHAiOjE2OTU4NDEyMDYsImp0aSI6ImRhMzdjYzFjMjkzOTQzMWE4YjUzZTI5MmZiMjYxMDZhIiwiYXVkIjpbImh0dHA6Ly9sb2NhbGhvc3Q6ODA4MC91YWEvb2F1dGgvdG9rZW4iXSwic3ViIjoiaWRlbnRpdHkiLCJpc3MiOiJpZGVudGl0eSIsImlhdCI6MTY5NTg0MDc4NiwicmV2b2NhYmxlIjpmYWxzZX0.gFYuUjzupzeKNK2Uq3Ijp0rDIcJfI80wl3Pt5MSypPM";

    private OIDCIdentityProviderDefinition config;
    private final KeyInfoService keyInfoService = mock(KeyInfoService.class);
    private final OidcMetadataFetcher oidcMetadataFetcher = mock(OidcMetadataFetcher.class);
    private final ExternalOAuthAuthenticationManager externalOAuthAuthenticationManager = mock(ExternalOAuthAuthenticationManager.class);
    private final String issuer = "http://localhost:8080/uaa/oauth/token";
    private JwtClientAuthentication jwtClientAuthentication;

    @BeforeEach
    void setup() throws MalformedURLException, JOSEException {
        IdentityZoneHolder.set(IdentityZone.getUaa());
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService);
        mockOIDCDefinition(null);
        mockKeyInfoService(null, null);
        mockApplicationContext(Map.of());
    }

    @AfterEach
    void cleanup() {
        IdentityZoneHolder.clear();
    }

    @Test
    void getClientAssertion() throws Exception {
        // When
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        // Then
        validateClientAssertionOidcCompliant(clientAssertion);
    }

    @Test
    void getClientAssertionUsingTrueBooleanConfig() throws Exception {
        // Given
        config.setJwtClientAuthentication(true);
        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        // When
        params = jwtClientAuthentication.getClientAuthenticationParameters(params, config);
        // Then
        assertThat(params).containsKey("client_assertion")
                .containsKey("client_assertion_type");
        String clientAssertion = params.get("client_assertion").getFirst();
        validateClientAssertionOidcCompliant(clientAssertion);
        JWSHeader header = getJwtHeader(clientAssertion);
        assertThat(header.getKeyID()).isEqualTo(KEY_ID);
    }

    @Test
    void getClientAssertionUsingFalseBooleanConfig() {
        // Given
        config.setJwtClientAuthentication(false);
        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        // When
        params = jwtClientAuthentication.getClientAuthenticationParameters(params, config);
        // Then
        assertThat(params).doesNotContainKey("client_assertion")
                .doesNotContainKey("client_assertion_type");
    }

    @Test
    void getClientAssertionUsingCustomConfig() throws Exception {
        // Given
        Map<Object, Object> customClaims = Map.of("iss", "identity");
        config.setJwtClientAuthentication(customClaims);
        // When
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        // Then
        validateClientAssertionOidcCompliant(clientAssertion);
    }

    @Test
    void getClientAssertionAfterJanuary2038() throws Exception {
        Instant afterJanuary2038 = Instant.parse("2038-02-01T00:00:00Z");
        try (MockedStatic<Instant> clock = mockStatic(Instant.class, CALLS_REAL_METHODS)) {
            clock.when(Instant::now).thenReturn(afterJanuary2038);

            String clientAssertion = jwtClientAuthentication.getClientAssertion(config);

            JWTClaimsSet jwtClaimsSet = JWTParser.parse(clientAssertion).getJWTClaimsSet();
            assertThat(jwtClaimsSet.getIssueTime().toInstant()).isEqualTo(afterJanuary2038.minusSeconds(60));
            assertThat(jwtClaimsSet.getExpirationTime().toInstant()).isEqualTo(afterJanuary2038.plusSeconds(240));
        }
    }

    @Test
    void getClientAssertionRfc7523Compliant() throws Exception {
        // Given
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("iss", "anotherIssuer");
        customClaims.put("aud", "ReceiverEndpoint");
        config.setJwtClientAuthentication(customClaims);
        // When
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        // Then
        validateClientAssertionRfc7523Compliant(clientAssertion, "anotherIssuer", "ReceiverEndpoint");
    }

    @Test
    void getClientAuthenticationParameters() throws Exception {
        // Given
        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        // When
        params = jwtClientAuthentication.getClientAuthenticationParameters(params, config);
        // Then
        assertThat(params).containsKey("client_assertion")
                .containsKey("client_assertion_type")
                .containsEntry("client_assertion_type", Collections.singletonList(JwtClientAuthentication.GRANT_TYPE));
        assertThat(params.get("client_assertion")).first().isNotNull();
        validateClientAssertionOidcCompliant(params.get("client_assertion").getFirst());
    }

    @Test
    void getClientAuthenticationParametersNullParameter() {
        // When
        assertThat(jwtClientAuthentication.getClientAuthenticationParameters(null, null)).isNull();
    }

    @Test
    void getClientAuthenticationParametersNullJwtClientConfiguration() {
        // Given
        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        config.setJwtClientAuthentication(null);
        // When
        assertThat(jwtClientAuthentication.getClientAuthenticationParameters(params, config)).containsExactlyInAnyOrderEntriesOf(params);
    }

    @Test
    void getClientAssertionUnknownSingingKey() {
        // Given
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("kid", "wrong-key-id");
        config.setJwtClientAuthentication(customClaims);

        assertThatThrownBy(() -> jwtClientAuthentication.getClientAssertion(config))
                .isExactlyInstanceOf(BadCredentialsException.class);
    }

    @Test
    void getClientAssertionUsingCustomSingingKeyFromEnvironment() throws Exception {
        // Given: register 2 keys
        mockKeyInfoService("key-id-321", JwtHelperX5tTest.CERTIFICATE_1);
        Map<Object, Object> customClaims = new HashMap<>();
        // reference to customer one key-id-321 and set default
        customClaims.put("kid", "${jwt.client.kid:" + KEY_ID + "}");
        config.setJwtClientAuthentication(customClaims);
        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        Map<String, Object> keyMap = Map.of("jwt.client.kid", "key-id-321");
        mockApplicationContext(keyMap);
        // When
        params = jwtClientAuthentication.getClientAuthenticationParameters(params, config);
        // Then
        assertThat(params).containsKey("client_assertion")
                .containsKey("client_assertion_type");
        String clientAssertion = params.get("client_assertion").getFirst();
        validateClientAssertionOidcCompliant(clientAssertion);
        JWSHeader header = getJwtHeader(clientAssertion);
        assertThat(header.getKeyID()).isEqualTo("key-id-321");
        assertThat(header.getJWKURL()).isNull();
    }

    @Test
    void getClientAssertionUsingCustomSingingKeyFromEnvironmentNoDefault() throws Exception {
        // Given: register 2 keys
        mockKeyInfoService("key-id-321", JwtHelperX5tTest.CERTIFICATE_1);
        Map<Object, Object> customClaims = new HashMap<>();
        // reference to customer one key-id-321
        customClaims.put("kid", "${jwt.client.kid}");
        config.setJwtClientAuthentication(customClaims);
        mockApplicationContext(Map.of("jwt.client.kid", "key-id-321"));
        // When
        MultiValueMap<String, String> params = jwtClientAuthentication.getClientAuthenticationParameters(new LinkedMultiValueMap<>(), config);
        // Then
        assertThat(params).containsKey("client_assertion")
                .containsKey("client_assertion_type");
        String clientAssertion = params.get("client_assertion").getFirst();
        validateClientAssertionOidcCompliant(clientAssertion);
        JWSHeader header = getJwtHeader(clientAssertion);
        assertThat(header.getKeyID()).isEqualTo("key-id-321");
        assertThat(header.getJWKURL()).isNull();
    }

    @Test
    void getClientAssertionUsingCustomSingingKeyFromEnvironmentButEntryIsMissing() throws Exception {
        // Given: register 2 keys
        mockKeyInfoService("key-id-321", JwtHelperX5tTest.CERTIFICATE_1);
        Map<Object, Object> customClaims = new HashMap<>();
        // reference in jwtClientAuthentication to a customer key, but this does not exist, then use default KEY_ID
        customClaims.put("kid", "${jwt.client.kid:" + KEY_ID + "}");
        config.setJwtClientAuthentication(customClaims);
        // empty application context
        mockApplicationContext(Map.of());
        // Then
        LinkedMultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        assertThatThrownBy(() -> jwtClientAuthentication.getClientAuthenticationParameters(params, config))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Missing referenced signing entry");
    }

    @Test
    void getClientAssertionUsingCustomSingingKeyFromEnvironmentButNotInDefaultZone() throws Exception {
        // Given: register 2 keys
        mockKeyInfoService("key-id-321", JwtHelperX5tTest.CERTIFICATE_1);
        Map<Object, Object> customClaims = new HashMap<>();
        // reference in jwtClientAuthentication to a custom key, but call it not from UAA zone
        customClaims.put("kid", "${jwt.client.kid}");
        config.setJwtClientAuthentication(customClaims);
        mockApplicationContext(Map.of("jwt.client.kid", "key-id-321"));
        IdentityZone currentZone = IdentityZone.getUaa();
        // modify to custom zone
        currentZone.setId(new AlphanumericRandomValueStringGenerator().generate());
        currentZone.setSubdomain(new AlphanumericRandomValueStringGenerator().generate());
        IdentityZoneHolder.set(currentZone);
        // Expect
        LinkedMultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        assertThatThrownBy(() -> jwtClientAuthentication.getClientAuthenticationParameters(params, config))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Missing requested signing key");
    }

    @Test
    void getClientAssertionCustomSingingKeyButNoCertificate() throws Exception {
        // Given
        mockKeyInfoService("myKey", null);
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("kid", "myKey");
        config.setJwtClientAuthentication(customClaims);
        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        // When
        params = jwtClientAuthentication.getClientAuthenticationParameters(params, config);
        // Then
        assertThat(params).containsKey("client_assertion")
                .containsKey("client_assertion_type");
        String clientAssertion = params.get("client_assertion").getFirst();
        validateClientAssertionOidcCompliant(clientAssertion);
        JWSHeader header = getJwtHeader(clientAssertion);
        assertThat(header.getKeyID()).isEqualTo("myKey");
        assertThat(header.getJWKURL()).hasToString("http://localhost:8080/uaa/token_key");
    }

    @Test
    void getClientAssertionUsingCustomSingingPrivateKeyFromEnvironment() throws Exception {
        // Given: register 2 keys
        mockKeyInfoService("key-id-321", JwtHelperX5tTest.CERTIFICATE_1);
        // add reference in jwtClientAuthentication to customer one key-id-321
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("kid", "${jwt.client.kid}");
        customClaims.put("key", "${jwt.client.key}");
        customClaims.put("cert", "${jwt.client.cert}");
        config.setJwtClientAuthentication(customClaims);
        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        Map<String, Object> keyMap = Map.of("jwt.client.kid", "key-id-321",
                "jwt.client.key", JwtHelperX5tTest.SIGNING_KEY_1,
                "jwt.client.cert", JwtHelperX5tTest.CERTIFICATE_1);
        mockApplicationContext(keyMap);
        // When
        params = jwtClientAuthentication.getClientAuthenticationParameters(params, config);
        // Then
        assertThat(params).containsKey("client_assertion")
                .containsKey("client_assertion_type");
        String clientAssertion = params.get("client_assertion").getFirst();
        validateClientAssertionOidcCompliant(clientAssertion);
        JWSHeader header = getJwtHeader(clientAssertion);
        assertThat(header.getKeyID()).isEqualTo("key-id-321");
        assertThat(header.getJWKURL()).isNull();
    }

    @Test
    void getClientAssertionUsingCustomSingingPrivateKeyFromEnvironmentDisabledForCustomZone() throws Exception {
        arrangeCustomIdz();

        // Given: register 2 keys
        mockKeyInfoService("key-id-321", JwtHelperX5tTest.CERTIFICATE_1);

        // add reference in jwtClientAuthentication to customer one key-id-321
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("kid", "${jwt.client.kid}");
        customClaims.put("key", "${jwt.client.key}");
        customClaims.put("cert", "${jwt.client.cert}");
        config.setJwtClientAuthentication(customClaims);

        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        final Map<String, Object> keyMap = Map.of(
                "jwt.client.kid", "key-id-321",
                "jwt.client.key", JwtHelperX5tTest.SIGNING_KEY_1,
                "jwt.client.cert", JwtHelperX5tTest.CERTIFICATE_1
        );
        mockApplicationContext(keyMap);

        assertThatThrownBy(() ->
                jwtClientAuthentication.getClientAuthenticationParameters(params, config, false)).isInstanceOf(BadCredentialsException.class).hasMessage("Missing requested signing key");
    }

    @Test
    void getClientAssertionUsingCustomSingingPrivateKeyFromEnvironmentEnabledForCustomZone() throws Exception {
        arrangeCustomIdz();

        // Given: register 2 keys
        mockKeyInfoService("key-id-321", JwtHelperX5tTest.CERTIFICATE_1);

        // add reference in jwtClientAuthentication to customer one key-id-321
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("kid", "${jwt.client.kid}");
        customClaims.put("key", "${jwt.client.key}");
        customClaims.put("cert", "${jwt.client.cert}");
        config.setJwtClientAuthentication(customClaims);

        MultiValueMap<String, String> params = new LinkedMultiValueMap<>();
        final Map<String, Object> keyMap = Map.of(
                "jwt.client.kid", "key-id-321",
                "jwt.client.key", JwtHelperX5tTest.SIGNING_KEY_1,
                "jwt.client.cert", JwtHelperX5tTest.CERTIFICATE_1
        );
        mockApplicationContext(keyMap);

        // When
        params = jwtClientAuthentication.getClientAuthenticationParameters(params, config, true);

        // Then
        assertThat(params).containsKey("client_assertion")
                .containsKey("client_assertion_type");
        final String clientAssertion = params.get("client_assertion").getFirst();
        validateClientAssertionOidcCompliant(clientAssertion);
        final JWSHeader header = getJwtHeader(clientAssertion);
        assertThat(header.getKeyID()).isEqualTo("key-id-321");
        assertThat(header.getJWKURL()).isNull();
    }

    // A ${name} value in jwtClientAuthentication is read from the Spring environment. Only kid, key, cert and alg can
    // reference a property, and only one whose name starts with jwt.client. or global.jwk. and whose last name segment is
    // the option itself. For these options, any other reference makes the client assertion fail, as a missing property
    // does. The cases cover both rules: a name with another prefix, and a name with another last segment.
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "kid|${some.other.kid}", "kid|${jwt.client.key}",
            "key|${some.other.key}", "key|${jwt.client.cert}",
            "cert|${some.other.cert}", "cert|${jwt.client.key}",
            "alg|${some.other.alg}", "alg|${jwt.client.algorithm}"})
    void getClientAssertionFailsForAReferenceThatIsNotAllowed(String option, String reference) {
        Map<Object, Object> customClaims = new HashMap<>();
        // cert and alg are only read together with a key
        customClaims.put("key", "${jwt.client.key}");
        customClaims.put(option, reference);
        config.setJwtClientAuthentication(customClaims);
        mockApplicationContext(Map.of(
                "jwt.client.key", JwtHelperX5tTest.SIGNING_KEY_1,
                "jwt.client.cert", JwtHelperX5tTest.CERTIFICATE_1,
                "jwt.client.algorithm", "RS384",
                "some.other." + option, "value-from-the-environment"));

        assertThatThrownBy(() -> jwtClientAuthentication.getClientAssertion(config))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("jwtClientAuthentication option [" + option + "] has a reference that is not allowed");
    }

    // cert and alg are only used together with a key. A reference that is not allowed fails there as well, also when no
    // key is set, as it does when the provider is saved.
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {"cert|${some.other.cert}", "alg|${some.other.alg}"})
    void getClientAssertionFailsForAReferenceThatIsNotAllowedAlsoWithoutKey(String option, String reference) {
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put(option, reference);
        config.setJwtClientAuthentication(customClaims);
        mockApplicationContext(Map.of("some.other." + option, "value-from-the-environment"));

        assertThatThrownBy(() -> jwtClientAuthentication.getClientAssertion(config))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("jwtClientAuthentication option [" + option + "] has a reference that is not allowed");
    }

    // cert and alg are only used together with a key: without a key, a value that is not a string is not read, and the
    // client assertion is signed with the key of the zone.
    @ParameterizedTest
    @MethodSource("certOrAlgThatIsNotAString")
    void getClientAssertionStillIgnoresACertOrAlgThatIsNotAStringWithoutKey(Map<String, Object> certOrAlg) throws Exception {
        config.setJwtClientAuthentication(new HashMap<>(certOrAlg));

        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);

        validateClientAssertionOidcCompliant(clientAssertion);
        assertThat(getJwtHeader(clientAssertion).getKeyID()).isEqualTo(KEY_ID);
    }

    private static Stream<Map<String, Object>> certOrAlgThatIsNotAString() {
        return Stream.of(Map.of("cert", 256), Map.of("cert", List.of("value")), Map.of("alg", true),
                Map.of("alg", Map.of("name", "RS256")));
    }

    // sub, iss and aud are used as given or from their defaults. A reference is not read for them, also not one with an
    // allowed prefix: the claims keep their defaults (the relying party id, and the token url for aud).
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "sub|${jwt.client.sub}", "iss|${jwt.client.iss}", "aud|${jwt.client.aud}",
            "sub|${some.other.property}", "iss|${some.other.property}", "aud|${some.other.property}"})
    void getClientAssertionUsesTheDefaultForAReferenceInSubIssOrAud(String claim, String reference) throws Exception {
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put(claim, reference);
        config.setJwtClientAuthentication(customClaims);
        mockApplicationContext(Map.of(
                "jwt.client." + claim, "value-from-the-environment",
                "some.other.property", "value-from-the-environment"));

        JWTClaimsSet claims = JWTParser.parse(jwtClientAuthentication.getClientAssertion(config)).getJWTClaimsSet();

        assertThat(claims.getSubject()).isEqualTo("identity");
        assertThat(claims.getIssuer()).isEqualTo("identity");
        assertThat(claims.getAudience()).containsExactly("http://localhost:8080/uaa/oauth/token");
    }

    // Key and cert are read from a property that ends with the option name, as documented for uaa.yml. The client
    // assertion is signed with the referenced key: its signature verifies with the public key of that key.
    @Test
    void getClientAssertionStillResolvesKeyAndCertFromAPropertyWithTheOptionName() throws Exception {
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("kid", "key-id-321");
        customClaims.put("key", "${global.jwk.oidc-trust.key}");
        customClaims.put("cert", "${global.jwk.oidc-trust.cert}");
        config.setJwtClientAuthentication(customClaims);
        mockApplicationContext(Map.of(
                "global.jwk.oidc-trust.key", JwtHelperX5tTest.SIGNING_KEY_1,
                "global.jwk.oidc-trust.cert", JwtHelperX5tTest.CERTIFICATE_1));

        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);

        JWSHeader header = getJwtHeader(clientAssertion);
        assertThat(header.getKeyID()).isEqualTo("key-id-321");
        assertThat(header.getAlgorithm().getName()).isEqualTo("RS256");
        RSAKey referencedKey = JWK.parseFromPEMEncodedObjects(JwtHelperX5tTest.SIGNING_KEY_1).toRSAKey();
        assertThat(SignedJWT.parse(clientAssertion).verify(new RSASSAVerifier(referencedKey.toPublicJWK()))).isTrue();
    }

    // Guard: an alg reference with an allowed prefix is still read.
    @Test
    void getClientAssertionStillReadsAnAlgWithAnAllowedPrefix() throws Exception {
        mockKeyInfoService("key-id-321", JwtHelperX5tTest.CERTIFICATE_1);
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("kid", "key-id-321");
        customClaims.put("key", "${jwt.client.key}");
        customClaims.put("cert", "${jwt.client.cert}");
        customClaims.put("alg", "${jwt.client.alg}");
        config.setJwtClientAuthentication(customClaims);
        mockApplicationContext(Map.of(
                "jwt.client.key", JwtHelperX5tTest.SIGNING_KEY_1,
                "jwt.client.cert", JwtHelperX5tTest.CERTIFICATE_1,
                "jwt.client.alg", "RS384"));

        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);

        assertThat(getJwtHeader(clientAssertion).getAlgorithm().getName()).isEqualTo("RS384");
    }

    // A value that is read through a reference for key must be a PEM private key, so it makes the client assertion fail
    // otherwise: a value without a PEM header would be used as an HMAC secret, and a certificate holds no private key.
    @ParameterizedTest
    @MethodSource("valuesThatAreNotAPemPrivateKey")
    void getClientAssertionFailsForAReferencedKeyThatIsNotAPemPrivateKey(String referencedValue) {
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("key", "${jwt.client.key}");
        config.setJwtClientAuthentication(customClaims);
        mockApplicationContext(Map.of("jwt.client.key", referencedValue));

        assertThatThrownBy(() -> jwtClientAuthentication.getClientAssertion(config))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("jwtClientAuthentication option [key] does not reference a PEM private key");
    }

    private static Stream<String> valuesThatAreNotAPemPrivateKey() {
        return Stream.of("value-from-the-environment", JwtHelperX5tTest.CERTIFICATE_1);
    }

    // Guard: a key that is given inline, not through a reference, can still be an HMAC secret (with an HMAC alg).
    @Test
    void getClientAssertionStillSignsWithAnInlineHmacSecret() throws Exception {
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("key", "an-inline-secret-of-at-least-32-bytes-0123456789");
        customClaims.put("alg", "HS256");
        config.setJwtClientAuthentication(customClaims);

        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);

        assertThat(getJwtHeader(clientAssertion).getAlgorithm().getName()).isEqualTo("HS256");
    }

    // The same rules apply in a custom zone where the lookup is allowed (an identity provider with an alias): a claim
    // keeps its default, and a key option with a reference that is not allowed makes the client assertion fail.
    @Test
    void getClientAuthenticationParametersInACustomZoneWithLookupAppliesTheSameRules() throws Exception {
        arrangeCustomIdz();
        Map<Object, Object> customClaims = new HashMap<>();
        customClaims.put("sub", "${jwt.client.sub}");
        config.setJwtClientAuthentication(customClaims);
        mockApplicationContext(Map.of(
                "jwt.client.sub", "value-from-the-environment",
                "some.other.key", JwtHelperX5tTest.SIGNING_KEY_1));

        MultiValueMap<String, String> params = jwtClientAuthentication.getClientAuthenticationParameters(new LinkedMultiValueMap<>(), config, true);

        assertThat(JWTParser.parse(params.getFirst("client_assertion")).getJWTClaimsSet().getSubject()).isEqualTo("identity");

        customClaims.put("key", "${some.other.key}");
        assertThatThrownBy(() -> jwtClientAuthentication.getClientAuthenticationParameters(new LinkedMultiValueMap<>(), config, true))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("jwtClientAuthentication option [key] has a reference that is not allowed");
    }

    private static void arrangeCustomIdz() {
        final IdentityZone customZone = new IdentityZone();
        customZone.setId(new AlphanumericRandomValueStringGenerator(8).generate().toLowerCase());
        new IdentityZoneManagerImpl().setCurrentIdentityZone(customZone);
    }

    @Test
    void getClientIdOfClientAssertionOidcAssertion() {
        // When
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        // Then
        assertThat(JwtClientAuthentication.getClientIdOidcAssertion(clientAssertion)).isEqualTo("identity");
    }

    @Test
    void requestInvalidateClientAssertion() throws Exception {
        // Then
        assertThat(jwtClientAuthentication.validateClientJwt(getMockedRequestParameter("test", INVALID_CLIENT_JWT), getMockedClientJwtConfiguration(), "identity")).isFalse();
    }

    @Test
    void wrongAssertionInvalidateClientId() {
        // Given
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        // Then
        assertThatThrownBy(() -> jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, jwtClientAuthentication.getClientAssertion(config)),
                // pass a different client_id to the provided one from client_assertion JWT
                getMockedClientJwtConfiguration(), "wrong_client_id"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Wrong client_assertion");
    }

    @Test
    void badAlgorithmInvalidateClientId() throws Exception {
        // Given
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        ClientJwtConfiguration clientJwtConfiguration = getMockedClientJwtConfiguration();
        when(oidcMetadataFetcher.fetchJwkSet(clientJwtConfiguration)).thenReturn(JWKSet.parse(clientJwtConfiguration.getJwkSet().getKeySetMap()));
        // Then
        assertThatThrownBy(() -> jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, INVALID_CLIENT_ALG),
                clientJwtConfiguration, "identity"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Bad client_assertion algorithm");
    }

    @Test
    void oidcFetchFailed() throws Exception {
        // Given
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        ClientJwtConfiguration clientJwtConfiguration = getMockedClientJwtConfiguration();
        when(oidcMetadataFetcher.fetchJwkSet(clientJwtConfiguration)).thenThrow(new OidcMetadataFetchingException(""));
        // Then
        assertThatThrownBy(() -> jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, jwtClientAuthentication.getClientAssertion(config)),
                clientJwtConfiguration, "identity"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Bad client_assertion");
    }

    @Test
    void oidcFetchEmptyKeys() throws Exception {
        // Given
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, null, externalOAuthAuthenticationManager);
        ClientJwtConfiguration clientJwtConfiguration = getMockedClientJwtConfiguration();
        // Then
        assertThatThrownBy(() -> jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, jwtClientAuthentication.getClientAssertion(config)),
                clientJwtConfiguration, "identity"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Bad empty jwk_set");
    }

    @Test
    void untrustedClientAssertion() throws Exception {
        // Given
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        // create client assertion with key ids which won't map to provide JWT,
        // lead to failing validateClientJWToken check
        ClientJwtConfiguration clientJwtConfiguration = getMockedClientJwtConfiguration("extId");
        when(oidcMetadataFetcher.fetchJwkSet(clientJwtConfiguration)).thenReturn(JWKSet.parse(clientJwtConfiguration.getJwkSet().getKeySetMap()));
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        // When
        assertThatThrownBy(() -> jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, clientAssertion), clientJwtConfiguration, "identity"))
                // Then, expect key resolution error because of not matching configured keys to JWT kid
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Untrusted client_assertion");
    }

    @Test
    void signatureInvalidateClientAssertion() throws Exception {
        // Given
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        ClientJwtConfiguration clientJwtConfiguration = getMockedClientJwtConfiguration();
        when(oidcMetadataFetcher.fetchJwkSet(clientJwtConfiguration)).thenReturn(JWKSet.parse(clientJwtConfiguration.getJwkSet().getKeySetMap()));
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        // When
        assertThatThrownBy(() -> jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, clientAssertion), clientJwtConfiguration, "identity"))
                // Then, expect signature failed because mockKeyInfoService creates a corrupted signature
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Unauthorized client_assertion");
    }

    @Test
    void rejectsClientAssertionWhenVerificationKeyHasUnknownEcCurve() throws Exception {
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        ECKey key = new ECKeyGenerator(Curve.P_256).keyID(KEY_ID).generate();
        ClientJwtConfiguration clientJwtConfiguration = ClientJwtConfiguration.parse(key.toPublicJWK().toJSONString());
        when(keyInfoService.getTokenEndpointUrl()).thenReturn(issuer);
        when(oidcMetadataFetcher.fetchJwkSet(clientJwtConfiguration)).thenReturn(new JWKSet(key.toPublicJWK()));
        SignedJWT token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.ES256).keyID(KEY_ID).build(),
                new JWTClaimsSet.Builder().issuer("identity").subject("identity").audience(issuer)
                        .jwtID("ec-assertion").expirationTime(Date.from(Instant.now().plusSeconds(120))).build());
        token.sign(new ECDSASigner(key));
        Map<String, String[]> parameters = getMockedRequestParameter(null, token.serialize());

        assertThat(jwtClientAuthentication.validateClientJwt(parameters, clientJwtConfiguration, "identity")).isTrue();

        // Keep the matching kid and coordinates: changing only crv must make this key unusable.
        Map<String, Object> unsupportedKey = key.toPublicJWK().toJSONObject();
        unsupportedKey.put("crv", "test-crv");
        when(oidcMetadataFetcher.fetchJwkSet(clientJwtConfiguration)).thenReturn(new JWKSet(JWK.parse(unsupportedKey)));

        assertThatThrownBy(() -> jwtClientAuthentication.validateClientJwt(parameters, clientJwtConfiguration, "identity"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Untrusted client_assertion");
    }

    @Test
    void getClientIdOfInvalidClientAssertionOidcCompliance() {
        // Then
        assertThat(JwtClientAuthentication.getClientIdOidcAssertion(INVALID_CLIENT_JWT)).isNull();
        assertThatThrownBy(() -> JwtClientAuthentication.getClientIdOidcAssertion("eyXXX")).isInstanceOf(BadCredentialsException.class);
    }

    @Test
    void clientJwtFederatedCreateAndValidateOwnAssertion() throws Exception {
        // Given
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        mockKeyInfoService(KEY_ID, JwtHelperX5tTest.CERTIFICATE_1, JwtHelperX5tTest.SIGNING_KEY_1);
        ClientJwtCredential clientJwtCredential = new ClientJwtCredential("subject", issuer, "audience");
        mockOIDCDefinition(clientJwtCredential);
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        when(externalOAuthAuthenticationManager.idTokenWasIssuedByTheUaa(issuer)).thenReturn(true);
        // Then
        assertThat(jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, clientAssertion),
                getMockedClientJwtConfiguration(clientJwtCredential), "own_client_id")).isTrue();
    }

    @Test
    void clientJwtFederatedCreateAndValidateTrustedIssuer() throws Exception {
        // Given
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        mockKeyInfoService(KEY_ID, JwtHelperX5tTest.CERTIFICATE_1, JwtHelperX5tTest.SIGNING_KEY_1);
        ClientJwtCredential clientJwtCredential = new ClientJwtCredential("subject", "http://external-issuer", "audience");
        mockOIDCDefinition(clientJwtCredential);
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        when(externalOAuthAuthenticationManager.idTokenWasIssuedByTheUaa("http://external-issuer")).thenReturn(false);
        when(externalOAuthAuthenticationManager.retrieveRegisteredIdentityProviderByIssuer("http://external-issuer")).thenThrow(new IncorrectResultSizeDataAccessException(0));
        when(externalOAuthAuthenticationManager.getJwkSetFromOAuth(any())).thenReturn(JWKSet.parse(new JWKSet(JWK.parse(mockJWKMap(KEY_ID, JwtHelperX5tTest.SIGNING_KEY_1))).toString()));
        // Then
        assertThat(jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, clientAssertion),
                getMockedClientJwtConfiguration(clientJwtCredential), "extern_client_id")).isTrue();
    }

    @Test
    void clientJwtFederatedCreateAndValidateTrustedIdP() throws Exception {
        // Given
        IdentityProvider idp = new IdentityProvider();
        OIDCIdentityProviderDefinition idpConfig = new OIDCIdentityProviderDefinition();
        idp.setConfig(idpConfig);
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        mockKeyInfoService(KEY_ID, JwtHelperX5tTest.CERTIFICATE_1, JwtHelperX5tTest.SIGNING_KEY_1);
        ClientJwtCredential clientJwtCredential = new ClientJwtCredential("subject", "http://external-issuer", "audience");
        mockOIDCDefinition(clientJwtCredential);
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        when(externalOAuthAuthenticationManager.idTokenWasIssuedByTheUaa("http://external-issuer")).thenReturn(false);
        when(externalOAuthAuthenticationManager.retrieveRegisteredIdentityProviderByIssuer("http://external-issuer")).thenReturn(idp);
        when(externalOAuthAuthenticationManager.getJwkSetFromOAuth(idpConfig)).thenReturn(JWKSet.parse(new JWKSet(JWK.parse(mockJWKMap(KEY_ID, JwtHelperX5tTest.SIGNING_KEY_1))).toString()));
        // Then
        assertThat(jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, clientAssertion),
                getMockedClientJwtConfiguration(clientJwtCredential), "extern_client_id")).isTrue();
    }

    @Test
    void clientJwtFederatedSubjectPatternAcceptsMatchingSubject() throws Exception {
        String pattern = "project_path:myteam/deploy:ref_type:branch:ref:*";
        ClientJwtCredential credential = new ClientJwtCredential(null, EXTERNAL_ISSUER, "audience", pattern);
        // the branch the pipeline happens to run on, which is not the configured text
        assertThat(validateFederatedAssertion(credential, "project_path:myteam/deploy:ref_type:branch:ref:main", EXTERNAL_ISSUER)).isTrue();
    }

    @Test
    void clientJwtFederatedSubjectPatternAcceptsBranchContainingSlashAndDot() throws Exception {
        // a branch may contain '/', which only '**' crosses
        ClientJwtCredential credential = new ClientJwtCredential(null, EXTERNAL_ISSUER, "audience",
                "project_path:myteam/deploy:ref_type:branch:ref:**");
        assertThat(validateFederatedAssertion(credential, "project_path:myteam/deploy:ref_type:branch:ref:release/1.0", EXTERNAL_ISSUER)).isTrue();
    }

    @Test
    void clientJwtFederatedSingleWildcardDoesNotCrossPathSeparator() throws Exception {
        // a single '*' in the repository slot must not take in a nested subgroup
        ClientJwtCredential credential = new ClientJwtCredential(null, EXTERNAL_ISSUER, "audience",
                "project_path:myteam/*:ref_type:branch:ref:**");
        assertThatThrownBy(() -> validateFederatedAssertion(credential,
                "project_path:myteam/sub/evil:ref_type:branch:ref:main", EXTERNAL_ISSUER))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Wrong client_assertion");
    }

    @Test
    void clientJwtFederatedSubjectPatternRejectsNonMatchingSubject() throws Exception {
        ClientJwtCredential credential = new ClientJwtCredential(null, EXTERNAL_ISSUER, "audience",
                "project_path:myteam/deploy:ref_type:branch:ref:*");
        assertThatThrownBy(() -> validateFederatedAssertion(credential, "project_path:otherteam/deploy:ref_type:branch:ref:main", EXTERNAL_ISSUER))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Wrong client_assertion");
    }

    @Test
    void clientJwtFederatedSubjectPatternDoesNotCrossClaimSeparator() throws Exception {
        ClientJwtCredential credential = new ClientJwtCredential(null, EXTERNAL_ISSUER, "audience",
                "project_path:myteam/deploy:ref_type:branch:ref:*");
        assertThatThrownBy(() -> validateFederatedAssertion(credential, "project_path:myteam/deploy:ref_type:branch:ref:main:extra", EXTERNAL_ISSUER))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Wrong client_assertion");
    }

    @Test
    void clientJwtFederatedSubjectPatternIsScopedToItsIssuer() throws Exception {
        // the subject would match, but the assertion comes from a different issuer
        ClientJwtCredential credential = new ClientJwtCredential(null, EXTERNAL_ISSUER, "audience", "repo:myteam/deploy:ref:*");
        assertThatThrownBy(() -> validateFederatedAssertion(credential, "repo:myteam/deploy:ref:main", "http://other-issuer"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Wrong client_assertion");
    }

    @Test
    void clientJwtFederatedSubjectPatternStillRequiresResolvableKey() throws Exception {
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        mockKeyInfoService(KEY_ID, JwtHelperX5tTest.CERTIFICATE_1, JwtHelperX5tTest.SIGNING_KEY_1);
        ClientJwtCredential credential = new ClientJwtCredential(null, EXTERNAL_ISSUER, "audience", "repo:myteam/deploy:ref:*");
        mockOIDCDefinition("repo:myteam/deploy:ref:main", EXTERNAL_ISSUER, "audience");
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        when(externalOAuthAuthenticationManager.idTokenWasIssuedByTheUaa(EXTERNAL_ISSUER)).thenReturn(false);
        when(externalOAuthAuthenticationManager.retrieveRegisteredIdentityProviderByIssuer(EXTERNAL_ISSUER)).thenThrow(new IncorrectResultSizeDataAccessException(0));
        // a key set that does not contain the kid the assertion was signed with, so the
        // assertion is untrusted even though the subject matches the pattern
        when(externalOAuthAuthenticationManager.getJwkSetFromOAuth(any()))
                .thenReturn(JWKSet.parse(new JWKSet(JWK.parse(mockJWKMap("otherKeyId", JwtHelperX5tTest.SIGNING_KEY_1))).toString()));
        assertThatThrownBy(() -> jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, clientAssertion),
                getMockedClientJwtConfiguration(credential), "extern_client_id"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Untrusted client_assertion");
    }

    @Test
    void clientJwtFederatedExactAndPatternCredentialsCoexist() throws Exception {
        ClientJwtCredential exact = new ClientJwtCredential("service-account", EXTERNAL_ISSUER, "audience");
        ClientJwtCredential pattern = new ClientJwtCredential(null, EXTERNAL_ISSUER, "audience", "repo:myteam/deploy:ref:*");
        ClientJwtConfiguration configuration = new ClientJwtConfiguration(List.of(exact, pattern));
        assertThat(validateFederatedAssertion(configuration, "service-account", EXTERNAL_ISSUER)).isTrue();
        assertThat(validateFederatedAssertion(configuration, "repo:myteam/deploy:ref:main", EXTERNAL_ISSUER)).isTrue();
        assertThatThrownBy(() -> validateFederatedAssertion(configuration, "someone-else", EXTERNAL_ISSUER))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Wrong client_assertion");
    }

    // An exact credential and a pattern that also matches its subject may both be configured.
    // The stored order is not stable, so selection must not depend on it.
    @ParameterizedTest(name = "exact first: {0}")
    @ValueSource(booleans = {true, false})
    void clientJwtFederatedExactCredentialWinsOverOverlappingPattern(boolean exactFirst) throws Exception {
        ClientJwtCredential exact = new ClientJwtCredential("repo:myteam/deploy:ref:main", EXTERNAL_ISSUER, "audience");
        ClientJwtCredential pattern = new ClientJwtCredential(null, EXTERNAL_ISSUER, "audience", "repo:myteam/deploy:ref:*");
        List<ClientJwtCredential> order = exactFirst ? List.of(exact, pattern) : List.of(pattern, exact);

        assertThat(validateFederatedAssertion(new ClientJwtConfiguration(order),
                "repo:myteam/deploy:ref:main", EXTERNAL_ISSUER)).isTrue();
        // and the subject only the pattern covers still works
        assertThat(validateFederatedAssertion(new ClientJwtConfiguration(order),
                "repo:myteam/deploy:ref:other", EXTERNAL_ISSUER)).isTrue();
    }

    // A credential without an audience expects the token endpoint. When another matching
    // credential names the asserted audience explicitly, that one has to decide, whatever the
    // stored order.
    @ParameterizedTest(name = "broad pattern first: {0}")
    @ValueSource(booleans = {true, false})
    void clientJwtFederatedPatternNamingTheAudienceWinsOverBroaderPattern(boolean broadFirst) throws Exception {
        ClientJwtCredential broad = new ClientJwtCredential(null, EXTERNAL_ISSUER, null, "repo:myteam/*:ref:**");
        ClientJwtCredential narrow = new ClientJwtCredential(null, EXTERNAL_ISSUER, "narrow-audience", "repo:myteam/deploy:ref:**");
        List<ClientJwtCredential> order = broadFirst ? List.of(broad, narrow) : List.of(narrow, broad);

        assertThat(validateFederatedAssertion(new ClientJwtConfiguration(order),
                "repo:myteam/deploy:ref:main", EXTERNAL_ISSUER, "narrow-audience")).isTrue();
    }

    @ParameterizedTest(name = "exact first: {0}")
    @ValueSource(booleans = {true, false})
    void clientJwtFederatedPatternNamingTheAudienceWinsOverExactCredentialWithout(boolean exactFirst) throws Exception {
        ClientJwtCredential exact = new ClientJwtCredential("repo:myteam/deploy:ref:main", EXTERNAL_ISSUER, null);
        ClientJwtCredential pattern = new ClientJwtCredential(null, EXTERNAL_ISSUER, "pattern-audience", "repo:myteam/deploy:ref:*");
        List<ClientJwtCredential> order = exactFirst ? List.of(exact, pattern) : List.of(pattern, exact);

        assertThat(validateFederatedAssertion(new ClientJwtConfiguration(order),
                "repo:myteam/deploy:ref:main", EXTERNAL_ISSUER, "pattern-audience")).isTrue();
    }

    @Test
    void clientJwtFederatedAudienceNamedByNoMatchingCredentialIsRejected() throws Exception {
        ClientJwtCredential broad = new ClientJwtCredential(null, EXTERNAL_ISSUER, null, "repo:myteam/*:ref:**");
        ClientJwtCredential narrow = new ClientJwtCredential(null, EXTERNAL_ISSUER, "narrow-audience", "repo:myteam/deploy:ref:**");
        ClientJwtConfiguration configuration = new ClientJwtConfiguration(List.of(broad, narrow));

        assertThatThrownBy(() -> validateFederatedAssertion(configuration,
                "repo:myteam/deploy:ref:main", EXTERNAL_ISSUER, "some-other-audience"))
                .isInstanceOf(BadCredentialsException.class);
        // the credential without an audience still accepts the token endpoint
        assertThat(validateFederatedAssertion(configuration,
                "repo:myteam/deploy:ref:main", EXTERNAL_ISSUER, "http://localhost:8080/uaa/oauth/token")).isTrue();
    }

    private boolean validateFederatedAssertion(ClientJwtCredential credential, String assertedSubject, String assertionIssuer) throws Exception {
        return validateFederatedAssertion(getMockedClientJwtConfiguration(credential), assertedSubject, assertionIssuer);
    }

    private boolean validateFederatedAssertion(ClientJwtConfiguration clientJwtConfiguration, String assertedSubject, String assertionIssuer) throws Exception {
        return validateFederatedAssertion(clientJwtConfiguration, assertedSubject, assertionIssuer, "audience");
    }

    private boolean validateFederatedAssertion(ClientJwtConfiguration clientJwtConfiguration, String assertedSubject,
            String assertionIssuer, String assertionAudience) throws Exception {
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        mockKeyInfoService(KEY_ID, JwtHelperX5tTest.CERTIFICATE_1, JwtHelperX5tTest.SIGNING_KEY_1);
        mockOIDCDefinition(assertedSubject, assertionIssuer, assertionAudience);
        // a credential without an audience expects the token endpoint, so it must be known here
        when(keyInfoService.getTokenEndpointUrl()).thenReturn("http://localhost:8080/uaa/oauth/token");
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        when(externalOAuthAuthenticationManager.idTokenWasIssuedByTheUaa(assertionIssuer)).thenReturn(false);
        // doThrow, so that a test may drive this helper more than once without the stubbing
        // itself raising the exception on the second pass
        doThrow(new IncorrectResultSizeDataAccessException(0)).when(externalOAuthAuthenticationManager)
                .retrieveRegisteredIdentityProviderByIssuer(assertionIssuer);
        when(externalOAuthAuthenticationManager.getJwkSetFromOAuth(any()))
                .thenReturn(JWKSet.parse(new JWKSet(JWK.parse(mockJWKMap(KEY_ID, JwtHelperX5tTest.SIGNING_KEY_1))).toString()));
        return jwtClientAuthentication.validateClientJwt(getMockedRequestParameter(null, clientAssertion),
                clientJwtConfiguration, "extern_client_id");
    }

    @Test
    void clientJwtFederatedCreateAndValidateWrongIdPAndWrongIssuer() throws Exception {
        // Given
        IdentityProvider idp = new IdentityProvider();
        SamlIdentityProviderDefinition idpConfig = new SamlIdentityProviderDefinition();
        idp.setConfig(idpConfig);
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        mockKeyInfoService(KEY_ID, JwtHelperX5tTest.CERTIFICATE_1, JwtHelperX5tTest.SIGNING_KEY_1);
        ClientJwtCredential clientJwtCredential = new ClientJwtCredential("subject", "external-issuer", "audience");
        mockOIDCDefinition(clientJwtCredential);
        String clientAssertion = jwtClientAuthentication.getClientAssertion(config);
        when(externalOAuthAuthenticationManager.idTokenWasIssuedByTheUaa("external-issuer")).thenReturn(false);
        when(externalOAuthAuthenticationManager.retrieveRegisteredIdentityProviderByIssuer("external-issuer")).thenReturn(idp);
        // Then
        assertThat(
                jwtClientAuthentication.validateClientJwt(
                        getMockedRequestParameter(null, clientAssertion),
                        getMockedClientJwtConfiguration(clientJwtCredential),
                        "extern_client_id"
                )
        ).isFalse();
    }

    /**
     * When a client is configured with multiple {@code jwt_creds} (e.g. merged trust from column + legacy
     * additional information), a {@code private_key_jwt} assertion is accepted if it successfully verifies
     * and its iss/sub/aud <strong>match</strong> <em>one</em> of those entries (RFC 7523 federated path, not
     * OIDC client_id=iss=sub). UAA then resolves signing keys for that entry’s issuer and performs signature
     * verification. This is the predictable behavior for “two configurations”: evaluate each known trust
     * until one matches, then validate.
     */
    @Test
    void privateKeyJwt_federatedAcceptsAssertionForEachOfMultipleConfiguredJwtCreds() throws Exception {
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        mockKeyInfoService(KEY_ID, JwtHelperX5tTest.CERTIFICATE_1, JwtHelperX5tTest.SIGNING_KEY_1);
        ClientJwtCredential c1 = new ClientJwtCredential("assertion-one", issuer, "aud-one");
        ClientJwtCredential c2 = new ClientJwtCredential("assertion-two", issuer, "aud-two");
        ClientJwtConfiguration withBothCreds = new ClientJwtConfiguration(List.of(c1, c2));
        when(externalOAuthAuthenticationManager.idTokenWasIssuedByTheUaa(issuer)).thenReturn(true);
        mockOIDCDefinition(c1);
        String assertion1 = jwtClientAuthentication.getClientAssertion(config);
        assertThat(jwtClientAuthentication.validateClientJwt(
                getMockedRequestParameter(null, assertion1), withBothCreds, "own_client_id_1")
        ).isTrue();
        mockOIDCDefinition(c2);
        String assertion2 = jwtClientAuthentication.getClientAssertion(config);
        assertThat(jwtClientAuthentication.validateClientJwt(
                getMockedRequestParameter(null, assertion2), withBothCreds, "own_client_id_2")
        ).isTrue();
    }

    /**
     * A presentation that does not match <em>any</em> configured trust entry must fail, even if other
     * entries are configured, so a wrong (unregistered) key / subject is never accepted in place of a
     * registered one.
     */
    @Test
    void privateKeyJwt_federatedRejectsWhenAssertionSubjectDoesNotMatchAnyJwtCred() throws Exception {
        jwtClientAuthentication = new JwtClientAuthentication(keyInfoService, oidcMetadataFetcher, externalOAuthAuthenticationManager);
        mockKeyInfoService(KEY_ID, JwtHelperX5tTest.CERTIFICATE_1, JwtHelperX5tTest.SIGNING_KEY_1);
        ClientJwtCredential c1 = new ClientJwtCredential("allowed-one", issuer, "a");
        ClientJwtCredential c2 = new ClientJwtCredential("allowed-two", issuer, "b");
        ClientJwtConfiguration withBothCreds = new ClientJwtConfiguration(List.of(c1, c2));
        when(externalOAuthAuthenticationManager.idTokenWasIssuedByTheUaa(issuer)).thenReturn(true);
        ClientJwtCredential notListed = new ClientJwtCredential("not-listed", issuer, "a");
        mockOIDCDefinition(notListed);
        String untrusted = jwtClientAuthentication.getClientAssertion(config);
        assertThatThrownBy(() -> jwtClientAuthentication.validateClientJwt(
                getMockedRequestParameter(null, untrusted), withBothCreds, "x"))
                .isInstanceOf(BadCredentialsException.class)
                .hasMessage("Wrong client_assertion");
    }

    private void mockKeyInfoService(String keyId, String x509Certificate) throws JOSEException {
        mockKeyInfoService(keyId, x509Certificate, null);
    }

    private void mockKeyInfoService(String keyId, String x509Certificate, String privateKey) throws JOSEException {
        KeyInfo keyInfo = mock(KeyInfo.class);
        String keyInfoKid = keyId != null ? keyId : KEY_ID;
        JWSSigner signer = mockJWSigner(keyInfoKid, privateKey);
        if (keyId != null) {
            KeyInfo customKeyInfo = mock(KeyInfo.class);
            when(customKeyInfo.keyId()).thenReturn(keyId);
            when(keyInfoService.getKey(keyId)).thenReturn(customKeyInfo);
            when(customKeyInfo.algorithm()).thenReturn("RS256");
            when(customKeyInfo.keyURL()).thenReturn("http://localhost:8080/uaa/token_key");
            when(customKeyInfo.getSigner()).thenReturn(signer);
            when(customKeyInfo.verifierCertificate()).thenReturn(x509Certificate != null ? Optional.of(X509CertUtils.parse(x509Certificate)) : Optional.empty());
        }
        when(keyInfo.keyId()).thenReturn(keyInfoKid);
        when(keyInfoService.getKey(KEY_ID)).thenReturn(keyInfo);
        when(keyInfoService.getActiveKey()).thenReturn(keyInfo);
        when(keyInfoService.getKeys()).thenReturn(Map.of(keyInfoKid, keyInfo));
        when(keyInfo.algorithm()).thenReturn("RS256");
        when(keyInfo.keyURL()).thenReturn("http://localhost:8080/uaa/token_key");
        when(keyInfo.getSigner()).thenReturn(signer);
        when(keyInfo.getJwkMap()).thenReturn(mockJWKMap(keyInfoKid, privateKey));
        when(keyInfo.verifierCertificate()).thenReturn(x509Certificate != null ? Optional.of(X509CertUtils.parse(x509Certificate)) : Optional.of(X509CertUtils.parse(JwtHelperX5tTest.CERTIFICATE_1)));

    }

    private JWSSigner mockJWSigner(String keyId, String privateKey) throws JOSEException {
        if (privateKey != null) {
            KeyInfo keyInfo = new KeyInfo(keyId, privateKey, issuer);
            return keyInfo.getSigner();
        } else {
            JWSSigner signer = mock(JWSSigner.class);
            when(signer.supportedJWSAlgorithms()).thenReturn(Set.of(JWSAlgorithm.RS256));
            when(signer.sign(any(), any())).thenReturn(new Base64URL("dummy"));
            return signer;
        }
    }

    private void mockApplicationContext(Map<String, Object> environmentMap) {
        ApplicationContext applicationContext = mock(ApplicationContext.class);
        Environment environment = mock(Environment.class);
        when(applicationContext.getEnvironment()).thenReturn(environment);
        environmentMap.keySet().forEach(e -> when(environment.getProperty(e)).thenReturn((String) environmentMap.get(e)));
        new ApplicationContextProvider().setApplicationContext(applicationContext);
    }

    private void mockOIDCDefinition(ClientJwtCredential credential) throws MalformedURLException {
        config = new OIDCIdentityProviderDefinition();
        config.setTokenUrl(URI.create("http://localhost:8080/uaa/oauth/token").toURL());
        config.setRelyingPartyId("identity");
        if (credential != null) {
            Map<String, Object> claims = new HashMap<>();
            claims.put("sub", credential.getSubject());
            claims.put("iss", credential.getIssuer());
            if (credential.getAudience() != null) {
                claims.put("aud", credential.getAudience());
            }
            config.setJwtClientAuthentication(claims);
        } else {
            config.setJwtClientAuthentication(true);
        }
    }

    private Map<String, Object> mockJWKMap(String keyId, String privateKey) {
        if (privateKey == null) {
            return new HashMap<>();
        }
        return new KeyInfo(keyId, privateKey, issuer).getJwkMap();
    }

    private static JWSHeader getJwtHeader(String jwtString) throws ParseException {
        JWT jwt = JWTParser.parse(jwtString);
        return (JWSHeader) jwt.getHeader();
    }

    private static void validateClientAssertionOidcCompliant(String clientAssertion) throws ParseException {
        JWTClaimsSet jwtClaimsSet = JWTParser.parse(clientAssertion).getJWTClaimsSet();
        assertThat(jwtClaimsSet.getAudience()).containsExactlyElementsOf(Collections.singletonList("http://localhost:8080/uaa/oauth/token"));
        assertThat(jwtClaimsSet.getSubject()).isEqualTo("identity");
        assertThat(jwtClaimsSet.getIssuer()).isEqualTo("identity");
        assertThat(Instant.now())
                .isBetween(jwtClaimsSet.getIssueTime().toInstant(), jwtClaimsSet.getExpirationTime().toInstant());
        assertThat(jwtClaimsSet.getExpirationTime().toInstant())
                .as("valid for 5 minutes or less")
                .isBeforeOrEqualTo(jwtClaimsSet.getIssueTime().toInstant().plus(5, ChronoUnit.MINUTES));
    }

    private static void validateClientAssertionRfc7523Compliant(String clientAssertion, String iss, String aud) throws ParseException {
        JWTClaimsSet jwtClaimsSet = JWTParser.parse(clientAssertion).getJWTClaimsSet();
        assertThat(jwtClaimsSet.getAudience()).containsExactlyElementsOf(Collections.singletonList(aud));
        assertThat(jwtClaimsSet.getIssuer()).isEqualTo(iss);
        assertThat(jwtClaimsSet.getSubject()).isEqualTo("identity");
        assertThat(Instant.now())
                .isBetween(jwtClaimsSet.getIssueTime().toInstant(), jwtClaimsSet.getExpirationTime().toInstant());
        assertThat(jwtClaimsSet.getExpirationTime().toInstant())
                .as("valid for 5 minutes or less")
                .isBeforeOrEqualTo(jwtClaimsSet.getIssueTime().toInstant().plus(5, ChronoUnit.MINUTES));    }

    private static Map<String, String[]> getMockedRequestParameter(String type, String assertion) {
        Map<String, String[]> requestParameters = new HashMap<>();
        if (type != null) {
            requestParameters.put(JwtClientAuthentication.CLIENT_ASSERTION_TYPE, new String[]{type});
        } else {
            requestParameters.put(JwtClientAuthentication.CLIENT_ASSERTION_TYPE, new String[]{JwtClientAuthentication.GRANT_TYPE});
        }
        requestParameters.put(JwtClientAuthentication.CLIENT_ASSERTION, new String[]{assertion});
        return requestParameters;
    }

    private static ClientJwtConfiguration getMockedClientJwtConfiguration() throws ParseException {
        return getMockedClientJwtConfiguration((String) null);
    }

    private static ClientJwtConfiguration getMockedClientJwtConfiguration(String keyId) throws ParseException {
        KeyInfo keyInfo = KeyInfoBuilder.build(keyId != null ? keyId : "tokenKeyId", JwtHelperX5tTest.SIGNING_KEY_1, "http://localhost:8080/uaa");
        return ClientJwtConfiguration.parse(JWK.parse(keyInfo.getJwkMap()).toString());
    }

    private static ClientJwtConfiguration getMockedClientJwtConfiguration(ClientJwtCredential credential) {
        return new ClientJwtConfiguration(List.of(credential));
    }

    /**
     * Sets the claims of the assertion that will be created, independently of the credential the
     * client is configured with. Needed for subject patterns, where the asserted subject is by
     * definition not the configured text.
     */
    private void mockOIDCDefinition(String subject, String assertionIssuer, String audience) throws MalformedURLException {
        config = new OIDCIdentityProviderDefinition();
        config.setTokenUrl(URI.create("http://localhost:8080/uaa/oauth/token").toURL());
        config.setRelyingPartyId("identity");
        Map<String, Object> claims = new HashMap<>();
        claims.put("sub", subject);
        claims.put("iss", assertionIssuer);
        if (audience != null) {
            claims.put("aud", audience);
        }
        config.setJwtClientAuthentication(claims);
    }
}
