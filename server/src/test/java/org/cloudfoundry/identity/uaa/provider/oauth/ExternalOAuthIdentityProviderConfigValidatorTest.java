package org.cloudfoundry.identity.uaa.provider.oauth;

import org.assertj.core.api.InstanceOfAssertFactories;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.cloudfoundry.identity.uaa.constants.ClientAuthentication;
import org.cloudfoundry.identity.uaa.provider.AbstractExternalOAuthIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.BaseIdentityProviderValidator;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.MalformedURLException;
import java.net.URI;
import java.security.Security;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ExternalOAuthIdentityProviderConfigValidatorTest {
    private AbstractExternalOAuthIdentityProviderDefinition definition;
    private BaseIdentityProviderValidator validator;

    @BeforeAll
    static void addProvider() {
        Security.addProvider(new BouncyCastleFipsProvider());
    }

    @BeforeEach
    void setup() throws MalformedURLException {
        definition = new OIDCIdentityProviderDefinition();
        definition.setAuthUrl(URI.create("http://oidc10.random-made-up-url.com/oauth/authorize").toURL());
        definition.setTokenUrl(URI.create("http://oidc10.random-made-up-url.com/oauth/token").toURL());
        definition.setTokenKeyUrl(URI.create("http://oidc10.random-made-up-url.com/token_key").toURL());
        definition.setShowLinkText(true);
        definition.setLinkText("My OIDC Provider");
        definition.setSkipSslValidation(true);
        definition.setRelyingPartyId("identity");
        definition.setRelyingPartySecret("identitysecret");
        validator = new ExternalOAuthIdentityProviderConfigValidator();
    }

    @Test
    void discovery_url_renders_other_urls_nullable() throws Exception {
        definition.setAuthUrl(null);
        definition.setTokenUrl(null);
        definition.setTokenKeyUrl(null);
        definition.setTokenKey(null);
        ((OIDCIdentityProviderDefinition) definition).setDiscoveryUrl(URI.create("http://localhost:8080/uaa/.well-known/openid-configuration").toURL());
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        validator.validate(definition);
    }

    @Test
    void configWithNullAuthUrl_ThrowsException() {
        definition.setAuthUrl(null);
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void configWithNullTokenUrl_ThrowsException() {
        definition.setTokenUrl(null);
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void configWithNullRelyingPartyId_ThrowsException() {
        definition.setRelyingPartyId(null);
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void configWithNullRelyingPartySecret_ThrowsException() {
        definition.setRelyingPartySecret(null);
        definition.setAuthMethod(ClientAuthentication.CLIENT_SECRET_BASIC);
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void configWithJwtClientConfiguratButAuthMethodSecret_ThrowsException() {
        definition.setRelyingPartySecret("secret");
        ((OIDCIdentityProviderDefinition) definition).setJwtClientAuthentication(new Object());
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void configWithPrivateKeyJwtButNoJwtConfiguration_ThrowsException() {
        definition.setAuthMethod(ClientAuthentication.PRIVATE_KEY_JWT);
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void configWithInvalidAuthMethod_ThrowsException() {
        definition.setAuthMethod("no-sure-about-this");
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void configWithTlsClientAuthMethod_ThrowsException() {
        definition.setAuthMethod(ClientAuthentication.TLS_CLIENT_AUTH);

        assertThatThrownBy(() -> validator.validate(definition))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("Relying Party Authentication Method")
                .hasMessageNotContaining(ClientAuthentication.TLS_CLIENT_AUTH);
    }

    @Test
    void configWithShowLinkTextTrue_mustHaveLinkText() {
        definition.setShowLinkText(true);
        definition.setLinkText(null);
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void configWithShowLinkTextFalse_doesNotNeedLinkText() {
        definition.setShowLinkText(false);
        definition.setLinkText(null);
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        validator.validate(definition);
    }

    @Test
    void no_client_secret_needed_for_implicit() {
        definition.setRelyingPartySecret(null);
        definition.setResponseType("code id_token");
        validator = new ExternalOAuthIdentityProviderConfigValidator();
        validator.validate(definition);
    }

    @Test
    void configCannotBeNull() {
        assertThatThrownBy(() ->
                validator.validate((AbstractExternalOAuthIdentityProviderDefinition) null)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void tokenKeyUrl_orTokenKeyMustBeSpecified() {
        definition.setTokenKey(null);
        definition.setTokenKeyUrl(null);
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void additionalParametersAdd() {
        OIDCIdentityProviderDefinition oidcIdentityProviderDefinition = (OIDCIdentityProviderDefinition) definition;
        // nothing
        oidcIdentityProviderDefinition.setAdditionalAuthzParameters(null);
        validator.validate(definition);
        // empty
        oidcIdentityProviderDefinition.setAdditionalAuthzParameters(Collections.emptyMap());
        validator.validate(definition);
        // list
        oidcIdentityProviderDefinition.setAdditionalAuthzParameters(Map.of("token_format", "jwt", "token_key", "any"));
        validator.validate(definition);
    }

    @Test
    void additionalParametersError() {
        OIDCIdentityProviderDefinition oidcIdentityProviderDefinition = (OIDCIdentityProviderDefinition) definition;
        oidcIdentityProviderDefinition.setAdditionalAuthzParameters(Map.of("token_format", "jwt", "code", "1234"));
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    // openssl req -out cert.pem -nodes -keyout private.key -newkey rsa:2048 -new -x509
    private static final String VALID_CERT = """
            -----BEGIN CERTIFICATE-----
            MIIDXTCCAkWgAwIBAgIJAOpOBuLToBXJMA0GCSqGSIb3DQEBCwUAMEUxCzAJBgNV
            BAYTAkFVMRMwEQYDVQQIDApTb21lLVN0YXRlMSEwHwYDVQQKDBhJbnRlcm5ldCBX
            aWRnaXRzIFB0eSBMdGQwHhcNMTcwNzE0MTcxNDE4WhcNMTcwODEzMTcxNDE4WjBF
            MQswCQYDVQQGEwJBVTETMBEGA1UECAwKU29tZS1TdGF0ZTEhMB8GA1UECgwYSW50
            ZXJuZXQgV2lkZ2l0cyBQdHkgTHRkMIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIB
            CgKCAQEA3+07F4S5Fz3wv/UFm/OWsJXm6s3pKI2mp4fSAY8rx9+0cyLAHsedWzeq
            5uKcDeRW858DOdnClaTOZC73FcvOmv1bw2eYcmfsbqHEhyR0dp+rDHt/7pr6kajC
            yUvAW+hoRRSMpooiZckxrjJ7LOa5iqRyZRwshfGN+mFSygfVguMDKrsE2rvpK6/K
            tkG/lcToLHiw4OnMnZ9ocrNRDAoCkzKGZTLJkUEr3MgOKmr2EO0P6KOAmNnOEmCf
            05ohcrUXeFZVnS5MMUzoGAOzBstZhA0dd7l297IDnWH9uIhCANCvZ9sovZWz/o3J
            pc2LyXsaI1cV7O1cGV4aEEn8zzWWGwIDAQABo1AwTjAdBgNVHQ4EFgQUXBO1+qo7
            w6iiiv1pnm+zdrQ3CzkwHwYDVR0jBBgwFoAUXBO1+qo7w6iiiv1pnm+zdrQ3Czkw
            DAYDVR0TBAUwAwEB/zANBgkqhkiG9w0BAQsFAAOCAQEAT78lT5VEIetWPGk3szPz
            CT9zNpR1F+7o3rvRTI6Psyjz4tGlyX5iU0Z99Xa9yimIEhWme2UVsgQ9uOzk2IgH
            wMbB2TTP/RRK5+eO4BUu4zWWIXsIcfC6Rqw9Y3Hki+mRpuWMv+5pcOz/H+aYeSfy
            WvVYfRZJOhcztysII4HWIxw8qqwBrf5kX8IRKZXay+A2W04A6kjjX3zfN2OzljTA
            jZbtHedUGxSHvK8x6tHEwS0lZ9eZh+V4DWyRvrunwDCtA7zJQmrJd1qbM84H/1C8
            cAC6dglvc82n1BTAZbZwWHYt+Ro3Vp0GMPsZLOXJ0g03LbkhXg4krwXjJPD42nus
            3A==
            -----END CERTIFICATE-----
            """;

    @Test
    void configWithValidCaCertificates_doesNotThrow() {
        definition.setCaCertificates(List.of(VALID_CERT));
        validator.validate(definition);
    }

    @Test
    void configWithMalformedCaCertificate_ThrowsException() {
        definition.setCaCertificates(List.of("not a pem certificate"));
        assertThatThrownBy(() ->
                validator.validate(definition)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @Test
    void configWithNullCaCertificates_doesNotThrow() {
        definition.setCaCertificates(null);
        validator.validate(definition);
    }

    @Test
    void configWithConcatenatedCaCertificateChain_doesNotThrow() {
        definition.setCaCertificates(List.of(VALID_CERT + VALID_CERT));
        validator.validate(definition);
    }

    private void arrangePrivateKeyJwtWith(String entry, String value) {
        definition.setRelyingPartySecret(null);
        Map<String, String> jwtClientAuthentication = new HashMap<>();
        jwtClientAuthentication.put(entry, value);
        ((OIDCIdentityProviderDefinition) definition).setJwtClientAuthentication(jwtClientAuthentication);
    }

    // A reference to a property under jwt.client. whose last name segment is not the option is rejected when the
    // provider is saved; the API then answers 422.
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "key|${jwt.client.cert}", "cert|${jwt.client.key}", "alg|${jwt.client.algorithm}", "kid|${jwt.client.key}"})
    void jwtClientAuthenticationReferenceWithAnotherLastSegment_ThrowsException(String entry, String value) {
        arrangePrivateKeyJwtWith(entry, value);

        assertThatThrownBy(() -> validator.validate(definition))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("jwtClientAuthentication option [" + entry + "] has a reference that is not allowed");
    }

    // A reference for sub, iss or aud is rejected when the provider is saved, even when the name has the documented
    // prefix.
    @ParameterizedTest
    @ValueSource(strings = {"sub", "iss", "aud"})
    void jwtClientAuthenticationReferenceForAClaim_ThrowsException(String entry) {
        arrangePrivateKeyJwtWith(entry, "${jwt.client." + entry + "}");

        assertThatThrownBy(() -> validator.validate(definition))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("jwtClientAuthentication option [" + entry + "] has a reference that is not allowed");
    }

    // The documented references for the key material (with and without a default) and literal values are still
    // accepted.
    @ParameterizedTest
    @ValueSource(strings = {"${jwt.client.key}", "${global.jwk.oidc-trust.key}", "${jwt.client.key:fallback}", "-----BEGIN PRIVATE KEY-----literal"})
    void jwtClientAuthenticationReferenceWithTheOptionNameOrALiteralKey_IsAccepted(String key) {
        arrangePrivateKeyJwtWith("key", key);

        assertThatCode(() -> validator.validate(definition)).doesNotThrowAnyException();
    }

    // The referenced property must also start with jwt.client. or global.jwk. A reference to a property elsewhere in the
    // configuration is rejected when the provider is saved, even when its last name segment is the option name.
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "key|${some.other.key}", "cert|${some.other.cert}", "alg|${some.other.alg}", "kid|${some.other.kid}"})
    void jwtClientAuthenticationReferenceOutsideTheAllowedPrefixes_ThrowsException(String entry, String value) {
        arrangePrivateKeyJwtWith(entry, value);

        assertThatThrownBy(() -> validator.validate(definition))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("jwtClientAuthentication option [" + entry + "] has a reference that is not allowed");
    }

    // Only the options that are read for the client assertion are checked. An entry with another name is not used, so it
    // is accepted as it is, and the error message only ever names known options.
    @Test
    void jwtClientAuthenticationEntryThatIsNotAnOption_IsNotChecked() {
        arrangePrivateKeyJwtWith("other", "${some.other.property}");

        assertThatCode(() -> validator.validate(definition)).doesNotThrowAnyException();
    }

    // The error message names each option with a reference that is not allowed.
    @Test
    void jwtClientAuthenticationReferencesNotAllowed_AreNamedInTheMessage() {
        definition.setRelyingPartySecret(null);
        Map<String, String> jwtClientAuthentication = new HashMap<>();
        jwtClientAuthentication.put("sub", "${jwt.client.sub}");
        jwtClientAuthentication.put("key", "${some.other.key}");
        ((OIDCIdentityProviderDefinition) definition).setJwtClientAuthentication(jwtClientAuthentication);

        assertThatThrownBy(() -> validator.validate(definition))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining("jwtClientAuthentication option [key] has a reference that is not allowed")
                .hasMessageContaining("jwtClientAuthentication option [sub] has a reference that is not allowed");
    }

    // Guard: kid, cert and alg references with an allowed prefix are accepted.
    @ParameterizedTest
    @CsvSource(delimiter = '|', value = {
            "kid|${jwt.client.kid}", "cert|${global.jwk.oidc-trust.cert}", "alg|${jwt.client.alg}"})
    void jwtClientAuthenticationReferenceWithAnAllowedPrefix_IsAccepted(String entry, String value) {
        arrangePrivateKeyJwtWith(entry, value);

        assertThatCode(() -> validator.validate(definition)).doesNotThrowAnyException();
    }
}
