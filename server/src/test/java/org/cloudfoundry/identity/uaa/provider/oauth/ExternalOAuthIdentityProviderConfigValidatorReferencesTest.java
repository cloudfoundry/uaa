package org.cloudfoundry.identity.uaa.provider.oauth;

import org.cloudfoundry.identity.uaa.provider.AbstractExternalOAuthIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.BaseIdentityProviderValidator;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.MalformedURLException;
import java.net.URI;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// The references in jwtClientAuthentication that the validator rejects when an identity provider is saved.
class ExternalOAuthIdentityProviderConfigValidatorReferencesTest {
    private AbstractExternalOAuthIdentityProviderDefinition definition;
    private BaseIdentityProviderValidator validator;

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
