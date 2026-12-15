package org.cloudfoundry.identity.uaa.oauth;

import org.cloudfoundry.identity.uaa.util.UaaStringUtils;
import org.springframework.util.Assert;

public class KeyInfoBuilder {

    public static KeyInfo build(String keyId, String signingKey, String uaaUrl) {
        return build(keyId, signingKey, uaaUrl, null, null);
    }

    public static KeyInfo build(String keyId, String signingKey, String uaaUrl, String sigAlg, String signingCert) {
        return new KeyInfo(keyId, normalizeSigningKey(signingKey), uaaUrl, sigAlg, signingCert);
    }

    public static String normalizeSigningKey(String signingKey) {
        if (UaaStringUtils.isEmpty(signingKey)) {
            throw new IllegalArgumentException("Signing key cannot be empty");
        }

        Assert.hasText(signingKey, "[Assertion failed] - this String argument must have text; it must not be null, empty, or blank");
        return signingKey.trim();
    }
}
