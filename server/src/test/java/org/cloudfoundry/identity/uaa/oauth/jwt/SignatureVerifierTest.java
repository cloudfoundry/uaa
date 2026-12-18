/*
 * ****************************************************************************
 *     Cloud Foundry
 *     Copyright (c) [2009-2016] Pivotal Software, Inc. All Rights Reserved.
 *
 *     This product is licensed to you under the Apache License, Version 2.0 (the "License").
 *     You may not use this product except in compliance with the License.
 *
 *     This product includes a number of subcomponents with
 *     separate copyright notices and license terms. Your use of these
 *     subcomponents is subject to the terms and conditions of the
 *     subcomponent's license, as noted in the LICENSE file.
 * ****************************************************************************
 */

package org.cloudfoundry.identity.uaa.oauth.jwt;

import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.ECDSASigner;
import com.nimbusds.jose.crypto.bc.BouncyCastleFIPSProviderSingleton;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKParameterNames;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.cloudfoundry.identity.uaa.oauth.InvalidSignatureException;
import org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKey;
import org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKeySet;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.security.Security;
import java.text.ParseException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class SignatureVerifierTest {

    @BeforeAll
    static void registerCryptoProvider() {
        Security.addProvider(new BouncyCastleFipsProvider());
    }

    @Test
    void null_is_not_an_acceptable_key() {
        assertThatThrownBy(() -> new SignatureVerifier(null)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "-----BEGIN PUBLIC KEY----- MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxMi4Z4FBfQEOdNYLmzxk YJvP02TSeapZMKMQo90JQRL07ttIKcDMP6pGcirOGSQWWBBpvdo5EnVOiNzViu9J CJP2IWbHJ4sRe0S1dySYdBRVV/ZkgWOrj7Cr2yT0ZVvCCzH7NAWmlA6LUV19Mnp+ ugeGoxK+fsk8SRLS/Z9JdyxgOb3tPxdDas3MZweMZ6HqujoAAG9NASBGjFNXbhMc krEfecwm3OJzsjGFxhqXRqkTsGEHvzETMxfvSkTkldOzmErnjpwyoOPLrXcWIs1w vdXHakfVHSvyb3T4gm3ZfOOoUf6lrd2w1pF/PkA88NkjN2+W9fQmbUzNgVjEQiXo 4wIDAQAB -----END PUBLIC KEY-----",
            "-----BEGIN PUBLIC KEY-----\nMIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAn+pxzfKFDleFHY5Tc65Y\nMk3ODla+YWw+2TWchZI4qgGjrRwthYp1Ei+rMFDE8cdTHjIEHRPu+rhpvFOaNs1c\nhmPPlqk0ctxWkx6jwdz4Za5NsJjn6Os6RTYUBvTZpac5g+d33c8z1ZLIh5EO3RzZ\nrWsBEebbPAps4l2uoXYOyyU7IEMaCAlCEN8B9nvLnmNOm95ZMgvKCGnIk2ruptt9\n3eM/vAEVHdgBosslMJ7VWnpvTBQcbQJ4e5O6rn6cTnK/SA3n+p6/3+ElLV7tuMf9\nGi8reWS7SjK7hsRj15iGP+Mpir5AKInrveQtgFcTmmelyAvjTo30XNebQ9uwbIAo\nqcKjar/QVdb4fyRTMBC+Qc5X0ckXUQHOhYdVpo2rCAYPRjknFcyC3ijayoCH3oeF\nhb3MUPRLX+ydqPhN17j3ONnwfdGBbHSBBBQ0C6VPnwJh7I13dXQPedFVUfEXrVfg\niiByM70QoVPGp9nA0iOIMDKY9yKlRXAHImHLwWpc9Wuj7OwZ0VbboHLQlVCCmKab\nQMV3O2RM3iZH0u2wxjyB5MjCJq/hiHvAbPGzIe0hdv6VkZ96Zmen7AKqewSc8zmK\nqrxv/xdwtk5ZG88WjkOIUaxVuxr2KbixlKp8VU1Hqi11FMlp3suXivOlXBonqHtV\nEBwq7u1C9VPi0EFuSOvgTMMCAwEAAQ==\n-----END PUBLIC KEY-----",
            "-----BEGIN PUBLIC KEY-----MIICIjANBgkqhkiG9w0BAQEFAAOCAg8AMIICCgKCAgEAn+pxzfKFDleFHY5Tc65YMk3ODla+YWw+2TWchZI4qgGjrRwthYp1Ei+rMFDE8cdTHjIEHRPu+rhpvFOaNs1chmPPlqk0ctxWkx6jwdz4Za5NsJjn6Os6RTYUBvTZpac5g+d33c8z1ZLIh5EO3RzZrWsBEebbPAps4l2uoXYOyyU7IEMaCAlCEN8B9nvLnmNOm95ZMgvKCGnIk2ruptt93eM/vAEVHdgBosslMJ7VWnpvTBQcbQJ4e5O6rn6cTnK/SA3n+p6/3+ElLV7tuMf9Gi8reWS7SjK7hsRj15iGP+Mpir5AKInrveQtgFcTmmelyAvjTo30XNebQ9uwbIAoqcKjar/QVdb4fyRTMBC+Qc5X0ckXUQHOhYdVpo2rCAYPRjknFcyC3ijayoCH3oeFhb3MUPRLX+ydqPhN17j3ONnwfdGBbHSBBBQ0C6VPnwJh7I13dXQPedFVUfEXrVfgiiByM70QoVPGp9nA0iOIMDKY9yKlRXAHImHLwWpc9Wuj7OwZ0VbboHLQlVCCmKabQMV3O2RM3iZH0u2wxjyB5MjCJq/hiHvAbPGzIe0hdv6VkZ96Zmen7AKqewSc8zmKqrxv/xdwtk5ZG88WjkOIUaxVuxr2KbixlKp8VU1Hqi11FMlp3suXivOlXBonqHtVEBwq7u1C9VPi0EFuSOvgTMMCAwEAAQ==-----END PUBLIC KEY-----",
            "-----BEGIN CERTIFICATE-----MIIEEzCCAvugAwIBAgIJAIc1qzLrv+5nMA0GCSqGSIb3DQEBCwUAMIGfMQswCQYDVQQGEwJVUzELMAkGA1UECAwCQ08xFDASBgNVBAcMC0Nhc3RsZSBSb2NrMRwwGgYDVQQKDBNTYW1sIFRlc3RpbmcgU2VydmVyMQswCQYDVQQLDAJJVDEgMB4GA1UEAwwXc2ltcGxlc2FtbHBocC5jZmFwcHMuaW8xIDAeBgkqhkiG9w0BCQEWEWZoYW5pa0BwaXZvdGFsLmlvMB4XDTE1MDIyMzIyNDUwM1oXDTI1MDIyMjIyNDUwM1owgZ8xCzAJBgNVBAYTAlVTMQswCQYDVQQIDAJDTzEUMBIGA1UEBwwLQ2FzdGxlIFJvY2sxHDAaBgNVBAoME1NhbWwgVGVzdGluZyBTZXJ2ZXIxCzAJBgNVBAsMAklUMSAwHgYDVQQDDBdzaW1wbGVzYW1scGhwLmNmYXBwcy5pbzEgMB4GCSqGSIb3DQEJARYRZmhhbmlrQHBpdm90YWwuaW8wggEiMA0GCSqGSIb3DQEBAQUAA4IBDwAwggEKAoIBAQC4cn62E1xLqpN34PmbrKBbkOXFjzWgJ9b+pXuaRft6A339uuIQeoeH5qeSKRVTl32L0gdz2ZivLwZXW+cqvftVW1tvEHvzJFyxeTW3fCUeCQsebLnA2qRa07RkxTo6Nf244mWWRDodcoHEfDUSbxfTZ6IExSojSIU2RnD6WllYWFdD1GFpBJOmQB8rAc8wJIBdHFdQnX8Ttl7hZ6rtgqEYMzYVMuJ2F2r1HSU1zSAvwpdYP6rRGFRJEfdA9mm3WKfNLSc5cljz0X/TXy0vVlAV95l9qcfFzPmrkNIst9FZSwpvB49LyAVke04FQPPwLgVH4gphiJH3jvZ7I+J5lS8VAgMBAAGjUDBOMB0GA1UdDgQWBBTTyP6Cc5HlBJ5+ucVCwGc5ogKNGzAfBgNVHSMEGDAWgBTTyP6Cc5HlBJ5+ucVCwGc5ogKNGzAMBgNVHRMEBTADAQH/MA0GCSqGSIb3DQEBCwUAA4IBAQAvMS4EQeP/ipV4jOG5lO6/tYCb/iJeAduOnRhkJk0DbX329lDLZhTTL/x/w/9muCVcvLrzEp6PN+VWfw5E5FWtZN0yhGtP9R+vZnrV+oc2zGD+no1/ySFOe3EiJCO5dehxKjYEmBRv5sU/LZFKZpozKN/BMEa6CqLuxbzb7ykxVr7EVFXwltPxzE9TmL9OACNNyF5eJHWMRMllarUvkcXlh4pux4ks9e6zV9DQBy2zds9f1I3qxg0eX6JnGrXi/ZiCT+lJgVe3ZFXiejiLAiKB04sXW3ti0LW3lx13Y1YlQ4/tlpgTgfIJxKV6nyPiLoK0nywbMd+vpAirDt2Oc+hk-----END CERTIFICATE-----"
    })
    void getRsaPublicKeyFromConfig(String value) {
        HashMap key = new HashMap();
        key.put(JWKParameterNames.KEY_TYPE, "RSA");
        key.put("value", value);
        JsonWebKey jsonWebKey = new JsonWebKey(key);
        SignatureVerifier cs = new SignatureVerifier(jsonWebKey);
        assertThat(cs).isNotNull();
        assertThat(cs.algorithm()).isEqualTo("RS256");
        assertThat(cs.getJwkSet().size()).isOne();
        assertThat(cs.getJwkSet().getKeys().getFirst().getAlgorithm()).isNull();
    }

    @Test
    void getHmacKeyFromConfig() {
        HashMap key = new HashMap();
        key.put(JWKParameterNames.KEY_TYPE, "MAC");
        key.put(JWKParameterNames.KEY_ID, "legacy-token-key");
        key.put("value", "tokenKey");
        JsonWebKey jsonWebKey = new JsonWebKey(key);
        SignatureVerifier cs = new SignatureVerifier(jsonWebKey);
        assertThat(cs).isNotNull();
        assertThat(cs.algorithm()).isEqualTo("HS256");
        assertThat(cs.getJwkSet().size()).isOne();
        assertThat(cs.getJwkSet().getKeys().getFirst().getAlgorithm().getName()).isEqualTo("HS256");
    }

    @Test
    void getRsaPublicKeyFromConfigInvalid() {
        HashMap key = new HashMap();
        key.put(JWKParameterNames.KEY_TYPE, "RSA");
        key.put("value", "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAxMi4Z4");
        JsonWebKey jsonWebKey = new JsonWebKey(key);
        assertThatThrownBy(() -> new SignatureVerifier(jsonWebKey)).asInstanceOf(InstanceOfAssertFactories.throwable(IllegalArgumentException.class));
    }

    @ParameterizedTest
    @NullSource
    @ValueSource(strings = "ec-key")
    void rejectsUnsupportedEcCurveFromJson(String keyId) {
        JsonWebKey key = new JsonWebKey(unknownCurveKey()).setKid(keyId);

        assertThatThrownBy(() -> new SignatureVerifier(key))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Unsupported EC curve: test-crv");
    }

    @ParameterizedTest
    @CsvSource({"ec-key, ES256", ", ES256", "ec-key, "})
    void rejectsUnsupportedEcCurveFromNimbusKey(String keyId, String algorithm) throws ParseException {
        // Nimbus accepts this representation, but UAA must reject it as a verification key.
        JWK key = JWK.parse(unknownCurveKey());

        assertThatThrownBy(() -> new SignatureVerifier(keyId, algorithm, key))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Unsupported EC curve: test-crv");
    }

    @ParameterizedTest
    @ValueSource(strings = {"P-256", "P-384", "P-521", "secp256k1"})
    void rejectsCoordinatesOffTheDeclaredCurve(String curve) {
        JsonWebKey key = new JsonWebKey(Map.of("kty", "EC", "crv", curve, "x", "AA", "y", "AA"));

        assertThatThrownBy(() -> new SignatureVerifier(key))
                .isInstanceOf(IllegalArgumentException.class)
                .hasCauseInstanceOf(ParseException.class)
                .hasMessageContaining("public coordinates are not on the " + curve + " curve");
    }

    @ParameterizedTest
    @CsvSource({"P-256, ES256", "P-384, ES384", "P-521, ES512", "secp256k1, ES256K"})
    void verifiesEcSignatureAndRejectsTamperedPayload(String curve, String algorithm) throws Exception {
        JWSAlgorithm jwsAlgorithm = JWSAlgorithm.parse(algorithm);
        ECKey key = new ECKeyGenerator(Curve.parse(curve))
                .provider(BouncyCastleFIPSProviderSingleton.getInstance())
                .keyID("ec-key")
                .algorithm(jwsAlgorithm)
                .generate();
        ECDSASigner signer = new ECDSASigner(key);
        signer.getJCAContext().setProvider(BouncyCastleFIPSProviderSingleton.getInstance());
        SignedJWT token = new SignedJWT(new JWSHeader.Builder(jwsAlgorithm)
                .type(JOSEObjectType.JWT).keyID(key.getKeyID()).build(),
                new JWTClaimsSet.Builder().subject("subject").build());
        token.sign(signer);

        JsonWebKey publicKey = new JsonWebKey(key.toPublicJWK().toJSONObject());
        SignatureVerifier jsonVerifier = new SignatureVerifier(publicKey);
        SignatureVerifier nimbusVerifier = new SignatureVerifier(key.getKeyID(), algorithm, key.toPublicJWK());
        ChainedSignatureVerifier chainedVerifier = new ChainedSignatureVerifier(new JsonWebKeySet<>(List.of(publicKey)));
        Jwt jwt = JwtHelper.decode(token.serialize());
        assertThatCode(() -> jwt.verifySignature(jsonVerifier)).doesNotThrowAnyException();
        assertThatCode(() -> jwt.verifySignature(nimbusVerifier)).doesNotThrowAnyException();
        assertThatCode(() -> jwt.verifySignature(chainedVerifier)).doesNotThrowAnyException();

        String tampered = token.getHeader().toBase64URL() + "." + Base64URL.encode("{\"sub\":\"attacker\"}")
                + "." + token.getSignature();
        assertThatThrownBy(() -> JwtHelper.decode(tampered).verifySignature(jsonVerifier))
                .isInstanceOf(InvalidSignatureException.class);
        assertThatThrownBy(() -> JwtHelper.decode(tampered).verifySignature(chainedVerifier))
                .isInstanceOf(InvalidSignatureException.class);
    }

    private static Map<String, Object> unknownCurveKey() {
        // Valid P-256 coordinates must not make an unknown curve name acceptable.
        return Map.of("kty", "EC", "crv", "test-crv",
                "x", "gI0GAILBdu7T53akrFmMyGcsF3n5dO7MmwNBHKW5SV0",
                "y", "SLW_xSffzlPWrHEVI30DHM_4egVwt3NQqeUD7nMFpps");
    }
}
