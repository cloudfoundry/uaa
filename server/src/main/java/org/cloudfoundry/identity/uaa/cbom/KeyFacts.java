package org.cloudfoundry.identity.uaa.cbom;

import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.RSAKey;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoBuilder;

import java.security.PublicKey;
import java.security.interfaces.ECPublicKey;
import java.security.interfaces.RSAPublicKey;
import java.util.Map;

/**
 * The non-secret facts about a key that a CBOM may show: its type, size in bits and, for EC keys, the curve.
 * The key material itself is only read to work these out and is never kept.
 *
 * @param type  {@code RSA}, {@code EC} or {@code oct} (a shared HMAC secret), as in a JWK {@code kty}
 * @param size  key size in bits (RSA modulus, EC field size or HMAC secret length)
 * @param curve the curve name as CycloneDX recommends it (for example {@code nist/P-256}), or null if not EC
 */
record KeyFacts(String type, int size, String curve) {

    static final String RSA = "RSA";
    static final String EC = "EC";
    static final String OCT = "oct";

    private static final Map<String, String> CURVE_NAMES = Map.of(
            Curve.P_256.getName(), "nist/P-256",
            Curve.P_384.getName(), "nist/P-384",
            Curve.P_521.getName(), "nist/P-521"
    );

    /**
     * Reads a token signing key as UAA stores it: a PEM-encoded RSA or EC key, or else a plain HMAC secret
     * (the same test {@code KeyInfo} uses).
     *
     * @throws IllegalArgumentException if a PEM value cannot be parsed; the message never contains the key
     */
    static KeyFacts ofSigningKey(String signingKey) {
        signingKey = KeyInfoBuilder.normalizeSigningKey(signingKey);
        if (!signingKey.startsWith("-----BEGIN")) {
            return new KeyFacts(OCT, signingKey.getBytes().length * Byte.SIZE, null);
        }
        JWK jwk;
        try {
            jwk = JWK.parseFromPEMEncodedObjects(signingKey);
        } catch (Exception _) {
            throw new IllegalArgumentException("Signing key could not be parsed");
        }
        return ofJwk(jwk);
    }

    static KeyFacts ofJwk(JWK jwk) {
        return switch (jwk) {
            case RSAKey rsa -> new KeyFacts(RSA, rsa.size(), null);
            case ECKey ec -> new KeyFacts(EC, ec.size(), curveName(ec.getCurve()));
            default -> throw new IllegalArgumentException("Unsupported signing key type " + jwk.getKeyType());
        };
    }

    static KeyFacts ofPublicKey(PublicKey publicKey) {
        return switch (publicKey) {
            case RSAPublicKey rsa -> new KeyFacts(RSA, rsa.getModulus().bitLength(), null);
            case ECPublicKey ec -> {
                Curve curve = Curve.forECParameterSpec(ec.getParams());
                yield new KeyFacts(EC, ec.getParams().getCurve().getField().getFieldSize(),
                        curve == null ? null : curveName(curve));
            }
            default -> new KeyFacts(publicKey.getAlgorithm(), 0, null);
        };
    }

    boolean isAsymmetric() {
        return !OCT.equals(type);
    }

    static String curveName(Curve curve) {
        return curve == null ? null : CURVE_NAMES.getOrDefault(curve.getName(), curve.getName());
    }
}
