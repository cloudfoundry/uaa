package org.cloudfoundry.identity.uaa.cbom;

import org.cloudfoundry.identity.uaa.provider.saml.SignatureAlgorithm;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

import static java.util.Map.entry;

/**
 * Builds the CycloneDX 1.7 {@code cryptoProperties} of each algorithm UAA can use.
 *
 * <p>Security levels are only filled in where they follow from a standard: NIST SP 800-57 Part 1 for RSA and EC
 * key sizes and hashes, and {@code nistQuantumSecurityLevel} 0 for RSA and EC, which a large quantum computer
 * breaks. Where no single number is right (HMAC, bcrypt, an unrecognized JWS algorithm) the field is left out
 * rather than guessed.
 */
final class CryptoAlgorithms {

    static final String ALGORITHM_REF_PREFIX = "crypto/algorithm/";

    private record Jws(String family, int hashBits, String oid, String description) {
    }

    private static final Map<String, Jws> JWS = Map.ofEntries(
            entry("RS256", new Jws(KeyFacts.RSA, 256, "1.2.840.113549.1.1.11", "RSASSA-PKCS1-v1_5 using SHA-256")),
            entry("RS384", new Jws(KeyFacts.RSA, 384, "1.2.840.113549.1.1.12", "RSASSA-PKCS1-v1_5 using SHA-384")),
            entry("RS512", new Jws(KeyFacts.RSA, 512, "1.2.840.113549.1.1.13", "RSASSA-PKCS1-v1_5 using SHA-512")),
            entry("PS256", new Jws(KeyFacts.RSA, 256, "1.2.840.113549.1.1.10", "RSASSA-PSS using SHA-256 and MGF1 with SHA-256")),
            entry("PS384", new Jws(KeyFacts.RSA, 384, "1.2.840.113549.1.1.10", "RSASSA-PSS using SHA-384 and MGF1 with SHA-384")),
            entry("PS512", new Jws(KeyFacts.RSA, 512, "1.2.840.113549.1.1.10", "RSASSA-PSS using SHA-512 and MGF1 with SHA-512")),
            entry("ES256", new Jws(KeyFacts.EC, 256, "1.2.840.10045.4.3.2", "ECDSA using P-256 and SHA-256")),
            entry("ES256K", new Jws(KeyFacts.EC, 256, "1.2.840.10045.4.3.2", "ECDSA using secp256k1 and SHA-256")),
            entry("ES384", new Jws(KeyFacts.EC, 384, "1.2.840.10045.4.3.3", "ECDSA using P-384 and SHA-384")),
            entry("ES512", new Jws(KeyFacts.EC, 512, "1.2.840.10045.4.3.4", "ECDSA using P-521 and SHA-512")),
            entry("HS256", new Jws(KeyFacts.OCT, 256, "1.2.840.113549.2.9", "HMAC using SHA-256")),
            entry("HS384", new Jws(KeyFacts.OCT, 384, "1.2.840.113549.2.10", "HMAC using SHA-384")),
            entry("HS512", new Jws(KeyFacts.OCT, 512, "1.2.840.113549.2.11", "HMAC using SHA-512"))
    );

    private static final Map<String, String> HASH_OIDS = Map.of(
            "SHA-1", "1.3.14.3.2.26",
            "SHA-256", "2.16.840.1.101.3.4.2.1",
            "SHA-384", "2.16.840.1.101.3.4.2.2",
            "SHA-512", "2.16.840.1.101.3.4.2.3"
    );

    private CryptoAlgorithms() {
    }

    /**
     * The JWS algorithm a token signing key is used with, at that key's size: {@code RS256} with a 2048-bit key
     * and {@code RS256} with a 4096-bit key are separate entries, since their strength differs.
     */
    static Map<String, Object> jwsAlgorithm(String alg, KeyFacts key) {
        List<String> functions = KeyFacts.OCT.equals(key.type()) ? List.of("tag") : List.of("sign", "verify");
        return jwsAlgorithm(alg, key, functions);
    }

    static Map<String, Object> jwsVerificationAlgorithm(String alg, KeyFacts key) {
        Jws jws = alg == null ? null : JWS.get(alg);
        if (jws == null || !jws.family().equals(key.type())) {
            return null;
        }
        String requiredCurve = switch (alg) {
            case "ES256" -> "nist/P-256";
            case "ES256K" -> "secp256k1";
            case "ES384" -> "nist/P-384";
            case "ES512" -> "nist/P-521";
            default -> null;
        };
        return requiredCurve == null || requiredCurve.equals(key.curve())
                ? jwsAlgorithm(alg, key, List.of("verify")) : null;
    }

    private static Map<String, Object> jwsAlgorithm(String alg, KeyFacts key, List<String> functions) {
        Jws jws = JWS.get(alg);
        Map<String, Object> props = algorithmProperties(jws == null ? "unknown" : primitiveOf(jws.family()));
        props.put("parameterSetIdentifier", Integer.toString(key.size()));
        String ellipticCurve = switch (key.curve()) {
            case "nist/P-256", "nist/P-384", "nist/P-521" -> key.curve();
            case "secp256k1" -> "secg/secp256k1";
            case null, default -> null;
        };
        if (ellipticCurve != null) {
            props.put("ellipticCurve", ellipticCurve);
        }
        props.put("cryptoFunctions", functions);
        if (alg.startsWith("RS")) {
            props.put("padding", "pkcs1v15");
        } else if (alg.startsWith("PS")) {
            props.put("padding", "other");
        }
        securityLevels(props, jws, key);

        Map<String, Object> crypto = new LinkedHashMap<>();
        crypto.put("assetType", "algorithm");
        crypto.put("algorithmProperties", props);
        if (jws != null) {
            crypto.put("oid", jws.oid());
        }
        Map<String, Object> component = component(jwsRef(alg, key), alg, crypto);
        component.put("description", jws == null
                ? "JWS algorithm not recognized by the CBOM generator"
                : "JWS " + alg + ": " + jws.description() + ", " + key.size() + "-bit key");
        return component;
    }

    /** EC entries are told apart by curve, not size: P-256 and secp256k1 are both 256 bits. */
    static String jwsRef(String alg, KeyFacts key) {
        String parameters = key.curve() == null
                ? Integer.toString(key.size())
                : key.curve().substring(key.curve().lastIndexOf('/') + 1);
        return ALGORITHM_REF_PREFIX + alg + "-" + parameters;
    }

    /** The XML signature algorithm UAA signs SAML messages with (setting {@code login.saml.signatureAlgorithm}). */
    static Map<String, Object> samlSignatureAlgorithm(SignatureAlgorithm algorithm) {
        String hash = hashName(algorithm);
        Map<String, Object> props = algorithmProperties("signature");
        props.put("parameterSetIdentifier", hash.substring("SHA-".length()));
        props.put("padding", "pkcs1v15");
        props.put("cryptoFunctions", List.of("sign", "verify"));
        props.put("nistQuantumSecurityLevel", 0);

        Map<String, Object> crypto = new LinkedHashMap<>();
        crypto.put("assetType", "algorithm");
        crypto.put("algorithmProperties", props);
        crypto.put("oid", switch (hash) {
            case "SHA-1" -> "1.2.840.113549.1.1.5";
            case "SHA-512" -> "1.2.840.113549.1.1.13";
            default -> "1.2.840.113549.1.1.11";
        });
        Map<String, Object> component = component(samlSignatureRef(algorithm), "RSA-" + hash.replace("-", ""), crypto);
        component.put("description", "XML signature algorithm for SAML messages: " + algorithm.getSignatureAlgorithmURI());
        component.put("properties", List.of(
                CbomGenerator.property("uaa:usage", "saml-signing"),
                CbomGenerator.property("uaa:xmldsig-signature-uri", algorithm.getSignatureAlgorithmURI()),
                CbomGenerator.property("uaa:xmldsig-digest-uri", algorithm.getDigestAlgorithmURI())));
        return component;
    }

    static String samlSignatureRef(SignatureAlgorithm algorithm) {
        return ALGORITHM_REF_PREFIX + "saml-rsa-" + hashName(algorithm).toLowerCase(Locale.ROOT);
    }

    /** The digest that goes with the SAML signature algorithm. */
    static Map<String, Object> samlDigestAlgorithm(SignatureAlgorithm algorithm) {
        String hash = hashName(algorithm);
        Map<String, Object> props = algorithmProperties("hash");
        props.put("parameterSetIdentifier", hash.substring("SHA-".length()));
        props.put("cryptoFunctions", List.of("digest"));

        Map<String, Object> crypto = new LinkedHashMap<>();
        crypto.put("assetType", "algorithm");
        crypto.put("algorithmProperties", props);
        crypto.put("oid", HASH_OIDS.get(hash));
        Map<String, Object> component = component(ALGORITHM_REF_PREFIX + hash.toLowerCase(Locale.ROOT), hash, crypto);
        component.put("description", "Digest for SAML message signatures: " + algorithm.getDigestAlgorithmURI());
        return component;
    }

    /** The signature algorithm of an X.509 certificate, as Java names it (for example {@code SHA256withRSA}). */
    static Map<String, Object> certificateSignatureAlgorithm(String javaName, String oid) {
        String upper = javaName.toUpperCase(Locale.ROOT);
        Map<String, Object> props = algorithmProperties("signature");
        props.put("cryptoFunctions", List.of("verify"));
        if (upper.endsWith("WITHRSA") || upper.endsWith("WITHECDSA")) {
            props.put("nistQuantumSecurityLevel", 0);
        }
        if (upper.endsWith("WITHRSA")) {
            props.put("padding", "pkcs1v15");
        }
        Map<String, Object> crypto = new LinkedHashMap<>();
        crypto.put("assetType", "algorithm");
        crypto.put("algorithmProperties", props);
        if (oid != null) {
            crypto.put("oid", oid);
        }
        Map<String, Object> component = component(certificateSignatureRef(javaName), javaName, crypto);
        component.put("description", "Certificate signature algorithm");
        return component;
    }

    static String certificateSignatureRef(String javaName) {
        return ALGORITHM_REF_PREFIX + "x509-" + javaName.toLowerCase(Locale.ROOT);
    }

    /** bcrypt, which UAA uses to hash user passwords and client secrets. */
    static Map<String, Object> bcrypt(Integer cost) {
        Map<String, Object> props = algorithmProperties("kdf");
        if (cost != null) {
            props.put("parameterSetIdentifier", Integer.toString(cost));
        }
        Map<String, Object> crypto = new LinkedHashMap<>();
        crypto.put("assetType", "algorithm");
        crypto.put("algorithmProperties", props);
        Map<String, Object> component = component(ALGORITHM_REF_PREFIX + "bcrypt", "bcrypt", crypto);
        component.put("description", cost == null
                ? "Password hashing for user passwords and client secrets"
                : "Password hashing for user passwords and client secrets, cost factor " + cost);
        List<Map<String, String>> properties = new ArrayList<>();
        properties.add(CbomGenerator.property("uaa:usage", "user-password-hashing"));
        properties.add(CbomGenerator.property("uaa:usage", "client-secret-hashing"));
        component.put("properties", properties);
        return component;
    }

    private static Map<String, Object> component(String ref, String name, Map<String, Object> cryptoProperties) {
        Map<String, Object> component = new LinkedHashMap<>();
        component.put("type", "cryptographic-asset");
        component.put("bom-ref", ref);
        component.put("name", name);
        component.put("cryptoProperties", cryptoProperties);
        return component;
    }

    private static Map<String, Object> algorithmProperties(String primitive) {
        Map<String, Object> props = new LinkedHashMap<>();
        props.put("primitive", primitive);
        props.put("executionEnvironment", "software-plain-ram");
        props.put("implementationPlatform", implementationPlatform());
        return props;
    }

    /**
     * A signature is only as strong as the weaker of its key and its hash's collision resistance, which is half
     * the digest length (NIST SP 800-57 Part 1 Rev. 5, Table 3).
     */
    private static void securityLevels(Map<String, Object> props, Jws jws, KeyFacts key) {
        if (!key.isAsymmetric()) {
            // HMAC: strength depends on both the secret and the hash; no single standard number
            return;
        }
        if (jws != null) {
            int keyStrength = KeyFacts.RSA.equals(key.type()) ? rsaSecurityLevel(key.size()) : key.size() / 2;
            props.put("classicalSecurityLevel", Math.min(keyStrength, jws.hashBits() / 2));
        }
        props.put("nistQuantumSecurityLevel", 0);
    }

    /** NIST SP 800-57 Part 1 Rev. 5, Table 2: the strength a modulus of at least this size gives. */
    static int rsaSecurityLevel(int modulusBits) {
        if (modulusBits >= 15360) {
            return 256;
        }
        if (modulusBits >= 7680) {
            return 192;
        }
        if (modulusBits >= 3072) {
            return 128;
        }
        if (modulusBits >= 2048) {
            return 112;
        }
        if (modulusBits >= 1024) {
            return 80;
        }
        return 0;
    }

    private static String primitiveOf(String family) {
        return KeyFacts.OCT.equals(family) ? "mac" : "signature";
    }

    private static String hashName(SignatureAlgorithm algorithm) {
        return switch (algorithm) {
            case SHA1 -> "SHA-1";
            case SHA512 -> "SHA-512";
            default -> "SHA-256";
        };
    }

    static String implementationPlatform() {
        String arch = System.getProperty("os.arch", "").toLowerCase(Locale.ROOT);
        return switch (arch) {
            case "amd64", "x86_64" -> "x86_64";
            case "x86", "i386", "i686" -> "x86_32";
            case "aarch64", "arm64" -> "armv8-a";
            case "s390x" -> "s390x";
            case "ppc64" -> "ppc64";
            case "ppc64le" -> "ppc64le";
            default -> "other";
        };
    }
}
