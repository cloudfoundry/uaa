package org.cloudfoundry.identity.uaa.cbom;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.cert.X509v3CertificateBuilder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.cloudfoundry.identity.uaa.home.BuildInfo;
import org.cloudfoundry.identity.uaa.impl.config.LegacyTokenKey;
import org.cloudfoundry.identity.uaa.oauth.KeyInfo;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoBuilder;
import org.cloudfoundry.identity.uaa.provider.saml.SamlConfigProps;
import org.cloudfoundry.identity.uaa.provider.saml.SignatureAlgorithm;
import org.cloudfoundry.identity.uaa.saml.SamlKey;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneProvisioning;
import org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService;
import org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService.ClientJwtConfigRow;
import org.cloudfoundry.identity.uaa.zone.SamlConfig;
import org.cloudfoundry.identity.uaa.zone.TokenPolicy;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.cert.X509Certificate;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.Base64;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.function.Supplier;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class CbomGeneratorTest {

    private static final String HMAC_SECRET = "a-shared-hmac-secret-that-must-never-appear-0123456789";
    private static final String SAML_PASSPHRASE = "saml-passphrase-must-never-appear";
    private static final Instant NOW = Instant.parse("2026-12-07T15:00:00Z");

    private static String rsaKeyPem;
    private static String rsaCertPem;
    private static String ecKeyPem;
    private static String samlKeyPem;
    private static String samlCertPem;
    private static X509Certificate samlCert;

    private IdentityZoneProvisioning zoneProvisioning;
    private MultitenantJdbcClientDetailsService clientDetailsService;
    private SamlConfigProps samlConfigProps;
    private IdentityZone defaultZone;
    private IdentityZone otherZone;
    private KeyInfo legacyKey;
    private Supplier<Boolean> approvedOnlyMode;

    @BeforeAll
    static void createKeys() throws Exception {
        KeyPairGenerator rsa = KeyPairGenerator.getInstance("RSA");
        rsa.initialize(2048);
        KeyPair rsaPair = rsa.generateKeyPair();
        rsaKeyPem = pem(rsaPair);
        rsaCertPem = pem(selfSigned(rsaPair, "CN=token-signer", "SHA256withRSA"));

        ecKeyPem = ecPem("secp384r1");

        rsa.initialize(3072);
        KeyPair samlPair = rsa.generateKeyPair();
        samlKeyPem = pem(samlPair);
        samlCert = selfSigned(samlPair, "CN=saml-sp", "SHA256withRSA");
        samlCertPem = pem(samlCert);
    }

    @BeforeEach
    void setUp() {
        zoneProvisioning = mock(IdentityZoneProvisioning.class);
        clientDetailsService = mock(MultitenantJdbcClientDetailsService.class);
        samlConfigProps = new SamlConfigProps();
        approvedOnlyMode = () -> true;

        defaultZone = IdentityZone.getUaa();
        TokenPolicy defaultPolicy = new TokenPolicy();
        defaultPolicy.setKeyInformation(Map.of(
                "rsa-key", keyInformation(rsaKeyPem, "RS256", rsaCertPem),
                "hmac-key", keyInformation(HMAC_SECRET, null, rsaCertPem)));
        defaultPolicy.setActiveKeyId("rsa-key");
        defaultZone.getConfig().setTokenPolicy(defaultPolicy);

        otherZone = new IdentityZone();
        otherZone.setId("other-zone-id");
        otherZone.setSubdomain("other");
        TokenPolicy otherPolicy = new TokenPolicy();
        otherPolicy.setKeyInformation(Map.of("ec-key", keyInformation(ecKeyPem, "ES384", null)));
        otherZone.getConfig().setTokenPolicy(otherPolicy);
        otherZone.getConfig().getSamlConfig().setKeys(Map.of("zone-saml", new SamlKey(samlKeyPem, SAML_PASSPHRASE, samlCertPem)));
        otherZone.getConfig().getSamlConfig().setActiveKeyId("zone-saml");

        when(zoneProvisioning.retrieveAll()).thenReturn(List.of(otherZone, defaultZone));
    }

    @Test
    void isCycloneDx17() {
        Map<String, Object> bom = generate();

        assertThat(bom)
                .containsEntry("bomFormat", "CycloneDX")
                .containsEntry("specVersion", "1.7")
                .containsEntry("version", 1);
        assertThat((String) bom.get("serialNumber")).startsWith("urn:uuid:");
        Map<String, Object> metadata = map(bom.get("metadata"));
        assertThat(metadata)
                .containsEntry("timestamp", "2026-12-07T15:00:00Z")
                .containsEntry("lifecycles", List.of(Map.of("phase", "operations")));
        assertThat(map(metadata.get("component"))).containsEntry("name", "uaa").containsEntry("version", "1.2.3");
    }

    @Nested
    class TokenSigningKeys {

        @Test
        void rsaKeyIsListedWithItsAlgorithmAndSize() {
            Map<String, Object> key = component("zone/uaa/token-key/rsa-key");

            assertThat(material(key))
                    .containsEntry("type", "private-key")
                    .containsEntry("id", "rsa-key")
                    .containsEntry("state", "active")
                    .containsEntry("size", 2048)
                    .doesNotContainKey("algorithmRef");
            assertThat(properties(key)).contains(
                    Map.of("name", "uaa:zone-id", "value", "uaa"),
                    Map.of("name", "uaa:usage", "value", "token-signing"),
                    Map.of("name", CbomGenerator.USAGE_ALGORITHM_REF, "value", "crypto/algorithm/RS256-2048"),
                    Map.of("name", "uaa:active-signing-key", "value", "true"));
        }

        @Test
        void rsaAlgorithmIsClassicallyStrongButNotQuantumSafe() {
            Map<String, Object> algorithm = component("crypto/algorithm/RS256-2048");

            assertThat(algorithm).containsEntry("type", "cryptographic-asset").containsEntry("name", "RS256");
            Map<String, Object> crypto = map(algorithm.get("cryptoProperties"));
            assertThat(crypto).containsEntry("assetType", "algorithm").containsEntry("oid", "1.2.840.113549.1.1.11");
            assertThat(map(crypto.get("algorithmProperties")))
                    .containsEntry("primitive", "signature")
                    .containsEntry("parameterSetIdentifier", "2048")
                    .containsEntry("padding", "pkcs1v15")
                    .containsEntry("classicalSecurityLevel", 112)
                    .containsEntry("nistQuantumSecurityLevel", 0);
        }

        @Test
        void hmacKeyIsASecretKeyWithoutAGuessedSecurityLevel() {
            Map<String, Object> key = component("zone/uaa/token-key/hmac-key");
            int secretBits = HMAC_SECRET.length() * 8;

            assertThat(material(key))
                    .containsEntry("type", "secret-key")
                    .containsEntry("state", "deactivated")
                    .containsEntry("size", secretBits)
                    .doesNotContainKey("algorithmRef");
            assertThat(properties(key)).contains(Map.of("name", CbomGenerator.USAGE_ALGORITHM_REF,
                    "value", "crypto/algorithm/HS256-" + secretBits));
            assertThat(components(generate())).extracting(component -> component.get("bom-ref"))
                    .doesNotContain("zone/uaa/token-key/hmac-key/certificate");
            Map<String, Object> algorithmProperties =
                    map(map(component("crypto/algorithm/HS256-" + secretBits).get("cryptoProperties")).get("algorithmProperties"));
            assertThat(algorithmProperties)
                    .containsEntry("primitive", "mac")
                    .doesNotContainKeys("classicalSecurityLevel", "nistQuantumSecurityLevel");
        }

        @Test
        void ecKeyInAnotherZoneIsTaggedWithThatZone() {
            Map<String, Object> key = component("zone/other-zone-id/token-key/ec-key");

            assertThat(material(key)).containsEntry("state", "active").containsEntry("size", 384);
            assertThat(properties(key)).contains(
                    Map.of("name", "uaa:zone-id", "value", "other-zone-id"),
                    Map.of("name", "uaa:zone-subdomain", "value", "other"));
            assertThat(map(map(component("crypto/algorithm/ES384-P-384").get("cryptoProperties")).get("algorithmProperties")))
                    .containsEntry("ellipticCurve", "nist/P-384")
                    .containsEntry("classicalSecurityLevel", 192)
                    .containsEntry("nistQuantumSecurityLevel", 0);
        }

        @Test
        void sameSizeKeysOnDifferentCurvesReferToTheirOwnCurve() throws Exception {
            otherZone.getConfig().getTokenPolicy().setKeyInformation(Map.of(
                    "p256-key", keyInformation(ecPem("secp256r1"), null, null),
                    "secp256k1-key", keyInformation(ecPem("secp256k1"), null, null)));

            Map<String, Object> bom = generate();

            assertThat(usageAlgorithmProperties(bom, "zone/other-zone-id/token-key/p256-key"))
                    .containsEntry("ellipticCurve", "nist/P-256");
            assertThat(usageAlgorithmProperties(bom, "zone/other-zone-id/token-key/secp256k1-key"))
                    .containsEntry("ellipticCurve", "secg/secp256k1");
        }

        @Test
        void reportsLegacySignerAndItsInheritingZoneWithoutTheSecret() {
            defaultZone.getConfig().setTokenPolicy(new TokenPolicy());
            otherZone.getConfig().setTokenPolicy(new TokenPolicy());
            legacyKey = KeyInfoBuilder.build(LegacyTokenKey.LEGACY_TOKEN_KEY_ID, HMAC_SECRET, "https://uaa.example.org");

            Map<String, Object> bom = generate();
            Map<String, Object> key = component(bom, "zone/uaa/token-key/" + LegacyTokenKey.LEGACY_TOKEN_KEY_ID);

            assertThat(material(key)).containsEntry("type", "secret-key").containsEntry("state", "active");
            assertThat(properties(key)).contains(Map.of("name", CbomGenerator.USAGE_ALGORITHM_REF,
                    "value", "crypto/algorithm/HS256-" + HMAC_SECRET.length() * Byte.SIZE));
            assertThat(metadataProperties(bom))
                    .contains(Map.of("name", "uaa:token-keys-inherited-from-default-zone", "value", "other-zone-id"));
            assertThat(JsonUtils.writeValueAsString(bom)).doesNotContain(HMAC_SECRET);
        }

        @Test
        void multiKeyZoneFallsBackToDefaultKeyIdAndNormalizesPem() {
            otherZone.getConfig().getTokenPolicy().setKeyInformation(Map.of(
                    "rsa-key", keyInformation("\n " + rsaKeyPem, null, null),
                    "ec-key", keyInformation(ecKeyPem, "ES384", null)));

            Map<String, Object> key = component("zone/other-zone-id/token-key/rsa-key");

            assertThat(material(key)).containsEntry("type", "private-key")
                    .containsEntry("size", 2048).containsEntry("state", "active");
            assertThat(properties(key)).contains(Map.of("name", CbomGenerator.USAGE_ALGORITHM_REF,
                    "value", "crypto/algorithm/RS256-2048"));
        }

        @Test
        void reportsSelectedKeyInDisabledZoneAsSuspended() {
            otherZone.setActive(false);
            Map<String, Object> bom = generate();
            Map<String, Object> key = component(bom, "zone/other-zone-id/token-key/ec-key");

            assertThat(material(key)).containsEntry("state", "suspended");
            assertThat(properties(key)).contains(Map.of("name", "uaa:zone-active", "value", "false"),
                    Map.of("name", "uaa:active-signing-key", "value", "false"));
            assertThat(metadataProperties(bom)).contains(Map.of("name", "uaa:inactive-zone", "value", "other-zone-id"));
        }

        @Test
        void signingCertificateIsListed() {
            Map<String, Object> certificate = component("zone/uaa/token-key/rsa-key/certificate");

            String publicKeyRef = "zone/uaa/token-key/rsa-key/certificate/public-key";
            Map<String, Object> props = map(map(certificate.get("cryptoProperties")).get("certificateProperties"));
            assertThat(props)
                    .containsEntry("subjectName", "CN=token-signer")
                    .containsEntry("relatedCryptographicAssets", List.of(
                            Map.of("type", "algorithm", "ref", "crypto/algorithm/x509-sha256withrsa"),
                            Map.of("type", "publicKey", "ref", publicKeyRef)))
                    .containsEntry("certificateFormat", "X.509")
                    .doesNotContainKeys("signatureAlgorithmRef", "subjectPublicKeyRef");
            assertThat(material(component(publicKeyRef)))
                    .containsEntry("type", "public-key").containsEntry("size", 2048);
        }

        @Test
        void keyIdWithSlashesCannotCollideWithACertificatePublicKeyRef() {
            defaultZone.getConfig().getTokenPolicy().setKeyInformation(Map.of(
                    "rsa-key", keyInformation(rsaKeyPem, "RS256", rsaCertPem),
                    "rsa-key/certificate/public-key", keyInformation(rsaKeyPem, "RS256", null)));

            Map<String, Object> bom = generate();

            assertThat(material(component(bom, "zone/uaa/token-key/rsa-key/certificate/public-key")))
                    .containsEntry("type", "public-key");
            assertThat(material(component(bom, "zone/uaa/token-key/rsa-key%2Fcertificate%2Fpublic-key")))
                    .containsEntry("type", "private-key");
        }

        @Test
        void zoneWithoutKeysIsNotedAsUsingTheDefaultZoneKeys() {
            IdentityZone bare = new IdentityZone();
            bare.setId("bare-zone-id");
            bare.setSubdomain("bare");
            when(zoneProvisioning.retrieveAll()).thenReturn(List.of(defaultZone, bare));

            assertThat(metadataProperties(generate()))
                    .contains(Map.of("name", "uaa:token-keys-inherited-from-default-zone", "value", "bare-zone-id"));
        }

        @Test
        void unreadableKeyIsReportedWithoutItsValue() {
            String broken = "-----BEGIN PRIVATE KEY-----\nbm90IGEga2V5\n-----END PRIVATE KEY-----";
            defaultZone.getConfig().getTokenPolicy().setKeyInformation(Map.of("broken", keyInformation(broken, null, null)));

            Map<String, Object> bom = generate();

            assertThat(properties(component(bom, "zone/uaa/token-key/broken")))
                    .contains(Map.of("name", "uaa:cbom:error", "value", "Signing key could not be parsed"));
            assertThat(JsonUtils.writeValueAsString(bom)).doesNotContain("bm90IGEga2V5");
        }
    }

    @Nested
    class Saml {

        @ParameterizedTest
        @ValueSource(booleans = {false, true})
        void selectedCertificateOnlyCredentialIsReportedForVerification(boolean uaaWide) {
            String keyId = "verify-only";
            Map<String, SamlKey> keys = Map.of(keyId, new SamlKey(null, null, samlCertPem));
            if (uaaWide) {
                samlConfigProps.setKeys(keys);
                samlConfigProps.setActiveKeyId(keyId);
            } else {
                SamlConfig saml = otherZone.getConfig().getSamlConfig();
                saml.setKeys(keys);
                saml.setActiveKeyId(keyId);
            }
            String keyRef = (uaaWide ? "saml/uaa-wide/key/" : "zone/other-zone-id/saml-key/") + keyId;

            Map<String, Object> bom = generate();

            assertThat(components(bom)).extracting(component -> component.get("bom-ref")).doesNotContain(keyRef);
            Map<String, Object> certificate = component(bom, keyRef + "/certificate");
            assertThat(properties(certificate))
                    .contains(Map.of("name", "uaa:usage", "value", "saml-verification"));
            Map<String, Object> certificateProperties = map(map(certificate.get("cryptoProperties"))
                    .get("certificateProperties"));
            String publicKeyRef = keyRef + "/certificate/public-key";
            assertThat(certificateAssets(certificateProperties)).contains(Map.of("type", "publicKey", "ref", publicKeyRef));
            Map<String, Object> publicKey = component(bom, publicKeyRef);
            assertThat(material(publicKey)).containsEntry("type", "public-key").containsEntry("size", 3072)
                    .doesNotContainKeys("state", "algorithmRef");
            assertThat(properties(publicKey))
                    .contains(Map.of("name", "uaa:usage", "value", "saml-verification"))
                    .noneMatch(property -> CbomGenerator.USAGE_ALGORITHM_REF.equals(property.get("name")));
        }

        @Test
        void unreadableVerificationCertificateIsReportedWithoutAddingAKey() {
            samlConfigProps.setKeys(Map.of("verify-only", new SamlKey(null, null, "unreadable fixture certificate")));
            String keyRef = "saml/uaa-wide/key/verify-only";

            Map<String, Object> bom = generate();

            assertThat(metadataProperties(bom))
                    .contains(Map.of("name", "uaa:saml-verification-certificate-unreadable", "value", keyRef));
            assertThat(components(bom)).extracting(component -> (String) component.get("bom-ref"))
                    .noneMatch(ref -> ref.startsWith(keyRef));
        }

        @Test
        void zoneSamlKeyIsListedFromItsCertificate() {
            Map<String, Object> key = component("zone/other-zone-id/saml-key/zone-saml");

            assertThat(material(key))
                    .containsEntry("type", "private-key")
                    .containsEntry("state", "active")
                    .containsEntry("size", 3072)
                    .doesNotContainKey("algorithmRef");
            assertThat(properties(key)).contains(Map.of("name", CbomGenerator.USAGE_ALGORITHM_REF,
                    "value", "crypto/algorithm/saml-rsa-sha-256"));
            Map<String, Object> certificate = map(map(component("zone/other-zone-id/saml-key/zone-saml/certificate")
                    .get("cryptoProperties")).get("certificateProperties"));
            String publicKeyRef = "zone/other-zone-id/saml-key/zone-saml/certificate/public-key";
            assertThat(certificate).containsEntry("notValidAfter", samlCert.getNotAfter().toInstant().toString());
            assertThat(certificateAssets(certificate)).contains(Map.of("type", "publicKey", "ref", publicKeyRef));
            assertThat(material(component(publicKeyRef)))
                    .containsEntry("type", "public-key").containsEntry("size", 3072);
        }

        @Test
        void uaaWideSamlKeysAreListedOnceAndZonesUsingThemAreNoted() {
            samlConfigProps.setKeys(Map.of("uaa-wide", new SamlKey(samlKeyPem, SAML_PASSPHRASE, samlCertPem)));
            samlConfigProps.setActiveKeyId("uaa-wide");

            Map<String, Object> bom = generate();

            assertThat(properties(component(bom, "saml/uaa-wide/key/uaa-wide")))
                    .contains(Map.of("name", "uaa:scope", "value", "uaa-wide"));
            assertThat(metadataProperties(bom))
                    .contains(Map.of("name", "uaa:saml-keys-uaa-wide-used-by-zone", "value", "uaa"))
                    .doesNotContain(Map.of("name", "uaa:saml-keys-uaa-wide-used-by-zone", "value", "other-zone-id"));
        }

        @Test
        void keylessZoneInheritsStoredDefaultZoneSamlCredentialBeforeUaaProperties() {
            defaultZone.getConfig().getSamlConfig().setKeys(Map.of("stored",
                    new SamlKey(samlKeyPem, SAML_PASSPHRASE, samlCertPem)));
            defaultZone.getConfig().getSamlConfig().setActiveKeyId("stored");
            otherZone.getConfig().getSamlConfig().setKeys(Map.of());
            samlConfigProps.setKeys(Map.of("property", new SamlKey(rsaKeyPem, null, rsaCertPem)));
            samlConfigProps.setActiveKeyId("property");

            Map<String, Object> bom = generate();

            assertThat(metadataProperties(bom))
                    .contains(Map.of("name", "uaa:saml-keys-inherited-from-default-zone", "value", "other-zone-id"))
                    .doesNotContain(Map.of("name", "uaa:saml-keys-uaa-wide-used-by-zone", "value", "other-zone-id"));
            assertThat(material(component(bom, "zone/uaa/saml-key/stored"))).containsEntry("size", 3072);
            assertThat(material(component(bom, "saml/uaa-wide/key/property"))).containsEntry("size", 2048);
        }

        @Test
        void reportsLegacyUaaWideSamlCredentialWhenThereIsNoKeyMap() {
            samlConfigProps.setServiceProviderKey(samlKeyPem);
            samlConfigProps.setServiceProviderCertificate(samlCertPem);

            Map<String, Object> bom = generate();
            String ref = "saml/uaa-wide/key/" + SamlConfig.LEGACY_KEY_ID;

            assertThat(material(component(bom, ref)))
                    .containsEntry("type", "private-key").containsEntry("size", 3072).containsEntry("state", "active");
            assertThat(component(bom, ref + "/certificate")).isNotEmpty();
            assertThat(metadataProperties(bom))
                    .contains(Map.of("name", "uaa:saml-keys-uaa-wide-used-by-zone", "value", "uaa"));
        }

        @Test
        void doesNotMarkAnUnreadableLegacySamlCertificateActive() {
            samlConfigProps.setServiceProviderKey(samlKeyPem);
            samlConfigProps.setServiceProviderCertificate("unreadable fixture certificate");

            Map<String, Object> key = component("saml/uaa-wide/key/" + SamlConfig.LEGACY_KEY_ID);

            assertThat(material(key)).doesNotContainKeys("state", "size");
            assertThat(properties(key)).contains(Map.of("name", "uaa:cbom:error", "value", "SAML certificate could not be read"));
        }

        @ParameterizedTest
        @CsvSource({
                "SHA1, RSA-SHA1, 1.2.840.113549.1.1.5, sha-1",
                "SHA256, RSA-SHA256, 1.2.840.113549.1.1.11, sha-256",
                "SHA512, RSA-SHA512, 1.2.840.113549.1.1.13, sha-512"
        })
        void signatureAlgorithmFollowsConfiguration(SignatureAlgorithm configured, String name, String oid, String digestName) {
            Map<String, Object> bom = generator(configured).generate();

            Map<String, Object> algorithm = component(bom, CryptoAlgorithms.samlSignatureRef(configured));
            assertThat(algorithm).containsEntry("name", name);
            assertThat(map(algorithm.get("cryptoProperties"))).containsEntry("oid", oid);
            Map<String, Object> digest = component(bom, "crypto/algorithm/" + digestName);
            assertThat(map(map(digest.get("cryptoProperties")).get("algorithmProperties")))
                    .containsEntry("cryptoFunctions", List.of("digest"));
        }
    }

    @Test
    void bcryptCostIsReadFromTheEncoder() {
        Map<String, Object> bcrypt = component("crypto/algorithm/bcrypt");

        assertThat(map(map(bcrypt.get("cryptoProperties")).get("algorithmProperties")))
                .containsEntry("primitive", "kdf")
                .containsEntry("parameterSetIdentifier", "4");
    }

    @Test
    void providerIsListedAsALibrary() {
        Map<String, Object> provider = component("provider/TestProvider");

        assertThat(provider).containsEntry("type", "library").containsEntry("version", "9.9");
        assertThat(properties(provider)).contains(
                Map.of("name", "uaa:usage", "value", "asymmetric-jws-signing-provider"),
                Map.of("name", "uaa:fips-approved-only-mode-on-reporting-thread", "value", "true"));
    }

    @Test
    void unreadableFipsModeIsReportedAsUnknown() {
        approvedOnlyMode = () -> {
            throw new IllegalStateException("mode unavailable");
        };

        assertThat(properties(component("provider/TestProvider"))).contains(
                Map.of("name", "uaa:fips-approved-only-mode-on-reporting-thread", "value", "unknown"));
    }

    @Test
    void sharedAlgorithmsAreListedOnce() {
        List<Map<String, Object>> components = components(generate());

        assertThat(components).extracting(c -> c.get("bom-ref")).doesNotHaveDuplicates();
    }

    @Test
    void neverContainsKeyMaterial() {
        String json = JsonUtils.writeValueAsString(generate());

        assertThat(json)
                .doesNotContain("-----BEGIN")
                .doesNotContain(HMAC_SECRET)
                .doesNotContain(SAML_PASSPHRASE);
        for (String pem : List.of(rsaKeyPem, rsaCertPem, ecKeyPem, samlKeyPem, samlCertPem)) {
            for (String line : pem.split("\n")) {
                if (!line.startsWith("-----") && line.length() > 20) {
                    assertThat(json).doesNotContain(line);
                }
            }
        }
    }

    @Test
    void reportsClientJwtKeysByZoneWithoutExportingKeyMaterialOrRemoteUrl() throws Exception {
        RSAKey key = new RSAKey.Builder((RSAPublicKey) samlCert.getPublicKey())
                .keyID("verify/key").algorithm(JWSAlgorithm.RS256).build();
        RSAKey unpinned = new RSAKey.Builder((RSAPublicKey) samlCert.getPublicKey()).keyID("unpinned").build();
        String inline = JsonUtils.writeValueAsString(Map.of("jwks", new JWKSet(List.of(key, unpinned)).toJSONObject()));
        when(clientDetailsService.listClientJwtConfigs()).thenReturn(List.of(
                new ClientJwtConfigRow("other-zone-id", "broken", "invalid JSON"),
                new ClientJwtConfigRow("other-zone-id", "inline", inline),
                new ClientJwtConfigRow("uaa", "inline", "{\"jwks_uri\":\"https://example.invalid/keys?token=do-not-export\"}")));

        Map<String, Object> bom = generate();
        Map<String, Object> verificationKey = component(bom,
                "zone/other-zone-id/client/inline/jwt-verification-key/" + key.computeThumbprint() + "/verify%2Fkey");
        assertThat(material(verificationKey))
                .containsEntry("type", "public-key")
                .containsEntry("id", "verify/key")
                .containsEntry("size", 3072)
                .doesNotContainKey("algorithmRef");
        Map<String, Object> algorithm = component(bom, "crypto/algorithm/RS256-3072");
        assertThat(map(map(algorithm.get("cryptoProperties")).get("algorithmProperties")))
                .containsEntry("cryptoFunctions", List.of("verify"));
        assertThat(properties(verificationKey)).contains(
                Map.of("name", "uaa:zone-id", "value", "other-zone-id"),
                Map.of("name", "uaa:client-id", "value", "inline"),
                Map.of("name", CbomGenerator.USAGE_ALGORITHM_REF, "value", "crypto/algorithm/RS256-3072"));
        Map<String, Object> unpinnedKey = component(bom,
                "zone/other-zone-id/client/inline/jwt-verification-key/" + unpinned.computeThumbprint() + "/unpinned");
        assertThat(material(unpinnedKey)).doesNotContainKey("algorithmRef");
        assertThat(properties(unpinnedKey))
                .contains(Map.of("name", "uaa:jws-algorithm-status", "value", "unpinned"))
                .noneMatch(property -> CbomGenerator.USAGE_ALGORITHM_REF.equals(property.get("name")));
        assertThat(metadataProperties(bom)).contains(
                Map.of("name", "uaa:client-jwt-keys-unreadable", "value", "zone/other-zone-id/client/broken"),
                Map.of("name", "uaa:client-jwks-uri-configured", "value", "zone/uaa/client/inline"));
        assertThat(JsonUtils.writeValueAsString(bom)).doesNotContain(key.getModulus().toString(), "do-not-export");
    }

    @Test
    void omitsAnIncompatibleJwsAlgorithmForAClientKey() {
        KeyFacts p384 = new KeyFacts(KeyFacts.EC, 384, "nist/P-384");

        assertThat(CryptoAlgorithms.jwsVerificationAlgorithm("ES256", p384)).isNull();
        assertThat(CryptoAlgorithms.jwsVerificationAlgorithm("ES384", p384))
                .containsEntry("bom-ref", "crypto/algorithm/ES384-P-384");
    }

    @Test
    void reportsSecp256k1UsingItsCycloneDxRegistryName() {
        KeyFacts secp256k1 = new KeyFacts(KeyFacts.EC, 256, "secp256k1");
        Map<String, Object> algorithm = CryptoAlgorithms.jwsVerificationAlgorithm("ES256K", secp256k1);

        assertThat(map(map(algorithm.get("cryptoProperties")).get("algorithmProperties")))
                .containsEntry("ellipticCurve", "secg/secp256k1")
                .doesNotContainKey("curve");
    }

    @ParameterizedTest
    @CsvSource({"1024, 80", "2048, 112", "3072, 128", "4096, 128", "7680, 192", "15360, 256", "512, 0"})
    void rsaSecurityLevelFollowsNistSp80057(int modulusBits, int level) {
        assertThat(CryptoAlgorithms.rsaSecurityLevel(modulusBits)).isEqualTo(level);
    }

    @ParameterizedTest
    @CsvSource({
            "RS256, 2048, 112", "RS256, 3072, 128", "RS256, 8192, 128", "RS256, 15360, 128",
            "RS384, 2048, 112", "RS384, 8192, 192", "RS384, 15360, 192",
            "RS512, 8192, 192", "RS512, 15360, 256",
            "PS256, 8192, 128", "PS384, 15360, 192", "PS512, 15360, 256"
    })
    void rsaSignatureStrengthIsLimitedByKeyAndHash(String alg, int modulusBits, int level) {
        assertThat(algorithmProperties(CryptoAlgorithms.jwsAlgorithm(alg, new KeyFacts(KeyFacts.RSA, modulusBits, null))))
                .containsEntry("classicalSecurityLevel", level);
    }

    @ParameterizedTest
    @CsvSource({
            "ES256, 256, nist/P-256, 128", "ES256K, 256, secp256k1, 128", "ES384, 384, nist/P-384, 192",
            "ES512, 521, nist/P-521, 256", "ES256, 384, nist/P-384, 128"
    })
    void ecSignatureStrengthIsLimitedByKeyAndHash(String alg, int size, String curve, int level) {
        assertThat(algorithmProperties(CryptoAlgorithms.jwsAlgorithm(alg, new KeyFacts(KeyFacts.EC, size, curve))))
                .containsEntry("classicalSecurityLevel", level);
    }

    @Test
    void unrecognizedJwsAlgorithmHasNoGuessedClassicalSecurityLevel() {
        assertThat(algorithmProperties(CryptoAlgorithms.jwsAlgorithm("RS999", new KeyFacts(KeyFacts.RSA, 8192, null))))
                .doesNotContainKey("classicalSecurityLevel")
                .containsEntry("nistQuantumSecurityLevel", 0);
    }

    private Map<String, Object> generate() {
        return generator(SignatureAlgorithm.SHA256).generate();
    }

    private CbomGenerator generator(SignatureAlgorithm samlAlgorithm) {
        BuildInfo buildInfo = mock(BuildInfo.class);
        when(buildInfo.getVersion()).thenReturn("1.2.3");
        Provider provider = new Provider("TestProvider", "9.9", "test provider") {
        };
        return new CbomGenerator(zoneProvisioning, clientDetailsService, samlConfigProps, samlAlgorithm, new BCryptPasswordEncoder(4),
                buildInfo, () -> provider, approvedOnlyMode, () -> legacyKey, Clock.fixed(NOW, ZoneOffset.UTC));
    }

    private Map<String, Object> component(String ref) {
        return component(generate(), ref);
    }

    private static Map<String, Object> component(Map<String, Object> bom, String ref) {
        return components(bom).stream()
                .filter(c -> ref.equals(c.get("bom-ref")))
                .findFirst()
                .orElseThrow(() -> new AssertionError("No component " + ref + " in " + components(bom).stream().map(c -> c.get("bom-ref")).toList()));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, Object>> components(Map<String, Object> bom) {
        return (List<Map<String, Object>>) bom.get("components");
    }

    private static Map<String, Object> algorithmProperties(Map<String, Object> component) {
        return map(map(component.get("cryptoProperties")).get("algorithmProperties"));
    }

    /** The properties of the algorithm that a key's {@code uaa:usage-algorithm-ref} points to. */
    private static Map<String, Object> usageAlgorithmProperties(Map<String, Object> bom, String keyRef) {
        String algorithmRef = properties(component(bom, keyRef)).stream()
                .filter(property -> CbomGenerator.USAGE_ALGORITHM_REF.equals(property.get("name")))
                .map(property -> property.get("value"))
                .findFirst().orElseThrow();
        return algorithmProperties(component(bom, algorithmRef));
    }

    private static Map<String, Object> material(Map<String, Object> component) {
        return map(map(component.get("cryptoProperties")).get("relatedCryptoMaterialProperties"));
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, String>> certificateAssets(Map<String, Object> certificateProperties) {
        return (List<Map<String, String>>) certificateProperties.get("relatedCryptographicAssets");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, String>> properties(Map<String, Object> component) {
        return (List<Map<String, String>>) component.get("properties");
    }

    @SuppressWarnings("unchecked")
    private static List<Map<String, String>> metadataProperties(Map<String, Object> bom) {
        return (List<Map<String, String>>) map(bom.get("metadata")).get("properties");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> map(Object value) {
        return (Map<String, Object>) value;
    }

    private static TokenPolicy.KeyInformation keyInformation(String signingKey, String signingAlg, String signingCert) {
        TokenPolicy.KeyInformation info = new TokenPolicy.KeyInformation();
        info.setSigningKey(signingKey);
        info.setSigningAlg(signingAlg);
        info.setSigningCert(signingCert);
        return info;
    }

    private static X509Certificate selfSigned(KeyPair pair, String subject, String signatureAlgorithm) throws Exception {
        X500Name name = new X500Name(subject);
        Instant notBefore = NOW.minus(1, ChronoUnit.DAYS);
        X509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(name, BigInteger.ONE,
                Date.from(notBefore), Date.from(notBefore.plus(365, ChronoUnit.DAYS)), name, pair.getPublic());
        return new JcaX509CertificateConverter().getCertificate(
                builder.build(new JcaContentSignerBuilder(signatureAlgorithm).build(pair.getPrivate())));
    }

    /** An EC key in the form UAA's own EC fixtures use: a PKCS#8 private key followed by the public key. */
    private static String ecPem(String curve) throws Exception {
        // the JDK's own provider no longer supports secp256k1
        KeyPairGenerator ec = KeyPairGenerator.getInstance("EC", new BouncyCastleFipsProvider());
        ec.initialize(new ECGenParameterSpec(curve));
        KeyPair pair = ec.generateKeyPair();
        return pkcs8Pem(pair.getPrivate()) + pem(pair.getPublic());
    }

    private static String pkcs8Pem(PrivateKey key) {
        return "-----BEGIN PRIVATE KEY-----\n"
                + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.US_ASCII)).encodeToString(key.getEncoded())
                + "\n-----END PRIVATE KEY-----\n";
    }

    private static String pem(Object object) throws Exception {
        StringWriter out = new StringWriter();
        try (JcaPEMWriter writer = new JcaPEMWriter(out)) {
            writer.writeObject(object);
        }
        return out.toString();
    }
}
