package org.cloudfoundry.identity.uaa.cbom;

import com.nimbusds.jose.crypto.bc.BouncyCastleFIPSProviderSingleton;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.cloudfoundry.identity.uaa.home.BuildInfo;
import org.cloudfoundry.identity.uaa.provider.saml.SamlConfigProps;
import org.cloudfoundry.identity.uaa.provider.saml.SignatureAlgorithm;
import org.cloudfoundry.identity.uaa.saml.SamlKey;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneProvisioning;
import org.cloudfoundry.identity.uaa.zone.SamlConfig;
import org.cloudfoundry.identity.uaa.zone.TokenPolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Builds a Cryptography Bill of Materials (CBOM) for this running UAA, in CycloneDX 1.6 JSON (ECMA-424): the
 * algorithms, keys and certificates in use, across every identity zone.
 *
 * <p>The CBOM describes keys but never contains them: no private key, HMAC secret, passphrase or public key value is
 * written. Each entry about a zone carries {@code uaa:zone-id} so a future per-zone view can filter on it.
 */
@Component
public class CbomGenerator {

    static final String SPEC_VERSION = "1.6";
    static final String ZONE_ID = "uaa:zone-id";

    private static final Logger logger = LoggerFactory.getLogger(CbomGenerator.class);
    private static final Pattern BCRYPT_COST = Pattern.compile("\\$2[abxy]?\\$(\\d{2})\\$");

    private final IdentityZoneProvisioning zoneProvisioning;
    private final SamlConfigProps samlConfigProps;
    private final SignatureAlgorithm samlSignatureAlgorithm;
    private final PasswordEncoder passwordEncoder;
    private final BuildInfo buildInfo;
    private final Supplier<Provider> jcaProvider;
    private final Clock clock;
    private static final int COST_NOT_READ = -1;
    private static final int COST_UNKNOWN = 0;
    private volatile int bcryptCost = COST_NOT_READ;

    @Autowired
    public CbomGenerator(
            IdentityZoneProvisioning zoneProvisioning,
            SamlConfigProps samlConfigProps,
            SignatureAlgorithm samlSignatureAlgorithm,
            @Qualifier("nonCachingPasswordEncoder") PasswordEncoder passwordEncoder,
            BuildInfo buildInfo) {
        this(zoneProvisioning, samlConfigProps, samlSignatureAlgorithm, passwordEncoder, buildInfo,
                BouncyCastleFIPSProviderSingleton::getInstance, Clock.systemUTC());
    }

    CbomGenerator(
            IdentityZoneProvisioning zoneProvisioning,
            SamlConfigProps samlConfigProps,
            SignatureAlgorithm samlSignatureAlgorithm,
            PasswordEncoder passwordEncoder,
            BuildInfo buildInfo,
            Supplier<Provider> jcaProvider,
            Clock clock) {
        this.zoneProvisioning = zoneProvisioning;
        this.samlConfigProps = samlConfigProps;
        this.samlSignatureAlgorithm = samlSignatureAlgorithm;
        this.passwordEncoder = passwordEncoder;
        this.buildInfo = buildInfo;
        this.jcaProvider = jcaProvider;
        this.clock = clock;
    }

    /** The CBOM as a JSON-ready map. */
    public Map<String, Object> generate() {
        Components components = new Components();
        List<Map<String, String>> notes = new ArrayList<>();

        List<IdentityZone> zones = new ArrayList<>(zoneProvisioning.retrieveAll());
        zones.sort(Comparator.comparing((IdentityZone z) -> !z.isUaa()).thenComparing(IdentityZone::getId));
        for (IdentityZone zone : zones) {
            addTokenKeys(components, notes, zone);
            addZoneSamlKeys(components, notes, zone);
        }
        addUaaWideSamlKeys(components);
        components.add(CryptoAlgorithms.samlSignatureAlgorithm(samlSignatureAlgorithm));
        components.add(CryptoAlgorithms.samlDigestAlgorithm(samlSignatureAlgorithm));
        components.add(CryptoAlgorithms.bcrypt(bcryptCost()));
        addProvider(components);

        Map<String, Object> bom = new LinkedHashMap<>();
        bom.put("bomFormat", "CycloneDX");
        bom.put("specVersion", SPEC_VERSION);
        bom.put("serialNumber", "urn:uuid:" + UUID.randomUUID());
        bom.put("version", 1);
        bom.put("metadata", metadata(zones.size(), notes));
        bom.put("components", components.list());
        return bom;
    }

    private Map<String, Object> metadata(int zoneCount, List<Map<String, String>> notes) {
        Map<String, Object> application = new LinkedHashMap<>();
        application.put("type", "application");
        application.put("bom-ref", "uaa");
        application.put("name", "uaa");
        if (buildInfo != null && buildInfo.getVersion() != null) {
            application.put("version", buildInfo.getVersion());
        }

        List<Map<String, String>> properties = new ArrayList<>();
        properties.add(property("uaa:cbom:scope", "all-zones"));
        properties.add(property("uaa:cbom:zone-count", Integer.toString(zoneCount)));
        properties.addAll(notes);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("timestamp", Instant.now(clock).truncatedTo(ChronoUnit.SECONDS).toString());
        metadata.put("lifecycles", List.of(Map.of("phase", "operations")));
        metadata.put("component", application);
        metadata.put("properties", properties);
        return metadata;
    }

    private void addTokenKeys(Components components, List<Map<String, String>> notes, IdentityZone zone) {
        TokenPolicy policy = zone.getConfig() == null ? null : zone.getConfig().getTokenPolicy();
        Map<String, TokenPolicy.KeyInformation> keys = policy == null ? null : policy.getKeys();
        if (keys == null || keys.isEmpty()) {
            if (!zone.isUaa()) {
                notes.add(property("uaa:token-keys-inherited-from-default-zone", zone.getId()));
            }
            return;
        }
        String activeKeyId = activeKeyId(policy, keys);
        keys.entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(entry -> {
            String kid = entry.getKey();
            TokenPolicy.KeyInformation info = entry.getValue();
            String keyRef = "zone/" + zone.getId() + "/token-key/" + kid;
            KeyFacts facts;
            try {
                facts = KeyFacts.ofSigningKey(info.getSigningKey());
            } catch (IllegalArgumentException e) {
                logger.warn("CBOM: token key {} in zone {} could not be read: {}", kid, zone.getId(), e.getMessage());
                components.add(unreadableKey(keyRef, kid, zone, e.getMessage()));
                return;
            }
            String alg = Optional.ofNullable(info.getSigningAlg()).orElse(defaultAlgorithm(facts));
            Map<String, Object> algorithm = CryptoAlgorithms.jwsAlgorithm(alg, facts);
            components.add(algorithm);

            Map<String, Object> material = new LinkedHashMap<>();
            material.put("type", facts.isAsymmetric() ? "private-key" : "secret-key");
            material.put("id", kid);
            material.put("state", kid.equals(activeKeyId) ? "active" : "deactivated");
            material.put("algorithmRef", algorithm.get("bom-ref"));
            material.put("size", facts.size());

            List<Map<String, String>> properties = zoneProperties(zone);
            properties.add(property("uaa:usage", "token-signing"));
            properties.add(property("uaa:active-signing-key", Boolean.toString(kid.equals(activeKeyId))));
            components.add(keyComponent(keyRef, kid, "Token signing key", material, properties));

            if (info.getSigningCert() != null && !info.getSigningCert().isBlank()) {
                addCertificate(components, keyRef + "/certificate", keyRef, info.getSigningCert(), zone, "token-signing");
            }
        });
    }

    private void addZoneSamlKeys(Components components, List<Map<String, String>> notes, IdentityZone zone) {
        SamlConfig saml = zone.getConfig() == null ? null : zone.getConfig().getSamlConfig();
        if (saml == null || saml.getKeys() == null || saml.getKeys().isEmpty()) {
            notes.add(property("uaa:saml-keys-uaa-wide-used-by-zone", zone.getId()));
            return;
        }
        addSamlKeys(components, "zone/" + zone.getId() + "/saml-key/", saml.getKeys(), saml.getActiveKeyId(), zone);
    }

    private void addUaaWideSamlKeys(Components components) {
        if (samlConfigProps == null || samlConfigProps.getKeys() == null || samlConfigProps.getKeys().isEmpty()) {
            return;
        }
        addSamlKeys(components, "saml/uaa-wide/key/", samlConfigProps.getKeys(), samlConfigProps.getActiveKeyId(), null);
    }

    /** Reads only each key's certificate; the private key and its passphrase are never touched. */
    private void addSamlKeys(Components components, String refPrefix, Map<String, SamlKey> keys, String activeKeyId,
            IdentityZone zone) {
        keys.entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(entry -> {
            String keyId = entry.getKey();
            String keyRef = refPrefix + keyId;
            String certificate = entry.getValue() == null ? null : entry.getValue().getCertificate();
            X509Certificate x509 = parseCertificate(certificate);

            Map<String, Object> material = new LinkedHashMap<>();
            material.put("type", "private-key");
            material.put("id", keyId);
            material.put("state", keyId.equals(activeKeyId) ? "active" : "deactivated");
            material.put("algorithmRef", CryptoAlgorithms.samlSignatureRef(samlSignatureAlgorithm));
            if (x509 != null) {
                material.put("size", KeyFacts.ofPublicKey(x509.getPublicKey()).size());
            }

            List<Map<String, String>> properties = zone == null ? new ArrayList<>() : zoneProperties(zone);
            properties.add(property("uaa:usage", "saml-signing"));
            if (zone == null) {
                properties.add(property("uaa:scope", "uaa-wide"));
            }
            components.add(keyComponent(keyRef, keyId, "SAML signing key", material, properties));

            if (certificate != null) {
                addCertificate(components, keyRef + "/certificate", keyRef, certificate, zone, "saml-signing");
            }
        });
    }

    private void addCertificate(Components components, String ref, String keyRef, String pem, IdentityZone zone,
            String usage) {
        X509Certificate x509 = parseCertificate(pem);
        if (x509 == null) {
            return;
        }
        Map<String, Object> signatureAlgorithm =
                CryptoAlgorithms.certificateSignatureAlgorithm(x509.getSigAlgName(), x509.getSigAlgOID());
        components.add(signatureAlgorithm);

        Map<String, Object> certificateProperties = new LinkedHashMap<>();
        certificateProperties.put("subjectName", x509.getSubjectX500Principal().getName());
        certificateProperties.put("issuerName", x509.getIssuerX500Principal().getName());
        certificateProperties.put("notValidBefore", x509.getNotBefore().toInstant().toString());
        certificateProperties.put("notValidAfter", x509.getNotAfter().toInstant().toString());
        certificateProperties.put("signatureAlgorithmRef", signatureAlgorithm.get("bom-ref"));
        certificateProperties.put("subjectPublicKeyRef", keyRef);
        certificateProperties.put("certificateFormat", "X.509");

        Map<String, Object> crypto = new LinkedHashMap<>();
        crypto.put("assetType", "certificate");
        crypto.put("certificateProperties", certificateProperties);

        Map<String, Object> component = new LinkedHashMap<>();
        component.put("type", "cryptographic-asset");
        component.put("bom-ref", ref);
        component.put("name", x509.getSubjectX500Principal().getName());
        component.put("cryptoProperties", crypto);
        List<Map<String, String>> properties = zone == null ? new ArrayList<>() : zoneProperties(zone);
        properties.add(property("uaa:usage", usage));
        component.put("properties", properties);
        components.add(component);
    }

    private void addProvider(Components components) {
        Provider provider;
        try {
            provider = jcaProvider.get();
        } catch (RuntimeException | LinkageError e) {
            logger.warn("CBOM: JCA provider could not be read: {}", e.toString());
            return;
        }
        if (provider == null) {
            return;
        }
        Map<String, Object> component = new LinkedHashMap<>();
        component.put("type", "library");
        component.put("bom-ref", "provider/" + provider.getName());
        component.put("name", provider.getName());
        component.put("version", provider.getVersionStr());
        component.put("description", provider.getInfo());
        List<Map<String, String>> properties = new ArrayList<>();
        properties.add(property("uaa:usage", "jws-signing-provider"));
        properties.add(property("uaa:fips-approved-only-mode", Boolean.toString(approvedOnlyMode())));
        component.put("properties", properties);
        components.add(component);
    }

    private static boolean approvedOnlyMode() {
        try {
            return CryptoServicesRegistrar.isInApprovedOnlyMode();
        } catch (RuntimeException | LinkageError _) {
            return false;
        }
    }

    /** The bcrypt cost factor, read once from a hash the configured encoder makes of a fixed, non-secret value. */
    private Integer bcryptCost() {
        int cost = bcryptCost;
        if (cost == COST_NOT_READ) {
            cost = COST_UNKNOWN;
            try {
                Matcher matcher = BCRYPT_COST.matcher(passwordEncoder.encode("cbom-cost-probe"));
                if (matcher.find()) {
                    cost = Integer.parseInt(matcher.group(1));
                }
            } catch (RuntimeException e) {
                logger.warn("CBOM: bcrypt cost could not be read: {}", e.toString());
            }
            bcryptCost = cost;
        }
        return cost == COST_UNKNOWN ? null : cost;
    }

    private static String activeKeyId(TokenPolicy policy, Map<String, TokenPolicy.KeyInformation> keys) {
        String activeKeyId = policy.getActiveKeyId();
        if ((activeKeyId == null || activeKeyId.isBlank()) && keys.size() == 1) {
            return keys.keySet().iterator().next();
        }
        return activeKeyId;
    }

    private static String defaultAlgorithm(KeyFacts facts) {
        return switch (facts.type()) {
            case KeyFacts.RSA -> "RS256";
            case KeyFacts.EC -> "ES256";
            default -> "HS256";
        };
    }

    private static Map<String, Object> keyComponent(String ref, String name, String description,
            Map<String, Object> material, List<Map<String, String>> properties) {
        Map<String, Object> crypto = new LinkedHashMap<>();
        crypto.put("assetType", "related-crypto-material");
        crypto.put("relatedCryptoMaterialProperties", material);

        Map<String, Object> component = new LinkedHashMap<>();
        component.put("type", "cryptographic-asset");
        component.put("bom-ref", ref);
        component.put("name", name);
        component.put("description", description);
        component.put("cryptoProperties", crypto);
        component.put("properties", properties);
        return component;
    }

    private static Map<String, Object> unreadableKey(String ref, String kid, IdentityZone zone, String reason) {
        Map<String, Object> material = new LinkedHashMap<>();
        material.put("type", "unknown");
        material.put("id", kid);
        List<Map<String, String>> properties = zoneProperties(zone);
        properties.add(property("uaa:usage", "token-signing"));
        properties.add(property("uaa:cbom:error", reason));
        return keyComponent(ref, kid, "Token signing key (could not be read)", material, properties);
    }

    private static X509Certificate parseCertificate(String pem) {
        if (pem == null || pem.isBlank()) {
            return null;
        }
        try {
            return (X509Certificate) CertificateFactory.getInstance("X.509")
                    .generateCertificate(new ByteArrayInputStream(pem.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            logger.warn("CBOM: certificate could not be parsed: {}", e.toString());
            return null;
        }
    }

    private static List<Map<String, String>> zoneProperties(IdentityZone zone) {
        List<Map<String, String>> properties = new ArrayList<>();
        properties.add(property(ZONE_ID, zone.getId()));
        if (zone.getSubdomain() != null && !zone.getSubdomain().isEmpty()) {
            properties.add(property("uaa:zone-subdomain", zone.getSubdomain()));
        }
        return properties;
    }

    static Map<String, String> property(String name, String value) {
        Map<String, String> property = new LinkedHashMap<>();
        property.put("name", name);
        property.put("value", value);
        return property;
    }

    /** Components by bom-ref, so an algorithm shared by many keys is listed once. */
    private static final class Components {
        private final Map<String, Map<String, Object>> byRef = new LinkedHashMap<>();

        void add(Map<String, Object> component) {
            byRef.putIfAbsent((String) component.get("bom-ref"), component);
        }

        List<Map<String, Object>> list() {
            return new ArrayList<>(byRef.values());
        }
    }
}
