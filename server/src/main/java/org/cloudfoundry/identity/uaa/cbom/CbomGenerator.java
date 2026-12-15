package org.cloudfoundry.identity.uaa.cbom;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.crypto.bc.BouncyCastleFIPSProviderSingleton;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import lombok.extern.slf4j.Slf4j;
import org.bouncycastle.crypto.CryptoServicesRegistrar;
import org.cloudfoundry.identity.uaa.client.ClientJwtConfiguration;
import org.cloudfoundry.identity.uaa.home.BuildInfo;
import org.cloudfoundry.identity.uaa.impl.config.LegacyTokenKey;
import org.cloudfoundry.identity.uaa.logging.LogSanitizerUtil;
import org.cloudfoundry.identity.uaa.oauth.KeyInfo;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoService;
import org.cloudfoundry.identity.uaa.provider.saml.SamlConfigProps;
import org.cloudfoundry.identity.uaa.provider.saml.SamlKeyManagerFactory;
import org.cloudfoundry.identity.uaa.provider.saml.SignatureAlgorithm;
import org.cloudfoundry.identity.uaa.saml.SamlKey;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneProvisioning;
import org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService;
import org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService.ClientJwtConfigRow;
import org.cloudfoundry.identity.uaa.zone.SamlConfig;
import org.cloudfoundry.identity.uaa.zone.TokenPolicy;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriUtils;

import java.io.ByteArrayInputStream;
import java.nio.charset.StandardCharsets;
import java.security.Provider;
import java.security.cert.CertificateException;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.text.ParseException;
import java.time.Clock;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Supplier;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Builds a Cryptography Bill of Materials (CBOM) for this running UAA, in CycloneDX 1.7 JSON (ECMA-424): the
 * algorithms, keys and certificates in use, across every identity zone.
 *
 * <p>The CBOM describes keys but never contains them: no private key, HMAC secret, passphrase or public key value is
 * written. Each entry about a zone carries {@code uaa:zone-id} so a future per-zone view can filter on it.
 */
@Slf4j
@Component
public class CbomGenerator {

    static final String SPEC_VERSION = "1.7";
    static final String ZONE_ID = "uaa:zone-id";
    static final String USAGE_ALGORITHM_REF = "uaa:usage-algorithm-ref";
    private static final String SAML_VERIFICATION = "saml-verification";
    private static final String UAA_WIDE_SAML_PREFIX = "saml/uaa-wide/key/";

    private static final Pattern BCRYPT_COST = Pattern.compile("\\$2[abxy]?\\$(\\d{2})\\$");

    private final IdentityZoneProvisioning zoneProvisioning;
    private final MultitenantJdbcClientDetailsService clientDetailsService;
    private final SamlConfigProps samlConfigProps;
    private final SignatureAlgorithm samlSignatureAlgorithm;
    private final PasswordEncoder passwordEncoder;
    private final BuildInfo buildInfo;
    private final Supplier<Provider> jcaProvider;
    private final Supplier<Boolean> approvedOnlyMode;
    private final Supplier<KeyInfo> legacyTokenKey;
    private final Clock clock;
    private static final int COST_NOT_READ = -1;
    private static final int COST_UNKNOWN = 0;
    private volatile int bcryptCost = COST_NOT_READ;

    @Autowired
    public CbomGenerator(
            IdentityZoneProvisioning zoneProvisioning,
            MultitenantJdbcClientDetailsService clientDetailsService,
            SamlConfigProps samlConfigProps,
            SignatureAlgorithm samlSignatureAlgorithm,
            @Qualifier("nonCachingPasswordEncoder") PasswordEncoder passwordEncoder,
            BuildInfo buildInfo) {
        this(zoneProvisioning, clientDetailsService, samlConfigProps, samlSignatureAlgorithm, passwordEncoder, buildInfo,
                BouncyCastleFIPSProviderSingleton::getInstance, CryptoServicesRegistrar::isInApprovedOnlyMode,
                LegacyTokenKey::getLegacyTokenKeyInfo, Clock.systemUTC());
    }

    CbomGenerator(
            IdentityZoneProvisioning zoneProvisioning,
            MultitenantJdbcClientDetailsService clientDetailsService,
            SamlConfigProps samlConfigProps,
            SignatureAlgorithm samlSignatureAlgorithm,
            PasswordEncoder passwordEncoder,
            BuildInfo buildInfo,
            Supplier<Provider> jcaProvider,
            Supplier<Boolean> approvedOnlyMode,
            Supplier<KeyInfo> legacyTokenKey,
            Clock clock) {
        this.zoneProvisioning = zoneProvisioning;
        this.clientDetailsService = clientDetailsService;
        this.samlConfigProps = samlConfigProps;
        this.samlSignatureAlgorithm = samlSignatureAlgorithm;
        this.passwordEncoder = passwordEncoder;
        this.buildInfo = buildInfo;
        this.jcaProvider = jcaProvider;
        this.approvedOnlyMode = approvedOnlyMode;
        this.legacyTokenKey = legacyTokenKey;
        this.clock = clock;
    }

    /** The CBOM as a JSON-ready map. */
    public Map<String, Object> generate() {
        Components components = new Components();
        List<Map<String, String>> notes = new ArrayList<>();

        List<IdentityZone> zones = new ArrayList<>(zoneProvisioning.retrieveAll());
        zones.sort(Comparator.comparing((IdentityZone z) -> !z.isUaa()).thenComparing(IdentityZone::getId));
        IdentityZone defaultZone = zones.stream().filter(IdentityZone::isUaa).findFirst().orElse(null);
        TokenPolicy defaultTokenPolicy = tokenPolicy(defaultZone);
        KeyInfo legacyKey = tokenKeys(defaultTokenPolicy).isEmpty() ? legacyTokenKey.get() : null;
        SamlConfig defaultSamlConfig = samlConfig(defaultZone);
        boolean defaultHasSamlKeys = SamlKeyManagerFactory.hasZoneKeys(defaultSamlConfig);
        Map<String, SamlKey> uaaWideSamlKeys = samlConfigProps.getKeys();
        String legacySamlCertificate = uaaWideSamlKeys.isEmpty() ? samlConfigProps.legacySamlCertificate() : null;
        boolean uaaWideHasSamlKeys = !uaaWideSamlKeys.isEmpty() || legacySamlCertificate != null;
        for (IdentityZone zone : zones) {
            if (!zone.isActive()) {
                notes.add(property("uaa:inactive-zone", zone.getId()));
            }
            addTokenKeys(components, notes, zone, defaultTokenPolicy, legacyKey);
            addZoneSamlKeys(components, notes, zone, defaultHasSamlKeys, uaaWideHasSamlKeys);
        }
        if (legacySamlCertificate != null) {
            // The legacy certificate accessor requires a configured private key.
            String keyId = SamlConfig.LEGACY_KEY_ID;
            addSamlSigningKey(components, UAA_WIDE_SAML_PREFIX + keyId, keyId, true,
                    parseCertificate(legacySamlCertificate), null);
        } else {
            addSamlKeys(components, notes, UAA_WIDE_SAML_PREFIX, uaaWideSamlKeys, samlConfigProps.getActiveKeyId(), null);
        }
        // Add verification-only algorithms after token signing so shared entries retain both functions.
        Map<String, List<ClientJwtConfigRow>> clientConfigsByZone = clientDetailsService.listClientJwtConfigs().stream()
                .collect(Collectors.groupingBy(ClientJwtConfigRow::zoneId));
        for (IdentityZone zone : zones) {
            addClientJwtKeys(components, notes, zone, clientConfigsByZone.getOrDefault(zone.getId(), List.of()));
        }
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

    private void addTokenKeys(Components components, List<Map<String, String>> notes, IdentityZone zone,
            TokenPolicy defaultPolicy, KeyInfo legacyKey) {
        TokenPolicy policy = tokenPolicy(zone);
        Map<String, TokenPolicy.KeyInformation> keys = tokenKeys(policy);
        if (keys.isEmpty()) {
            if (!zone.isUaa()) {
                if (!tokenKeys(defaultPolicy).isEmpty() || legacyKey != null) {
                    notes.add(property("uaa:token-keys-inherited-from-default-zone", zone.getId()));
                }
            } else if (legacyKey != null) {
                String kid = legacyKey.keyId();
                String activeId = KeyInfoService.resolveActiveKeyId(policy, defaultPolicy, Set.of(kid));
                String type = "MAC".equals(legacyKey.type()) ? KeyFacts.OCT : legacyKey.type();
                KeyFacts facts = new KeyFacts(type, legacyKey.keySize(), KeyFacts.curveName(legacyKey.ecCurve()));
                addTokenKey(components, zone, kid, activeId, facts, legacyKey.algorithm(),
                        legacyKey.verifierCertificate().orElse(null));
            }
            return;
        }
        String activeKeyId = KeyInfoService.resolveActiveKeyId(policy, defaultPolicy, keys.keySet());
        keys.entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(entry -> {
            String kid = entry.getKey();
            TokenPolicy.KeyInformation info = entry.getValue();
            KeyFacts facts;
            try {
                facts = KeyFacts.ofSigningKey(info.getSigningKey());
            } catch (IllegalArgumentException e) {
                log.warn("CBOM: token key {} in zone {} could not be read",
                        LogSanitizerUtil.sanitize(kid), LogSanitizerUtil.sanitize(zone.getId()));
                components.add(unreadableKey(tokenKeyRef(zone, kid), kid, zone, e.getMessage()));
                return;
            }
            String alg = Optional.ofNullable(info.getSigningAlg()).orElse(defaultAlgorithm(facts));
            X509Certificate certificate = facts.isAsymmetric() ? parseCertificate(info.getSigningCert()) : null;
            addTokenKey(components, zone, kid, activeKeyId, facts, alg, certificate);
        });
    }

    private void addTokenKey(Components components, IdentityZone zone, String kid, String activeKeyId,
            KeyFacts facts, String alg, X509Certificate certificate) {
        String keyRef = tokenKeyRef(zone, kid);
        Map<String, Object> algorithm = CryptoAlgorithms.jwsAlgorithm(alg, facts);
        components.add(algorithm);
        boolean selected = kid.equals(activeKeyId);

        Map<String, Object> material = new LinkedHashMap<>();
        material.put("type", facts.isAsymmetric() ? "private-key" : "secret-key");
        material.put("id", kid);
        material.put("state", keyState(selected, zone));
        material.put("size", facts.size());

        List<Map<String, String>> properties = zoneProperties(zone);
        properties.add(property("uaa:usage", "token-signing"));
        properties.add(property(USAGE_ALGORITHM_REF, (String) algorithm.get("bom-ref")));
        properties.add(property("uaa:active-signing-key", Boolean.toString(selected && zone.isActive())));
        components.add(keyComponent(keyRef, kid, "Token signing key", material, properties));

        addCertificate(components, keyRef, certificate, zone, "token-signing");
    }

    private static String tokenKeyRef(IdentityZone zone, String kid) {
        return "zone/" + refSegment(zone.getId()) + "/token-key/" + refSegment(kid);
    }

    private static TokenPolicy tokenPolicy(IdentityZone zone) {
        return zone == null || zone.getConfig() == null ? null : zone.getConfig().getTokenPolicy();
    }

    private static Map<String, TokenPolicy.KeyInformation> tokenKeys(TokenPolicy policy) {
        return policy == null || policy.getKeys() == null ? Map.of() : policy.getKeys();
    }

    private void addClientJwtKeys(Components components, List<Map<String, String>> notes, IdentityZone zone,
            List<ClientJwtConfigRow> clients) {
        for (ClientJwtConfigRow client : clients) {
            String owner = "zone/" + refSegment(zone.getId()) + "/client/" + refSegment(client.clientId());
            try {
                ClientJwtConfiguration config = ClientJwtConfiguration.readValue(client.config());
                if (config == null) {
                    continue;
                }
                var inlineKeys = config.getJwkSet();
                if (inlineKeys == null) {
                    if (config.getJwksUri() != null) {
                        notes.add(property("uaa:client-jwks-uri-configured", owner));
                    }
                    continue;
                }
                if (!inlineKeys.getKeys().isEmpty()) {
                    for (JWK key : JWKSet.parse(inlineKeys.getKeySetMap()).getKeys()) {
                        addClientJwtKey(components, zone, client.clientId(), owner, key);
                    }
                }
            } catch (ParseException | JOSEException | RuntimeException _) {
                log.warn("CBOM: JWT verification keys for client {} in zone {} could not be read",
                        LogSanitizerUtil.sanitize(client.clientId()), LogSanitizerUtil.sanitize(zone.getId()));
                notes.add(property("uaa:client-jwt-keys-unreadable", owner));
            }
        }
    }

    private void addClientJwtKey(Components components, IdentityZone zone, String clientId, String owner, JWK key)
            throws JOSEException {
        if (!(key instanceof RSAKey || key instanceof ECKey)
                || (key.getKeyUse() != null && !KeyUse.SIGNATURE.equals(key.getKeyUse()))) {
            return;
        }
        KeyFacts facts = KeyFacts.ofJwk(key);
        String thumbprint = key.computeThumbprint().toString();
        String kid = key.getKeyID();
        String ref = owner + "/jwt-verification-key/" + thumbprint;
        if (kid != null && !kid.isEmpty()) {
            ref += "/" + refSegment(kid);
        }

        Map<String, Object> material = new LinkedHashMap<>();
        material.put("type", "public-key");
        if (kid != null && !kid.isEmpty()) {
            material.put("id", kid);
        }
        material.put("size", facts.size());
        String configuredAlgorithm = key.getAlgorithm() == null ? null : key.getAlgorithm().getName();
        Map<String, Object> algorithm = CryptoAlgorithms.jwsVerificationAlgorithm(configuredAlgorithm, facts);
        if (algorithm != null) {
            components.add(algorithm);
        }

        List<Map<String, String>> properties = zoneProperties(zone);
        properties.add(property("uaa:usage", "client-jwt-verification"));
        properties.add(property("uaa:client-id", clientId));
        properties.add(property("uaa:key-type", facts.type()));
        if (facts.curve() != null) {
            properties.add(property("uaa:key-curve", facts.curve()));
        }
        if (algorithm == null) {
            properties.add(property("uaa:jws-algorithm-status", configuredAlgorithm == null ? "unpinned" : "unmapped"));
        } else {
            properties.add(property(USAGE_ALGORITHM_REF, (String) algorithm.get("bom-ref")));
        }
        components.add(keyComponent(ref, kid == null || kid.isEmpty() ? "Client JWT verification key" : kid,
                "Client JWT verification key", material, properties));
    }

    private void addZoneSamlKeys(Components components, List<Map<String, String>> notes, IdentityZone zone,
            boolean defaultHasKeys, boolean uaaWideHasKeys) {
        SamlConfig saml = samlConfig(zone);
        if (SamlKeyManagerFactory.hasZoneKeys(saml)) {
            addSamlKeys(components, notes, "zone/" + refSegment(zone.getId()) + "/saml-key/",
                    saml.getKeys(), saml.getActiveKeyId(), zone);
        } else if (defaultHasKeys) {
            notes.add(property("uaa:saml-keys-inherited-from-default-zone", zone.getId()));
        } else if (uaaWideHasKeys) {
            notes.add(property("uaa:saml-keys-uaa-wide-used-by-zone", zone.getId()));
        }
    }

    private static SamlConfig samlConfig(IdentityZone zone) {
        return zone == null || zone.getConfig() == null ? null : zone.getConfig().getSamlConfig();
    }

    /** Checks for the presence of a private key and parses only the certificate. */
    private void addSamlKeys(Components components, List<Map<String, String>> notes, String refPrefix,
            Map<String, SamlKey> keys, String activeKeyId, IdentityZone zone) {
        keys.entrySet().stream().sorted(Map.Entry.comparingByKey()).forEach(entry -> {
            SamlKey key = entry.getValue();
            if (key == null) {
                return;
            }
            String keyId = entry.getKey();
            String keyRef = refPrefix + refSegment(keyId);
            X509Certificate x509 = parseCertificate(key.getCertificate());
            if (key.getKey() != null) {
                addSamlSigningKey(components, keyRef, keyId, keyId.equals(activeKeyId), x509, zone);
            } else if (x509 != null) {
                addCertificate(components, keyRef, x509, zone, SAML_VERIFICATION);
            } else {
                notes.add(property("uaa:saml-verification-certificate-unreadable", keyRef));
            }
        });
    }

    private void addSamlSigningKey(Components components, String keyRef, String keyId, boolean selected,
            X509Certificate x509, IdentityZone zone) {
        Map<String, Object> material = new LinkedHashMap<>();
        material.put("type", "private-key");
        material.put("id", keyId);
        List<Map<String, String>> properties = scopeProperties(zone);
        properties.add(property("uaa:usage", "saml-signing"));
        if (x509 != null) {
            material.put("state", keyState(selected, zone));
            int size = KeyFacts.ofPublicKey(x509.getPublicKey()).size();
            if (size > 0) {
                material.put("size", size);
            }
            properties.add(property(USAGE_ALGORITHM_REF, CryptoAlgorithms.samlSignatureRef(samlSignatureAlgorithm)));
        } else {
            properties.add(property("uaa:cbom:error", "SAML certificate could not be read"));
        }

        components.add(keyComponent(keyRef, keyId, "SAML signing key", material, properties));
        addCertificate(components, keyRef, x509, zone, "saml-signing");
    }

    private void addCertificate(Components components, String keyRef, X509Certificate x509, IdentityZone zone,
            String usage) {
        if (x509 == null) {
            return;
        }
        String publicKeyRef = keyRef + "/certificate/public-key";
        KeyFacts facts = KeyFacts.ofPublicKey(x509.getPublicKey());
        Map<String, Object> material = new LinkedHashMap<>();
        material.put("type", "public-key");
        if (facts.size() > 0) {
            material.put("size", facts.size());
        }
        List<Map<String, String>> keyProperties = scopeProperties(zone);
        keyProperties.add(property("uaa:usage", "certificate-subject-public-key"));
        if (SAML_VERIFICATION.equals(usage)) {
            keyProperties.add(property("uaa:usage", SAML_VERIFICATION));
        }
        keyProperties.add(property("uaa:key-type", facts.type()));
        components.add(keyComponent(publicKeyRef, "Certificate subject public key", "Certificate subject public key",
                material, keyProperties));

        Map<String, Object> signatureAlgorithm =
                CryptoAlgorithms.certificateSignatureAlgorithm(x509.getSigAlgName(), x509.getSigAlgOID());
        components.add(signatureAlgorithm);

        Map<String, Object> certificateProperties = new LinkedHashMap<>();
        certificateProperties.put("subjectName", x509.getSubjectX500Principal().getName());
        certificateProperties.put("issuerName", x509.getIssuerX500Principal().getName());
        certificateProperties.put("notValidBefore", x509.getNotBefore().toInstant().toString());
        certificateProperties.put("notValidAfter", x509.getNotAfter().toInstant().toString());
        certificateProperties.put("relatedCryptographicAssets", List.of(
                Map.of("type", "algorithm", "ref", signatureAlgorithm.get("bom-ref")),
                Map.of("type", "publicKey", "ref", publicKeyRef)
        ));
        certificateProperties.put("certificateFormat", "X.509");

        Map<String, Object> crypto = new LinkedHashMap<>();
        crypto.put("assetType", "certificate");
        crypto.put("certificateProperties", certificateProperties);

        Map<String, Object> component = new LinkedHashMap<>();
        component.put("type", "cryptographic-asset");
        component.put("bom-ref", keyRef + "/certificate");
        component.put("name", x509.getSubjectX500Principal().getName());
        component.put("cryptoProperties", crypto);
        List<Map<String, String>> properties = scopeProperties(zone);
        properties.add(property("uaa:usage", usage));
        component.put("properties", properties);
        components.add(component);
    }

    private void addProvider(Components components) {
        Provider provider;
        try {
            provider = jcaProvider.get();
        } catch (RuntimeException | LinkageError e) {
            log.warn("CBOM: JCA provider could not be read: {}", e.toString());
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
        properties.add(property("uaa:usage", "asymmetric-jws-signing-provider"));
        properties.add(property("uaa:fips-approved-only-mode-on-reporting-thread", readApprovedOnlyMode()));
        component.put("properties", properties);
        components.add(component);
    }

    private String readApprovedOnlyMode() {
        try {
            return approvedOnlyMode.get().toString();
        } catch (RuntimeException | LinkageError _) {
            return "unknown";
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
                log.warn("CBOM: bcrypt cost could not be read: {}", e.toString());
            }
            bcryptCost = cost;
        }
        return cost == COST_UNKNOWN ? null : cost;
    }

    private static String keyState(boolean selected, IdentityZone zone) {
        if (!selected) {
            return "deactivated";
        }
        return zone == null || zone.isActive() ? "active" : "suspended";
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
        } catch (CertificateException | RuntimeException _) {
            log.warn("CBOM: certificate could not be parsed");
            return null;
        }
    }

    private static String refSegment(String value) {
        return UriUtils.encodePathSegment(value, StandardCharsets.UTF_8);
    }

    private static List<Map<String, String>> scopeProperties(IdentityZone zone) {
        return zone == null ? new ArrayList<>(List.of(property("uaa:scope", "uaa-wide"))) : zoneProperties(zone);
    }

    private static List<Map<String, String>> zoneProperties(IdentityZone zone) {
        List<Map<String, String>> properties = new ArrayList<>();
        properties.add(property(ZONE_ID, zone.getId()));
        properties.add(property("uaa:zone-active", Boolean.toString(zone.isActive())));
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
