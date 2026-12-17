package org.cloudfoundry.identity.uaa.mock.token;

import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.cert.X509CertificateHolder;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.bouncycastle.operator.ContentSigner;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.bouncycastle.util.io.pem.PemObject;
import org.bouncycastle.util.io.pem.PemWriter;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Configurator;
import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.audit.AuditEvent;
import org.cloudfoundry.identity.uaa.audit.AuditEventType;
import org.cloudfoundry.identity.uaa.audit.event.TokenIssuedEvent;
import org.cloudfoundry.identity.uaa.client.event.ClientCreateEvent;
import org.cloudfoundry.identity.uaa.client.event.ClientUpdateEvent;
import org.cloudfoundry.identity.uaa.client.TlsClientAuthConfiguration;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.mock.util.ZoneResolutionMode;
import org.cloudfoundry.identity.uaa.oauth.client.ClientConstants;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtHelper;
import org.cloudfoundry.identity.uaa.oauth.tls.MtlsClaimsEnhancer;
import org.cloudfoundry.identity.uaa.oauth.tls.RawPeerCertificateCaptureFilter;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourceAuthorizationEvent;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourcePoliciesModifiedEvent;
import org.cloudfoundry.identity.uaa.oauth.token.UaaTokenEndpoint;
import org.cloudfoundry.identity.uaa.provider.NoSuchClientException;
import org.cloudfoundry.identity.uaa.test.TestApplicationEventListener;
import org.cloudfoundry.identity.uaa.test.TestClient;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneConfiguration;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.cloudfoundry.identity.uaa.zone.MtlsResourcePolicy;
import org.cloudfoundry.identity.uaa.zone.ZoneContextPathSessionFilter;
import org.cloudfoundry.identity.uaa.zone.ZonePathContextRewritingFilter;
import org.cloudfoundry.identity.uaa.zone.event.IdentityZoneModifiedEvent;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.http.HttpMethod;
import org.springframework.security.web.FilterChainProxy;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.support.GenericWebApplicationContext;
import tools.jackson.core.type.TypeReference;

import java.io.StringWriter;
import java.math.BigInteger;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Security;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils.getClientCredentialsOAuthAccessToken;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_CLIENT_CREDENTIALS;
import static org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.security.config.BeanIds.SPRING_SECURITY_FILTER_CHAIN;

/**
 * Review probes for PR #4137 (named mTLS allowed-resource policies, issue #4125).
 *
 * <p>Each test pins one security property the issue's "Expected behavior" section requires and the
 * PR's own tests do not already prove. Denials are asserted as a whole: HTTP status, OAuth error code
 * and error description together, plus a positive control showing the same setup succeeds when the
 * one variable under test is changed -- so no test can go green on a refusal that happened for an
 * unrelated reason.
 */
@DefaultTestContext
@TestPropertySource(properties = {"uaa.mtls.enabled=true"})
class MtlsResourcePolicyReviewMockMvcTests extends AbstractTokenMockMvcTests {

    private static final String MTLS_PATH = "/oauth/mtls/token";
    private static final String SUBJECT_DN = "CN=policy-app";
    private static final String DEFAULT_ONLY_POLICY = "default-only";
    private static final String DEFAULT_ONLY_RESOURCE = "https://default-only.example.com";
    private static final String ZONE_B_POLICY = "zone-b-policy";
    private static final String ZONE_B_RESOURCE = "https://zone-b.example.com";

    private static KeyPair caKeyPair;
    private static X500Name caSubject;
    private static X509Certificate caCert;

    @Qualifier(SPRING_SECURITY_FILTER_CHAIN)
    @Autowired
    FilterChainProxy securityFilterChain;

    @Qualifier(ZonePathContextRewritingFilter.REGISTRATION_BEAN_NAME)
    @Autowired
    FilterRegistrationBean<ZonePathContextRewritingFilter> zonePathFilterRegistration;

    @Qualifier(ZoneContextPathSessionFilter.REGISTRATION_BEAN_NAME)
    @Autowired
    FilterRegistrationBean<ZoneContextPathSessionFilter> zoneContextPathSessionFilterRegistration;

    @Qualifier("rawPeerCertificateCaptureFilter")
    @Autowired
    FilterRegistrationBean<RawPeerCertificateCaptureFilter> rawPeerCertificateCaptureFilterRegistration;

    private IdentityZoneConfiguration defaultZoneConfigBefore;
    private final List<String> defaultZoneClients = new ArrayList<>();

    private TestApplicationEventListener<MtlsResourcePoliciesModifiedEvent> policyEvents;
    private TestApplicationEventListener<IdentityZoneModifiedEvent> zoneEvents;
    private TestApplicationEventListener<MtlsResourceAuthorizationEvent> authorizationEvents;
    private TestApplicationEventListener<TokenIssuedEvent> tokenIssuedEvents;
    private TestApplicationEventListener<ClientCreateEvent> clientCreateEvents;
    private TestApplicationEventListener<ClientUpdateEvent> clientUpdateEvents;

    @BeforeAll
    static void registerFipsProviderAndBuildCa() throws Exception {
        if (Security.getProvider(BouncyCastleFipsProvider.PROVIDER_NAME) == null) {
            Security.addProvider(new BouncyCastleFipsProvider());
        }
        caKeyPair = generateKeyPair();
        caSubject = new X500Name("CN=Review mTLS CA");
        caCert = signCert(caSubject, caSubject, caKeyPair.getPublic(), caKeyPair.getPrivate(), true);
    }

    @BeforeEach
    void setUpMtlsMockMvc() {
        mockMvc = MockMvcBuilders.webAppContextSetup(webApplicationContext)
                .addFilter(zonePathFilterRegistration.getFilter())
                .addFilter(zoneContextPathSessionFilterRegistration.getFilter())
                .addFilter(rawPeerCertificateCaptureFilterRegistration.getFilter())
                .addFilter(securityFilterChain)
                .build();
        testClient = new TestClient(mockMvc);
        GenericWebApplicationContext context = (GenericWebApplicationContext) webApplicationContext;
        policyEvents = MockMvcUtils.addEventListener(context, MtlsResourcePoliciesModifiedEvent.class);
        zoneEvents = MockMvcUtils.addEventListener(context, IdentityZoneModifiedEvent.class);
        authorizationEvents = MockMvcUtils.addEventListener(context, MtlsResourceAuthorizationEvent.class);
        tokenIssuedEvents = MockMvcUtils.addEventListener(context, TokenIssuedEvent.class);
        clientCreateEvents = MockMvcUtils.addEventListener(context, ClientCreateEvent.class);
        clientUpdateEvents = MockMvcUtils.addEventListener(context, ClientUpdateEvent.class);
    }

    /** The default zone is shared by every test in the JVM, so its config is restored exactly. */
    @BeforeEach
    void snapshotDefaultZone() {
        defaultZoneConfigBefore = JsonUtils.convertValue(
                JsonUtils.convertValue(
                        identityZoneProvisioning.retrieve(IdentityZone.getUaaZoneId()).getConfig(), Map.class),
                IdentityZoneConfiguration.class);
    }

    @AfterEach
    void restoreDefaultZone() {
        for (TestApplicationEventListener<?> listener : List.of(policyEvents, zoneEvents, authorizationEvents,
                tokenIssuedEvents, clientCreateEvents, clientUpdateEvents)) {
            MockMvcUtils.removeEventListener(webApplicationContext, listener);
        }
        for (String id : defaultZoneClients) {
            try {
                clientDetailsService.removeClientDetails(id, IdentityZone.getUaaZoneId());
            } catch (NoSuchClientException ignored) {
                // A refused registration never persisted.
            }
        }
        IdentityZone zone = identityZoneProvisioning.retrieve(IdentityZone.getUaaZoneId());
        zone.setConfig(defaultZoneConfigBefore);
        identityZoneProvisioning.update(zone);
        IdentityZoneHolder.clear();
    }

    // ------------------------------------------------------------------------------------
    // R1 -- zone isolation at REGISTRATION. The PR's isolation test defines the same policy
    // name in both zones, so it cannot detect a lookup that falls back to the default zone.
    // These define the policy in the default zone ONLY.
    // ------------------------------------------------------------------------------------

    @Test
    @DisplayName("R1a. client API with X-Identity-Zone-Id validates the reference against the target zone")
    void clientApiZoneSwitchDoesNotSeeDefaultZonePolicies() throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of(DEFAULT_ONLY_POLICY, policy(DEFAULT_ONLY_RESOURCE)));
        IdentityZone zoneB = newMtlsZone();

        String controlId = "r1acontrol" + generator.generate();
        defaultZoneClients.add(controlId);
        MvcResult control = perform(clientApiPost(null, controlId, DEFAULT_ONLY_POLICY));
        assertThat(control.getResponse().getStatus())
                .as("control: the same registration is valid in the zone that defines the policy. %s",
                        outcome(control))
                .isEqualTo(201);

        String clientId = "r1a" + generator.generate();
        MvcResult refused = perform(clientApiPost(zoneB, clientId, DEFAULT_ONLY_POLICY));
        assertThat(denial(refused))
                .as("zone B must not resolve a policy that exists only in the default zone")
                .isEqualTo(new Denial(400, "invalid_client", unknownPolicyMessage(clientId, DEFAULT_ONLY_POLICY)));
    }

    @Test
    @DisplayName("R1b. /identity-zones/{id}/clients validates the reference against the target zone")
    void zoneEndpointRegistrationDoesNotSeeDefaultZonePolicies() throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of(DEFAULT_ONLY_POLICY, policy(DEFAULT_ONLY_RESOURCE)));
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE)));

        String controlId = "r1bcontrol" + generator.generate();
        MvcResult control = perform(zoneEndpointPost(zoneB, controlId, ZONE_B_POLICY));
        assertThat(control.getResponse().getStatus())
                .as("control: a reference to zone B's own policy is accepted. %s", outcome(control))
                .isEqualTo(201);

        String clientId = "r1b" + generator.generate();
        MvcResult refused = perform(zoneEndpointPost(zoneB, clientId, DEFAULT_ONLY_POLICY));
        assertThat(denial(refused))
                .as("the zone endpoint must resolve against the zone in the path, not the caller's zone")
                .isEqualTo(new Denial(400, "invalid_client", unknownPolicyMessage(clientId, DEFAULT_ONLY_POLICY)));
    }

    // ------------------------------------------------------------------------------------
    // R2 -- zone isolation at TOKEN ISSUANCE. The client is written straight to the store so
    // the reference reaches token time, exactly as a reference does after its policy is
    // deleted or a zone is restored from backup.
    // ------------------------------------------------------------------------------------

    @Test
    @DisplayName("R2. token issuance never falls back to a policy defined only in the default zone")
    void tokenIssuanceNeverFallsBackToDefaultZonePolicy() throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of(DEFAULT_ONLY_POLICY, policy(DEFAULT_ONLY_RESOURCE)));
        IdentityZone zoneB = newMtlsZone();
        X509Certificate cert = leaf(SUBJECT_DN);

        String defaultClient = plantClient(IdentityZone.getUaa(), "r2default", DEFAULT_ONLY_POLICY);
        defaultZoneClients.add(defaultClient);
        MvcResult inDefault = perform(tokenRequest(null, defaultClient, cert).param("resource", DEFAULT_ONLY_RESOURCE));
        assertThat(inDefault.getResponse().getStatus())
                .as("control: the policy is real and usable in the zone that defines it. %s", outcome(inDefault))
                .isEqualTo(200);
        assertThat(claimsOf(inDefault)).containsEntry("aud", DEFAULT_ONLY_RESOURCE);

        String zoneBClient = plantClient(zoneB, "r2zoneb", DEFAULT_ONLY_POLICY);
        MvcResult withoutResource = perform(tokenRequest(zoneB, zoneBClient, cert));
        assertThat(withoutResource.getResponse().getStatus())
                .as("control: the zone B client authenticates, so a refusal below is about the resource. %s",
                        outcome(withoutResource))
                .isEqualTo(200);

        MvcResult refused = perform(tokenRequest(zoneB, zoneBClient, cert).param("resource", DEFAULT_ONLY_RESOURCE));
        assertThat(denial(refused))
                .as("zone B must not borrow the default zone's policy of the same name")
                .isEqualTo(new Denial(400, "invalid_target", notAuthorizedMessage(zoneBClient)));
    }

    // ------------------------------------------------------------------------------------
    // R3 -- a policy that is present but invalid in storage (written around the zone
    // validator, e.g. restored from backup or written by an older node) fails closed.
    // ------------------------------------------------------------------------------------

    @Test
    @DisplayName("R3. a stored policy that no longer validates is refused, not served and not a 500")
    void storedInvalidPolicyFailsClosed() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        // https://ok.example.com is valid on its own; the second entry poisons the policy.
        setPolicies(zoneB, Map.of("broken", policy("https://ok.example.com", "relative/path")));
        String clientId = plantClient(zoneB, "r3", "broken");
        X509Certificate cert = leaf(SUBJECT_DN);

        MvcResult withoutResource = perform(tokenRequest(zoneB, clientId, cert));
        assertThat(withoutResource.getResponse().getStatus())
                .as("control: the client authenticates. %s", outcome(withoutResource))
                .isEqualTo(200);

        MvcResult refused = perform(tokenRequest(zoneB, clientId, cert).param("resource", "https://ok.example.com"));
        assertThat(denial(refused))
                .as("a policy that fails validation must authorize nothing, including its valid entries")
                .isEqualTo(new Denial(400, "invalid_target", notAuthorizedMessage(clientId)));
    }

    // ------------------------------------------------------------------------------------
    // R4 -- removal semantics. Pins the behaviour the issue specifies so operators can rely
    // on it: removing a policy refuses explicit resource requests but does NOT stop the
    // client obtaining an ordinary token.
    // ------------------------------------------------------------------------------------

    @Test
    @DisplayName("R4. removing a policy refuses resource requests; default-audience tokens still issue")
    void removedPolicyRefusesResourceButNotDefaultToken() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE)));
        String clientId = plantClient(zoneB, "r4", ZONE_B_POLICY);
        X509Certificate cert = leaf(SUBJECT_DN);

        MvcResult before = perform(tokenRequest(zoneB, clientId, cert).param("resource", ZONE_B_RESOURCE));
        assertThat(before.getResponse().getStatus()).as("control: %s", outcome(before)).isEqualTo(200);

        setPolicies(zoneB, Map.of());

        MvcResult refused = perform(tokenRequest(zoneB, clientId, cert).param("resource", ZONE_B_RESOURCE));
        assertThat(denial(refused))
                .isEqualTo(new Denial(400, "invalid_target", notAuthorizedMessage(clientId)));

        MvcResult plain = perform(tokenRequest(zoneB, clientId, cert));
        assertThat(plain.getResponse().getStatus())
                .as("per #4125 only explicit resource requests fail closed. %s", outcome(plain))
                .isEqualTo(200);
        assertThat(String.valueOf(claimsOf(plain).get("aud")))
                .as("the default token must not carry the removed policy's resource")
                .doesNotContain(ZONE_B_RESOURCE);
    }

    // ------------------------------------------------------------------------------------
    // R5 -- write-time validation through the real identity-zone endpoint. The PR tests the
    // validator class directly; this checks the HTTP contract an operator actually sees.
    // ------------------------------------------------------------------------------------

    static Stream<Arguments> malformedPolicies() {
        return Stream.of(
                Arguments.of("relative URI", "p", List.of("relative/path"),
                        "mTLS resource policy 'p' entry 'relative/path' must be an absolute URI (RFC 8707 section 2)"),
                Arguments.of("fragment", "p", List.of("https://a.example.com/x#frag"),
                        "mTLS resource policy 'p' entry 'https://a.example.com/x#frag' "
                                + "must not include a fragment component (RFC 8707 section 2)"),
                Arguments.of("empty list", "p", List.of(),
                        "mTLS resource policy 'p' must not be empty"),
                Arguments.of("invalid name", "-bad", List.of("https://a.example.com"),
                        "Invalid mTLS resource policy name: -bad"));
    }

    @ParameterizedTest(name = "R5. zone API refuses a policy with {0}")
    @MethodSource("malformedPolicies")
    void zoneApiRefusesMalformedPolicy(String label, String name, List<String> resources, String reason)
            throws Exception {
        IdentityZone zoneB = newMtlsZone();
        IdentityZone body = identityZoneProvisioning.retrieve(zoneB.getId());
        MtlsResourcePolicy malformed = new MtlsResourcePolicy();
        malformed.setAllowedResources(new ArrayList<>(resources));
        Map<String, MtlsResourcePolicy> policies = new LinkedHashMap<>();
        policies.put(name, malformed);
        body.getConfig().getMtls().setResourcePolicies(policies);

        clearEvents();
        MvcResult refused = perform(zonePut(body));

        assertThat(denial(refused))
                .as("%s must be refused at write time with a message naming the problem", label)
                .isEqualTo(new Denial(422, "invalid_identity_zone",
                        "The identity zone details are invalid. The zone configuration is invalid. " + reason));
        assertThat(identityZoneProvisioning.retrieve(zoneB.getId()).getConfig().getMtls().getResourcePolicies())
                .as("a refused update must not have been persisted")
                .doesNotContainKey(name);
        assertThat(policyEvents.getEvents()).as("nothing changed, so nothing is audited as changed").isEmpty();
        assertThat(zoneEvents.getEvents()).isEmpty();
    }

    // ------------------------------------------------------------------------------------
    // R6 -- inline-list clients keep their exact pre-PR behaviour in a zone that has
    // policies. The issue requires this; the resolution path now always reads zone config.
    // ------------------------------------------------------------------------------------

    @Test
    @DisplayName("R6. an inline-list client is unaffected by its zone's named policies")
    void inlineListClientIsUnaffectedByZonePolicies() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE)));
        String clientId = "r6" + generator.generate();
        Map<String, Object> config = new HashMap<>(mtlsConfig());
        config.put(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://inline.example.com"));
        setUpClients(clientId, "uaa.resource", "uaa.none", GRANT_TYPE_CLIENT_CREDENTIALS,
                false, null, null, -1, zoneB, config);
        clientDetailsService.updateClientSecret(clientId, null, zoneB.getId());
        X509Certificate cert = leaf(SUBJECT_DN);

        MvcResult inline = perform(tokenRequest(zoneB, clientId, cert).param("resource", "https://inline.example.com"));
        assertThat(inline.getResponse().getStatus()).as("%s", outcome(inline)).isEqualTo(200);
        assertThat(claimsOf(inline)).containsEntry("aud", "https://inline.example.com");

        MvcResult policyResource = perform(tokenRequest(zoneB, clientId, cert).param("resource", ZONE_B_RESOURCE));
        assertThat(denial(policyResource))
                .as("an inline-list client must not inherit resources from a zone policy it does not reference")
                .isEqualTo(new Denial(400, "invalid_target", notAuthorizedMessage(clientId)));
    }

    // ------------------------------------------------------------------------------------
    // A -- audit of policy changes. One write to a zone's configuration changes which
    // audiences every referencing client can obtain; IdentityZoneModifiedEvent records only
    // "id; subdomain". MtlsResourcePoliciesModifiedEvent must say exactly what changed.
    // ------------------------------------------------------------------------------------

    private static final String STS_ONE = "https://sts.one.example.com";
    private static final String STS_TWO = "https://sts.two.example.com";
    private static final String STS_THREE = "https://sts.three.example.com";

    @Test
    @DisplayName("A1. adding a policy through the zone API is audited with its resources")
    void zoneApiPolicyAddIsAudited() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        IdentityZone body = withPolicies(zoneB, Map.of("federation", policy(STS_ONE, STS_TWO)));
        clearEvents();

        MvcResult result = perform(zonePut(body));

        assertThat(result.getResponse().getStatus()).as("%s", outcome(result)).isEqualTo(200);
        AuditEvent audit = onlyPolicyAudit();
        assertThat(audit.getType()).isEqualTo(AuditEventType.MtlsResourcePoliciesModified);
        assertThat(audit.getPrincipalId()).isEqualTo(zoneB.getId());
        assertThat(audit.getIdentityZoneId()).as("recorded in the caller's zone, like the zone event")
                .isEqualTo(IdentityZone.getUaaZoneId());
        assertThat(audit.getOrigin()).startsWith("client=admin");
        assertThat(dataOf(audit)).isEqualTo(Map.of(
                "zone_id", zoneB.getId(),
                "added", Map.of("federation", List.of(STS_ONE, STS_TWO))));
        assertThat(zoneEvents.getEvents()).as("the zone event is still published, and only once").hasSize(1);
    }

    @Test
    @DisplayName("A2. changing a policy's resources records exactly what was granted and taken away")
    void zoneApiPolicyModificationIsAudited() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of("federation", policy(STS_ONE, STS_TWO)));
        IdentityZone body = withPolicies(zoneB, Map.of("federation", policy(STS_TWO, STS_THREE)));
        clearEvents();

        MvcResult result = perform(zonePut(body));

        assertThat(result.getResponse().getStatus()).as("%s", outcome(result)).isEqualTo(200);
        assertThat(dataOf(onlyPolicyAudit())).isEqualTo(Map.of(
                "zone_id", zoneB.getId(),
                "modified", Map.of("federation", Map.of(
                        "added", List.of(STS_THREE),
                        "removed", List.of(STS_ONE)))));
    }

    @Test
    @DisplayName("A3. removing a policy records the resources it granted")
    void zoneApiPolicyRemovalIsAudited() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of("federation", policy(STS_ONE), "reporting", policy(STS_TWO)));
        IdentityZone body = withPolicies(zoneB, Map.of("reporting", policy(STS_TWO)));
        clearEvents();

        MvcResult result = perform(zonePut(body));

        assertThat(result.getResponse().getStatus()).as("%s", outcome(result)).isEqualTo(200);
        assertThat(dataOf(onlyPolicyAudit())).isEqualTo(Map.of(
                "zone_id", zoneB.getId(),
                "removed", Map.of("federation", List.of(STS_ONE))));
    }

    @Test
    @DisplayName("A4. a zone update that leaves the policies' meaning unchanged records no policy change")
    void zoneUpdateWithoutPolicyChangeIsNotAuditedAsOne() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of("federation", policy(STS_ONE, STS_TWO)));
        // Reordered and duplicated: the same set of permitted audiences.
        IdentityZone body = withPolicies(zoneB, Map.of("federation", policy(STS_TWO, STS_ONE, STS_TWO)));
        body.setName("renamed-" + zoneB.getName());
        clearEvents();

        MvcResult result = perform(zonePut(body));

        assertThat(result.getResponse().getStatus()).as("%s", outcome(result)).isEqualTo(200);
        assertThat(identityZoneProvisioning.retrieve(zoneB.getId()).getName())
                .as("control: the update was applied").isEqualTo("renamed-" + zoneB.getName());
        assertThat(zoneEvents.getEvents()).hasSize(1);
        assertThat(policyEvents.getEvents()).isEmpty();
    }

    @Test
    @DisplayName("A5. a zone created with policies is audited with them")
    void zoneCreatedWithPoliciesIsAudited() throws Exception {
        String id = generator.generate().toLowerCase();
        IdentityZone zone = new IdentityZone();
        zone.setId(id);
        zone.setSubdomain(id);
        zone.setName("mtls-policies-" + id);
        zone.getConfig().getMtls().setEnabled(true);
        zone.getConfig().getMtls().setResourcePolicies(new LinkedHashMap<>(Map.of("federation", policy(STS_ONE))));
        String identityToken = getClientCredentialsOAuthAccessToken(mockMvc, "identity", "identitysecret",
                "zones.write,scim.zones", null);
        clearEvents();

        MvcResult result = perform(MockMvcRequestBuilders.post("/identity-zones")
                .header("Authorization", "Bearer " + identityToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(zone)));

        assertThat(result.getResponse().getStatus()).as("%s", outcome(result)).isEqualTo(201);
        AuditEvent audit = onlyPolicyAudit();
        assertThat(audit.getPrincipalId()).isEqualTo(id);
        assertThat(audit.getOrigin()).startsWith("client=identity");
        assertThat(dataOf(audit)).isEqualTo(Map.of(
                "zone_id", id,
                "added", Map.of("federation", List.of(STS_ONE))));
        assertThat(zoneEvents.getEvents()).as("the zone-created event is still published").hasSize(1);
    }

    @Test
    @DisplayName("A6. a write that bypasses the zone API (as the uaa.yml bootstrap does) is audited too")
    void directProvisioningWriteIsAudited() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        clearEvents();

        setPolicies(zoneB, Map.of("federation", policy(STS_ONE)));

        assertThat(dataOf(onlyPolicyAudit())).isEqualTo(Map.of(
                "zone_id", zoneB.getId(),
                "added", Map.of("federation", List.of(STS_ONE))));
    }

    // ------------------------------------------------------------------------------------
    // B -- audit at token time. The client's authentication succeeds (and is audited) before
    // the resource is considered, so without these events a refused resource request left no
    // record, and an issued token's audience and the policy that allowed it were unrecorded.
    // ------------------------------------------------------------------------------------

    @Test
    @DisplayName("B1. a resource granted through a policy is audited with the policy's name")
    void policyGrantIsAudited() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE)));
        String clientId = plantClient(zoneB, "b1", ZONE_B_POLICY);
        clearEvents();

        MvcResult result = perform(tokenRequest(zoneB, clientId, leaf(SUBJECT_DN)).param("resource", ZONE_B_RESOURCE));

        assertThat(result.getResponse().getStatus()).as("%s", outcome(result)).isEqualTo(200);
        assertThat(claimsOf(result)).containsEntry("aud", ZONE_B_RESOURCE);
        AuditEvent audit = onlyAuthorizationAudit();
        assertThat(audit.getType()).isEqualTo(AuditEventType.MtlsResourceAuthorizationSuccess);
        assertThat(audit.getPrincipalId()).isEqualTo(clientId);
        assertThat(audit.getIdentityZoneId()).isEqualTo(zoneB.getId());
        assertThat(audit.getOrigin()).startsWith("client=" + clientId);
        assertThat(dataOf(audit)).isEqualTo(Map.of(
                "resource", ZONE_B_RESOURCE,
                "allowed_by", "policy",
                "policy", ZONE_B_POLICY));
        assertThat(tokenIssuedEvents.getEvents()).hasSize(1);
    }

    @Test
    @DisplayName("B2. a resource granted through an inline list is audited as inline")
    void inlineGrantIsAudited() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        String clientId = plantInlineClient(zoneB, "b2", List.of("https://inline.example.com"));
        clearEvents();

        MvcResult result = perform(tokenRequest(zoneB, clientId, leaf(SUBJECT_DN)).param("resource", "https://inline.example.com"));

        assertThat(result.getResponse().getStatus()).as("%s", outcome(result)).isEqualTo(200);
        assertThat(dataOf(onlyAuthorizationAudit())).isEqualTo(Map.of(
                "resource", "https://inline.example.com",
                "allowed_by", "inline"));
    }

    @Test
    @DisplayName("B3. a resource outside the referenced policy is refused and audited with the policy")
    void resourceOutsidePolicyIsAuditedAsNotPermitted() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE)));
        String clientId = plantClient(zoneB, "b3", ZONE_B_POLICY);

        assertRefusedAndAudited(zoneB, clientId, List.of("https://other.example.com"),
                new Denial(400, "invalid_target", notAuthorizedMessage(clientId)),
                Map.of("resource", "https://other.example.com",
                        "reason", "resource_not_permitted",
                        "policy", ZONE_B_POLICY));
    }

    @Test
    @DisplayName("B4. a reference to a missing policy is refused and audited as unresolved")
    void missingPolicyIsAuditedAsUnresolved() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        String clientId = plantClient(zoneB, "b4", "missing-policy");

        assertRefusedAndAudited(zoneB, clientId, List.of(ZONE_B_RESOURCE),
                new Denial(400, "invalid_target", notAuthorizedMessage(clientId)),
                Map.of("resource", ZONE_B_RESOURCE,
                        "reason", "allowed_resources_unresolved",
                        "policy", "missing-policy"));
    }

    @Test
    @DisplayName("B5. a resource outside an inline list is refused and audited without a policy")
    void resourceOutsideInlineListIsAudited() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        String clientId = plantInlineClient(zoneB, "b5", List.of("https://inline.example.com"));

        assertRefusedAndAudited(zoneB, clientId, List.of("https://other.example.com"),
                new Denial(400, "invalid_target", notAuthorizedMessage(clientId)),
                Map.of("resource", "https://other.example.com",
                        "reason", "resource_not_permitted"));
    }

    @Test
    @DisplayName("B6. a malformed resource is refused and audited as invalid")
    void malformedResourceIsAudited() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE)));
        String clientId = plantClient(zoneB, "b6", ZONE_B_POLICY);

        assertRefusedAndAudited(zoneB, clientId, List.of("relative/path"),
                new Denial(400, "invalid_target", "resource must be a valid absolute URI with no fragment"),
                Map.of("resource", "relative/path",
                        "reason", "invalid_resource"));
    }

    @Test
    @DisplayName("B7. more than one resource is refused and audited, even when every one is allowed")
    void multipleResourcesAreAudited() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE, STS_ONE)));
        String clientId = plantClient(zoneB, "b7", ZONE_B_POLICY);

        assertRefusedAndAudited(zoneB, clientId, List.of(ZONE_B_RESOURCE, STS_ONE),
                new Denial(400, "invalid_target",
                        "the mTLS token endpoint does not support more than one resource parameter"),
                Map.of("resource", ZONE_B_RESOURCE,
                        "reason", "multiple_resources"));
    }

    @Test
    @DisplayName("B8. a token request without a resource records no resource decision")
    void requestWithoutResourceRecordsNoResourceDecision() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE)));
        String clientId = plantClient(zoneB, "b8", ZONE_B_POLICY);
        clearEvents();

        MvcResult result = perform(tokenRequest(zoneB, clientId, leaf(SUBJECT_DN)));

        assertThat(result.getResponse().getStatus()).as("%s", outcome(result)).isEqualTo(200);
        assertThat(authorizationEvents.getEvents()).isEmpty();
        assertThat(tokenIssuedEvents.getEvents()).as("control: a token was issued").hasSize(1);
    }

    @Test
    @DisplayName("B9. a refusal is logged at DEBUG with its reason, and no log line carries the resource")
    void refusalLogsReasonButNeverTheResource() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        String clientId = plantClient(zoneB, "b9", "missing-policy");
        String resource = "https://target.example.com/?access_token=do-not-log-me";
        List<String> lines = new CopyOnWriteArrayList<>();
        List<String> loggers = List.of(UaaTokenEndpoint.class.getName(), MtlsClaimsEnhancer.class.getName());
        AbstractAppender appender = new AbstractAppender("mtls-review-capture", null, null, true, null) {
            @Override
            public void append(LogEvent event) {
                if (loggers.contains(event.getLoggerName())) {
                    lines.add(event.getLevel() + " " + event.getMessage().getFormattedMessage());
                }
            }
        };
        appender.start();
        LoggerContext context = (LoggerContext) LogManager.getContext(false);
        context.getRootLogger().addAppender(appender);
        Map<String, Level> original = new HashMap<>();
        loggers.forEach(name -> {
            original.put(name, LogManager.getLogger(name).getLevel());
            Configurator.setLevel(name, Level.DEBUG);
        });
        try {
            MvcResult refused = perform(tokenRequest(zoneB, clientId, leaf(SUBJECT_DN)).param("resource", resource));
            assertThat(denial(refused)).isEqualTo(new Denial(400, "invalid_target", notAuthorizedMessage(clientId)));
        } finally {
            context.getRootLogger().removeAppender(appender);
            appender.stop();
            original.forEach(Configurator::setLevel);
        }

        assertThat(lines).containsExactly(
                "DEBUG mTLS resource request refused: reason=allowed_resources_unresolved, client_id="
                        + clientId + ", policy=missing-policy",
                "WARN Handling error: InvalidTargetException, " + notAuthorizedMessage(clientId));
        assertThat(lines).noneMatch(line -> line.contains("do-not-log-me"));
    }

    // ------------------------------------------------------------------------------------
    // C -- client admin audit. Which audiences a client may request is part of a client
    // change; the client create/update records must show it.
    // ------------------------------------------------------------------------------------

    @Test
    @DisplayName("C1. creating a client records the policy it references")
    void clientCreateRecordsPolicyReference() throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of(DEFAULT_ONLY_POLICY, policy(DEFAULT_ONLY_RESOURCE)));
        String clientId = "c1" + generator.generate();
        defaultZoneClients.add(clientId);
        clearEvents();

        MvcResult created = perform(clientApiPost(null, clientId, DEFAULT_ONLY_POLICY));

        assertThat(created.getResponse().getStatus()).as("%s", outcome(created)).isEqualTo(201);
        assertThat(clientCreateEvents.getEvents()).hasSize(1);
        AuditEvent audit = clientCreateEvents.getLatestEvent().getAuditEvent();
        assertThat(audit.getPrincipalId()).isEqualTo(clientId);
        assertThat(dataOf(audit)).isEqualTo(Map.of(
                "scopes", List.of("uaa.none"),
                "authorities", List.of("uaa.resource"),
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, DEFAULT_ONLY_POLICY));
    }

    @Test
    @DisplayName("C2. creating a client through /identity-zones/{id}/clients records the policy it references")
    void zoneEndpointClientCreateRecordsPolicyReference() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE)));
        String clientId = "c2" + generator.generate();
        clearEvents();

        MvcResult created = perform(zoneEndpointPost(zoneB, clientId, ZONE_B_POLICY));

        assertThat(created.getResponse().getStatus()).as("%s", outcome(created)).isEqualTo(201);
        assertThat(clientCreateEvents.getEvents()).hasSize(1);
        assertThat(dataOf(clientCreateEvents.getLatestEvent().getAuditEvent())).isEqualTo(Map.of(
                "scopes", List.of("openid"),
                "authorities", List.of("uaa.resource"),
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, ZONE_B_POLICY));
    }

    @Test
    @DisplayName("C3. switching a client from a policy to an inline list is recorded as such")
    void clientUpdateFromPolicyToInlineIsRecorded() throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of(DEFAULT_ONLY_POLICY, policy(DEFAULT_ONLY_RESOURCE)));
        String clientId = "c3" + generator.generate();
        defaultZoneClients.add(clientId);
        MvcResult created = perform(clientApiPost(null, clientId, DEFAULT_ONLY_POLICY));
        assertThat(created.getResponse().getStatus()).as("%s", outcome(created)).isEqualTo(201);
        Map<String, Object> change = new HashMap<>();
        change.put(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://inline.example.com"));
        change.put(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, null);
        clearEvents();

        MvcResult updated = perform(clientApiPut(clientId, change));

        assertThat(updated.getResponse().getStatus()).as("%s", outcome(updated)).isEqualTo(200);
        assertThat(clientUpdateEvents.getEvents()).hasSize(1);
        assertThat(dataOf(clientUpdateEvents.getLatestEvent().getAuditEvent())).isEqualTo(Map.of(
                "scopes", List.of("uaa.none"),
                "authorities", List.of("uaa.resource"),
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://inline.example.com")));
    }

    // ------------------------------------------------------------------------------------
    // D -- registration edge cases through the real client APIs, each with a control.
    // ------------------------------------------------------------------------------------

    @Test
    @DisplayName("D1. updating a client to reference a policy that does not exist is refused and not stored")
    void updateToUnknownPolicyIsRefused() throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of(DEFAULT_ONLY_POLICY, policy(DEFAULT_ONLY_RESOURCE)));
        String clientId = "d1" + generator.generate();
        defaultZoneClients.add(clientId);
        MvcResult created = perform(clientApiPost(null, clientId, DEFAULT_ONLY_POLICY));
        assertThat(created.getResponse().getStatus()).as("control: %s", outcome(created)).isEqualTo(201);
        clearEvents();

        MvcResult refused = perform(clientApiPut(clientId,
                Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, "missing-policy")));

        assertThat(denial(refused))
                .isEqualTo(new Denial(400, "invalid_client", unknownPolicyMessage(clientId, "missing-policy")));
        assertThat(clientDetailsService.loadClientByClientId(clientId, IdentityZone.getUaaZoneId())
                .getAdditionalInformation())
                .containsEntry(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, DEFAULT_ONLY_POLICY);
        assertThat(clientUpdateEvents.getEvents()).isEmpty();
    }

    @Test
    @DisplayName("D2. adding an inline list to a policy client without clearing the reference is refused")
    void inlineListAndPolicyReferenceTogetherAreRefused() throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of(DEFAULT_ONLY_POLICY, policy(DEFAULT_ONLY_RESOURCE)));
        String clientId = "d2" + generator.generate();
        defaultZoneClients.add(clientId);
        MvcResult created = perform(clientApiPost(null, clientId, DEFAULT_ONLY_POLICY));
        assertThat(created.getResponse().getStatus()).as("control: %s", outcome(created)).isEqualTo(201);

        // PUT merges additional information, so the stored reference is still there.
        MvcResult refused = perform(clientApiPut(clientId,
                Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://inline.example.com"))));

        assertThat(denial(refused)).isEqualTo(new Denial(400, "invalid_client",
                "Invalid mTLS allowed-resource configuration for client_id=" + clientId + ": "
                        + TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES + " and "
                        + TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF + " are mutually exclusive"));
    }

    @Test
    @DisplayName("D3. a policy reference together with aud templates is refused")
    void policyReferenceAndAudTemplatesAreRefused() throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of(DEFAULT_ONLY_POLICY, policy(DEFAULT_ONLY_RESOURCE)));
        String clientId = "d3" + generator.generate();
        defaultZoneClients.add(clientId);

        // A well-formed template (its placeholder is declared by a claim mapping), so the refusal below is
        // about combining it with a policy reference and nothing else.
        MvcResult refused = perform(clientApiPost(null, clientId, DEFAULT_ONLY_POLICY, Map.of(
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_CLAIM_MAPPINGS,
                "[{\"field\":\"subject_cn\",\"claim\":\"workload\"}]",
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_AUD_TEMPLATES, List.of("https://{workload}.example.com"))));

        assertThat(denial(refused)).isEqualTo(new Denial(400, "invalid_client",
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF + " and "
                        + TlsClientAuthConfiguration.TLS_CLIENT_AUTH_AUD_TEMPLATES
                        + " are mutually exclusive for client_id=" + clientId
                        + ": two mechanisms for setting aud on one client is a footgun."));
    }

    @Test
    @DisplayName("D4. a policy reference on a client without certificate trust is refused")
    void policyReferenceWithoutCertificateTrustIsRefused() throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of(DEFAULT_ONLY_POLICY, policy(DEFAULT_ONLY_RESOURCE)));
        String clientId = "d4" + generator.generate();
        defaultZoneClients.add(clientId);
        Map<String, Object> client = new HashMap<>();
        client.put("client_id", clientId);
        client.put("client_secret", "secret");
        client.put("authorized_grant_types", List.of(GRANT_TYPE_CLIENT_CREDENTIALS));
        client.put("scope", List.of("uaa.none"));
        client.put("authorities", List.of("uaa.resource"));
        client.put(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, DEFAULT_ONLY_POLICY);

        MvcResult refused = perform(MockMvcRequestBuilders.post("/oauth/clients")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client)));

        assertThat(denial(refused)).isEqualTo(new Denial(400, "invalid_client",
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF + " for client_id=" + clientId
                        + " requires tls-client-auth-ca or tls-client-auth-ca-ref"));
    }

    static Stream<Arguments> malformedReferences() {
        return Stream.of(
                Arguments.of("a number", 42),
                Arguments.of("a boolean", true),
                Arguments.of("an empty string", ""),
                Arguments.of("a blank string", "   "),
                Arguments.of("a list", List.of(DEFAULT_ONLY_POLICY)));
    }

    @ParameterizedTest(name = "D5. a policy reference that is {0} is refused")
    @MethodSource("malformedReferences")
    void malformedPolicyReferenceIsRefused(String label, Object reference) throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of(DEFAULT_ONLY_POLICY, policy(DEFAULT_ONLY_RESOURCE)));
        String clientId = "d5" + generator.generate();
        defaultZoneClients.add(clientId);
        Map<String, Object> client = new HashMap<>(mtlsConfig());
        client.put(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, reference);
        client.put("client_id", clientId);
        client.put("authorized_grant_types", List.of(GRANT_TYPE_CLIENT_CREDENTIALS));
        client.put("scope", List.of("uaa.none"));
        client.put("authorities", List.of("uaa.resource"));

        MvcResult refused = perform(MockMvcRequestBuilders.post("/oauth/clients")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client)));

        assertThat(denial(refused)).isEqualTo(new Denial(400, "invalid_client",
                "Invalid mTLS allowed-resource configuration for client_id=" + clientId + ": "
                        + TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF
                        + " must name a nonblank mTLS resource policy"));
    }

    @Test
    @DisplayName("D6. policy names are case-sensitive")
    void policyNamesAreCaseSensitive() throws Exception {
        setPolicies(IdentityZone.getUaa(), Map.of("federation", policy(DEFAULT_ONLY_RESOURCE)));
        String controlId = "d6control" + generator.generate();
        defaultZoneClients.add(controlId);
        MvcResult control = perform(clientApiPost(null, controlId, "federation"));
        assertThat(control.getResponse().getStatus()).as("control: %s", outcome(control)).isEqualTo(201);

        String clientId = "d6" + generator.generate();
        defaultZoneClients.add(clientId);
        MvcResult refused = perform(clientApiPost(null, clientId, "Federation"));

        assertThat(denial(refused))
                .isEqualTo(new Denial(400, "invalid_client", unknownPolicyMessage(clientId, "Federation")));
    }

    // ------------------------------------------------------------------------------------
    // E -- token-time semantics of a shared, named policy.
    // ------------------------------------------------------------------------------------

    @Test
    @DisplayName("E1. a policy change through the zone API applies at once to every referencing client")
    void sharedPolicyChangeAppliesToEveryReferencingClient() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of("federation", policy(STS_ONE)));
        String first = plantClient(zoneB, "e1a", "federation");
        String second = plantClient(zoneB, "e1b", "federation");
        X509Certificate cert = leaf(SUBJECT_DN);

        for (String clientId : List.of(first, second)) {
            MvcResult granted = perform(tokenRequest(zoneB, clientId, cert).param("resource", STS_ONE));
            assertThat(granted.getResponse().getStatus()).as("before: %s", outcome(granted)).isEqualTo(200);
            assertThat(claimsOf(granted)).containsEntry("aud", STS_ONE);
            assertThat(denial(perform(tokenRequest(zoneB, clientId, cert).param("resource", STS_TWO))))
                    .isEqualTo(new Denial(400, "invalid_target", notAuthorizedMessage(clientId)));
        }

        MvcResult put = perform(zonePut(withPolicies(zoneB, Map.of("federation", policy(STS_TWO)))));
        assertThat(put.getResponse().getStatus()).as("%s", outcome(put)).isEqualTo(200);

        for (String clientId : List.of(first, second)) {
            MvcResult granted = perform(tokenRequest(zoneB, clientId, cert).param("resource", STS_TWO));
            assertThat(granted.getResponse().getStatus()).as("after: %s", outcome(granted)).isEqualTo(200);
            assertThat(claimsOf(granted)).containsEntry("aud", STS_TWO);
            assertThat(denial(perform(tokenRequest(zoneB, clientId, cert).param("resource", STS_ONE))))
                    .as("the removed resource must be refused at once, with no cached policy")
                    .isEqualTo(new Denial(400, "invalid_target", notAuthorizedMessage(clientId)));
        }
    }

    @ParameterizedTest(name = "E2. resource matching is exact: {0} is refused")
    @ValueSource(strings = {
            "https://zone-b.example.com/",
            "HTTPS://ZONE-B.EXAMPLE.COM",
            "https://zone-b.example.com:443",
            "https://zone-b.example.com?x=1",
            "https://zone-b.example.com/.",
            "https://ZONE-B.example.com"})
    void resourceMatchingIsExact(String lookalike) throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE)));
        String clientId = plantClient(zoneB, "e2", ZONE_B_POLICY);
        X509Certificate cert = leaf(SUBJECT_DN);

        MvcResult control = perform(tokenRequest(zoneB, clientId, cert).param("resource", ZONE_B_RESOURCE));
        assertThat(control.getResponse().getStatus()).as("control: %s", outcome(control)).isEqualTo(200);

        MvcResult refused = perform(tokenRequest(zoneB, clientId, cert).param("resource", lookalike));
        assertThat(denial(refused))
                .as("no normalization: a look-alike of the allowed resource is a different audience")
                .isEqualTo(new Denial(400, "invalid_target", notAuthorizedMessage(clientId)));
    }

    @Test
    @DisplayName("E3. a resource with a fragment is refused before the allow-list is consulted")
    void fragmentResourceIsRefused() throws Exception {
        IdentityZone zoneB = newMtlsZone();
        setPolicies(zoneB, Map.of(ZONE_B_POLICY, policy(ZONE_B_RESOURCE)));
        String clientId = plantClient(zoneB, "e3", ZONE_B_POLICY);

        MvcResult refused = perform(tokenRequest(zoneB, clientId, leaf(SUBJECT_DN))
                .param("resource", ZONE_B_RESOURCE + "#fragment"));

        assertThat(denial(refused)).isEqualTo(
                new Denial(400, "invalid_target", "resource must be a valid absolute URI with no fragment"));
    }

    // ------------------------------------------------------------------------------------
    // helpers
    // ------------------------------------------------------------------------------------

    record Denial(int status, String error, String description) {}

    private static Denial denial(MvcResult result) throws Exception {
        String content = result.getResponse().getContentAsString();
        String error = null;
        String description = null;
        if (content != null && content.startsWith("{")) {
            Map<String, Object> body = JsonUtils.readValue(content, new TypeReference<Map<String, Object>>() {});
            error = (String) body.get("error");
            description = (String) body.get("error_description");
        }
        return new Denial(result.getResponse().getStatus(), error, description);
    }

    private static String unknownPolicyMessage(String clientId, String policy) {
        return "Invalid mTLS allowed-resource configuration for client_id=" + clientId + ": "
                + TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF
                + ": unknown mTLS resource policy '" + policy + "'";
    }

    private static String notAuthorizedMessage(String clientId) {
        return "client_id=" + clientId + " is not authorized to request the given resource";
    }

    private static Map<String, Object> mtlsConfig() throws Exception {
        return Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_CA, toPem(caCert),
                TlsClientAuthConfiguration.TLS_CLIENT_AUTH_SUBJECT_DN, SUBJECT_DN);
    }

    /** Writes the client straight to the store, bypassing registration validation. */
    private String plantClient(IdentityZone zone, String tag, String policyRef) throws Exception {
        String clientId = tag + generator.generate();
        Map<String, Object> config = new HashMap<>(mtlsConfig());
        config.put(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, policyRef);
        setUpClients(clientId, "uaa.resource", "uaa.none", GRANT_TYPE_CLIENT_CREDENTIALS,
                false, null, null, -1, zone, config);
        clientDetailsService.updateClientSecret(clientId, null, zone.getId());
        return clientId;
    }

    private void setPolicies(IdentityZone zone, Map<String, MtlsResourcePolicy> policies) {
        IdentityZone current = identityZoneProvisioning.retrieve(zone.getId());
        current.getConfig().getMtls().setResourcePolicies(new LinkedHashMap<>(policies));
        IdentityZone updated = identityZoneProvisioning.update(current);
        if (IdentityZone.getUaaZoneId().equals(zone.getId())) {
            IdentityZoneHolder.set(updated);
        }
    }

    private static MtlsResourcePolicy policy(String... resources) {
        MtlsResourcePolicy policy = new MtlsResourcePolicy();
        policy.setAllowedResources(List.of(resources));
        return policy;
    }

    private IdentityZone newMtlsZone() throws Exception {
        String subdomain = generator.generate().toLowerCase();
        IdentityZone zone = MockMvcUtils.createOtherIdentityZone(subdomain, mockMvc, webApplicationContext,
                IdentityZone.getUaaZoneId());
        IdentityZone current = identityZoneProvisioning.retrieve(zone.getId());
        current.getConfig().getMtls().setEnabled(true);
        return identityZoneProvisioning.update(current);
    }

    /** POST /oauth/clients, optionally switched to {@code zone} with X-Identity-Zone-Id. */
    private MockHttpServletRequestBuilder clientApiPost(IdentityZone zone, String clientId, String policyRef)
            throws Exception {
        return clientApiPost(zone, clientId, policyRef, Map.of());
    }

    private MockHttpServletRequestBuilder clientApiPost(IdentityZone zone, String clientId, String policyRef,
            Map<String, Object> extraSettings) throws Exception {
        Map<String, Object> client = new HashMap<>(mtlsConfig());
        client.putAll(extraSettings);
        client.put(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, policyRef);
        client.put("client_id", clientId);
        client.put("authorized_grant_types", List.of(GRANT_TYPE_CLIENT_CREDENTIALS));
        client.put("scope", List.of("uaa.none"));
        client.put("authorities", List.of("uaa.resource"));
        MockHttpServletRequestBuilder builder = MockMvcRequestBuilders.post("/oauth/clients")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
        return zone == null ? builder : builder.header("X-Identity-Zone-Id", zone.getId());
    }

    /** POST /identity-zones/{zone}/clients from the default zone, within that endpoint's fixed shape. */
    private MockHttpServletRequestBuilder zoneEndpointPost(IdentityZone zone, String clientId, String policyRef)
            throws Exception {
        Map<String, Object> client = new HashMap<>(mtlsConfig());
        client.put(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, policyRef);
        client.put("client_id", clientId);
        client.put("authorized_grant_types", List.of(GRANT_TYPE_CLIENT_CREDENTIALS));
        client.put("scope", List.of("openid"));
        client.put("authorities", List.of("uaa.resource"));
        client.put(ClientConstants.ALLOWED_PROVIDERS, List.of("uaa"));
        return MockMvcRequestBuilders.post("/identity-zones/" + zone.getId() + "/clients")
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
    }

    /** @param zone the zone to address by subdomain, or {@code null} for the default zone. */
    private MockHttpServletRequestBuilder tokenRequest(IdentityZone zone, String clientId, X509Certificate cert) {
        String subdomain = zone == null ? null : zone.getSubdomain();
        ZoneResolutionMode mode = ZoneResolutionMode.SUBDOMAIN;
        return mode.createRequestBuilder(subdomain, HttpMethod.POST, MTLS_PATH)
                .servletPath(mode.getServletPath(subdomain, MTLS_PATH))
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_FORM_URLENCODED)
                .param("client_id", clientId)
                .param("grant_type", GRANT_TYPE_CLIENT_CREDENTIALS)
                .requestAttr("jakarta.servlet.request.X509Certificate", new X509Certificate[]{cert});
    }

    private void assertRefusedAndAudited(IdentityZone zone, String clientId, List<String> resources,
            Denial expected, Map<String, Object> expectedData) throws Exception {
        clearEvents();
        MvcResult refused = perform(tokenRequest(zone, clientId, leaf(SUBJECT_DN))
                .param("resource", resources.toArray(String[]::new)));

        assertThat(denial(refused)).isEqualTo(expected);
        AuditEvent audit = onlyAuthorizationAudit();
        assertThat(audit.getType()).isEqualTo(AuditEventType.MtlsResourceAuthorizationFailure);
        assertThat(audit.getPrincipalId()).isEqualTo(clientId);
        assertThat(audit.getIdentityZoneId()).isEqualTo(zone.getId());
        assertThat(dataOf(audit)).isEqualTo(expectedData);
        assertThat(tokenIssuedEvents.getEvents()).as("no token was issued").isEmpty();
    }

    private AuditEvent onlyPolicyAudit() {
        assertThat(policyEvents.getEvents()).hasSize(1);
        return policyEvents.getLatestEvent().getAuditEvent();
    }

    private AuditEvent onlyAuthorizationAudit() {
        assertThat(authorizationEvents.getEvents()).hasSize(1);
        return authorizationEvents.getLatestEvent().getAuditEvent();
    }

    private static Map<String, Object> dataOf(AuditEvent audit) {
        return JsonUtils.readValue(audit.getData(), new TypeReference<Map<String, Object>>() {});
    }

    private void clearEvents() {
        List.of(policyEvents, zoneEvents, authorizationEvents, tokenIssuedEvents, clientCreateEvents,
                clientUpdateEvents).forEach(TestApplicationEventListener::clearEvents);
    }

    /** The zone as stored, with {@code policies} in place of its current ones: a PUT body. */
    private IdentityZone withPolicies(IdentityZone zone, Map<String, MtlsResourcePolicy> policies) {
        IdentityZone body = identityZoneProvisioning.retrieve(zone.getId());
        body.getConfig().getMtls().setResourcePolicies(new LinkedHashMap<>(policies));
        return body;
    }

    private MockHttpServletRequestBuilder zonePut(IdentityZone body) {
        return MockMvcRequestBuilders.put("/identity-zones/" + body.getId())
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(body));
    }

    /** PUT /oauth/clients/{id} with only the given additional information; the endpoint merges it. */
    private MockHttpServletRequestBuilder clientApiPut(String clientId, Map<String, Object> changes) {
        Map<String, Object> client = new HashMap<>(changes);
        client.put("client_id", clientId);
        client.put("authorized_grant_types", List.of(GRANT_TYPE_CLIENT_CREDENTIALS));
        client.put("scope", List.of("uaa.none"));
        client.put("authorities", List.of("uaa.resource"));
        return MockMvcRequestBuilders.put("/oauth/clients/" + clientId)
                .header("Authorization", "Bearer " + adminToken)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(client));
    }

    /** Writes an inline-list client straight to the store. */
    private String plantInlineClient(IdentityZone zone, String tag, List<String> allowedResources) throws Exception {
        String clientId = tag + generator.generate();
        Map<String, Object> config = new HashMap<>(mtlsConfig());
        config.put(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, allowedResources);
        setUpClients(clientId, "uaa.resource", "uaa.none", GRANT_TYPE_CLIENT_CREDENTIALS,
                false, null, null, -1, zone, config);
        clientDetailsService.updateClientSecret(clientId, null, zone.getId());
        return clientId;
    }

    private MvcResult perform(MockHttpServletRequestBuilder builder) throws Exception {
        return mockMvc.perform(builder).andReturn();
    }

    private static String outcome(MvcResult result) throws Exception {
        String content = result.getResponse().getContentAsString();
        return "status=" + result.getResponse().getStatus() + ", body="
                + ((content == null || content.isBlank()) ? "<empty>" : content);
    }

    private static Map<String, Object> claimsOf(MvcResult result) throws Exception {
        Map<String, Object> body = JsonUtils.readValue(result.getResponse().getContentAsString(),
                new TypeReference<Map<String, Object>>() {});
        return JsonUtils.readValue(JwtHelper.decode((String) body.get("access_token")).getClaims(),
                new TypeReference<Map<String, Object>>() {});
    }

    private static X509Certificate leaf(String subjectDn) throws Exception {
        return signCert(x500(subjectDn), caSubject, generateKeyPair().getPublic(), caKeyPair.getPrivate(), false);
    }

    private static X500Name x500(String rfc2253Dn) {
        return X500Name.getInstance(new javax.security.auth.x500.X500Principal(rfc2253Dn).getEncoded());
    }

    private static KeyPair generateKeyPair() throws Exception {
        KeyPairGenerator kpg = KeyPairGenerator.getInstance("RSA", BouncyCastleFipsProvider.PROVIDER_NAME);
        kpg.initialize(2048);
        return kpg.generateKeyPair();
    }

    private static X509Certificate signCert(X500Name subject, X500Name issuer, PublicKey subjectKey,
            PrivateKey signerKey, boolean isCa) throws Exception {
        Date notBefore = new Date(System.currentTimeMillis() - 120_000);
        Date notAfter = new Date(System.currentTimeMillis() + 3_600_000);
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(
                issuer, BigInteger.valueOf(System.nanoTime()), notBefore, notAfter, subject, subjectKey);
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(isCa));
        ContentSigner signer = new JcaContentSignerBuilder("SHA256withRSA")
                .setProvider(BouncyCastleFipsProvider.PROVIDER_NAME)
                .build(signerKey);
        X509CertificateHolder holder = builder.build(signer);
        return new JcaX509CertificateConverter()
                .setProvider(BouncyCastleFipsProvider.PROVIDER_NAME)
                .getCertificate(holder);
    }

    private static String toPem(X509Certificate cert) throws Exception {
        StringWriter sw = new StringWriter();
        try (PemWriter pemWriter = new PemWriter(sw)) {
            pemWriter.writeObject(new PemObject("CERTIFICATE", cert.getEncoded()));
        }
        return sw.toString();
    }
}
