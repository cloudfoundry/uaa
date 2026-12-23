package org.cloudfoundry.identity.uaa.mock.saml;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Configurator;
import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.extensions.EnabledIfZonePathsEnabled;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.mock.util.ZoneResolutionMode;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.JdbcIdentityProviderProvisioning;
import org.cloudfoundry.identity.uaa.provider.SamlIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.scim.jdbc.JdbcScimUserProvisioning;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.util.SessionUtils;
import org.cloudfoundry.identity.uaa.util.TimeServiceImpl;
import org.cloudfoundry.identity.uaa.util.UaaUrlUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneProvisioning;
import org.cloudfoundry.identity.uaa.zone.MultitenancyFixture;
import org.cloudfoundry.identity.uaa.zone.ZoneContextPathSessionRequestWrapper;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.opensaml.saml.saml2.core.Response;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.security.saml2.provider.service.authentication.Saml2RedirectAuthenticationRequest;
import org.springframework.security.saml2.provider.service.registration.RelyingPartyRegistrationRepository;
import org.springframework.security.saml2.provider.service.web.HttpSessionSaml2AuthenticationRequestRepository;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.springframework.test.context.TestPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.context.WebApplicationContext;
import org.xmlunit.assertj.XmlAssert;

import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.function.Consumer;
import java.util.stream.Stream;

import static org.apache.logging.log4j.Level.DEBUG;
import static org.apache.logging.log4j.Level.WARN;
import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.authentication.MalformedSamlResponseLogger.X_VCAP_REQUEST_ID_HEADER;
import static org.cloudfoundry.identity.uaa.provider.saml.Saml2TestUtils.responseWithAssertions;
import static org.cloudfoundry.identity.uaa.provider.saml.Saml2TestUtils.responseWithAssertionsForDestination;
import static org.cloudfoundry.identity.uaa.provider.saml.Saml2TestUtils.serializedResponse;
import static org.cloudfoundry.identity.uaa.provider.saml.Saml2TestUtils.xmlNamespaces;
import static org.cloudfoundry.identity.uaa.provider.saml.Saml2Utils.samlDecode;
import static org.cloudfoundry.identity.uaa.provider.saml.Saml2Utils.samlDecodeAndInflate;
import static org.cloudfoundry.identity.uaa.web.UaaSavedRequestAwareAuthenticationSuccessHandler.URI_OVERRIDE_ATTRIBUTE;
import static org.opensaml.xmlsec.signature.support.SignatureConstants.ALGO_ID_C14N_EXCL_OMIT_COMMENTS;
import static org.opensaml.xmlsec.signature.support.SignatureConstants.ALGO_ID_DIGEST_SHA256;
import static org.opensaml.xmlsec.signature.support.SignatureConstants.ALGO_ID_SIGNATURE_RSA_SHA256;
import static org.springframework.http.HttpHeaders.CONTENT_TYPE;
import static org.hamcrest.Matchers.startsWith;
import static org.springframework.http.HttpHeaders.HOST;
import static org.springframework.http.HttpHeaders.LOCATION;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.redirectedUrl;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@DefaultTestContext
class SamlAuthenticationMockMvcTests {
    private static final String SAML_REQUEST = "SAMLRequest";
    private static final String SAML_RESPONSE = "SAMLResponse";
    private static final String RELAY_STATE = "RelayState";
    private static final String SIG_ALG = "SigAlg";
    private static final String SIGNATURE = "Signature";

    private AlphanumericRandomValueStringGenerator generator;
    private IdentityZone spZone;
    private IdentityZone idpZone;
    private String spZoneEntityId;
    private IdentityProvider<SamlIdentityProviderDefinition> idp;

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private WebApplicationContext webApplicationContext;

    private JdbcIdentityProviderProvisioning jdbcIdentityProviderProvisioning;

    private static String extractSamlRequestFromPostForm(String html) {
        int nameIdx = html.indexOf("name=\"" + SAML_REQUEST + "\"");
        if (nameIdx < 0) {
            throw new IllegalArgumentException("SAMLRequest field not found in HTML form");
        }
        int valueStart = html.indexOf("value=\"", nameIdx);
        if (valueStart < 0) {
            throw new IllegalArgumentException("value attribute not found after SAMLRequest name");
        }
        valueStart += "value=\"".length();
        return html.substring(valueStart, html.indexOf("\"", valueStart));
    }

    private static void createUser(
            JdbcScimUserProvisioning jdbcScimUserProvisioning,
            IdentityZone identityZone
    ) {
        ScimUser user = new ScimUser(null, "marissa", "first", "last");
        user.setPrimaryEmail("test@test.org");
        jdbcScimUserProvisioning.createUser(user, "secret", identityZone.getId());
    }

    @BeforeEach
    void createSamlRelationship(
            @Autowired JdbcIdentityProviderProvisioning jdbcIdentityProviderProvisioning,
            @Autowired JdbcScimUserProvisioning jdbcScimUserProvisioning
    ) throws Exception {
        this.jdbcIdentityProviderProvisioning = jdbcIdentityProviderProvisioning;
        generator = new AlphanumericRandomValueStringGenerator();
        UaaClientDetails adminClient = new UaaClientDetails("admin", "", "", "client_credentials", "uaa.admin");
        adminClient.setClientSecret("adminsecret");

        String spZoneSubdomain = "uaa-acting-as-saml-proxy-zone-" + generator.generate();
        spZone = createZoneWithSamlSpConfig(spZoneSubdomain, adminClient, true, true, spZoneSubdomain + "-entity-id");

        String idpZoneSubdomain = "uaa-acting-as-saml-idp-zone-" + generator.generate();
        idpZone = createZoneWithSamlSpConfig(idpZoneSubdomain, adminClient, true, true, idpZoneSubdomain + "-entity-id");

        spZoneEntityId = spZone.getSubdomain() + ".cloudfoundry-saml-login";
        createUser(jdbcScimUserProvisioning, idpZone);
    }

    @Test
    void sendAuthnRequestToIdpRedirectBindingMode() throws Exception {
        MvcResult mvcResult = mockMvc.perform(
                        get("/uaa/saml2/authenticate/%s".formatted("testsaml-redirect-binding"))
                                .contextPath("/uaa")
                                .header(HOST, "localhost:8080")
                )
                .andDo(print())
                .andExpect(status().is3xxRedirection())
                .andReturn();

        String samlRequestUrl = mvcResult.getResponse().getRedirectedUrl();
        Map<String, String[]> parameterMap = UaaUrlUtils.getParameterMap(samlRequestUrl);
        // In the redirect binding, the encoded SAMLRequest, RelayState,
        // SigAlg, Signature are all passed as query parameters
        assertThat(parameterMap.get(SAML_REQUEST)).as("SAMLRequest is missing").isNotNull();
        assertThat(parameterMap.get(SIG_ALG)[0]).as("SigAlg is missing").contains(ALGO_ID_SIGNATURE_RSA_SHA256);
        assertThat(parameterMap.get(SIGNATURE)).as("Signature is missing").isNotNull();
        assertThat(parameterMap.get(RELAY_STATE)).as("RelayState is missing").isNotNull();

        // Decode & Inflate the SAMLRequest and check the AssertionConsumerServiceURL
        String samlRequestXml = samlDecodeAndInflate(parameterMap.get(SAML_REQUEST)[0]);
        assertThat(samlRequestXml)
                .contains("<saml2p:AuthnRequest");

        XmlAssert xmlAssert = XmlAssert.assertThat(samlRequestXml)
                .withNamespaceContext(xmlNamespaces());
        xmlAssert.valueByXPath("//saml2p:AuthnRequest/@AssertionConsumerServiceURL")
                .isEqualTo("http://localhost:8080/uaa/saml/SSO/alias/integration-saml-entity-id");
        xmlAssert.valueByXPath("//saml2p:AuthnRequest/saml2:Issuer")
                .isEqualTo("integration-saml-entity-id"); // matches login.entityID
        xmlAssert.valueByXPath("//saml2p:AuthnRequest/saml2p:NameIDPolicy/@Format")
                .isEqualTo("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"); // matches login.saml.nameID
    }

    @Test
    void sendAuthnRequestToIdpPostBindingMode() throws Exception {
        MvcResult mvcResult = mockMvc.perform(get("/uaa/saml2/authenticate/%s".formatted("testsaml-post-binding"))
                        .contextPath("/uaa")
                        .header(HOST, "localhost:8080")
                )
                .andDo(print())
                .andExpectAll(
                        status().isOk())
                .andReturn();
        assertThat(mvcResult.getResponse().getContentAsString()).contains("name=\"SAMLRequest\"");

        // Decode the SAMLRequest and check the AssertionConsumerServiceURL
        String samlRequestXml = new String(samlDecode(extractSamlRequestFromPostForm(mvcResult.getResponse().getContentAsString())), StandardCharsets.UTF_8);
        assertThat(samlRequestXml).contains("<saml2p:AuthnRequest");

        // In the post-binding, Signature is part of the SAML AuthnRequest
        XmlAssert xmlAssert = XmlAssert.assertThat(samlRequestXml)
                .withNamespaceContext(xmlNamespaces());
        xmlAssert.valueByXPath("/saml2p:AuthnRequest/@AssertionConsumerServiceURL")
                .isEqualTo("http://localhost:8080/uaa/saml/SSO/alias/integration-saml-entity-id");
        xmlAssert.valueByXPath("/saml2p:AuthnRequest/saml2:Issuer")
                .isEqualTo("integration-saml-entity-id"); // matches login.entityID
        xmlAssert.valueByXPath("//saml2p:AuthnRequest/saml2p:NameIDPolicy/@Format")
                .isEqualTo("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"); // matches login.saml.nameID
        xmlAssert.nodesByXPath("/saml2p:AuthnRequest/ds:Signature").exist();
        xmlAssert.valueByXPath("/saml2p:AuthnRequest/ds:Signature/ds:SignedInfo/ds:SignatureMethod/@Algorithm")
                .isEqualTo(ALGO_ID_SIGNATURE_RSA_SHA256);
        xmlAssert.valueByXPath("/saml2p:AuthnRequest/ds:Signature/ds:SignedInfo/ds:CanonicalizationMethod/@Algorithm")
                .isEqualTo(ALGO_ID_C14N_EXCL_OMIT_COMMENTS);
        xmlAssert.valueByXPath("/saml2p:AuthnRequest/ds:Signature/ds:SignedInfo/ds:Reference/ds:DigestMethod/@Algorithm")
                .isEqualTo(ALGO_ID_DIGEST_SHA256);
        xmlAssert.valueByXPath("/saml2p:AuthnRequest/ds:Signature/ds:SignatureValue").isNotEmpty();
        xmlAssert.valueByXPath("/saml2p:AuthnRequest/ds:Signature/ds:SignedInfo/ds:Reference/ds:DigestValue").isNotEmpty();
    }

    @Test
    void authnRequestUsesBootstrappedIdpNameIdFormatInsteadOfGlobalDefault() throws Exception {
        MvcResult result = mockMvc.perform(get("/uaa/saml2/authenticate/testsaml-post-specific")
                        .contextPath("/uaa")
                        .header(HOST, "localhost:8080"))
                .andExpect(status().isOk())
                .andReturn();

        String requestXml = new String(samlDecode(extractSamlRequestFromPostForm(result.getResponse().getContentAsString())), StandardCharsets.UTF_8);
        XmlAssert.assertThat(requestXml).withNamespaceContext(xmlNamespaces())
                .valueByXPath("//saml2p:AuthnRequest/saml2p:NameIDPolicy/@Format")
                .isEqualTo("urn:oasis:names:tc:SAML:2.0:nameid-format:persistent"); // matches login.saml.providers.testsaml-post-specific.nameID
    }

    @Nested
    @DefaultTestContext
    @TestPropertySource(properties = "login.entityBaseURL=")
    class NonDefaultZoneTests {
        @Autowired
        private MockMvc mockMvc;

        @Test
        void sendAuthnRequestFromNonDefaultZoneToIdpRedirectBindingMode() throws Exception {
            // create IDP in non-default zone
            createMockSamlIdpInSpZone("classpath:test-saml-idp-metadata-redirect-binding.xml", "testsaml-redirect-binding");

            // trigger saml login in the non-default zone
            MvcResult mvcResult = mockMvc.perform(get("/uaa/saml2/authenticate/%s".formatted("testsaml-redirect-binding"))
                            .contextPath("/uaa")
                            .header(HOST, "%s.localhost:8080".formatted(spZone.getSubdomain()))
                    )
                    .andDo(print())
                    .andExpect(status().is3xxRedirection())
                    .andReturn();

            String samlRequestUrl = mvcResult.getResponse().getRedirectedUrl();
            Map<String, String[]> parameterMap = UaaUrlUtils.getParameterMap(samlRequestUrl);
            assertThat(parameterMap.get(SAML_REQUEST)).as("SAMLRequest is missing").isNotNull();
            assertThat(parameterMap.get(SIG_ALG)).as("SigAlg is missing").isNotNull();
            assertThat(parameterMap.get(SIGNATURE)).as("Signature is missing").isNotNull();
            assertThat(parameterMap.get(RELAY_STATE)).as("RelayState is missing").isNotNull();

            // Decode & Inflate the SAMLRequest and check the AssertionConsumerServiceURL
            String samlRequestXml = samlDecodeAndInflate(parameterMap.get(SAML_REQUEST)[0]);
            XmlAssert xmlAssert = XmlAssert.assertThat(samlRequestXml).withNamespaceContext(xmlNamespaces());
            xmlAssert.valueByXPath("//saml2p:AuthnRequest/@AssertionConsumerServiceURL")
                    .isEqualTo("http://%1$s.localhost:8080/uaa/saml/SSO/alias/%1$s.integration-saml-entity-id".formatted(spZone.getSubdomain()));
            xmlAssert.valueByXPath("//saml2p:AuthnRequest/saml2:Issuer")
                    .isEqualTo(spZone.getConfig().getSamlConfig().getEntityID()); // should match zone config's samlConfig.entityID
            xmlAssert.valueByXPath("//saml2p:AuthnRequest/saml2p:NameIDPolicy/@Format")
                    .isEqualTo("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"); // matches login.saml.nameID
        }

        @Test
        void sendAuthnRequestFromNonDefaultZoneToIdpRedirectBindingMode_ZoneConfigSamlEntityIDNotSet() throws Exception {
            // create a new zone without zone saml entity ID not set
            UaaClientDetails adminClient = new UaaClientDetails("admin", "", "", "client_credentials", "uaa.admin");
            adminClient.setClientSecret("adminsecret");
            String spZoneSubdomain = "uaa-acting-as-saml-proxy-zone-" + generator.generate();
            spZone = createZoneWithSamlSpConfig(spZoneSubdomain, adminClient, true, true, null);

            // create IDP in non-default zone
            createMockSamlIdpInSpZone("classpath:test-saml-idp-metadata-redirect-binding.xml", "testsaml-redirect-binding");

            // trigger saml login in the non-default zone
            MvcResult mvcResult = mockMvc.perform(get("/uaa/saml2/authenticate/%s".formatted("testsaml-redirect-binding"))
                            .contextPath("/uaa")
                            .header(HOST, "%s.localhost:8080".formatted(spZone.getSubdomain()))
                    )
                    .andDo(print())
                    .andExpect(status().is3xxRedirection())
                    .andReturn();

            String samlRequestUrl = mvcResult.getResponse().getRedirectedUrl();
            Map<String, String[]> parameterMap = UaaUrlUtils.getParameterMap(samlRequestUrl);
            assertThat(parameterMap.get(SAML_REQUEST)).as("SAMLRequest is missing").isNotNull();
            assertThat(parameterMap.get(SIG_ALG)).as("SigAlg is missing").isNotNull();
            assertThat(parameterMap.get(SIGNATURE)).as("Signature is missing").isNotNull();
            assertThat(parameterMap.get(RELAY_STATE)).as("RelayState is missing").isNotNull();

            // Decode & Inflate the SAMLRequest and check the AssertionConsumerServiceURL
            String samlRequestXml = samlDecodeAndInflate(parameterMap.get(SAML_REQUEST)[0]);
            XmlAssert xmlAssert = XmlAssert.assertThat(samlRequestXml).withNamespaceContext(xmlNamespaces());
            xmlAssert.valueByXPath("//saml2p:AuthnRequest/@AssertionConsumerServiceURL")
                    .isEqualTo("http://%1$s.localhost:8080/uaa/saml/SSO/alias/%1$s.integration-saml-entity-id".formatted(spZone.getSubdomain()));
            xmlAssert.valueByXPath("//saml2p:AuthnRequest/saml2:Issuer")
                    .isEqualTo("%s.%s".formatted(spZone.getSubdomain(), "integration-saml-entity-id")); // should match zone config's samlConfig.entityID; if not set, fail over to zone-subdomain.uaa-wide-saml-entity-id
            xmlAssert.valueByXPath("//saml2p:AuthnRequest/saml2p:NameIDPolicy/@Format")
                    .isEqualTo("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"); // matches login.saml.nameID
        }

        @Test
        void sendAuthnRequestFromNonDefaultZoneToIdpPostBindingMode() throws Exception {
            // create IDP in non-default zone
            createMockSamlIdpInSpZone("classpath:test-saml-idp-metadata-post-binding.xml", "testsaml-post-binding");

            MvcResult mvcResult = mockMvc.perform(get("/uaa/saml2/authenticate/%s".formatted("testsaml-post-binding"))
                            .contextPath("/uaa")
                            .header(HOST, "%s.localhost:8080".formatted(spZone.getSubdomain()))
                    )
                    .andDo(print())
                    .andExpectAll(
                            status().isOk())
                    .andReturn();
            assertThat(mvcResult.getResponse().getContentAsString()).contains("name=\"SAMLRequest\"");

            // Decode the SAMLRequest and check the AssertionConsumerServiceURL
            String samlRequestXml = new String(samlDecode(extractSamlRequestFromPostForm(mvcResult.getResponse().getContentAsString())), StandardCharsets.UTF_8);
            assertThat(samlRequestXml).contains("<saml2p:AuthnRequest");

            XmlAssert xmlAssert = XmlAssert.assertThat(samlRequestXml)
                    .withNamespaceContext(xmlNamespaces());
            xmlAssert.valueByXPath("//saml2p:AuthnRequest/@AssertionConsumerServiceURL")
                    .isEqualTo("http://%1$s.localhost:8080/uaa/saml/SSO/alias/%1$s.integration-saml-entity-id".formatted(spZone.getSubdomain()));
            xmlAssert.valueByXPath("//saml2p:AuthnRequest/saml2:Issuer")
                    .isEqualTo(spZone.getConfig().getSamlConfig().getEntityID()); // should match zone config's samlConfig.entityID
            xmlAssert.valueByXPath("//saml2p:AuthnRequest/saml2p:NameIDPolicy/@Format")
                    .isEqualTo("urn:oasis:names:tc:SAML:1.1:nameid-format:emailAddress"); // matches login.saml.nameID
        }
    }

    /**
     * Zone-specific IDP-initiated SSO tests.
     * <p>
     * Verifies that IDP-initiated SSO works correctly for both subdomain and zone-path zone resolution
     * modes when the {@code testsaml-redirect-binding} IdP is registered in a non-default zone.
     * The SP alias for a zone is {@code {subdomain}.integration-saml-entity-id}, derived from the
     * UAA-wide alias ({@code integration-saml-entity-id}) prefixed with the zone subdomain.
     */
    @Nested
    @DefaultTestContext
    @TestPropertySource(properties = "login.entityBaseURL=")
    class NonDefaultZoneIdpInitiatedSsoTests {
        // entityID comes from test-saml-idp-metadata-redirect-binding.xml (/saml2/idp, not /saml/idp)
        private static final String IDP_ENTITY_ID = "https://some.idp.test/saml2/idp";
        private static final String IDP_METADATA = "classpath:test-saml-idp-metadata-redirect-binding.xml";

        @Autowired
        private MockMvc mockMvc;

        @Test
        void idpInitiatedSso_subdomainZone_succeeds() throws Exception {
            createMockSamlIdpInSpZone(IDP_METADATA, "testsaml-redirect-binding", IDP_ENTITY_ID);

            String subdomain = spZone.getSubdomain();
            String spAlias = subdomain + ".integration-saml-entity-id";
            String acsUrl = "http://%s.localhost:8080/uaa/saml/SSO/alias/%s".formatted(subdomain, spAlias);

            String encodedSamlResponse = serializedResponse(
                    responseWithAssertionsForDestination(acsUrl, IDP_ENTITY_ID));

            mockMvc.perform(post("/uaa/saml/SSO/alias/%s".formatted(spAlias))
                            .contextPath("/uaa")
                            .header(HOST, subdomain + ".localhost:8080")
                            .param(SAML_RESPONSE, encodedSamlResponse)
                    )
                    .andDo(print())
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/uaa/"));
        }

        @Test
        @EnabledIfZonePathsEnabled
        void idpInitiatedSso_zonePathZone_succeeds() throws Exception {
            createMockSamlIdpInSpZone(IDP_METADATA, "testsaml-redirect-binding", IDP_ENTITY_ID);

            String subdomain = spZone.getSubdomain();
            String spAlias = subdomain + ".integration-saml-entity-id";
            String acsUrl = "http://localhost:8080/z/%s/saml/SSO/alias/%s".formatted(subdomain, spAlias);

            String encodedSamlResponse = serializedResponse(
                    responseWithAssertionsForDestination(acsUrl, IDP_ENTITY_ID));

            mockMvc.perform(ZoneResolutionMode.ZONE_PATH.createRequestBuilder(
                            subdomain, HttpMethod.POST, "/saml/SSO/alias/%s".formatted(spAlias))
                            .header(HOST, "localhost:8080")
                            .param(SAML_RESPONSE, encodedSamlResponse)
                    )
                    .andDo(print())
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/z/%s/".formatted(subdomain)));
        }
    }

    @Nested
    @DefaultTestContext
    @TestPropertySource(properties = {
            "login.entityBaseURL=",
            "logout.redirect.parameter.whitelist[0]=https://system.example.com/**"
    })
    class RelayStateRedirectTests {
        private static final String SYSTEM_REDIRECT = "https://system.example.com/login-success";
        private static final String TENANT_REDIRECT = "https://tenant.example.com/login-success";
        private static final String OTHER_ZONE_REDIRECT = "https://other-zone.example.com/login-success";
        private static final String IDP_ENTITY_ID = "https://some.idp.test/saml2/idp";

        @Autowired
        private MockMvc mockMvc;

        @Autowired
        private IdentityZoneProvisioning identityZoneProvisioning;

        @Autowired
        private RelyingPartyRegistrationRepository relyingPartyRegistrationRepository;

        @ParameterizedTest
        @CsvSource({
                "https://system.example.com/login-success, https://system.example.com/login-success",
                "https://unlisted.example.com/login-success, /uaa/"
        })
        void idpInitiatedRelayStateUsesBootstrappedAllowlist(String relayState, String expectedRedirect) throws Exception {
            assertThat(identityZoneProvisioning.retrieve(IdentityZone.getUaaZoneId())
                    .getConfig().getLinks().getLogout().getWhitelist()).containsExactly("https://system.example.com/**");

            mockMvc.perform(systemSamlResponse(responseWithAssertions(), new MockHttpSession(), relayState))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl(expectedRedirect));
        }

        @ParameterizedTest
        @CsvSource({
                "https://system.example.com/login-success, https://system.example.com/login-success",
                "https://unlisted.example.com/login-success, /uaa/"
        })
        void storedRelayStateUsesBootstrappedAllowlist(String relayState, String expectedRedirect) throws Exception {
            MockHttpSession session = new MockHttpSession();
            Response response = responseToStoredSamlRequest(session, relayState);

            MvcResult result = mockMvc.perform(systemSamlResponse(response, session, "opaque-state"))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl(expectedRedirect))
                    .andReturn();

            assertThat(result.getRequest().getAttribute(URI_OVERRIDE_ATTRIBUTE))
                    .isEqualTo(relayState.equals(SYSTEM_REDIRECT) ? relayState : null);
        }

        @ParameterizedTest
        @CsvSource({
                "https://system.example.com/login-success, false",
                "https://unlisted.example.com/login-success, false",
                "https://system.example.com/login-success, true",
                "https://unlisted.example.com/login-success, true"
        })
        void savedAuthorizationRequestTakesPrecedence(String relayState, boolean storedRelayState) throws Exception {
            String clientRedirect = "https://client.example.com/callback";
            UaaClientDetails client = createClientWithRedirectUri(clientRedirect);
            MockHttpSession session = new MockHttpSession();
            startAuthorizationInSession(session, client, clientRedirect);
            SavedRequest savedRequest = SessionUtils.getSavedRequestSession(MockMvcUtils.getZoneSession(session, "/uaa"));
            assertThat(savedRequest).isNotNull();
            assertThat(savedRequest.getRedirectUrl()).contains("/uaa/oauth/authorize?");

            Response response = storedRelayState
                    ? responseToStoredSamlRequest(session, relayState)
                    : responseWithAssertions();

            MvcResult result = mockMvc.perform(systemSamlResponse(response, session,
                            storedRelayState ? "opaque-state" : relayState))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl(savedRequest.getRedirectUrl()))
                    .andReturn();

            assertThat(result.getRequest().getAttribute(URI_OVERRIDE_ATTRIBUTE))
                    .isEqualTo(storedRelayState && relayState.equals(SYSTEM_REDIRECT) ? relayState : null);
        }

        @ParameterizedTest
        @MethodSource("tenantRelayStates")
        void subdomainRelayStateUsesPersistedZoneAllowlist(List<String> whitelist, String relayState, boolean allowed) throws Exception {
            assertTenantRelayState(ZoneResolutionMode.SUBDOMAIN, whitelist, relayState, allowed);
        }

        @ParameterizedTest
        @MethodSource("tenantRelayStates")
        @EnabledIfZonePathsEnabled
        void zonePathRelayStateUsesPersistedZoneAllowlist(List<String> whitelist, String relayState, boolean allowed) throws Exception {
            assertTenantRelayState(ZoneResolutionMode.ZONE_PATH, whitelist, relayState, allowed);
        }

        private static Stream<Arguments> tenantRelayStates() {
            List<String> tenantWhitelist = List.of("https://tenant.example.com/**");
            return Stream.of(
                    Arguments.of(tenantWhitelist, TENANT_REDIRECT, true),
                    Arguments.of(tenantWhitelist, SYSTEM_REDIRECT, false),
                    Arguments.of(tenantWhitelist, OTHER_ZONE_REDIRECT, false),
                    Arguments.of(List.of(), TENANT_REDIRECT, false),
                    Arguments.of(null, TENANT_REDIRECT, false)
            );
        }

        private void assertTenantRelayState(ZoneResolutionMode mode, List<String> whitelist, String relayState, boolean allowed) throws Exception {
            spZone.getConfig().getLinks().getLogout().setWhitelist(whitelist);
            identityZoneProvisioning.update(spZone);
            idpZone.getConfig().getLinks().getLogout().setWhitelist(List.of(OTHER_ZONE_REDIRECT));
            identityZoneProvisioning.update(idpZone);
            createMockSamlIdpInSpZone("classpath:test-saml-idp-metadata-redirect-binding.xml", "testsaml-redirect-binding", IDP_ENTITY_ID);

            String subdomain = spZone.getSubdomain();
            String acsPath = "/saml/SSO/alias/" + subdomain + ".integration-saml-entity-id";
            String contextPath = mode == ZoneResolutionMode.SUBDOMAIN ? "/uaa" : "/z/" + subdomain;
            String host = mode == ZoneResolutionMode.SUBDOMAIN ? subdomain + ".localhost:8080" : "localhost:8080";
            MockHttpServletRequestBuilder request = mode == ZoneResolutionMode.SUBDOMAIN
                    ? post(contextPath + acsPath).contextPath(contextPath)
                    : mode.createRequestBuilder(subdomain, HttpMethod.POST, acsPath);
            Response response = responseWithAssertionsForDestination("http://" + host + contextPath + acsPath, IDP_ENTITY_ID);

            mockMvc.perform(request.header(HOST, host)
                            .param(SAML_RESPONSE, serializedResponse(response))
                            .param(RELAY_STATE, relayState))
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl(allowed ? relayState : contextPath + "/"));
        }

        private MockHttpServletRequestBuilder systemSamlResponse(Response response, MockHttpSession session, String relayState) {
            return post("/uaa/saml/SSO/alias/integration-saml-entity-id")
                    .contextPath("/uaa")
                    .header(HOST, "localhost:8080")
                    .session(session)
                    .param(SAML_RESPONSE, serializedResponse(response))
                    .param(RELAY_STATE, relayState);
        }

        private Response responseToStoredSamlRequest(MockHttpSession session, String relayState) throws Exception {
            MvcResult result = mockMvc.perform(get("/uaa/saml2/authenticate/testsaml-redirect-binding")
                            .contextPath("/uaa")
                            .header(HOST, "localhost:8080")
                            .session(session))
                    .andExpect(status().is3xxRedirection())
                    .andReturn();
            var request = new ZoneContextPathSessionRequestWrapper(result.getRequest(), new TimeServiceImpl());
            var repository = new HttpSessionSaml2AuthenticationRequestRepository();
            var authenticationRequest = repository.loadAuthenticationRequest(request);
            assertThat(authenticationRequest).isNotNull();

            // Model an in-flight authentication request whose RelayState is a redirect URL.
            var registration = relyingPartyRegistrationRepository.findByRegistrationId(authenticationRequest.getRelyingPartyRegistrationId());
            assertThat(registration).isNotNull();
            var storedRequest = Saml2RedirectAuthenticationRequest.withRelyingPartyRegistration(registration)
                    .samlRequest(authenticationRequest.getSamlRequest())
                    .id(authenticationRequest.getId())
                    .relayState(relayState)
                    .build();
            repository.saveAuthenticationRequest(storedRequest, request, result.getResponse());
            Response response = responseWithAssertions(registration.getAssertingPartyMetadata().getEntityId());
            response.setInResponseTo(storedRequest.getId());
            return response;
        }
    }

    @Test
    void receiveAuthnResponseFromIdpToLegacyAliasUrl() throws Exception {

        String encodedSamlResponse = serializedResponse(responseWithAssertions());
        mockMvc.perform(post("/uaa/saml/SSO/alias/%s".formatted("integration-saml-entity-id"))
                        .contextPath("/uaa")
                        .header(HOST, "localhost:8080")
                        .param(SAML_RESPONSE, encodedSamlResponse)
                )
                .andDo(print())
                .andExpect(status().is3xxRedirection())
                // expect redirect to the Uaa Home Page: /uaa/
                .andExpect(redirectedUrl("/uaa/"))
                .andReturn();
    }

    @Test
    void failedSamlSignInDoesNotRedirectToAnUnregisteredRedirectUri() throws Exception {
        UaaClientDetails client = createClientWithRedirectUri("http://registered.example.com/*");
        MockHttpSession session = new MockHttpSession();

        startAuthorizationInSession(session, client, "http://unregistered.example.com/page");
        Response response = responseWithAssertions();
        response.setInResponseTo("incorrect");

        mockMvc.perform(post("/uaa/saml/SSO/alias/%s".formatted("integration-saml-entity-id"))
                        .contextPath("/uaa")
                        .header(HOST, "localhost:8080")
                        .session(session)
                        .param(SAML_RESPONSE, serializedResponse(response)))
                .andExpect(status().is3xxRedirection())
                // the redirect URI of the request is not one of the client's, so the error page is shown
                .andExpect(redirectedUrl("/uaa/saml_error"));
    }

    @Test
    void failedSamlSignInRedirectsToARegisteredRedirectUriWithTheError() throws Exception {
        UaaClientDetails client = createClientWithRedirectUri("http://registered.example.com/*");
        MockHttpSession session = new MockHttpSession();

        startAuthorizationInSession(session, client, "http://registered.example.com/page");
        Response response = responseWithAssertions();
        response.setInResponseTo("incorrect");

        mockMvc.perform(post("/uaa/saml/SSO/alias/%s".formatted("integration-saml-entity-id"))
                        .contextPath("/uaa")
                        .header(HOST, "localhost:8080")
                        .session(session)
                        .param(SAML_RESPONSE, serializedResponse(response)))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().string(LOCATION, startsWith("http://registered.example.com/page?error=access_denied&error_description=")));
    }

    private UaaClientDetails createClientWithRedirectUri(String redirectUri) throws Exception {
        String adminToken = MockMvcUtils.getClientCredentialsOAuthAccessToken(mockMvc, "admin", "adminsecret", "clients.admin", null);
        UaaClientDetails client = new UaaClientDetails("client-" + generator.generate(), "", "openid", "authorization_code", "uaa.none", redirectUri);
        client.setClientSecret("secret");
        return MockMvcUtils.createClient(mockMvc, adminToken, client);
    }

    private void startAuthorizationInSession(MockHttpSession session, UaaClientDetails client, String redirectUri) throws Exception {
        mockMvc.perform(get("/uaa/oauth/authorize?client_id={clientId}&response_type=code&redirect_uri={redirectUri}",
                                client.getClientId(), redirectUri)
                        .contextPath("/uaa")
                        .header(HOST, "localhost:8080")
                        .session(session))
                .andExpect(status().is3xxRedirection());
    }

    private ResultActions postSamlResponse(
            final String xml,
            final String queryString,
            final String content,
            final String xVcapRequestId) throws Exception {

        return mockMvc.perform(post("/uaa/saml/SSO/alias/%s%s".formatted(spZoneEntityId, queryString))
                .contextPath("/uaa")
                .header(HOST, spZone.getSubdomain() + ".localhost:8080")
                .header(CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                .header(X_VCAP_REQUEST_ID_HEADER, xVcapRequestId)
                .content(content)
                .param(SAML_RESPONSE, xml)
        );
    }

    private String getSamlMetadata(String subdomain, String url) throws Exception {
        return mockMvc.perform(
                        get(url)
                                .header("Host", subdomain + ".localhost")
                )
                .andReturn().getResponse().getContentAsString();
    }

    void createIdp() throws Exception {
        createIdp(null);
    }

    private void createIdp(Consumer<SamlIdentityProviderDefinition> additionalConfigCallback) throws Exception {
        idp = new IdentityProvider<SamlIdentityProviderDefinition>()
                .setType(OriginKeys.SAML)
                .setOriginKey(idpZone.getSubdomain())
                .setActive(true)
                .setName("SAML IDP for Mock Tests")
                .setIdentityZoneId(spZone.getId());
        SamlIdentityProviderDefinition idpDefinition = new SamlIdentityProviderDefinition()
                .setMetaDataLocation(getSamlMetadata(idpZone.getSubdomain(), "/saml/idp/metadata"))
                .setIdpEntityAlias(idp.getOriginKey())
                .setLinkText(idp.getName())
                .setZoneId(spZone.getId());

        if (additionalConfigCallback != null) {
            additionalConfigCallback.accept(idpDefinition);
        }

        idp.setConfig(idpDefinition);
        idp = jdbcIdentityProviderProvisioning.create(idp, spZone.getId());
    }

    private void createMockSamlIdpInSpZone(String metadataLocation, String idpOriginKey) {
        createMockSamlIdpInSpZone(metadataLocation, idpOriginKey, null);
    }

    /**
     * Creates a mock SAML IdP in {@code spZone}. When {@code idpEntityId} is non-null it is stored
     * in the {@code external_key} column so that
     * {@link ConfiguratorRelyingPartyRegistrationRepository} can look it up by issuer during
     * IDP-initiated SSO — required when the metadata location uses a {@code classpath:} prefix,
     * which is not recognised as {@code DATA} type by
     * {@link SamlIdentityProviderDefinition#getType()} and therefore cannot be resolved via
     * {@link SamlIdentityProviderConfigurator#getExtendedMetadataDelegate}.
     */
    private void createMockSamlIdpInSpZone(String metadataLocation, String idpOriginKey, String idpEntityId) {
        idp = new IdentityProvider<SamlIdentityProviderDefinition>()
                .setType(OriginKeys.SAML)
                .setOriginKey(idpOriginKey)
                .setActive(true)
                .setName("SAML IDP for Mock Tests")
                .setIdentityZoneId(spZone.getId());
        SamlIdentityProviderDefinition idpDefinition = new SamlIdentityProviderDefinition()
                .setMetaDataLocation(metadataLocation)
                .setIdpEntityAlias(idp.getOriginKey())
                .setLinkText(idp.getName())
                .setZoneId(spZone.getId());
        if (idpEntityId != null) {
            idpDefinition.setIdpEntityId(idpEntityId);
        }

        idp.setConfig(idpDefinition);
        idp = jdbcIdentityProviderProvisioning.create(idp, spZone.getId());
    }

    private IdentityZone createZoneWithSamlSpConfig(String zoneSubdomain, UaaClientDetails adminClient, Boolean samlRequestSigned, Boolean samlWantAssertionSigned, String samlZoneEntityID) throws Exception {
        IdentityZone identityZone = MultitenancyFixture.identityZone(zoneSubdomain, zoneSubdomain);
        identityZone.getConfig().getSamlConfig().setRequestSigned(samlRequestSigned);
        identityZone.getConfig().getSamlConfig().setWantAssertionSigned(samlWantAssertionSigned);
        identityZone.getConfig().getSamlConfig().setEntityID(samlZoneEntityID);
        return MockMvcUtils.createOtherIdentityZoneAndReturnResult(mockMvc, webApplicationContext, adminClient, identityZone, true, IdentityZoneHolder.getCurrentZoneId()).getIdentityZone();
    }

    @Nested
    @DefaultTestContext
    @TestPropertySource(properties = {"login.saml.signRequest = false"})
    class UnsignedConfigMockMvcTests {
        @Autowired
        private MockMvc mockMvc;

        @Test
        void unsignedAuthnRequestViaIdpRedirectBindingMode() throws Exception {
            MvcResult mvcResult = mockMvc.perform(get("/uaa/saml2/authenticate/%s".formatted("testsaml-redirect-binding"))
                            .contextPath("/uaa")
                            .header(HOST, "localhost:8080")
                    )
                    .andDo(print())
                    .andExpect(status().is3xxRedirection())
                    .andReturn();

            String samlRequestUrl = mvcResult.getResponse().getRedirectedUrl();
            Map<String, String[]> parameterMap = UaaUrlUtils.getParameterMap(samlRequestUrl);
            // In the redirect binding, the encoded SAMLRequest, RelayState,
            // SigAlg, Signature are all passed as query parameters
            assertThat(parameterMap.get(SAML_REQUEST)).as("SAMLRequest is missing").isNotNull();
            assertThat(parameterMap.get(SIG_ALG)).as("SigAlg exists, but SAMLRequest should not be signed").isNull();
            assertThat(parameterMap.get(SIGNATURE)).as("Signature exists, but SAMLRequest should not be signed").isNull();
        }

        @Test
        void unsignedAuthnRequestViaIdpPostBindingMode() throws Exception {
            MvcResult mvcResult = mockMvc.perform(get("/uaa/saml2/authenticate/%s".formatted("testsaml-post-binding"))
                            .contextPath("/uaa")
                            .header(HOST, "localhost:8080")
                    )
                    .andDo(print())
                    .andExpectAll(
                            status().isOk())
                    .andReturn();
            assertThat(mvcResult.getResponse().getContentAsString()).contains("name=\"SAMLRequest\"");

            // Decode the SAMLRequest and check the AssertionConsumerServiceURL
            String samlRequestXml = new String(samlDecode(extractSamlRequestFromPostForm(mvcResult.getResponse().getContentAsString())), StandardCharsets.UTF_8);
            assertThat(samlRequestXml).contains("<saml2p:AuthnRequest");

            // In the post-binding, Signature is part of the SAML AuthnRequest
            XmlAssert xmlAssert = XmlAssert.assertThat(samlRequestXml)
                    .withNamespaceContext(xmlNamespaces());
            xmlAssert.valueByXPath("/saml2p:AuthnRequest/@AssertionConsumerServiceURL")
                    .isEqualTo("http://localhost:8080/uaa/saml/SSO/alias/integration-saml-entity-id");
            xmlAssert.valueByXPath("/saml2p:AuthnRequest/saml2:Issuer")
                    .isEqualTo("integration-saml-entity-id"); // matches login.entityID
            xmlAssert.nodesByXPath("/saml2p:AuthnRequest/ds:Signature").doNotExist();
        }
    }

    @Test
    void AuthnResponseFailsWithWithInvalidInResponseTo() throws Exception {

        Response response = responseWithAssertions();
        response.setInResponseTo("incorrect");
        String encodedSamlResponse = serializedResponse(response);
        mockMvc.perform(post("/uaa/saml/SSO/alias/%s".formatted("integration-saml-entity-id"))
                        .contextPath("/uaa")
                        .header(HOST, "localhost:8080")
                        .param(SAML_RESPONSE, encodedSamlResponse)
                        .param(RELAY_STATE, "testsaml-post-binding")
                )
                .andDo(print())
                .andExpect(status().is3xxRedirection())
                // expect redirect to the Error Page: /uaa/saml_error, not the Uaa Home Page
                .andExpect(redirectedUrl("/uaa/saml_error"))
                .andReturn();
    }

    @Nested
    @DefaultTestContext
    @TestPropertySource(properties = "login.saml.disableInResponseToCheck=true")
    class InResponseToConfigMockMvcTests {
        @Autowired
        private MockMvc mockMvc;

        @Test
        void AuthnResponseSucceedsWithWithInvalidInResponseTo() throws Exception {

            Response response = responseWithAssertions("https://some.idp.test/saml/idp");
            response.setInResponseTo("incorrect");
            String encodedSamlResponse = serializedResponse(response);
            mockMvc.perform(post("/uaa/saml/SSO/alias/%s".formatted("integration-saml-entity-id"))
                            .contextPath("/uaa")
                            .header(HOST, "localhost:8080")
                            .param(SAML_RESPONSE, encodedSamlResponse)
                    )
                    .andDo(print())
                    .andExpect(status().is3xxRedirection())
                    // expect redirect to the Uaa Home Page: /uaa/, not error
                    .andExpect(redirectedUrl("/uaa/"))
                    .andReturn();
        }
    }

    /**
     * Regression test: when {@code login.entityID} is a full URL (e.g. as configured by Tanzu OpsManager),
     * the resolver must derive the SP alias as the hostname portion of the URL — identical to the derivation
     * in {@link org.cloudfoundry.identity.uaa.provider.saml.SamlRelyingPartyRegistrationRepositoryConfig}.
     * <p>
     * Without the fix, {@code UaaRelyingPartyRegistrationResolver} passes the full URL as the alias to the
     * {@code endsWith} check, which never matches the hostname-only URL segment extracted from the ACS URL
     * path. The resolver then falls through to the default stub registration (UAA's own certificate), which
     * cannot validate the IdP-signed assertion → "Invalid signature" → redirect to {@code /uaa/saml_error}.
     */
    @Nested
    @DefaultTestContext
    @TestPropertySource(properties = "login.entityID=https://example.com/uaa")
    class IdpInitiatedSsoWithUrlEntityIdTests {
        private static final String IDP_ENTITY_ID = "https://some.idp.test/saml/idp";
        // hostname extracted from login.entityID (https://example.com/uaa) → used as SP alias
        private static final String SP_ALIAS = "example.com";
        private static final String ACS_URL = "http://localhost:8080/uaa/saml/SSO/alias/" + SP_ALIAS;

        @Autowired
        private MockMvc mockMvc;

        @Test
        void idpInitiatedSso_whenEntityIdIsUrl_succeeds() throws Exception {
            // IDP-initiated: no prior SAMLRequest in session, no InResponseTo in the response.
            // The resolver must extract the IdP issuer from the SAMLResponse and look it up via
            // ConfiguratorRelyingPartyRegistrationRepository so that the correct signing cert is used.
            String encodedSamlResponse = serializedResponse(
                    responseWithAssertionsForDestination(ACS_URL, IDP_ENTITY_ID));

            mockMvc.perform(post("/uaa/saml/SSO/alias/%s".formatted(SP_ALIAS))
                            .contextPath("/uaa")
                            .header(HOST, "localhost:8080")
                            .param(SAML_RESPONSE, encodedSamlResponse)
                    )
                    .andDo(print())
                    .andExpect(status().is3xxRedirection())
                    .andExpect(redirectedUrl("/uaa/"));
        }
    }

    @Nested
    @DefaultTestContext
    @TestPropertySource(properties = "login.saml.nameID=urn:oasis:names:tc:SAML:1.1:nameid-format:peaches")
    class NameIdConfigMockMvcTests {
        @Autowired
        private MockMvc mockMvc;

        @Test
        void sendAuthnRequestToIdpRedirectBindingMode() throws Exception {
            MvcResult mvcResult = mockMvc.perform(get("/uaa/saml2/authenticate/%s".formatted("testsaml-redirect-binding"))
                            .contextPath("/uaa")
                            .header(HOST, "localhost:8080")
                    )
                    .andDo(print())
                    .andExpect(status().is3xxRedirection())
                    .andReturn();

            String samlRequestUrl = mvcResult.getResponse().getRedirectedUrl();
            Map<String, String[]> parameterMap = UaaUrlUtils.getParameterMap(samlRequestUrl);

            // Decode & Inflate the SAMLRequest and check the AssertionConsumerServiceURL
            String samlRequestXml = samlDecodeAndInflate(parameterMap.get(SAML_REQUEST)[0]);
            assertThat(samlRequestXml).contains("<saml2p:AuthnRequest");

            XmlAssert xmlAssert = XmlAssert.assertThat(samlRequestXml)
                    .withNamespaceContext(xmlNamespaces());
            xmlAssert.valueByXPath("//saml2p:AuthnRequest/saml2p:NameIDPolicy/@Format")
                    .isEqualTo("urn:oasis:names:tc:SAML:1.1:nameid-format:peaches"); // matches login.saml.nameID
        }
    }

    @Nested
    class WithCustomLogAppender {
        private static final String LOGGER_NAME = "org.cloudfoundry.identity.uaa.authentication.SamlResponseLoggerBinding";
        private List<LogEvent> logEvents;
        private AbstractAppender appender;
        private Level originalLevel;

        @BeforeEach
        void setupLogger() throws Exception {
            logEvents = new ArrayList<>();
            appender = new AbstractAppender("", null, null) {
                @Override
                public void append(LogEvent event) {
                    if (LOGGER_NAME.equals(event.getLoggerName())) {
                        logEvents.add(event);
                    }
                }
            };
            appender.start();

            LoggerContext context = (LoggerContext) LogManager.getContext(false);
            originalLevel = context.getRootLogger().getLevel();
            Configurator.setRootLevel(DEBUG);
            context.getRootLogger().addAppender(appender);

            createIdp();
        }

        @AfterEach
        void removeAppender() {
            LoggerContext context = (LoggerContext) LogManager.getContext(false);
            context.getRootLogger().removeAppender(appender);
            Configurator.setRootLevel(originalLevel);
        }

        @Test
        void malformedSamlRequestLogsQueryStringAndContentMetadata() throws Exception {
            postSamlResponse(null, "?bogus=query", "someKey=someVal&otherKey=otherVal&emptyKey=", "vcap_request_id_abc123");

            assertThatMessageWasLogged(logEvents, WARN, "Malformed SAML response. More details at log level DEBUG.");
            assertThatMessageWasLogged(logEvents, DEBUG, "Method: POST, Params (name/size): (bogus/5) (emptyKey/0) (SAMLResponse/0) (someKey/7) (otherKey/8), Content-type: application/x-www-form-urlencoded, Request-size: 43, X-Vcap-Request-Id: vcap_request_id_abc123");
        }

        @Test
        void malformedSamlRequestWithNoQueryStringAndNoContentMetadata() throws Exception {
            postSamlResponse(null, "", "", "");

            assertThatMessageWasLogged(logEvents, WARN, "Malformed SAML response. More details at log level DEBUG.");
            assertThatMessageWasLogged(logEvents, DEBUG, "Method: POST, Params (name/size): (SAMLResponse/0), Content-type: application/x-www-form-urlencoded, Request-size: 0, X-Vcap-Request-Id: ");
        }

        @Test
        void malformedSamlRequestWithRepeatedParams() throws Exception {
            postSamlResponse(null, "?foo=a&foo=ab&foo=aaabbbccc", "", "");

            assertThatMessageWasLogged(logEvents, WARN, "Malformed SAML response. More details at log level DEBUG.");
            assertThatMessageWasLogged(logEvents, DEBUG, "Method: POST, Params (name/size): (foo/1) (foo/2) (foo/9) (SAMLResponse/0), Content-type: application/x-www-form-urlencoded, Request-size: 0, X-Vcap-Request-Id: ");
        }

        @Test
        void malformedSamlRequest() throws Exception {
            postSamlResponse("<a/>", "?foo=a", "", "");

            assertThatMessageWasLogged(logEvents, WARN, "Malformed SAML response. More details at log level DEBUG.");
            assertThatMessageWasLogged(logEvents, DEBUG, "Method: POST, Params (name/size): (foo/1) (SAMLResponse/4), Content-type: application/x-www-form-urlencoded, Request-size: 0, X-Vcap-Request-Id: ");
        }

        private void assertThatMessageWasLogged(
                final List<LogEvent> logEvents,
                final Level expectedLevel,
                final String expectedMessage) {

            assertThat(logEvents).filteredOn(l -> l.getLevel().equals(expectedLevel))
                    .isNotEmpty()
                    .first()
                    .returns(expectedMessage, l -> l.getMessage().getFormattedMessage());
        }
    }
}
