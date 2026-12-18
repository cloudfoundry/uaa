package org.cloudfoundry.identity.uaa.login;

import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultMatcher;
import org.springframework.web.context.WebApplicationContext;

import java.util.List;
import java.util.stream.Stream;

import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

@DefaultTestContext
class SessionControllerMockMvcTests {
    private static final String ORIGIN = "https://app.example.com";
    private static final String REDIRECT_URI = "https://app.example.com/callback";

    private final AlphanumericRandomValueStringGenerator generator = new AlphanumericRandomValueStringGenerator();
    private MockMvc mockMvc;
    private WebApplicationContext webApplicationContext;

    @BeforeEach
    void setUp(@Autowired MockMvc mockMvc, @Autowired WebApplicationContext webApplicationContext) {
        this.mockMvc = mockMvc;
        this.webApplicationContext = webApplicationContext;
    }

    @Test
    void sessionEndpointWhichSupportsLegacyUaaSingular() throws Exception {
        mockMvc.perform(get("/session")
                        .param("clientId", createClientWithRedirectUris(REDIRECT_URI))
                        .param("messageOrigin", ORIGIN))
                .andExpect(status().isOk())
                .andExpect(view().name("session"));
    }

    @Test
    void sessionManagementEndpointWhichSupportsUaaSingular() throws Exception {
        mockMvc.perform(get("/session_management")
                        .param("clientId", createClientWithRedirectUris(REDIRECT_URI))
                        .param("messageOrigin", ORIGIN))
                .andExpect(status().isOk())
                .andExpect(view().name("session_management"));
    }

    /**
     * The /session and /session_management endpoints are loaded by the uaa-singular library
     * inside a cross-origin iframe (opFrame) to implement OIDC session management via postMessage.
     * Browsers refuse to render pages in iframes when X-Frame-Options: DENY is set, which would
     * prevent the logout callback from ever firing. These endpoints must not send that header.
     *
     * Regression: introduced by the Spring Boot 3.4.6 upgrade (9954ddaba) which accidentally
     * changed frameOptions().disable() to frameOptions(withDefaults()) — the latter means DENY.
     */
    @Test
    void sessionEndpointMustNotSendXFrameOptionsDeny() throws Exception {
        mockMvc.perform(get("/session")
                        .param("clientId", createClientWithRedirectUris(REDIRECT_URI))
                        .param("messageOrigin", ORIGIN))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist("X-Frame-Options"));
    }

    @Test
    void sessionManagementEndpointMustNotSendXFrameOptionsDeny() throws Exception {
        mockMvc.perform(get("/session_management")
                        .param("clientId", createClientWithRedirectUris(REDIRECT_URI))
                        .param("messageOrigin", ORIGIN))
                .andExpect(status().isOk())
                .andExpect(header().doesNotExist("X-Frame-Options"));
    }

    // The pages are served for the origin of one of the redirect URIs of the client: the same scheme, host and port.
    // Any other value of messageOrigin is rejected, because the pages report the state of the user only to a sender
    // whose origin equals messageOrigin, which the framing page chooses itself.
    private record Case(String redirectUris, String messageOrigin, boolean served) {
    }

    private static final List<Case> CASES = List.of(
            // served
            new Case(REDIRECT_URI, ORIGIN, true),
            new Case("http://localhost:8000/**", "http://localhost:8000", true),
            new Case("https://app.example.com:443/callback", ORIGIN, true),
            new Case(REDIRECT_URI, "https://app.example.com:443", true),
            new Case("https://app.example.com:8443/callback", "https://app.example.com:8443", true),
            new Case("https://other.example.com/cb,https://app.example.com/cb", ORIGIN, true),
            new Case("https://App.Example.com/cb", ORIGIN, true),
            // another host, scheme or port
            new Case(REDIRECT_URI, "https://other.example.com", false),
            new Case(REDIRECT_URI, "http://app.example.com", false),
            new Case(REDIRECT_URI, "https://app.example.com:8443", false),
            new Case(REDIRECT_URI, "https://sub.app.example.com", false),
            new Case(REDIRECT_URI, "https://example.com", false),
            new Case(REDIRECT_URI, "https://app.example.com.other.example", false),
            // not an origin
            new Case(REDIRECT_URI, "null", false),
            new Case(REDIRECT_URI, "file://", false),
            new Case(REDIRECT_URI, " ", false),
            new Case(REDIRECT_URI, "app.example.com", false),
            new Case(REDIRECT_URI, "not a url", false),
            new Case(REDIRECT_URI, "https://app.example.com/callback", false),
            new Case(REDIRECT_URI, "https://user@app.example.com", false),
            // a wildcard in the host of a registered redirect URI does not make other hosts an origin of the client
            new Case("https://*.example.com/**", ORIGIN, false)
    );

    static Stream<Arguments> pagesAndOrigins() {
        return Stream.of("/session", "/session_management")
                .flatMap(path -> CASES.stream()
                        .map(c -> Arguments.of(path, c.redirectUris(), c.messageOrigin(), c.served())));
    }

    @ParameterizedTest(name = "{0}: origin \"{2}\" with the redirect URIs {1} is served: {3}")
    @MethodSource("pagesAndOrigins")
    void servesThePageOnlyForTheOriginOfARegisteredRedirectUri(
            String path, String redirectUris, String messageOrigin, boolean served) throws Exception {
        ResultMatcher expected = served ? status().isOk() : status().isBadRequest();

        mockMvc.perform(get(path)
                        .param("clientId", createClientWithRedirectUris(redirectUris))
                        .param("messageOrigin", messageOrigin))
                .andExpect(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"/session", "/session_management"})
    void rejectsAClientThatDoesNotExist(String path) throws Exception {
        mockMvc.perform(get(path)
                        .param("clientId", "no-such-client-" + generator.generate().toLowerCase())
                        .param("messageOrigin", ORIGIN))
                .andExpect(status().isBadRequest());
    }

    @ParameterizedTest
    @ValueSource(strings = {"/session", "/session_management"})
    void rejectsAClientWithoutRedirectUris(String path) throws Exception {
        mockMvc.perform(get(path)
                        .param("clientId", createClientWithRedirectUris(null))
                        .param("messageOrigin", ORIGIN))
                .andExpect(status().isBadRequest());
    }

    private String createClientWithRedirectUris(String redirectUris) {
        String clientId = "session-" + generator.generate().toLowerCase();
        UaaClientDetails client = new UaaClientDetails(clientId, null, "openid", "implicit", "uaa.none", redirectUris);
        MockMvcUtils.createClient(webApplicationContext, client, IdentityZone.getUaa());
        return clientId;
    }
}
