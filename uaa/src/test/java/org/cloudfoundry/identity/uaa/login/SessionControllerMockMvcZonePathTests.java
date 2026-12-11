package org.cloudfoundry.identity.uaa.login;

import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.mock.util.ZoneResolutionMode;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpMethod;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.context.WebApplicationContext;
import org.cloudfoundry.identity.uaa.extensions.EnabledIfZonePathsEnabled;

import java.util.stream.Stream;

import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

@DefaultTestContext
@EnabledIfZonePathsEnabled
class SessionControllerMockMvcZonePathTests {
    private static final String ORIGIN = "https://app.example.com";
    private static final String REDIRECT_URI = "https://app.example.com/callback";

    private final AlphanumericRandomValueStringGenerator subdomainGenerator = new AlphanumericRandomValueStringGenerator();

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private WebApplicationContext webApplicationContext;

    @ParameterizedTest
    @EnumSource(ZoneResolutionMode.class)
    void sessionEndpointWhichSupportsLegacyUaaSingular(ZoneResolutionMode mode) throws Exception {
        String subdomain = subdomainGenerator.generate().toLowerCase();
        IdentityZone zone = MockMvcUtils.createOtherIdentityZone(subdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        mockMvc.perform(mode.createRequestBuilder(subdomain, HttpMethod.GET, "/session")
                        .param("clientId", createClient(zone, REDIRECT_URI))
                        .param("messageOrigin", ORIGIN))
                .andExpect(status().isOk())
                .andExpect(view().name("session"));
    }

    @ParameterizedTest
    @EnumSource(ZoneResolutionMode.class)
    void sessionManagementEndpointWhichSupportsUaaSingular(ZoneResolutionMode mode) throws Exception {
        String subdomain = subdomainGenerator.generate().toLowerCase();
        IdentityZone zone = MockMvcUtils.createOtherIdentityZone(subdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        mockMvc.perform(mode.createRequestBuilder(subdomain, HttpMethod.GET, "/session_management")
                        .param("clientId", createClient(zone, REDIRECT_URI))
                        .param("messageOrigin", ORIGIN))
                .andExpect(status().isOk())
                .andExpect(view().name("session_management"));
    }

    static Stream<Arguments> modesAndPages() {
        return Stream.of(ZoneResolutionMode.values())
                .flatMap(mode -> Stream.of("/session", "/session_management")
                        .map(path -> Arguments.of(mode, path)));
    }

    // The client is looked up in the zone of the request: a client of the default zone is unknown in another zone.
    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("modesAndPages")
    void aClientOfTheDefaultZoneIsUnknownInAnotherZone(ZoneResolutionMode mode, String path) throws Exception {
        String subdomain = subdomainGenerator.generate().toLowerCase();
        MockMvcUtils.createOtherIdentityZone(subdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());
        String clientOfTheDefaultZone = createClient(IdentityZone.getUaa(), REDIRECT_URI);

        mockMvc.perform(mode.createRequestBuilder(subdomain, HttpMethod.GET, path)
                        .param("clientId", clientOfTheDefaultZone)
                        .param("messageOrigin", ORIGIN))
                .andExpect(status().isBadRequest());
    }

    @ParameterizedTest(name = "{0} {1}")
    @MethodSource("modesAndPages")
    void anOriginThatIsNotRegisteredIsRejectedInAnotherZone(ZoneResolutionMode mode, String path) throws Exception {
        String subdomain = subdomainGenerator.generate().toLowerCase();
        IdentityZone zone = MockMvcUtils.createOtherIdentityZone(subdomain, mockMvc, webApplicationContext, IdentityZoneHolder.getCurrentZoneId());

        mockMvc.perform(mode.createRequestBuilder(subdomain, HttpMethod.GET, path)
                        .param("clientId", createClient(zone, REDIRECT_URI))
                        .param("messageOrigin", "https://other.example.com"))
                .andExpect(status().isBadRequest());
    }

    private String createClient(IdentityZone zone, String redirectUris) {
        String clientId = "session-" + subdomainGenerator.generate().toLowerCase();
        UaaClientDetails client = new UaaClientDetails(clientId, null, "openid", "implicit", "uaa.none", redirectUris);
        MockMvcUtils.createClient(webApplicationContext, client, zone);
        return clientId;
    }
}
