package org.cloudfoundry.identity.uaa.provider.saml;

import org.cloudfoundry.identity.uaa.web.UaaSavedRequestAwareAuthenticationSuccessHandler;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.web.UaaSavedRequestAwareAuthenticationSuccessHandler.URI_OVERRIDE_ATTRIBUTE;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class LoginSamlAuthenticationProviderRelayStateTests {

    private static final String RELAY_STATE_URL = "https://app.example.com/landing";

    private MockHttpServletRequest request;
    private IdentityZone zone;
    private LoginSamlAuthenticationProvider authprovider;

    @BeforeEach
    void setUp() {
        request = new MockHttpServletRequest();
        RequestContextHolder.setRequestAttributes(new ServletRequestAttributes(request));

        zone = new IdentityZone();
        zone.setId("relay-state-zone");
        IdentityZoneManager identityZoneManager = mock(IdentityZoneManager.class);
        when(identityZoneManager.getCurrentIdentityZone()).thenReturn(zone);

        authprovider = new LoginSamlAuthenticationProvider(identityZoneManager, null, null, null);
    }

    @AfterEach
    void tearDown() {
        RequestContextHolder.resetRequestAttributes();
    }

    @Test
    void relayStateUrlIsIgnoredWhenZoneHasNoWhitelist() {
        setWhitelist(null);

        authprovider.configureRelayRedirect(RELAY_STATE_URL);

        assertThat(request.getAttribute(URI_OVERRIDE_ATTRIBUTE)).isNull();
    }

    @Test
    void relayStateUrlIsIgnoredWhenZoneWhitelistIsEmpty() {
        setWhitelist(Collections.emptyList());

        authprovider.configureRelayRedirect(RELAY_STATE_URL);

        assertThat(request.getAttribute(URI_OVERRIDE_ATTRIBUTE)).isNull();
    }

    @Test
    void relayStateUrlNotInZoneWhitelistIsIgnored() {
        setWhitelist(List.of("https://www.cloudfoundry.org"));

        authprovider.configureRelayRedirect(RELAY_STATE_URL);

        assertThat(request.getAttribute(URI_OVERRIDE_ATTRIBUTE)).isNull();
    }

    @Test
    void relayStateUrlInZoneWhitelistIsSaved() {
        setWhitelist(List.of("https://www.cloudfoundry.org", RELAY_STATE_URL));

        authprovider.configureRelayRedirect(RELAY_STATE_URL);

        assertThat(request.getAttribute(URI_OVERRIDE_ATTRIBUTE)).isEqualTo(RELAY_STATE_URL);
    }

    @Test
    void relayStateUrlMatchingZoneWhitelistPatternIsSaved() {
        setWhitelist(List.of("https://*.example.com/**"));

        authprovider.configureRelayRedirect(RELAY_STATE_URL);

        assertThat(request.getAttribute(URI_OVERRIDE_ATTRIBUTE)).isEqualTo(RELAY_STATE_URL);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://app.example.org/landing",
            "https://example.com.other.test/landing",
            "https://other.test/app.example.com/landing"
    })
    void relayStateUrlOnOtherHostIsIgnoredByZoneWhitelistPattern(String relayState) {
        setWhitelist(List.of("https://*.example.com/**"));

        authprovider.configureRelayRedirect(relayState);

        assertThat(request.getAttribute(URI_OVERRIDE_ATTRIBUTE)).isNull();
    }

    @Test
    void relayStateThatIsNotUrlIsIgnoredEvenWhenWhitelisted() {
        setWhitelist(List.of("/landing"));

        authprovider.configureRelayRedirect("/landing");

        assertThat(request.getAttribute(URI_OVERRIDE_ATTRIBUTE)).isNull();
    }

    @Test
    void successHandlerRedirectsToDefaultTargetWhenRelayStateUrlIsNotWhitelisted() throws Exception {
        setWhitelist(null);
        authprovider.configureRelayRedirect(RELAY_STATE_URL);

        MockHttpServletResponse response = new MockHttpServletResponse();
        new UaaSavedRequestAwareAuthenticationSuccessHandler()
                .onAuthenticationSuccess(request, response, mock(Authentication.class));

        assertThat(response.getRedirectedUrl()).isEqualTo("/");
    }

    @Test
    void successHandlerRedirectsToWhitelistedRelayStateUrl() throws Exception {
        setWhitelist(List.of(RELAY_STATE_URL));
        authprovider.configureRelayRedirect(RELAY_STATE_URL);

        MockHttpServletResponse response = new MockHttpServletResponse();
        new UaaSavedRequestAwareAuthenticationSuccessHandler()
                .onAuthenticationSuccess(request, response, mock(Authentication.class));

        assertThat(response.getRedirectedUrl()).isEqualTo(RELAY_STATE_URL);
    }

    private void setWhitelist(List<String> whitelist) {
        zone.getConfig().getLinks().getLogout().setWhitelist(whitelist);
    }
}
