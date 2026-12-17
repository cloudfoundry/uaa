/*
 * ****************************************************************************
 *     Cloud Foundry
 *     Copyright (c) [2009-2016] Pivotal Software, Inc. All Rights Reserved.
 *
 *     This product is licensed to you under the Apache License, Version 2.0 (the "License").
 *     You may not use this product except in compliance with the License.
 *
 *     This product includes a number of subcomponents with
 *     separate copyright notices and license terms. Your use of these
 *     subcomponents is subject to the terms and conditions of the
 *     subcomponent's license, as noted in the LICENSE file.
 * ****************************************************************************
 */

package org.cloudfoundry.identity.uaa.web;

import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.core.Authentication;
import org.springframework.security.saml2.core.Saml2ParameterNames;
import org.springframework.security.web.savedrequest.SavedRequest;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;

import jakarta.servlet.http.HttpSession;

import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.web.UaaSavedRequestAwareAuthenticationSuccessHandler.FORM_REDIRECT_PARAMETER;
import static org.cloudfoundry.identity.uaa.web.UaaSavedRequestAwareAuthenticationSuccessHandler.URI_OVERRIDE_ATTRIBUTE;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class UaaSavedRequestAwareAuthenticationSuccessHandlerTests {

    private static final String SPRING_SECURITY_SAVED_REQUEST = "SPRING_SECURITY_SAVED_REQUEST";

    MockHttpServletRequest request;
    UaaSavedRequestAwareAuthenticationSuccessHandler handler;

    @BeforeEach
    void setUp() {
        IdentityZoneHolder.set(IdentityZone.getUaa());
        request = new MockHttpServletRequest();
        handler = new UaaSavedRequestAwareAuthenticationSuccessHandler();
    }

    @AfterEach
    void tearDown() {
        IdentityZoneHolder.clear();
    }

    @Test
    void allow_url_override() {
        String overrideUrl = "https://test.com";
        IdentityZoneHolder.get().getConfig().getLinks().getLogout().setWhitelist(List.of(overrideUrl));
        request.setAttribute(URI_OVERRIDE_ATTRIBUTE, overrideUrl);
        assertThat(handler.determineTargetUrl(request, new MockHttpServletResponse())).isEqualTo(overrideUrl);
    }

    @Test
    void form_parameter_is_overridden() {
        request.setParameter(FORM_REDIRECT_PARAMETER, "https://test.com");
        String overrideUrl = "https://override.test.com";
        IdentityZoneHolder.get().getConfig().getLinks().getLogout().setWhitelist(List.of(overrideUrl));
        request.setAttribute(URI_OVERRIDE_ATTRIBUTE, overrideUrl);
        assertThat(handler.determineTargetUrl(request, new MockHttpServletResponse())).isEqualTo(overrideUrl);
    }

    @Test
    void validFormRedirectIsReturned() {
        String redirectUri = request.getScheme() + "://" + request.getServerName() + "/test";

        request.setParameter(FORM_REDIRECT_PARAMETER, redirectUri);
        assertThat(handler.determineTargetUrl(request, new MockHttpServletResponse())).isEqualTo(redirectUri);
    }

    @Test
    void invalidFormRedirectIsNotReturned() {
        String redirectUri = "https://test.com/test";

        request.setParameter(FORM_REDIRECT_PARAMETER, redirectUri);
        assertThat(handler.determineTargetUrl(request, new MockHttpServletResponse())).isEqualTo("/");
    }

    @ParameterizedTest
    @MethodSource("redirectAllowlists")
    void unlistedOverrideUsesDefaultTarget(List<String> whitelist) throws Exception {
        IdentityZoneHolder.get().getConfig().getLinks().getLogout().setWhitelist(whitelist);
        request.setAttribute(URI_OVERRIDE_ATTRIBUTE, "https://attacker.example/phishing");
        request.setContextPath("/uaa");
        handler.setDefaultTargetUrl("/home");
        var response = new MockHttpServletResponse();

        handler.onAuthenticationSuccess(request, response, mock(Authentication.class));

        assertThat(response.getRedirectedUrl()).isEqualTo("/uaa/home");
    }

    private static Stream<List<String>> redirectAllowlists() {
        return Stream.of(null, List.of(), List.of("https://trusted.example.com/**"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://trusted.example.com.attacker.io/phishing",
            "https://trusted.example.com@attacker.io/phishing",
            "https://attacker.io?trusted.example.com",
            "https://attacker.io#trusted.example.com"
    })
    void overrideCannotBypassHostValidation(String redirectUri) throws Exception {
        IdentityZoneHolder.get().getConfig().getLinks().getLogout().setWhitelist(List.of("https://*.example.com/**"));
        request.setAttribute(URI_OVERRIDE_ATTRIBUTE, redirectUri);
        request.setParameter(Saml2ParameterNames.RELAY_STATE, "opaque-state");
        var response = new MockHttpServletResponse();

        handler.onAuthenticationSuccess(request, response, mock(Authentication.class));

        assertThat(response.getRedirectedUrl()).isEqualTo("/");
    }

    @Test
    void overrideUsesCurrentZoneAllowlist() throws Exception {
        String redirectUri = "https://trusted.example.com/callback";
        IdentityZoneHolder.get().getConfig().getLinks().getLogout().setWhitelist(List.of(redirectUri));
        request.setAttribute(URI_OVERRIDE_ATTRIBUTE, redirectUri);

        IdentityZone zone = new IdentityZone();
        zone.setId("other-zone");
        IdentityZoneHolder.set(zone);
        var response = new MockHttpServletResponse();

        handler.onAuthenticationSuccess(request, response, mock(Authentication.class));

        assertThat(response.getRedirectedUrl()).isEqualTo("/");
    }

    @Test
    void unlistedOverrideIsRejectedWhenSavedRequestIsDiscarded() throws Exception {
        request.getSession().setAttribute(SPRING_SECURITY_SAVED_REQUEST, mock(SavedRequest.class));
        request.setAttribute(URI_OVERRIDE_ATTRIBUTE, "https://attacker.example/phishing");
        handler.setAlwaysUseDefaultTargetUrl(true);
        var response = new MockHttpServletResponse();

        handler.onAuthenticationSuccess(request, response, mock(Authentication.class));

        assertThat(response.getRedirectedUrl()).isEqualTo("/");
    }

    @Test
    void serverValidatedRedirectAllowsOffHostTargetAndIsConsumed() {
        String redirectUri = "https://client.example.com/callback";
        HttpSession session = request.getSession();
        session.setAttribute(SPRING_SECURITY_SAVED_REQUEST, mock(SavedRequest.class));

        UaaSavedRequestAwareAuthenticationSuccessHandler.saveTrustedRedirect(session, redirectUri);

        assertThat(session.getAttribute(SPRING_SECURITY_SAVED_REQUEST)).isNull();
        assertThat(handler.determineTargetUrl(request, new MockHttpServletResponse())).isEqualTo(redirectUri);
        assertThat(handler.determineTargetUrl(request, new MockHttpServletResponse())).isEqualTo("/");
    }

    @Test
    void onAuthenticationSuccess_noSavedRequest_hasRelayStateUrl_notWhitelisted() throws Exception {
        String redirectUri = "https://test.com/test2";
        request.setParameter(Saml2ParameterNames.RELAY_STATE, redirectUri);

        var response = new MockHttpServletResponse();
        var authentication = mock(Authentication.class);
        handler.onAuthenticationSuccess(request, response, authentication);

        assertThat(response.getRedirectedUrl()).isEqualTo("/");
    }

    @Test
    void onAuthenticationSuccess_noSavedRequest_hasRelayStateUrl_whitelisted() throws Exception {
        String redirectUri = "https://test.com/test2";
        request.setParameter(Saml2ParameterNames.RELAY_STATE, redirectUri);

        IdentityZone zone = IdentityZoneHolder.get();
        List<String> originalWhitelist = zone.getConfig().getLinks().getLogout().getWhitelist();
        zone.getConfig().getLinks().getLogout().setWhitelist(List.of(redirectUri));
        IdentityZoneHolder.set(zone);

        try {
            var response = new MockHttpServletResponse();
            var authentication = mock(Authentication.class);
            handler.onAuthenticationSuccess(request, response, authentication);

            assertThat(response.getRedirectedUrl()).isEqualTo(redirectUri);
        } finally {
            zone.getConfig().getLinks().getLogout().setWhitelist(originalWhitelist);
            IdentityZoneHolder.set(zone);
        }
    }

    @Test
    void onAuthenticationSuccess_noSavedRequest_noRelayStateUrl() throws Exception {
        request.setParameter(Saml2ParameterNames.RELAY_STATE, "123");
        request.getSession().setAttribute("SPRING_SECURITY_LAST_EXCEPTION", "exception");

        var response = new MockHttpServletResponse();
        var authentication = mock(Authentication.class);

        handler.onAuthenticationSuccess(request, response, authentication);

        assertThat(response.getRedirectedUrl()).isEqualTo("/");
        // Clears Authentication Attributes
        assertThat(request.getSession().getAttribute("SPRING_SECURITY_LAST_EXCEPTION")).isNull();
    }

    @Test
    void onAuthenticationSuccess_withSavedRequest_targetUrlParameter() throws Exception {
        String redirectUri = "https://test.com/test3";
        SavedRequest savedRequest = mock(SavedRequest.class);
        when(savedRequest.getRedirectUrl()).thenReturn(redirectUri);

        HttpSession session = request.getSession();
        session.setAttribute(SPRING_SECURITY_SAVED_REQUEST, savedRequest);

        var response = new MockHttpServletResponse();
        var authentication = mock(Authentication.class);

        handler.onAuthenticationSuccess(request, response, authentication);
        assertThat(response.getRedirectedUrl()).isEqualTo(redirectUri);
    }
}
