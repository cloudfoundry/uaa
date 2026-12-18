package org.cloudfoundry.identity.uaa.login;

import org.cloudfoundry.identity.uaa.TestClassNullifier;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.extensions.PollutionPreventionExtension;
import org.cloudfoundry.identity.uaa.util.ZoneRequestPathMode;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.cloudfoundry.identity.uaa.zone.MultitenantClientServices;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig;
import org.springframework.test.context.web.WebAppConfiguration;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.context.WebApplicationContext;
import org.springframework.web.servlet.config.annotation.DefaultServletHandlerConfigurer;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;
import org.springframework.web.servlet.config.annotation.WebMvcConfigurer;
import org.cloudfoundry.identity.uaa.extensions.EnabledIfZonePathsEnabled;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * View tests for SessionController. Each test is parameterized by {@link ZoneRequestPathMode} so that
 * both default paths ({@code /session}, {@code /session_management}) and zone paths ({@code /z/{subdomain}/session}, ...) are covered.
 * Asserts that paths in the response content (e.g. script src) are correct for the mode.
 */
@ExtendWith(PollutionPreventionExtension.class)
@WebAppConfiguration
@SpringJUnitConfig(classes = SessionControllerViewZonePathTests.ContextConfiguration.class)
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
@EnabledIfZonePathsEnabled
class SessionControllerViewZonePathTests extends TestClassNullifier {

    private static final String CLIENT_ID = "test-client";
    private static final String MESSAGE_ORIGIN = "https://origin.example.com";

    /** Uses context path for ZONE_PATH so request is routed correctly and response paths are correct. */
    private static MockHttpServletRequestBuilder request(ZoneRequestPathMode mode, String pathSuffix) {
        if (mode.redirectPrefix().isEmpty()) {
            return get(pathSuffix);
        }
        String ctx = "/z/" + mode.getSubdomain();
        return get(ctx + pathSuffix).contextPath(ctx).servletPath(pathSuffix);
    }

    @Autowired
    private WebApplicationContext webApplicationContext;

    private MockMvc mockMvc;

    @BeforeEach
    void beforeEach() {
        SecurityContextHolder.clearContext();
        IdentityZoneHolder.clear();
        mockMvc = MockMvcBuilders.webAppContextSetup(webApplicationContext).build();
    }

    @AfterEach
    void afterEach() {
        SecurityContextHolder.clearContext();
        IdentityZoneHolder.clear();
    }

    /** Expected script src in HTML; Thymeleaf prefixes context path for ZONE_PATH. */
    private static String scriptSrc(ZoneRequestPathMode mode, String path) {
        return mode.redirectPrefix() + path;
    }

    @ParameterizedTest
    @EnumSource(ZoneRequestPathMode.class)
    void sessionPageReturnsOkAndContainsExpectedPaths(ZoneRequestPathMode mode) throws Exception {
        mode.setZone();
        String scriptPath = "/resources/javascripts/session/session_message_handler.js";
        MvcResult result = mockMvc.perform(request(mode, "/session")
                        .param("clientId", CLIENT_ID)
                        .param("messageOrigin", MESSAGE_ORIGIN))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(result.getResponse().getContentAsString())
                .contains("src=\"" + scriptSrc(mode, scriptPath) + "\"", CLIENT_ID, MESSAGE_ORIGIN);
    }

    @ParameterizedTest
    @EnumSource(ZoneRequestPathMode.class)
    void sessionManagementPageReturnsOkAndContainsExpectedPaths(ZoneRequestPathMode mode) throws Exception {
        mode.setZone();
        String sjcl = "/resources/javascripts/session/sjcl.js";
        String sessionJs = "/resources/javascripts/session/session.js";
        String handlerJs = "/resources/javascripts/session/session_management_message_handler.js";
        MvcResult result = mockMvc.perform(request(mode, "/session_management")
                        .param("clientId", CLIENT_ID)
                        .param("messageOrigin", MESSAGE_ORIGIN))
                .andExpect(status().isOk())
                .andReturn();
        assertThat(result.getResponse().getContentAsString())
                .contains(
                        "src=\"" + scriptSrc(mode, sjcl) + "\"",
                        "src=\"" + scriptSrc(mode, sessionJs) + "\"",
                        "src=\"" + scriptSrc(mode, handlerJs) + "\"",
                        CLIENT_ID,
                        MESSAGE_ORIGIN);
    }

    @EnableWebMvc
    @Import(ThymeleafConfig.class)
    static class ContextConfiguration implements WebMvcConfigurer {

        @Override
        public void configureDefaultServletHandling(DefaultServletHandlerConfigurer configurer) {
            configurer.enable();
        }

        @Bean
        SessionController sessionController() {
            // the pages are served for the origin of a registered redirect URI of the client
            MultitenantClientServices clientDetailsService = mock(MultitenantClientServices.class);
            when(clientDetailsService.loadClientByClientId(CLIENT_ID)).thenReturn(
                    new UaaClientDetails(CLIENT_ID, null, "openid", "implicit", "uaa.none", MESSAGE_ORIGIN + "/callback"));
            return new SessionController(clientDetailsService);
        }
    }
}
