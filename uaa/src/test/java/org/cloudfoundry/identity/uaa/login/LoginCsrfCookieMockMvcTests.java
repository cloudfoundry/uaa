package org.cloudfoundry.identity.uaa.login;

import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.test.web.servlet.MockMvc;

import javax.servlet.http.Cookie;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.security.web.CookieBasedCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME;
import static org.springframework.http.HttpHeaders.LOCATION;
import static org.springframework.http.HttpHeaders.SET_COOKIE;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@DefaultTestContext
class LoginCsrfCookieMockMvcTests {

    private static final String HOST_PREFIXED_COOKIE_NAME = "__Host-" + DEFAULT_CSRF_COOKIE_NAME;

    @Autowired
    private MockMvc mockMvc;

    @Test
    void loginPageOverHttpsSetsHostPrefixedCsrfCookie() throws Exception {
        MockHttpServletResponse response = mockMvc.perform(get("https://localhost/uaa/login").contextPath("/uaa").secure(true))
                .andExpect(status().isOk())
                .andReturn().getResponse();

        assertThat(response.getHeaders(SET_COOKIE))
                .anySatisfy(header -> assertThat(header)
                        .startsWith(HOST_PREFIXED_COOKIE_NAME + "=")
                        .contains("Path=/;", "Secure", "HttpOnly")
                        .doesNotContainIgnoringCase("Domain="))
                .noneMatch(header -> header.startsWith(DEFAULT_CSRF_COOKIE_NAME + "="));
        assertThat(response.getContentAsString()).contains("name=\"" + DEFAULT_CSRF_COOKIE_NAME + "\"");
    }

    @Test
    void loginPageOverHttpKeepsUnprefixedCsrfCookie() throws Exception {
        MockHttpServletResponse response = mockMvc.perform(get("/uaa/login").contextPath("/uaa"))
                .andExpect(status().isOk())
                .andReturn().getResponse();

        Cookie cookie = response.getCookie(DEFAULT_CSRF_COOKIE_NAME);
        assertThat(cookie).isNotNull();
        assertThat(cookie.getPath()).isEqualTo("/uaa/");
        assertThat(response.getCookie(HOST_PREFIXED_COOKIE_NAME)).isNull();
    }

    @Test
    void loginOverHttpsRejectsUnprefixedCsrfCookie() throws Exception {
        String csrfValue = "csrf-value";

        MockHttpServletResponse response = mockMvc.perform(post("https://localhost/login.do")
                        .secure(true)
                        .session(new MockHttpSession())
                        .cookie(new Cookie(DEFAULT_CSRF_COOKIE_NAME, csrfValue))
                        .param(DEFAULT_CSRF_COOKIE_NAME, csrfValue)
                        .param("username", "marissa")
                        .param("password", "koala"))
                .andExpect(status().isFound())
                .andReturn().getResponse();

        assertThat(response.getHeader(LOCATION)).endsWith("/login?error=invalid_login_request");
    }

    @Test
    void loginOverHttpsAcceptsHostPrefixedCsrfCookie() throws Exception {
        MockHttpServletResponse loginPage = mockMvc.perform(get("https://localhost/login").secure(true))
                .andExpect(status().isOk())
                .andReturn().getResponse();
        Cookie csrfCookie = loginPage.getCookie(HOST_PREFIXED_COOKIE_NAME);
        assertThat(csrfCookie).isNotNull();

        MockHttpServletResponse response = mockMvc.perform(post("https://localhost/login.do")
                        .secure(true)
                        .session(new MockHttpSession())
                        .cookie(csrfCookie)
                        .param(DEFAULT_CSRF_COOKIE_NAME, csrfCookie.getValue())
                        .param("username", "marissa")
                        .param("password", "koala"))
                .andExpect(status().isFound())
                .andReturn().getResponse();

        assertThat(response.getHeader(LOCATION)).isEqualTo("/");
    }

    @Test
    void loginOverHttpAcceptsUnprefixedCsrfCookie() throws Exception {
        String csrfValue = "csrf-value";

        MockHttpServletResponse response = mockMvc.perform(post("/login.do")
                        .session(new MockHttpSession())
                        .cookie(new Cookie(DEFAULT_CSRF_COOKIE_NAME, csrfValue))
                        .param(DEFAULT_CSRF_COOKIE_NAME, csrfValue)
                        .param("username", "marissa")
                        .param("password", "koala"))
                .andExpect(status().isFound())
                .andReturn().getResponse();

        assertThat(response.getHeader(LOCATION)).isEqualTo("/");
    }
}
