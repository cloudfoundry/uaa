package org.cloudfoundry.identity.uaa.web;

import org.cloudfoundry.identity.uaa.security.web.CookieBasedCsrfTokenRepository;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpMethod;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.security.web.csrf.CsrfToken;

import javax.servlet.http.Cookie;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.security.web.CookieBasedCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME;
import static org.cloudfoundry.identity.uaa.security.web.CookieBasedCsrfTokenRepository.DEFAULT_CSRF_HEADER_NAME;
import static org.springframework.http.HttpHeaders.SET_COOKIE;

class CookieBasedCsrfTokenRepositoryHostPrefixTests {

    private static final String HOST_PREFIXED_COOKIE_NAME = "__Host-" + DEFAULT_CSRF_COOKIE_NAME;

    private CookieBasedCsrfTokenRepository repo;
    private MockHttpServletRequest request;
    private MockHttpServletResponse response;

    @BeforeEach
    void setUp() {
        repo = new CookieBasedCsrfTokenRepository();
        request = new MockHttpServletRequest();
        response = new MockHttpServletResponse();
    }

    @ParameterizedTest
    @CsvSource({
            "false, https, ''",
            "false, https, /uaa",
            "true, http, ''",
            "true, http, /uaa",
            "true, https, /uaa"
    })
    void saveToken_usesHostPrefixedCookieWhenSecure(boolean secure, String scheme, String contextPath) {
        repo.setSecure(secure);
        request.setScheme(scheme);
        request.setContextPath(contextPath);
        CsrfToken token = repo.generateToken(request);

        repo.saveToken(token, request, response);

        assertThat(response.getHeader(SET_COOKIE))
                .startsWith(HOST_PREFIXED_COOKIE_NAME + "=" + token.getToken() + ";")
                .contains("Secure", "Path=/;", "HttpOnly", "SameSite=Lax")
                .doesNotContainIgnoringCase("Domain=");
        assertThat(response.getCookie(DEFAULT_CSRF_COOKIE_NAME)).isNull();
    }

    @Test
    void saveToken_expiresHostPrefixedCookieWhenSecure() {
        request.setScheme("https");

        repo.saveToken(null, request, response);

        Cookie cookie = response.getCookie(HOST_PREFIXED_COOKIE_NAME);
        assertThat(cookie).isNotNull();
        assertThat(cookie.getMaxAge()).isZero();
        assertThat(cookie.getPath()).isEqualTo("/");
        assertThat(cookie.getSecure()).isTrue();
    }

    @Test
    void saveToken_doesNotAddPrefixTwiceWhenParameterNameHasPrefix() {
        repo.setParameterName(HOST_PREFIXED_COOKIE_NAME);
        request.setScheme("https");

        repo.saveToken(repo.generateToken(request), request, response);

        assertThat(response.getHeader(SET_COOKIE)).startsWith(HOST_PREFIXED_COOKIE_NAME + "=");
    }

    @ParameterizedTest
    @CsvSource({
            "false, https",
            "true, http",
            "true, https"
    })
    void loadToken_ignoresUnprefixedCookieWhenSecure(boolean secure, String scheme) {
        repo.setSecure(secure);
        request.setScheme(scheme);
        request.setMethod(HttpMethod.POST.name());
        request.setCookies(new Cookie(DEFAULT_CSRF_COOKIE_NAME, "unprefixed-value"));

        assertThat(repo.loadToken(request)).isNull();
    }

    @Test
    void loadToken_readsHostPrefixedCookieWhenSecure() {
        request.setScheme("https");
        request.setMethod(HttpMethod.POST.name());
        request.setCookies(
                new Cookie(DEFAULT_CSRF_COOKIE_NAME, "unprefixed-value"),
                new Cookie(HOST_PREFIXED_COOKIE_NAME, "prefixed-value"));

        CsrfToken loaded = repo.loadToken(request);

        assertThat(loaded).isNotNull();
        assertThat(loaded.getToken()).isEqualTo("prefixed-value");
        assertThat(loaded.getParameterName()).isEqualTo(DEFAULT_CSRF_COOKIE_NAME);
        assertThat(loaded.getHeaderName()).isEqualTo(DEFAULT_CSRF_HEADER_NAME);
    }

    @Test
    void saveAndLoadToken_roundTripWhenSecure() {
        request.setScheme("https");
        request.setContextPath("/uaa");
        CsrfToken token = repo.generateToken(request);
        repo.saveToken(token, request, response);

        MockHttpServletRequest post = new MockHttpServletRequest();
        post.setScheme("https");
        post.setContextPath("/uaa");
        post.setMethod(HttpMethod.POST.name());
        post.setCookies(response.getCookie(HOST_PREFIXED_COOKIE_NAME));

        CsrfToken loaded = repo.loadToken(post);

        assertThat(loaded).isNotNull();
        assertThat(loaded.getToken()).isEqualTo(token.getToken());
        assertThat(loaded.getParameterName()).isEqualTo(DEFAULT_CSRF_COOKIE_NAME);
    }

    @ParameterizedTest
    @ValueSource(strings = {"", "/uaa"})
    void saveAndLoadToken_keepsUnprefixedCookieWhenNotSecure(String contextPath) {
        request.setScheme("http");
        request.setContextPath(contextPath);
        CsrfToken token = repo.generateToken(request);
        repo.saveToken(token, request, response);

        Cookie cookie = response.getCookie(DEFAULT_CSRF_COOKIE_NAME);
        assertThat(cookie).isNotNull();
        assertThat(cookie.getPath()).isEqualTo(contextPath + "/");
        assertThat(cookie.getSecure()).isFalse();
        assertThat(response.getCookie(HOST_PREFIXED_COOKIE_NAME)).isNull();

        MockHttpServletRequest post = new MockHttpServletRequest();
        post.setScheme("http");
        post.setMethod(HttpMethod.POST.name());
        post.setCookies(cookie);

        CsrfToken loaded = repo.loadToken(post);
        assertThat(loaded).isNotNull();
        assertThat(loaded.getToken()).isEqualTo(token.getToken());
    }

    @Test
    void loadToken_returnsNullDuringGetWhenSecure() {
        request.setScheme("https");
        request.setMethod(HttpMethod.GET.name());
        request.setCookies(new Cookie(HOST_PREFIXED_COOKIE_NAME, "prefixed-value"));

        assertThat(repo.loadToken(request)).isNull();
    }
}
