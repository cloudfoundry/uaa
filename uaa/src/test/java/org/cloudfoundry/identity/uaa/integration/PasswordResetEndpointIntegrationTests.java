package org.cloudfoundry.identity.uaa.integration;

import org.cloudfoundry.identity.uaa.ServerRunningExtension;
import org.cloudfoundry.identity.uaa.integration.util.IntegrationTestUtils;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.test.UaaTestAccounts;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.RegisterExtension;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.CookieManager;
import java.net.CookiePolicy;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Map;
import java.util.UUID;
import java.util.function.UnaryOperator;

import static java.nio.charset.StandardCharsets.UTF_8;
import static java.net.http.HttpRequest.BodyPublishers.noBody;
import static java.net.http.HttpRequest.BodyPublishers.ofString;
import static java.net.http.HttpResponse.BodyHandlers.ofString;
import static java.util.stream.Collectors.joining;
import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.security.web.CookieBasedCsrfTokenRepository.DEFAULT_CSRF_COOKIE_NAME;
import static org.cloudfoundry.identity.uaa.security.web.CookieBasedCsrfTokenRepository.DEFAULT_CSRF_HEADER_NAME;

class PasswordResetEndpointIntegrationTests {

    private static final String ORIGIN = "https://password-client.example";
    private static final String PASSWORD = "Initial-password-123";

    @RegisterExtension
    private static final ServerRunningExtension serverRunning = ServerRunningExtension.connect();

    private static HttpClient client;
    private static String adminToken;
    private static String loginToken;
    private ScimUser user;

    @BeforeAll
    static void setUpClient() {
        client = HttpClient.newBuilder()
                .version(HttpClient.Version.HTTP_1_1)
                .connectTimeout(Duration.ofSeconds(10))
                .followRedirects(HttpClient.Redirect.NEVER)
                .build();
        var accounts = UaaTestAccounts.standard(serverRunning);
        adminToken = IntegrationTestUtils.getClientCredentialsToken(serverRunning,
                accounts.getAdminClientId(), accounts.getAdminClientSecret());
        var login = accounts.getClientCredentialsResource("oauth.clients.login", new String[]{"oauth.login"},
                "login", "loginsecret");
        loginToken = IntegrationTestUtils.getClientCredentialsToken(serverRunning,
                login.getClientId(), login.getClientSecret());
    }

    @AfterAll
    static void closeClient() {
        if (client != null) {
            client.close();
        }
    }

    @BeforeEach
    void createUser() throws Exception {
        var candidate = new ScimUser(null, "password-http-" + UUID.randomUUID() + "@example.com", "Password", "HTTP");
        candidate.setPrimaryEmail(candidate.getUserName());
        candidate.setPassword(PASSWORD);
        candidate.setVerified(true);
        var response = send(request("/Users")
                .header("Authorization", "Bearer " + adminToken)
                .header("Content-Type", "application/json")
                .POST(ofString(JsonUtils.writeValueAsString(candidate))));
        assertStatus(response, 201);
        user = JsonUtils.readValue(response.body(), ScimUser.class);
    }

    @AfterEach
    void deleteUser() throws Exception {
        if (user != null) {
            assertStatus(send(request("/Users/" + user.getId())
                    .header("Authorization", "Bearer " + adminToken).DELETE()), 200);
        }
    }

    @ParameterizedTest
    @CsvSource({"'', 'Bearer '", "/, 'Bearer '", "'', 'bearer '", "'', 'BEARER '", "'', Bearer"})
    void bearerHeader_allowsResetWithoutCsrf(String suffix, String scheme) throws Exception {
        assertPasswordResetSucceeds(suffix, "", builder -> builder.header("Authorization", scheme + loginToken));
    }

    @Test
    void separateAuthorizationHeaders_preserveBearerAuthentication() throws Exception {
        assertPasswordResetSucceeds("", "", builder -> builder
                .header("Authorization", "Basic invalid")
                .header("Authorization", "Bearer " + loginToken));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void combinedBearerHeaders_useFirstTokenWithoutFallback(boolean validFirst) throws Exception {
        String authorization = validFirst
                ? "Bearer " + loginToken + ", Bearer invalid"
                : "Bearer invalid, Bearer " + loginToken;
        var response = send(request("/password_resets?access_token=" + loginToken)
                .header("Authorization", authorization)
                .header("Content-Type", "application/json")
                .POST(ofString(user.getUserName())));
        assertStatus(response, validFirst ? 201 : 401);
    }

    @ParameterizedTest
    @CsvSource({
            "/password_resets, false", "/password_resets/, false",
            "/password_change, false", "/password_change/, false",
            "/password_resets, true", "/password_resets/, true",
            "/password_change, true", "/password_change/, true"
    })
    void legacyQueryOrFormToken_withoutCsrfIsRejected(String path, boolean formEncoded) throws Exception {
        String parameter = "access_token=" + URLEncoder.encode(loginToken, UTF_8);
        var response = send(request(path + (formEncoded ? "" : "?" + parameter))
                .header("Content-Type", formEncoded ? "application/x-www-form-urlencoded" : "application/json")
                .POST(ofString(formEncoded ? parameter : user.getUserName())));
        assertStatus(response, 403);
        assertThat(response.body()).contains("CSRF");
    }

    @ParameterizedTest
    @ValueSource(strings = {"Bearer", "Bearer ", "Bearer    ", "Basic invalid", "Basic invalid, Bearer invalid"})
    void emptyOrNonBearerHeaders_doNotExemptQueryTokenFromCsrf(String authorization) throws Exception {
        var response = send(request("/password_resets?access_token=" + loginToken)
                .header("Authorization", authorization)
                .header("Content-Type", "application/json")
                .POST(ofString(user.getUserName())));
        assertStatus(response, 403);
        assertThat(response.body()).contains("CSRF");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/password_resets", "/password_resets/", "/password_change", "/password_change/"})
    void invalidFirstBearer_doesNotFallBackToAnotherHeaderOrQueryToken(String path) throws Exception {
        var response = send(request(path + "?access_token=" + loginToken)
                .header("Authorization", "Bearer invalid")
                .header("Authorization", "Bearer " + loginToken)
                .header("Content-Type", "application/json")
                .POST(ofString(user.getUserName())));
        assertStatus(response, 401);
    }

    @ParameterizedTest
    @CsvSource({"'', false", "'', true", "/, false", "/, true"})
    void legacyQueryToken_withMatchingCsrfAllowsReset(String suffix, boolean csrfAsParameter) throws Exception {
        String query = "?access_token=" + loginToken + (csrfAsParameter ? "&X-Uaa-Csrf=csrf-token" : "");
        assertPasswordResetSucceeds(suffix, query, builder -> {
            builder.header("Cookie", DEFAULT_CSRF_COOKIE_NAME + "=csrf-token");
            return csrfAsParameter ? builder : builder.header(DEFAULT_CSRF_HEADER_NAME, "csrf-token");
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"/password_resets", "/password_resets/", "/password_change", "/password_change/"})
    void corsPreflight_isHandledBeforeAuthentication(String path) throws Exception {
        var response = send(request(path)
                .header("Origin", ORIGIN)
                .header("Access-Control-Request-Method", "POST")
                .header("Access-Control-Request-Headers", "authorization, content-type")
                .method("OPTIONS", noBody()));
        assertStatus(response, 200);
        assertThat(response.headers().firstValue("Access-Control-Allow-Origin")).contains("*");
        assertThat(response.headers().firstValue("Access-Control-Allow-Headers"))
                .contains("authorization, content-type");
        assertThat(response.headers().firstValue("Access-Control-Allow-Credentials")).isEmpty();
    }

    @Test
    void allowedCrossOriginBearerRequest_stillValidatesExplicitToken() throws Exception {
        assertPasswordResetSucceeds("", "", builder -> builder
                .header("Origin", ORIGIN)
                .header("Authorization", "Bearer " + loginToken));

        var response = send(request("/password_resets?access_token=" + loginToken)
                .header("Origin", ORIGIN)
                .header("Authorization", "Bearer invalid")
                .header("Content-Type", "application/json")
                .POST(ofString(user.getUserName())));
        assertStatus(response, 401);
        assertThat(response.headers().firstValue("Access-Control-Allow-Origin")).contains("*");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/password_resets", "/password_resets/", "/password_change", "/password_change/"})
    void crossOriginSimplePost_withQueryTokenAndCookieStillRequiresCsrf(String path) throws Exception {
        var response = send(request(path + "?access_token=" + loginToken)
                .header("Origin", ORIGIN)
                .header("Cookie", DEFAULT_CSRF_COOKIE_NAME + "=csrf-token")
                .header("Content-Type", "text/plain")
                .POST(ofString(user.getUserName())));
        assertStatus(response, 403);
        assertThat(response.body()).contains("CSRF");
        assertThat(response.headers().firstValue("Access-Control-Allow-Origin")).contains("*");
    }

    @ParameterizedTest
    @ValueSource(strings = {"/password_resets", "/password_resets/", "/password_change", "/password_change/"})
    void authenticatedBrowserSession_doesNotReplaceAccessToken(String path) throws Exception {
        var cookies = new CookieManager(null, CookiePolicy.ACCEPT_ALL);
        try (var browser = HttpClient.newBuilder().cookieHandler(cookies)
                .followRedirects(HttpClient.Redirect.NEVER).build()) {
            var loginPage = browser.send(request("/login").setHeader("Accept", "text/html").GET().build(), ofString());
            assertStatus(loginPage, 200);
            String csrf = IntegrationTestUtils.extractCookieCsrf(loginPage.body());
            var login = browser.send(request("/login.do")
                    .setHeader("Accept", "text/html")
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(ofString("username=" + URLEncoder.encode(user.getUserName(), UTF_8)
                            + "&password=" + URLEncoder.encode(PASSWORD, UTF_8)
                            + "&X-Uaa-Csrf=" + URLEncoder.encode(csrf, UTF_8))).build(), ofString());
            assertStatus(login, 302);
            assertThat(login.headers().firstValue("Location").orElseThrow()).doesNotContain("error");

            // Like FormLoginIntegrationTests, forward the Secure session cookie manually on localhost HTTP.
            String sessionCookies = cookies.getCookieStore().getCookies().stream()
                    .filter(cookie -> !cookie.getName().equals(DEFAULT_CSRF_COOKIE_NAME))
                    .map(cookie -> cookie.getName() + "=" + cookie.getValue())
                    .collect(joining("; "));
            var profile = send(request("/profile").setHeader("Accept", "text/html")
                    .header("Cookie", sessionCookies).GET());
            assertStatus(profile, 200);
            assertThat(profile.body()).contains(user.getUserName());

            // Use the real authenticated session with a matching double-submit CSRF token.
            var response = send(request(path)
                    .header("Cookie", sessionCookies + "; " + DEFAULT_CSRF_COOKIE_NAME + "=csrf-token")
                    .header(DEFAULT_CSRF_HEADER_NAME, "csrf-token")
                    .header("Content-Type", "application/json")
                    .POST(ofString(user.getUserName())));
            assertStatus(response, 401);
        }
    }

    private void assertPasswordResetSucceeds(String suffix, String query,
            UnaryOperator<HttpRequest.Builder> authenticate) throws Exception {
        var reset = send(authenticate.apply(request("/password_resets" + suffix + query))
                .header("Content-Type", "application/json").POST(ofString(user.getUserName())));
        assertStatus(reset, 201);
        var data = JsonUtils.readValueAsMap(reset.body());
        assertThat(data).containsEntry("user_id", user.getId());
        var change = send(authenticate.apply(request("/password_change" + suffix + query))
                .header("Content-Type", "application/json")
                .POST(ofString(JsonUtils.writeValueAsString(Map.of("code", data.get("code"),
                        "new_password", "Changed-password-123")))));
        assertStatus(change, 200);
        assertThat(JsonUtils.readValueAsMap(change.body())).containsEntry("user_id", user.getId());
    }

    private static HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create(serverRunning.getUrl(path)))
                .timeout(Duration.ofSeconds(30)).header("Accept", "application/json");
    }

    private static HttpResponse<String> send(HttpRequest.Builder request) throws Exception {
        return client.send(request.build(), ofString());
    }

    private static void assertStatus(HttpResponse<String> response, int expected) {
        assertThat(response.statusCode()).as("HTTP response: %s", response.body()).isEqualTo(expected);
    }
}
