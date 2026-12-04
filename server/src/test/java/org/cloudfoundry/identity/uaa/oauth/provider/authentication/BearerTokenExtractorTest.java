package org.cloudfoundry.identity.uaa.oauth.provider.authentication;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.cloudfoundry.identity.uaa.oauth.common.OAuth2AccessToken;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.mock.web.MockHttpServletRequest;

import java.util.ArrayList;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Moved test class of from spring-security-oauth2 into UAA
 * Scope: Test class
 */
class BearerTokenExtractorTest {

    private BearerTokenExtractor extractor;
    private MockHttpServletRequest request;

    @BeforeEach
    void setUp() throws Exception {
        extractor = new BearerTokenExtractor();
        request = new MockHttpServletRequest();
    }

    @Test
    void extract() {
        request.setParameter(OAuth2AccessToken.ACCESS_TOKEN, "token");
        assertThat(extractor.extract(request)).isNotNull();
    }

    @Test
    void extractNoToken() {
        assertThat(extractor.extract(request)).isNull();
    }

    @Test
    void extractHeaderToken() {
        request.addHeader("Authorization", "Bearer token,token");
        assertThat(extractor.extract(request)).isNotNull();
    }

    @Test
    void extractNoHeaderToken() {
        request.addHeader("Authorization", "nothing");
        assertThat(extractor.extract(request)).isNull();
    }

    @Nested
    class WithCapturedLogs {
        private static final String TOKEN = "secret-token-value";

        private List<LogEvent> logEvents;
        private AbstractAppender appender;

        @BeforeEach
        void setupLogger() {
            logEvents = new ArrayList<>();
            appender = new AbstractAppender("", null, null) {
                @Override
                public void append(LogEvent event) {
                    logEvents.add(event.toImmutable());
                }
            };
            appender.start();

            LoggerContext context = (LoggerContext) LogManager.getContext(false);
            context.getRootLogger().addAppender(appender);
        }

        @AfterEach
        void removeAppender() {
            LoggerContext context = (LoggerContext) LogManager.getContext(false);
            context.getRootLogger().removeAppender(appender);
            appender.stop();
        }

        private List<String> warnings() {
            return logEvents.stream()
                    .filter(event -> event.getLevel().equals(Level.WARN))
                    .map(event -> event.getMessage().getFormattedMessage())
                    .toList();
        }

        @ParameterizedTest
        @ValueSource(strings = {"GET", "POST"})
        void warnsWithMethodAndPathWhenTheTokenIsInARequestParameter(String method) {
            request.setMethod(method);
            request.setRequestURI("/Users");
            request.setQueryString("access_token=" + TOKEN);
            request.setParameter(OAuth2AccessToken.ACCESS_TOKEN, TOKEN);

            // the request is still authenticated: only the warning is new
            assertThat(extractor.extract(request).getPrincipal()).isEqualTo(TOKEN);

            assertThat(warnings()).singleElement().asString()
                    .contains("access_token", method + " /Users", "Authorization header")
                    .doesNotContain(TOKEN, request.getQueryString());
        }

        @Test
        void keepsTheLoggedPathOnOneLine() {
            request.setMethod("GET");
            request.setRequestURI("/Users\r\nsecond");
            request.setParameter(OAuth2AccessToken.ACCESS_TOKEN, TOKEN);

            extractor.extract(request);

            assertThat(warnings()).singleElement().asString()
                    .contains("GET /Users__second")
                    .doesNotContain("\r", "\n");
        }

        @ParameterizedTest
        @ValueSource(chars = {
                '\0', '\b', '\t', '\n', '\u000B', '\f', '\r', '\u001B', '\u007F', '\u0085', '\u009B', '\u2028', '\u2029', '\u202E'
        })
        void replacesControlCharactersAndSeparatorsInLoggedMethodAndPath(char character) {
            request.setMethod("GET" + character + "second");
            request.setRequestURI("/Users" + character + "second");
            request.setQueryString("access_token=" + TOKEN);
            request.setParameter(OAuth2AccessToken.ACCESS_TOKEN, TOKEN);

            assertThat(extractor.extract(request).getPrincipal()).isEqualTo(TOKEN);

            assertThat(warnings()).singleElement().asString()
                    .contains("GET_second /Users_second", "Authorization header")
                    .doesNotContain(String.valueOf(character), TOKEN, request.getQueryString());
        }

        @ParameterizedTest
        @ValueSource(strings = {"/Users/Jörg", "/Users/用户", "/Users/😀", "/Users/%E2%80%A8"})
        void preservesPrintableCharactersInLoggedPath(String path) {
            request.setMethod("GET");
            request.setRequestURI(path);
            request.setParameter(OAuth2AccessToken.ACCESS_TOKEN, TOKEN);

            extractor.extract(request);

            assertThat(warnings()).singleElement().asString()
                    .contains("GET " + path)
                    .doesNotContain(TOKEN);
        }

        @Test
        void doesNotWarnForATokenInTheAuthorizationHeader() {
            request.setMethod("GET");
            request.setRequestURI("/Users");
            request.addHeader("Authorization", "Bearer " + TOKEN);

            assertThat(extractor.extract(request).getPrincipal()).isEqualTo(TOKEN);

            assertThat(warnings()).isEmpty();
        }

        @Test
        void doesNotWarnWithoutAToken() {
            request.setMethod("GET");
            request.setRequestURI("/Users");

            assertThat(extractor.extract(request)).isNull();

            assertThat(warnings()).isEmpty();
        }

        @Test
        void prefersTheHeaderAndDoesNotWarnWhenBothArePresent() {
            request.setMethod("GET");
            request.setRequestURI("/Users");
            request.addHeader("Authorization", "Bearer " + TOKEN);
            request.setParameter(OAuth2AccessToken.ACCESS_TOKEN, "token-of-the-parameter");

            assertThat(extractor.extract(request).getPrincipal()).isEqualTo(TOKEN);

            assertThat(warnings()).isEmpty();
        }
    }
}
