package org.cloudfoundry.identity.uaa.mock.token;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MvcResult;

import java.util.Collections;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.SoftAssertions.assertSoftly;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_AUTHORIZATION_CODE;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

// The token endpoint writes the message of a failed redemption to the response and to its log. The message says what
// went wrong and leaves the code that was sent out.
class AuthorizationCodeErrorMessageMockMvcTests extends AbstractTokenMockMvcTests {

    private List<String> loggedMessages;
    private AbstractAppender appender;

    @BeforeEach
    void captureTheLog() {
        loggedMessages = new CopyOnWriteArrayList<>();
        appender = new AbstractAppender("", null, null) {
            @Override
            public void append(LogEvent event) {
                loggedMessages.add(event.getMessage().getFormattedMessage());
            }
        };
        appender.start();
        ((LoggerContext) LogManager.getContext(false)).getRootLogger().addAppender(appender);
    }

    @AfterEach
    void releaseTheLog() {
        ((LoggerContext) LogManager.getContext(false)).getRootLogger().removeAppender(appender);
        appender.stop();
    }

    @Test
    void anUnknownCodeIsNotInTheResponseNorInTheLog() throws Exception {
        String clientId = "authcode" + generator.generate();
        setUpClients(clientId, "uaa.user", "uaa.user", GRANT_TYPE_AUTHORIZATION_CODE, true, TEST_REDIRECT_URI,
                Collections.singletonList(OriginKeys.UAA));
        String code = "never-issued" + generator.generate();

        MvcResult result = mockMvc.perform(post("/oauth/token")
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                        .accept(MediaType.APPLICATION_JSON)
                        .param(OAuth2Utils.GRANT_TYPE, GRANT_TYPE_AUTHORIZATION_CODE)
                        .param(OAuth2Utils.CLIENT_ID, clientId)
                        .param("client_secret", SECRET)
                        .param("code", code))
                .andReturn();
        String body = result.getResponse().getContentAsString();

        assertSoftly(softly -> {
            softly.assertThat(result.getResponse().getStatus()).as("status").isEqualTo(400);
            softly.assertThat(body).as("body").contains("\"error\":\"invalid_grant\"").contains("Invalid authorization code");
            softly.assertThat(body).as("body").doesNotContain(code);
            softly.assertThat(loggedMessages).as("log")
                    .anyMatch(message -> message.startsWith("Handling error: InvalidGrantException, Invalid authorization code"));
            softly.assertThat(loggedMessages.stream().filter(message -> message.contains(code)).toList()).as("log lines with the code").isEmpty();
        });
    }
}
