package org.cloudfoundry.identity.uaa.integration;

import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.integration.feature.DefaultIntegrationTestConfig;
import org.cloudfoundry.identity.uaa.integration.feature.TestClient;
import org.cloudfoundry.identity.uaa.integration.util.IntegrationTestUtils;
import org.cloudfoundry.identity.uaa.oauth.client.test.TestAccounts;
import org.cloudfoundry.identity.uaa.test.UaaWebDriver;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.openqa.selenium.support.ui.WebDriverWait;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.test.context.junit.jupiter.SpringJUnitConfig;

import static org.assertj.core.api.Assertions.assertThat;

@SpringJUnitConfig(classes = DefaultIntegrationTestConfig.class)
class SessionControllerIntegrationTests {
    private static final String CLIENT_ID = "session-pages-test-client";
    private static final String MESSAGE_ORIGIN = "http://localhost:8080";

    @Autowired
    TestClient testClient;
    @Autowired
    TestAccounts testAccounts;
    @Autowired
    UaaWebDriver webDriver;
    @Value("${integration.test.base_url}")
    String baseUrl;

    @BeforeEach
    @AfterEach
    void logout_and_clear_cookies() {
        try {
            webDriver.get(baseUrl + "/logout.do");
        } catch (org.openqa.selenium.TimeoutException _) {
            //try again - this should not be happening - 20 second timeouts
            webDriver.get(baseUrl + "/logout.do");
        }
        webDriver.manage().deleteAllCookies();
    }

    // The pages are served for the origin of a redirect URI of the client.
    @BeforeEach
    void registerAClientWithTheOrigin() {
        String adminToken = IntegrationTestUtils.getClientCredentialsToken(baseUrl, "admin", "adminsecret");
        UaaClientDetails client = new UaaClientDetails(CLIENT_ID, null, "openid", "implicit", "uaa.none", MESSAGE_ORIGIN + "/**");
        IntegrationTestUtils.createClient(adminToken, baseUrl, client);
    }

    @Test
    void sessionPageHasTheFunction() {
        webDriver.get(baseUrl +
                "/session?clientId=" + CLIENT_ID + "&messageOrigin=" + MESSAGE_ORIGIN);

        WebDriverWait wait = webDriver.createWebDriverWait();
        Object type = wait.until(_ -> {
            Object t = webDriver.getJavascriptExecutor().executeScript(
                    "return typeof(handleMessage);");
            return "function".equals(String.valueOf(t)) ? t : null;
        });

        assertThat(type).hasToString("function");
    }

    @Test
    void sessionManagementPageHasVariablesSet() {
        webDriver.get(baseUrl +
                "/session_management?clientId=" + CLIENT_ID + "&messageOrigin=" + MESSAGE_ORIGIN);

        // Use WebDriverWait to wait for the variable to exist (prevents race conditions)
        // return null instead of crashing if undefined (better assertion handling)
        WebDriverWait wait = webDriver.createWebDriverWait();
        Object clientId = wait.until(_ -> webDriver.getJavascriptExecutor().executeScript(
                "return (typeof clientId !== 'undefined') ? clientId : null;"));

        assertThat(clientId).as("Global variable 'clientId' should match URL param")
                .hasToString(CLIENT_ID);

        Object origin = wait.until(_ -> webDriver.getJavascriptExecutor().executeScript(
                "return (typeof messageOrigin !== 'undefined') ? messageOrigin : null;"));

        assertThat(origin).as("Global variable 'messageOrigin' should match URL param")
                .hasToString(MESSAGE_ORIGIN);
    }
}
