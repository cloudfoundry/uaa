package org.cloudfoundry.identity.uaa.scim.endpoints;

import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.scim.ScimUserProvisioning;
import org.cloudfoundry.identity.uaa.test.TestClient;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.context.WebApplicationContext;

import java.time.Duration;
import java.util.Arrays;
import java.util.Collections;

import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * An ordinary, low-privilege user token must get a prompt 400 when it sends a request body that is
 * valid JSON but not the JSON object the endpoint expects. A handler that loops forever is reported
 * as a failure after 10 seconds instead of hanging the build.
 */
@DefaultTestContext
class JsonBodyRobustnessMockMvcTests {

    private static final Duration LIMIT = Duration.ofSeconds(10);

    private static final String USER_PASSWORD = "pas5Word";

    private final AlphanumericRandomValueStringGenerator generator = new AlphanumericRandomValueStringGenerator();

    @Autowired
    private WebApplicationContext webApplicationContext;
    @Autowired
    private MockMvc mockMvc;

    private TestClient testClient;
    private ScimUser user;
    private String clientId;
    private String clientSecret;

    @BeforeEach
    void setUp() throws Exception {
        testClient = new TestClient(mockMvc);
        String adminToken = testClient.getClientCredentialsOAuthAccessToken("admin", "adminsecret",
                "clients.read clients.write clients.secret clients.admin uaa.admin");
        clientId = generator.generate().toLowerCase();
        clientSecret = generator.generate().toLowerCase();
        // the client has no scim or user-admin authorities; user tokens only carry the user's own scopes
        MockMvcUtils.createClient(mockMvc, adminToken, clientId, clientSecret, Collections.singleton("oauth"),
                Arrays.asList("openid", "oauth.approvals"), Collections.singletonList("password"), "oauth.approvals");

        ScimUserProvisioning usersRepository = webApplicationContext.getBean(ScimUserProvisioning.class);
        String userName = "u" + generator.generate().toLowerCase();
        ScimUser newUser = new ScimUser(null, userName, "Given", "Family");
        newUser.addEmail(userName + "@example.com");
        user = usersRepository.createUser(newUser, USER_PASSWORD, IdentityZoneHolder.get().getId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "123"})
    void userUpdateOfSelfWithNonObjectBodyIsRejected(String body) throws Exception {
        assertTimeoutPreemptively(LIMIT, () -> {
            String token = testClient.getUserOAuthAccessToken(clientId, clientSecret, user.getUserName(), USER_PASSWORD, "openid");

            mockMvc.perform(put("/Users/" + user.getId())
                    .header("Authorization", "Bearer " + token)
                    .header("If-Match", "\"" + user.getVersion() + "\"")
                    .accept(APPLICATION_JSON)
                    .contentType(APPLICATION_JSON)
                    .content(body))
                    .andExpect(status().isBadRequest());
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"[123]", "[[]]"})
    void approvalsUpdateWithNonObjectElementIsRejected(String body) throws Exception {
        assertTimeoutPreemptively(LIMIT, () -> {
            String token = testClient.getUserOAuthAccessToken(clientId, clientSecret, user.getUserName(), USER_PASSWORD, "oauth.approvals");

            mockMvc.perform(put("/approvals")
                    .header("Authorization", "Bearer " + token)
                    .accept(APPLICATION_JSON)
                    .contentType(APPLICATION_JSON)
                    .content(body))
                    .andExpect(status().isBadRequest());
        });
    }

    @Test
    void wellFormedApprovalsUpdateStillWorks() throws Exception {
        assertTimeoutPreemptively(LIMIT, () -> {
            String token = testClient.getUserOAuthAccessToken(clientId, clientSecret, user.getUserName(), USER_PASSWORD, "oauth.approvals");

            mockMvc.perform(put("/approvals")
                    .header("Authorization", "Bearer " + token)
                    .accept(APPLICATION_JSON)
                    .contentType(APPLICATION_JSON)
                    .content("[{\"clientId\":\"app\",\"scope\":\"cloud_controller.read\",\"status\":\"APPROVED\",\"expiresAt\":" + (System.currentTimeMillis() + 86_400_000L) + "}]"))
                    .andExpect(status().isOk());
        });
    }
}
