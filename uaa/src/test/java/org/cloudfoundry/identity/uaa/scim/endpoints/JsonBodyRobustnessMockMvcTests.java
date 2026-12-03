package org.cloudfoundry.identity.uaa.scim.endpoints;

import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.approval.Approval;
import org.cloudfoundry.identity.uaa.approval.ApprovalStore;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.scim.ScimUserProvisioning;
import org.cloudfoundry.identity.uaa.test.TestClient;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.context.WebApplicationContext;
import tools.jackson.databind.exc.MismatchedInputException;

import java.util.Arrays;
import java.util.Collections;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.SoftAssertions.assertSoftly;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.patch;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

/**
 * An ordinary, low-privilege user token must get a prompt 400 when it sends a request body that is
 * valid JSON but not the JSON object the endpoint expects. A handler that does not return is reported
 * as a test failure after 10 seconds.
 */
@DefaultTestContext
class JsonBodyRobustnessMockMvcTests {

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
    @ValueSource(strings = {"[]", "123", "null", "{\"active\":null}", "{\"verified\":null}",
            "{\"emails\":null}", "{\"groups\":null}", "{\"approvals\":null}",
            "{\"emails\":[null]}", "{\"groups\":[null]}", "{\"approvals\":[null]}"})
    @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void userUpdateOfSelfWithMalformedBodyIsRejected(String body) throws Exception {
        String token = testClient.getUserOAuthAccessToken(clientId, clientSecret, user.getUserName(), USER_PASSWORD, "openid");

        mockMvc.perform(put("/Users/" + user.getId())
                .header("Authorization", "Bearer " + token)
                .header("If-Match", "\"" + user.getVersion() + "\"")
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(body))
                .andExpect(status().isBadRequest());
    }

    @ParameterizedTest
    @ValueSource(strings = {"POST", "PUT", "PATCH"})
    @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void rootNullUserBodyIsRejectedDuringJsonBinding(String method) throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken("admin", "adminsecret", "scim.write");
        ScimUserProvisioning users = webApplicationContext.getBean(ScimUserProvisioning.class);
        String zoneId = IdentityZoneHolder.get().getId();
        ScimUser before = users.retrieve(user.getId(), zoneId);
        var request = switch (method) {
            case "POST" -> post("/Users");
            case "PUT" -> put("/Users/" + user.getId());
            case "PATCH" -> patch("/Users/" + user.getId());
            default -> throw new IllegalArgumentException(method);
        };

        mockMvc.perform(request
                .header("Authorization", "Bearer " + token)
                .header("If-Match", "\"" + user.getVersion() + "\"")
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content("null"))
                .andExpect(status().isBadRequest())
                .andExpect(result -> assertThat(result.getResolvedException())
                        .isInstanceOf(HttpMessageNotReadableException.class)
                        .hasRootCauseInstanceOf(MismatchedInputException.class));

        assertThat(users.retrieve(user.getId(), zoneId)).usingRecursiveComparison().isEqualTo(before);
    }

    @ParameterizedTest
    @ValueSource(strings = {"[123]", "[[]]"})
    @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void approvalsUpdateWithNonObjectElementIsRejected(String body) throws Exception {
        String token = testClient.getUserOAuthAccessToken(clientId, clientSecret, user.getUserName(), USER_PASSWORD, "oauth.approvals");

        mockMvc.perform(put("/approvals")
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(body))
                .andExpect(status().isBadRequest());
    }

    @ParameterizedTest
    @CsvSource(delimiter = '|', textBlock = """
            all    | null
            client | null
            all    | [null]
            client | [null]
            all    | [{"scope":"new-scope","status":"APPROVED"},null]
            client | [{"scope":"new-scope","status":"APPROVED"},null]
            all    | [null,{"scope":"new-scope","status":"APPROVED"}]
            client | [null,{"scope":"new-scope","status":"APPROVED"}]
            """)
    @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void nullApprovalInputIsRejectedBeforeAnyApprovalsAreChanged(String target, String body) throws Exception {
        String token = testClient.getUserOAuthAccessToken(clientId, clientSecret, user.getUserName(), USER_PASSWORD, "oauth.approvals");
        ApprovalStore approvalStore = webApplicationContext.getBean(ApprovalStore.class);
        String zoneId = IdentityZoneHolder.get().getId();
        approvalStore.addApproval(new Approval().setUserId(user.getId()).setClientId(clientId).setScope("openid")
                .setStatus(Approval.ApprovalStatus.APPROVED).setExpiresAt(Approval.timeFromNow(86_400_000)), zoneId);
        var before = approvalStore.getApprovalsForUser(user.getId(), zoneId);
        assertThat(before).isNotEmpty();
        String path = "client".equals(target) ? "/approvals/" + clientId : "/approvals";

        var result = mockMvc.perform(put(path)
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(body))
                .andReturn();

        assertSoftly(softly -> {
            softly.assertThat(result.getResponse().getStatus()).isEqualTo(400);
            softly.assertThat(approvalStore.getApprovalsForUser(user.getId(), zoneId))
                    .usingRecursiveComparison().isEqualTo(before);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"all", "client"})
    @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void emptyApprovalArrayStillRevokesApprovals(String target) throws Exception {
        String token = testClient.getUserOAuthAccessToken(clientId, clientSecret, user.getUserName(), USER_PASSWORD, "oauth.approvals");
        ApprovalStore approvalStore = webApplicationContext.getBean(ApprovalStore.class);
        String zoneId = IdentityZoneHolder.get().getId();
        approvalStore.addApproval(new Approval().setUserId(user.getId()).setClientId(clientId).setScope("openid")
                .setStatus(Approval.ApprovalStatus.APPROVED).setExpiresAt(Approval.timeFromNow(86_400_000)), zoneId);
        assertThat(approvalStore.getApprovalsForUser(user.getId(), zoneId)).isNotEmpty();
        String path = "client".equals(target) ? "/approvals/" + clientId : "/approvals";

        mockMvc.perform(put(path)
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content("[]"))
                .andExpect(status().isOk());

        assertThat(approvalStore.getApprovalsForUser(user.getId(), zoneId)).isEmpty();
    }

    @Test
    @Timeout(value = 10, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void wellFormedApprovalsUpdateStillWorks() throws Exception {
        String token = testClient.getUserOAuthAccessToken(clientId, clientSecret, user.getUserName(), USER_PASSWORD, "oauth.approvals");
        Approval approval = new Approval()
                .setClientId("app")
                .setScope("cloud_controller.read")
                .setStatus(Approval.ApprovalStatus.APPROVED)
                .setExpiresAt(Approval.timeFromNow(86_400_000));

        mockMvc.perform(put("/approvals")
                .header("Authorization", "Bearer " + token)
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_JSON)
                .content(JsonUtils.writeValueAsString(new Approval[]{approval})))
                .andExpect(status().isOk());
    }
}
