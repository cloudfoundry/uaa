package org.cloudfoundry.identity.uaa.mock.approvals;

import org.cloudfoundry.identity.uaa.mock.EndpointDocs;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.scim.ScimUserProvisioning;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;

import java.util.List;

import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.restdocs.headers.HeaderDocumentation.headerWithName;
import static org.springframework.restdocs.headers.HeaderDocumentation.requestHeaders;
import static org.springframework.restdocs.mockmvc.MockMvcRestDocumentation.document;
import static org.springframework.restdocs.operation.preprocess.Preprocessors.preprocessRequest;
import static org.springframework.restdocs.operation.preprocess.Preprocessors.preprocessResponse;
import static org.springframework.restdocs.operation.preprocess.Preprocessors.prettyPrint;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.put;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class ApprovalsEndpointDocs extends EndpointDocs {

    @ParameterizedTest
    @CsvSource({"all, entry", "client, entry", "all, root", "client, root"})
    void null_approval_input(String target, String nullValue) throws Exception {
        String suffix = new AlphanumericRandomValueStringGenerator().generate();
        String clientId = "approvals-" + suffix;
        String adminToken = testClient.getClientCredentialsOAuthAccessToken("admin", "adminsecret", "clients.admin");
        MockMvcUtils.createClient(mockMvc, adminToken, clientId, "secret", List.of("oauth"),
                List.of("oauth.approvals"), List.of("password"), "oauth.approvals");
        ScimUser user = new ScimUser(null, "approval-user-" + suffix, "Given", "Family");
        user.addEmail(user.getUserName() + "@example.com");
        webApplicationContext.getBean(ScimUserProvisioning.class)
                .createUser(user, "pas5Word", identityZoneManager.getCurrentIdentityZoneId());
        String token = testClient.getUserOAuthAccessToken(clientId, "secret", user.getUserName(), "pas5Word", "oauth.approvals");
        String path = "client".equals(target) ? "/approvals/" + clientId : "/approvals";
        String body = "root".equals(nullValue) ? "null" : "[null]";
        String snippet = "root".equals(nullValue) ? "null_approval_body_" : "null_approval_";

        mockMvc.perform(put(path)
                        .header("Authorization", "Bearer " + token)
                        .contentType(APPLICATION_JSON)
                        .accept(APPLICATION_JSON)
                        .content(body))
                .andExpect(status().isBadRequest())
                .andDo(document("ApprovalsEndpointDocs/" + snippet + target,
                        preprocessRequest(prettyPrint()), preprocessResponse(prettyPrint()),
                        requestHeaders(headerWithName("Authorization")
                                .description("User access token with `oauth.approvals` scope."))));
    }
}
