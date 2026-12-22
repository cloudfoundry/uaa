package org.cloudfoundry.identity.uaa.login;

import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.mock.EndpointDocs;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.restdocs.snippet.Snippet;

import static org.cloudfoundry.identity.uaa.test.SnippetUtils.parameterWithName;
import static org.springframework.restdocs.mockmvc.MockMvcRestDocumentation.document;
import static org.springframework.restdocs.payload.JsonFieldType.STRING;
import static org.springframework.restdocs.request.RequestDocumentation.queryParameters;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.view;

class SessionEndpointDocs extends EndpointDocs {

    private static final String CLIENT_ID = "session-app";
    private static final String REGISTERED_ORIGIN = "https://app.example.com";

    @BeforeEach
    void registerClient() {
        MockMvcUtils.createClient(
                webApplicationContext,
                new UaaClientDetails(CLIENT_ID, null, "openid", "implicit", "uaa.none", REGISTERED_ORIGIN + "/**"),
                IdentityZone.getUaa());
    }

    @AfterEach
    void removeClient() {
        webApplicationContext.getBean(MultitenantJdbcClientDetailsService.class)
                .removeClientDetails(CLIENT_ID, IdentityZone.getUaaZoneId());
    }

    @Test
    void sessionManagement() throws Exception {
        mockMvc.perform(
                get("/session_management")
                        .param("clientId", CLIENT_ID)
                        .param("messageOrigin", REGISTERED_ORIGIN)
        ).andDo(
                document("{ClassName}/{methodName}", sessionParameters()))
                .andExpect(status().isOk())
                .andExpect(view().name("session_management"));
    }

    @Test
    void session() throws Exception {
        mockMvc.perform(
                get("/session")
                        .param("clientId", CLIENT_ID)
                        .param("messageOrigin", REGISTERED_ORIGIN)
        ).andDo(
                document("{ClassName}/{methodName}", sessionParameters()))
                .andExpect(status().isOk())
                .andExpect(view().name("session"));
    }

    @Test
    void originThatIsNotRegistered() throws Exception {
        mockMvc.perform(
                get("/session_management")
                        .param("clientId", CLIENT_ID)
                        .param("messageOrigin", "https://other.example.com")
        ).andDo(
                document("{ClassName}/{methodName}"))
                .andExpect(status().isBadRequest());
    }

    private static Snippet sessionParameters() {
        return queryParameters(
                parameterWithName("clientId").required().type(STRING).description("The id of a client of the identity zone of the request. The client must have at least one registered redirect URI."),
                parameterWithName("messageOrigin").required().type(STRING).description("The origin of the page that loads the iframe: scheme, host and, unless it is the default port of the scheme, the port, without a path. It must be the origin of one of the registered redirect URIs of the client.")
        );
    }
}
