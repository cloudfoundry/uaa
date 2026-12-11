package org.cloudfoundry.identity.uaa.cbom;

import org.cloudfoundry.identity.uaa.mock.EndpointDocs;
import org.junit.jupiter.api.Test;
import org.springframework.restdocs.snippet.Snippet;
import org.springframework.test.context.TestPropertySource;

import static org.cloudfoundry.identity.uaa.cbom.CbomEndpoint.CYCLONEDX_JSON_VALUE;
import static org.springframework.http.HttpHeaders.ACCEPT;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.http.HttpHeaders.CACHE_CONTROL;
import static org.springframework.http.HttpHeaders.CONTENT_TYPE;
import static org.springframework.restdocs.headers.HeaderDocumentation.headerWithName;
import static org.springframework.restdocs.headers.HeaderDocumentation.requestHeaders;
import static org.springframework.restdocs.headers.HeaderDocumentation.responseHeaders;
import static org.springframework.restdocs.mockmvc.MockMvcRestDocumentation.document;
import static org.springframework.restdocs.operation.preprocess.Preprocessors.modifyHeaders;
import static org.springframework.restdocs.operation.preprocess.Preprocessors.preprocessRequest;
import static org.springframework.restdocs.operation.preprocess.Preprocessors.preprocessResponse;
import static org.springframework.restdocs.operation.preprocess.Preprocessors.prettyPrint;
import static org.springframework.restdocs.payload.JsonFieldType.ARRAY;
import static org.springframework.restdocs.payload.JsonFieldType.NUMBER;
import static org.springframework.restdocs.payload.JsonFieldType.OBJECT;
import static org.springframework.restdocs.payload.JsonFieldType.STRING;
import static org.springframework.restdocs.payload.PayloadDocumentation.fieldWithPath;
import static org.springframework.restdocs.payload.PayloadDocumentation.responseFields;
import static org.springframework.restdocs.payload.PayloadDocumentation.subsectionWithPath;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@TestPropertySource(properties = "uaa.cbom.enabled=true")
class CbomEndpointDocs extends EndpointDocs {

    @Test
    void getCbom() throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken("admin", "adminsecret", "uaa.admin");
        Snippet request = requestHeaders(
                headerWithName(AUTHORIZATION).description("Default-zone bearer token with the `uaa.admin` scope"),
                headerWithName(ACCEPT).optional()
                        .description("`application/vnd.cyclonedx+json` with optional `version=1.7`, or `application/json`"));
        Snippet response = responseHeaders(
                headerWithName(CACHE_CONTROL).description("`no-store`"),
                headerWithName(CONTENT_TYPE).description("The selected JSON media type"));
        Snippet fields = responseFields(
                fieldWithPath("bomFormat").type(STRING).description("`CycloneDX`"),
                fieldWithPath("specVersion").type(STRING).description("CycloneDX specification version (`1.7`)"),
                fieldWithPath("serialNumber").type(STRING).description("UUID URN identifying this generated inventory"),
                fieldWithPath("version").type(NUMBER).description("CycloneDX document version"),
                subsectionWithPath("metadata").type(OBJECT)
                        .description("Generation time, lifecycle, UAA version when available, and inventory scope"),
                subsectionWithPath("components").type(ARRAY)
                        .description("Cryptographic assets and provider libraries identified by `bom-ref`"));

        mockMvc.perform(get(CbomEndpoint.PATH)
                        .header(AUTHORIZATION, "Bearer " + token)
                        .accept(CYCLONEDX_JSON_VALUE))
                .andExpect(status().isOk())
                .andExpect(content().contentType(CYCLONEDX_JSON_VALUE))
                .andExpect(header().string(CACHE_CONTROL, "no-store"))
                .andDo(document("{ClassName}/{methodName}",
                        preprocessRequest(modifyHeaders().set(AUTHORIZATION, "Bearer <access_token>")),
                        preprocessResponse(prettyPrint()), request, response, fields));
    }

    @Test
    void unauthorized() throws Exception {
        mockMvc.perform(get(CbomEndpoint.PATH))
                .andExpect(status().isUnauthorized())
                .andDo(document("{ClassName}/{methodName}", preprocessResponse(prettyPrint())));
    }

    @Test
    void forbidden() throws Exception {
        String token = testClient.getClientCredentialsOAuthAccessToken("notifications", "notificationssecret", null);

        mockMvc.perform(get(CbomEndpoint.PATH).header(AUTHORIZATION, "Bearer " + token))
                .andExpect(status().isForbidden())
                .andDo(document("{ClassName}/{methodName}",
                        preprocessRequest(modifyHeaders().set(AUTHORIZATION, "Bearer <access_token>")),
                        preprocessResponse(prettyPrint())));
    }
}
