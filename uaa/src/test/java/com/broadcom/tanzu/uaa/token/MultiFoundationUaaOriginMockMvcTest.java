package com.broadcom.tanzu.uaa.token;

import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.extensions.PollutionPreventionExtension;
import org.cloudfoundry.identity.uaa.oauth.jwt.Jwt;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtHelper;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneSwitchingFilter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils.CLIENT_ID;
import static org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils.GRANT_TYPE;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.EMAIL;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.ISS;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.ORIGIN;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.ROLES;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.SCOPE;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.USER_NAME;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_PASSWORD;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.REQUEST_TOKEN_FORMAT;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.TOKEN_TYPE_ACCESS;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.TOKEN_TYPE_ID;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.TokenFormat.JWT;
import static org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.restdocs.mockmvc.RestDocumentationRequestBuilders.post;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(PollutionPreventionExtension.class)
public class MultiFoundationUaaOriginMockMvcTest extends MultiFoundationTokenExchangeMockMvcBase {

    MultiFoundationLandscape multiAuthSetup;

    @BeforeEach
    public void setupMultiFoundation() throws Exception{
        multiAuthSetup = getOidcIdpMultiFoundationLandscape();
    }

    @Test
    void id_token_exchange_with_hub_internal_user_no_foundation_user() throws Exception {
        FoundationUaaServer foundationProductionUaa = multiAuthSetup.foundationProductionUaa();
        HubUaaServer hubUaa = multiAuthSetup.hubUaa();
        ScimUser user = hubUaa.user("internal-u1-");

        //do a password grant on hub UAA, this results in access_token(hub)
        MockHttpServletRequestBuilder passwordGrant = post("/oauth/token")
                .header("Host", hubUaa.zone().getIdentityZone().getSubdomain() + ".localhost")
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_FORM_URLENCODED)
                .param(CLIENT_ID, hubUaa.client().getClientId())
                .param("client_secret", hubUaa.client().getClientSecret())
                .param(GRANT_TYPE, GRANT_TYPE_PASSWORD)
                .param("username", user.getUserName())
                .param("password", user.getPassword())
                .param("response_type", "token id_token")
                .param(REQUEST_TOKEN_FORMAT, JWT.getStringValue())
                .param("login_hint", "{\"origin\":\"uaa\"}");
        ResultActions passwordGrantResult = mockMvc.perform(passwordGrant)
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(jsonPath(".access_token").isNotEmpty())
                .andExpect(jsonPath(".id_token").isNotEmpty());

        Map<String, Object> passwordGrantJsonData = JsonUtils.readValueAsMap(passwordGrantResult.andReturn().getResponse().getContentAsString());

        String idToken = (String)passwordGrantJsonData.get("id_token");

        //perform a token-exchange
        //these should fail because the origin=uaa is not allowed to create new users
        ResultActions tokenExchangeResult = performTokenExchangeGrantForJWT(
                foundationProductionUaa.zone().getIdentityZone(),
                idToken,
                TOKEN_TYPE_ID,
                TOKEN_TYPE_ACCESS,
                null,
                null,
                foundationProductionUaa.client(),
                ClientAuthType.FORM,
                null
        );

        tokenExchangeResult
                .andDo(print())
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath(".error").value("unauthorized"))
                .andExpect(jsonPath(".error_description").value("The user account must be pre-created. Please contact your system administrator."));

    }

    @Test
    void access_token_exchange_with_hub_internal_user_no_foundation_user() throws Exception {
        FoundationUaaServer foundationProductionUaa = multiAuthSetup.foundationProductionUaa();
        HubUaaServer hubUaa = multiAuthSetup.hubUaa();
        ScimUser user = hubUaa.user("internal-u1-");

        //do a password grant on hub UAA, this results in access_token(hub)
        MockHttpServletRequestBuilder passwordGrant = post("/oauth/token")
                .header("Host", hubUaa.zone().getIdentityZone().getSubdomain() + ".localhost")
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_FORM_URLENCODED)
                .param(CLIENT_ID, hubUaa.client().getClientId())
                .param("client_secret", hubUaa.client().getClientSecret())
                .param(GRANT_TYPE, GRANT_TYPE_PASSWORD)
                .param("username", user.getUserName())
                .param("password", user.getPassword())
                .param("response_type", "token id_token")
                .param(REQUEST_TOKEN_FORMAT, JWT.getStringValue())
                .param("login_hint", "{\"origin\":\"uaa\"}");
        ResultActions passwordGrantResult = mockMvc.perform(passwordGrant)
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(jsonPath(".access_token").isNotEmpty())
                .andExpect(jsonPath(".id_token").isNotEmpty());

        Map<String, Object> passwordGrantJsonData = JsonUtils.readValueAsMap(passwordGrantResult.andReturn().getResponse().getContentAsString());

        String accessToken = (String)passwordGrantJsonData.get("access_token");

        //perform a token-exchange
        //these should fail because the origin=uaa is not allowed to create new users
        ResultActions tokenExchangeResult = performTokenExchangeGrantForJWT(
                foundationProductionUaa.zone().getIdentityZone(),
                accessToken,
                TOKEN_TYPE_ACCESS,
                TOKEN_TYPE_ACCESS,
                null,
                null,
                foundationProductionUaa.client(),
                ClientAuthType.FORM,
                null
        );

        tokenExchangeResult
                .andDo(print())
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath(".error").value("unauthorized"))
                .andExpect(jsonPath(".error_description").value("The user account must be pre-created. Please contact your system administrator."));
    }

    @Test
    void id_token_exchange_with_hub_internal_user_with_foundation_user() throws Exception {
        FoundationUaaServer foundationProductionUaa = multiAuthSetup.foundationProductionUaa();
        ScimUser user = multiAuthSetup.hubUaa().user("internal-u2-");

        //do a password grant on hub UAA, this results in access_token(hub)
        MockHttpServletRequestBuilder passwordGrant = post("/oauth/token")
                .header("Host", multiAuthSetup.hubUaa().zone().getIdentityZone().getSubdomain() + ".localhost")
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_FORM_URLENCODED)
                .param(CLIENT_ID, multiAuthSetup.hubUaa().client().getClientId())
                .param("client_secret", multiAuthSetup.hubUaa().client().getClientSecret())
                .param(GRANT_TYPE, GRANT_TYPE_PASSWORD)
                .param("username", user.getUserName())
                .param("password", user.getPassword())
                .param("response_type", "token id_token")
                .param(REQUEST_TOKEN_FORMAT, JWT.getStringValue())
                .param("login_hint", "{\"origin\":\"uaa\"}");
        ResultActions passwordGrantResult = mockMvc.perform(passwordGrant)
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(jsonPath(".access_token").isNotEmpty())
                .andExpect(jsonPath(".id_token").isNotEmpty());

        Map<String, Object> passwordGrantJsonData = JsonUtils.readValueAsMap(passwordGrantResult.andReturn().getResponse().getContentAsString());

        String idToken = (String)passwordGrantJsonData.get("id_token");

        //perform a token-exchange
        //these should succeed because the user exists
        ResultActions tokenExchangeResult = performTokenExchangeGrantForJWT(
                foundationProductionUaa.zone().getIdentityZone(),
                idToken,
                TOKEN_TYPE_ID,
                TOKEN_TYPE_ACCESS,
                null,
                null,
                foundationProductionUaa.client(),
                ClientAuthType.FORM,
                null
        );

        tokenExchangeResult
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(jsonPath(".access_token").isNotEmpty());
        Map<String, Object> foundationTokens = JsonUtils.readValueAsMap(tokenExchangeResult.andReturn().getResponse().getContentAsString());

        Jwt foundationAccessToken = JwtHelper.decode((String) foundationTokens.get("access_token"));
        Map<String, Object> foundationAccessTokenClaims = JsonUtils.readValueAsMap(foundationAccessToken.getClaims());

        assertThat(foundationAccessTokenClaims.get(USER_NAME)).isEqualTo(user.getUserName());
        assertThat(foundationAccessTokenClaims.get(EMAIL)).isEqualTo(user.getEmails().get(0).getValue());
        assertThat(foundationAccessTokenClaims.get(ORIGIN)).isEqualTo(OriginKeys.UAA);
    }

    @Test
    void access_token_exchange_with_hub_internal_user_with_foundation_user() throws Exception {
        FoundationUaaServer foundationProductionUaa = multiAuthSetup.foundationProductionUaa();
        ScimUser user = multiAuthSetup.hubUaa().user("internal-u2-");

        //do a password grant on hub UAA, this results in access_token(hub)
        MockHttpServletRequestBuilder passwordGrant = post("/oauth/token")
                .header("Host", multiAuthSetup.hubUaa().zone().getIdentityZone().getSubdomain() + ".localhost")
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_FORM_URLENCODED)
                .param(CLIENT_ID, multiAuthSetup.hubUaa().client().getClientId())
                .param("client_secret", multiAuthSetup.hubUaa().client().getClientSecret())
                .param(GRANT_TYPE, GRANT_TYPE_PASSWORD)
                .param("username", user.getUserName())
                .param("password", user.getPassword())
                .param("response_type", "token id_token")
                .param(REQUEST_TOKEN_FORMAT, JWT.getStringValue())
                .param("login_hint", "{\"origin\":\"uaa\"}");
        ResultActions passwordGrantResult = mockMvc.perform(passwordGrant)
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(jsonPath(".access_token").isNotEmpty())
                .andExpect(jsonPath(".id_token").isNotEmpty());

        Map<String, Object> passwordGrantJsonData = JsonUtils.readValueAsMap(passwordGrantResult.andReturn().getResponse().getContentAsString());

        String accessToken = (String)passwordGrantJsonData.get("access_token");

        //perform a token-exchange
        //these should succeed because the user exists
        ResultActions tokenExchangeResult = performTokenExchangeGrantForJWT(
                foundationProductionUaa.zone().getIdentityZone(),
                accessToken,
                TOKEN_TYPE_ACCESS,
                TOKEN_TYPE_ACCESS,
                null,
                null,
                foundationProductionUaa.client(),
                ClientAuthType.FORM,
                null
        );

        tokenExchangeResult
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(jsonPath(".access_token").isNotEmpty());
        Map<String, Object> foundationTokens = JsonUtils.readValueAsMap(tokenExchangeResult.andReturn().getResponse().getContentAsString());

        Jwt foundationAccessToken = JwtHelper.decode((String) foundationTokens.get("access_token"));
        Map<String, Object> foundationAccessTokenClaims = JsonUtils.readValueAsMap(foundationAccessToken.getClaims());

        assertThat(foundationAccessTokenClaims.get(USER_NAME)).isEqualTo(user.getUserName());
        assertThat(foundationAccessTokenClaims.get(EMAIL)).isEqualTo(user.getEmails().get(0).getValue());
        assertThat(foundationAccessTokenClaims.get(ORIGIN)).isEqualTo(OriginKeys.UAA);

    }
}
