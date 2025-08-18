package com.broadcom.tanzu.uaa.token;

import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.extensions.PollutionPreventionExtension;
import org.cloudfoundry.identity.uaa.oauth.jwt.Jwt;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtHelper;
import org.cloudfoundry.identity.uaa.oauth.token.TokenConstants;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.ResultActions;

import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.stream.Collectors;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.ACT;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.CID;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.CLIENT_ID;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.EMAIL;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.ISS;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.ORIGIN;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.SCOPE;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.USER_NAME;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.TOKEN_TYPE_ACCESS;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.TOKEN_TYPE_ID;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;


@ExtendWith(PollutionPreventionExtension.class)
public class MultiFoundationClientImpersonationMockMvcTest extends MultiFoundationTokenExchangeMockMvcBase {



    MultiFoundationLandscape multiAuthSetup;

    @BeforeEach
    public void setupMultiFoundation() throws Exception{
        multiAuthSetup = getOidcIdpMultiFoundationLandscape();
    }

    @Test
    void client_impersonation_with_missing_client() throws Exception {
        FoundationUaaServer foundationStagingUaa = multiAuthSetup.foundationStagingUaa();
        UaaClientDetails tokenExchangeClient = (UaaClientDetails) foundationStagingUaa.client();
        List<GrantedAuthority> authorities = new ArrayList<>(tokenExchangeClient.getAuthorities());
        authorities.add(new SimpleGrantedAuthority(
                String.format(TokenConstants.TOKEN_EXCHANGE_IMPERSONATE_CLIENT_PERMISSION, "cf")
        ));
        tokenExchangeClient.setAuthorities(authorities);
        foundationStagingUaa.seeder().getJdbcClientDetailsService().update(
            tokenExchangeClient.getClientId(),
            tokenExchangeClient,
            foundationStagingUaa.zone().getIdentityZone().getId()
        );

        ScimUser user = multiAuthSetup.externalIdentityProvider().user(EXTERNAL_IDP_USER_DEVELOPER);

        String idToken = (String) multiAuthSetup.hubUaaTokens(user.getUserName()).get("id_token");
        String audience = "cf";
        String scope = null;

        //perform a token-exchange
        //Simulate STEP 6 and STEP 7
        //https://docs.google.com/document/d/1wjFACC3MHNRZFYRV2pxRC3nIAAUgvxv5Hka3ohbDRIY/edit?tab=t.0#heading=h.uyww4uye0ans
        //These tokens from the HUB UAA can be exchanged later
        ResultActions tokenExchangeResult = performTokenExchangeGrantForJWT(
                foundationStagingUaa.zone().getIdentityZone(),
                idToken,
                TOKEN_TYPE_ID,
                TOKEN_TYPE_ACCESS,
                audience,
                scope,
                tokenExchangeClient,
                ClientAuthType.FORM,
                null
        );

        //because the `cf` client doesn't exist in the foundation UAA
        tokenExchangeResult
                .andDo(print())
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("invalid_client"))
                .andExpect(jsonPath("$.error_description").value("Invalid audience(cf) for urn:ietf:params:oauth:grant-type:token-exchange grant."))
                .andExpect(jsonPath(".access_token").isEmpty());
    }

    @Test
    void client_impersonation_with_valid_client_missing_authority() throws Exception {
        multiAuthSetup.foundationStagingUaa().seeder().withClient(
                client -> {
                    client.setClientId("cf");
                    client.setClientSecret("");
                    client.setAuthorizedGrantTypes(List.of(
                            TokenConstants.GRANT_TYPE_PASSWORD,
                            TokenConstants.GRANT_TYPE_REFRESH_TOKEN
                    ));
                    client.setScope(List.of("cc.admin", "cc.read", "cc.write"));
                    return client;
                }
        );
        multiAuthSetup.foundationStagingUaa().seeder().seed(this.mockMvc);

        FoundationUaaServer foundationStagingUaa = multiAuthSetup.foundationStagingUaa();
        UaaClientDetails tokenExchangeClient = (UaaClientDetails) foundationStagingUaa.client();

        ScimUser user = multiAuthSetup.externalIdentityProvider().user(EXTERNAL_IDP_USER_DEVELOPER);

        String idToken = (String) multiAuthSetup.hubUaaTokens(user.getUserName()).get("id_token");
        String audience = "cf";
        String scope = null;

        //perform a token-exchange
        //Simulate STEP 6 and STEP 7
        //https://docs.google.com/document/d/1wjFACC3MHNRZFYRV2pxRC3nIAAUgvxv5Hka3ohbDRIY/edit?tab=t.0#heading=h.uyww4uye0ans
        //These tokens from the HUB UAA can be exchanged later
        ResultActions tokenExchangeResult = performTokenExchangeGrantForJWT(
                foundationStagingUaa.zone().getIdentityZone(),
                idToken,
                TOKEN_TYPE_ID,
                TOKEN_TYPE_ACCESS,
                audience,
                scope,
                tokenExchangeClient,
                ClientAuthType.FORM,
                null
        );

        //because the token-exchange client is missing the `authority=[token_exchange.impersonate.cf]`
        tokenExchangeResult
                .andDo(print())
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.error").value("invalid_grant"))
                .andExpect(jsonPath("$.error_description").value("Insufficient permissions, token_exchange.impersonate.cf is missing."))
                .andExpect(jsonPath(".access_token").isEmpty());
    }

    @Test
    void client_impersonation_with_valid_client_limited_scope() throws Exception {
        multiAuthSetup.foundationStagingUaa().seeder().withClient(
                client -> {
                    client.setClientId("cf");
                    client.setClientSecret("");
                    client.setAuthorizedGrantTypes(List.of(
                            TokenConstants.GRANT_TYPE_PASSWORD
                    ));
                    client.setScope(List.of("cc.read", "cc.write"));
                    return client;
                }
        );
        multiAuthSetup.foundationStagingUaa().seeder().seed(this.mockMvc);

        FoundationUaaServer foundationStagingUaa = multiAuthSetup.foundationStagingUaa();
        UaaClientDetails tokenExchangeClient = (UaaClientDetails) foundationStagingUaa.client();
        List<GrantedAuthority> authorities = new ArrayList<>(tokenExchangeClient.getAuthorities());
        authorities.add(new SimpleGrantedAuthority(
                String.format(TokenConstants.TOKEN_EXCHANGE_IMPERSONATE_CLIENT_PERMISSION, "cf")
        ));
        tokenExchangeClient.setAuthorities(authorities);
        tokenExchangeClient = (UaaClientDetails) foundationStagingUaa.seeder().getJdbcClientDetailsService().update(
                tokenExchangeClient.getClientId(),
                tokenExchangeClient,
                foundationStagingUaa.zone().getIdentityZone().getId()
        );
        tokenExchangeClient.setClientSecret(SECRET);

        ScimUser user = multiAuthSetup.externalIdentityProvider().user(EXTERNAL_IDP_USER_OPERATOR);

        String idToken = (String) multiAuthSetup.hubUaaTokens(user.getUserName()).get("id_token");
        String audience = "cf";
        String scope = null;

        //perform a token-exchange
        //Simulate STEP 6 and STEP 7
        //https://docs.google.com/document/d/1wjFACC3MHNRZFYRV2pxRC3nIAAUgvxv5Hka3ohbDRIY/edit?tab=t.0#heading=h.uyww4uye0ans
        //These tokens from the HUB UAA can be exchanged later
        ResultActions tokenExchangeResult = performTokenExchangeGrantForJWT(
                foundationStagingUaa.zone().getIdentityZone(),
                idToken,
                TOKEN_TYPE_ID,
                TOKEN_TYPE_ACCESS,
                audience,
                scope,
                tokenExchangeClient,
                ClientAuthType.FORM,
                null
        );

        //everything is setup correctly
        tokenExchangeResult
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(jsonPath(".access_token").isNotEmpty())
                .andExpect(jsonPath(".id_token").isEmpty())
                .andExpect(jsonPath(".refresh_token").isEmpty());

        Map<String, Object> foundationTokens = JsonUtils.readValueAsMap(tokenExchangeResult.andReturn().getResponse().getContentAsString());

        Jwt foundationAccessToken = JwtHelper.decode((String) foundationTokens.get("access_token"));
        Map<String, Object> foundationAccessTokenClaims = JsonUtils.readValueAsMap(foundationAccessToken.getClaims());

        assertThat(foundationAccessTokenClaims.get(USER_NAME)).isEqualTo(user.getUserName());
        assertThat(foundationAccessTokenClaims.get(EMAIL)).isEqualTo(user.getEmails().get(0).getValue());
        assertThat(foundationAccessTokenClaims.get(ORIGIN)).isEqualTo(ORIGIN_FOUNDATION_STAGING);
        assertThat(foundationAccessTokenClaims.get(CLIENT_ID)).isEqualTo("cf");
        assertThat(foundationAccessTokenClaims.get(CID)).isEqualTo("cf");

        assertThat(foundationAccessTokenClaims.get(ISS)).isEqualTo("http://" + foundationStagingUaa.domain() + ".localhost:8080/uaa/oauth/token");
        assertThat((List<String>) foundationAccessTokenClaims.get(SCOPE)).containsExactlyInAnyOrder("cc.read", "cc.write");
    }

    @Test
    void client_impersonation_with_valid_client() throws Exception {
        multiAuthSetup.foundationStagingUaa().seeder().withClient(
                client -> {
                    client.setClientId("cf");
                    client.setClientSecret("");
                    client.setAuthorizedGrantTypes(List.of(
                            TokenConstants.GRANT_TYPE_PASSWORD,
                            TokenConstants.GRANT_TYPE_REFRESH_TOKEN
                    ));
                    client.setScope(List.of("cc.admin", "cc.read", "cc.write", "openid", "roles"));
                    client.setAutoApproveScopes(client.getScope());
                    return client;
                }
        );
        multiAuthSetup.foundationStagingUaa().seeder().seed(this.mockMvc);

        FoundationUaaServer foundationStagingUaa = multiAuthSetup.foundationStagingUaa();
        UaaClientDetails tokenExchangeClient = (UaaClientDetails) foundationStagingUaa.client();
        List<GrantedAuthority> authorities = new ArrayList<>(tokenExchangeClient.getAuthorities());
        authorities.add(new SimpleGrantedAuthority(
                String.format(TokenConstants.TOKEN_EXCHANGE_IMPERSONATE_CLIENT_PERMISSION, "cf")
        ));
        tokenExchangeClient.setAuthorities(authorities);
        tokenExchangeClient = (UaaClientDetails) foundationStagingUaa.seeder().getJdbcClientDetailsService().update(
                tokenExchangeClient.getClientId(),
                tokenExchangeClient,
                foundationStagingUaa.zone().getIdentityZone().getId()
        );
        tokenExchangeClient.setClientSecret(SECRET);

        ScimUser user = multiAuthSetup.externalIdentityProvider().user(EXTERNAL_IDP_USER_OPERATOR);

        String idToken = (String) multiAuthSetup.hubUaaTokens(user.getUserName()).get("id_token");
        String audience = "cf";
        String scope = null;

        //perform a token-exchange
        //Simulate STEP 6 and STEP 7
        //https://docs.google.com/document/d/1wjFACC3MHNRZFYRV2pxRC3nIAAUgvxv5Hka3ohbDRIY/edit?tab=t.0#heading=h.uyww4uye0ans
        //These tokens from the HUB UAA can be exchanged later
        ResultActions tokenExchangeResult = performTokenExchangeGrantForJWT(
                foundationStagingUaa.zone().getIdentityZone(),
                idToken,
                TOKEN_TYPE_ID,
                TOKEN_TYPE_ACCESS,
                audience,
                scope,
                tokenExchangeClient,
                ClientAuthType.FORM,
                null
        );

        //everything is setup correctly
        tokenExchangeResult
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(jsonPath(".access_token").isNotEmpty())
                .andExpect(jsonPath(".id_token").isNotEmpty())
                .andExpect(jsonPath(".refresh_token").isNotEmpty());

        Map<String, Object> foundationTokens = JsonUtils.readValueAsMap(tokenExchangeResult.andReturn().getResponse().getContentAsString());

        Jwt foundationAccessToken = JwtHelper.decode((String) foundationTokens.get("access_token"));
        Map<String, Object> foundationAccessTokenClaims = JsonUtils.readValueAsMap(foundationAccessToken.getClaims());

        assertThat(foundationAccessTokenClaims.get(USER_NAME)).isEqualTo(user.getUserName());
        assertThat(foundationAccessTokenClaims.get(EMAIL)).isEqualTo(user.getEmails().get(0).getValue());
        assertThat(foundationAccessTokenClaims.get(ORIGIN)).isEqualTo(ORIGIN_FOUNDATION_STAGING);
        assertThat(foundationAccessTokenClaims.get(CLIENT_ID)).isEqualTo("cf");
        assertThat(foundationAccessTokenClaims.get(CID)).isEqualTo("cf");
        assertThat(foundationAccessTokenClaims.get(ACT)).isNotNull();
        Map<String, Object> actorClaims = (Map<String, Object>) foundationAccessTokenClaims.get(ACT);
        assertThat(actorClaims.get(CLIENT_ID)).isEqualTo(tokenExchangeClient.getClientId());
        assertThat(actorClaims.get(ORIGIN)).isEqualTo(ORIGIN_EXTERNAL_IDP);

        assertThat(foundationAccessTokenClaims.get(ISS)).isEqualTo("http://" + foundationStagingUaa.domain() + ".localhost:8080/uaa/oauth/token");
        assertThat((List<String>) foundationAccessTokenClaims.get(SCOPE)).containsExactlyInAnyOrder("cc.admin", "cc.read", "cc.write", "openid", "roles");
    }


}
