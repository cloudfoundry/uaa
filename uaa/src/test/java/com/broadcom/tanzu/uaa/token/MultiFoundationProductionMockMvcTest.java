package com.broadcom.tanzu.uaa.token;

import org.cloudfoundry.identity.uaa.extensions.PollutionPreventionExtension;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoService;
import org.cloudfoundry.identity.uaa.oauth.TokenEndpointBuilder;
import org.cloudfoundry.identity.uaa.oauth.jwt.Jwt;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtHelper;
import org.cloudfoundry.identity.uaa.provider.IdentityProviderProvisioning;
import org.cloudfoundry.identity.uaa.provider.oauth.ExternalOAuthAuthenticationManager;
import org.cloudfoundry.identity.uaa.provider.oauth.OidcMetadataFetcher;
import org.cloudfoundry.identity.uaa.scim.ScimGroupExternalMembershipManager;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.user.UaaUserDatabase;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneSwitchingFilter;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.MethodSource;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Import;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.web.client.RestTemplate;

import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.EMAIL;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.ISS;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.ORIGIN;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.ROLES;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.SCOPE;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.USER_NAME;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.TOKEN_TYPE_ACCESS;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.TOKEN_TYPE_ID;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(PollutionPreventionExtension.class)
public class MultiFoundationProductionMockMvcTest extends MultiFoundationTokenExchangeMockMvcBase {

    MultiFoundationLandscape multiAuthSetup;

    @BeforeEach
    public void setupMultiFoundation() throws Exception{
        multiAuthSetup = getOidcIdpMultiFoundationLandscape();
    }

    private record TestSuite(
            String usernamePrefix,
            List<String> externalGroupsInHub,
            List<String> scopesInFoundation
    ){}

    private static List<TestSuite> productionTestSuites(){
        return List.of(
                new TestSuite(
                        "developer-",
                        List.of("ext.grp.obs", "ext.grp.dev"),
                        List.of("cc.read", "openid", "profile", "roles", "user_attributes")
                ),
                new TestSuite(
                        "operator-",
                        List.of("ext.grp.adm"),
                        List.of("cc.admin", "cc.read", "cc.write", "openid", "profile", "roles", "user_attributes")
                ),
                new TestSuite(
                        "observer-",
                        List.of("ext.grp.obs"),
                        List.of("cc.read", "openid", "profile", "roles", "user_attributes")
                )
        );
    }

    @ParameterizedTest
    @MethodSource("productionTestSuites")
    void token_exchange_at_production_foundation(TestSuite testSuite) throws Exception {
        ExternalIdpServer thirdParty = multiAuthSetup.externalIdentityProvider();
        FoundationUaaServer foundationProductionUaa = multiAuthSetup.foundationProductionUaa();
        ScimUser user = multiAuthSetup.externalIdentityProvider().user(testSuite.usernamePrefix());

        //do a JWT bearer grant on hub UAA, this results in access_token(hub)
        //Simulate STEP 5
        //https://docs.google.com/document/d/1wjFACC3MHNRZFYRV2pxRC3nIAAUgvxv5Hka3ohbDRIY/edit?tab=t.0#heading=h.uyww4uye0ans
        //These tokens from the HUB UAA can be exchanged later
        String idToken = (String) multiAuthSetup.hubUaaTokens(user.getUserName()).get("id_token");
        Jwt hubIdToken = JwtHelper.decode(idToken);
        Map<String, Object> hubIdTokenClaims = JsonUtils.readValueAsMap(hubIdToken.getClaims());
        assertThat(hubIdTokenClaims.get(USER_NAME)).isEqualTo(user.getUserName());
        assertThat(hubIdTokenClaims.get(EMAIL)).isEqualTo(user.getEmails().get(0).getValue());
        assertThat(hubIdTokenClaims.get(ORIGIN)).isEqualTo("external-idp");
        assertThat((List<String>)hubIdTokenClaims.get(ROLES)).containsExactlyInAnyOrder(testSuite.externalGroupsInHub().toArray(new String[0]));
        assertThat((List<String>)hubIdTokenClaims.get(SCOPE)).containsExactlyInAnyOrder("openid");

        String audience = null;
        String scope = null;

        //perform a token-exchange
        //Simulate STEP 6 and STEP 7
        //https://docs.google.com/document/d/1wjFACC3MHNRZFYRV2pxRC3nIAAUgvxv5Hka3ohbDRIY/edit?tab=t.0#heading=h.uyww4uye0ans
        //These tokens from the HUB UAA can be exchanged later
        ResultActions tokenExchangeResult = performTokenExchangeGrantForJWT(
                foundationProductionUaa.zone().getIdentityZone(),
                idToken,
                TOKEN_TYPE_ID,
                TOKEN_TYPE_ACCESS,
                audience,
                scope,
                foundationProductionUaa.client(),
                ClientAuthType.FORM,
                null
        );

        tokenExchangeResult
                .andExpect(status().isOk())
                .andExpect(jsonPath(".access_token").isNotEmpty());
        Map<String, Object> foundationTokens = JsonUtils.readValueAsMap(tokenExchangeResult.andReturn().getResponse().getContentAsString());

        Jwt foundationAccessToken = JwtHelper.decode((String) foundationTokens.get("access_token"));
        Map<String, Object> foundationAccessTokenClaims = JsonUtils.readValueAsMap(foundationAccessToken.getClaims());

        assertThat(foundationAccessTokenClaims.get(USER_NAME)).isEqualTo(user.getUserName());
        assertThat(foundationAccessTokenClaims.get(EMAIL)).isEqualTo(user.getEmails().get(0).getValue());
        assertThat(foundationAccessTokenClaims.get(ORIGIN)).isEqualTo(ORIGIN_FOUNDATION_PRODUCTION);

        assertThat(foundationAccessTokenClaims.get(ISS)).isEqualTo("http://" + foundationProductionUaa.domain() + ".localhost:8080/uaa/oauth/token");
        assertThat((List<String>) foundationAccessTokenClaims.get(SCOPE)).containsExactlyInAnyOrder(
                testSuite.scopesInFoundation().toArray(new String[0])
        );
    }

    @Test
    public void printExternalIdpProviderInHub() throws Exception {
        HubUaaServer hubUaa = multiAuthSetup.hubUaa();
        this.mockMvc.perform(
                        get("/identity-providers/{id}", hubUaa.externalIdentityProvider().getId())
                                .header("Authorization", "Bearer " + hubUaa.zone().getZoneAdminToken())
                                .header(IdentityZoneSwitchingFilter.HEADER, hubUaa.zone().getIdentityZone().getId())
                                .contentType(APPLICATION_JSON)
                                .param("rawConfig", "true")
                )
                .andDo(print())
                .andExpect(status().isOk());


    }

    @Test
    public void printHubUaaProviderInFoundation() throws Exception {
        FoundationUaaServer foundationProductionUaa = multiAuthSetup.foundationProductionUaa();
        this.mockMvc.perform(
                get("/identity-providers/{id}", foundationProductionUaa.hubUaaIdentityProvider().getId())
                        .header("Authorization", "Bearer " + foundationProductionUaa.zone().getZoneAdminToken())
                        .header(IdentityZoneSwitchingFilter.HEADER, foundationProductionUaa.zone().getIdentityZone().getId())
                        .contentType(APPLICATION_JSON)
                        .param("rawConfig", "true")
        )
                .andDo(print())
                .andExpect(status().isOk());


    }

    @Test
    public void printTokenExchangeClientInFoundation() throws Exception {
        FoundationUaaServer foundationProductionUaa = multiAuthSetup.foundationProductionUaa();
        this.mockMvc.perform(
                        get("/oauth/clients/{id}", foundationProductionUaa.client().getClientId())
                                .header("Authorization", "Bearer " + foundationProductionUaa.zone().getZoneAdminToken())
                                .header(IdentityZoneSwitchingFilter.HEADER, foundationProductionUaa.zone().getIdentityZone().getId())
                                .contentType(APPLICATION_JSON)
                )
                .andDo(print())
                .andExpect(status().isOk());


    }



    @Test
    public void printGroupMappingsInStagingFoundation() throws Exception {
        FoundationUaaServer foundationProductionUaa = multiAuthSetup.foundationProductionUaa();
        this.mockMvc.perform(
                        get("/Groups/External")
                                .header("Authorization", "Bearer " + foundationProductionUaa.zone().getZoneAdminToken())
                                .header(IdentityZoneSwitchingFilter.HEADER, foundationProductionUaa.zone().getIdentityZone().getId())
                                .contentType(APPLICATION_JSON)
                )
                .andDo(print())
                .andExpect(status().isOk());


    }

    @Test
    public void printGroupMappingsInProductionFoundation() throws Exception {
        FoundationUaaServer foundationProductionUaa = multiAuthSetup.foundationProductionUaa();
        this.mockMvc.perform(
                        get("/Groups/External")
                                .header("Authorization", "Bearer " + foundationProductionUaa.zone().getZoneAdminToken())
                                .header(IdentityZoneSwitchingFilter.HEADER, foundationProductionUaa.zone().getIdentityZone().getId())
                                .contentType(APPLICATION_JSON)
                )
                .andDo(print())
                .andExpect(status().isOk());


    }

    @Test
    public void printGroupMappingsInHub() throws Exception {
        HubUaaServer hubUaa = multiAuthSetup.hubUaa();
        this.mockMvc.perform(
                        get("/Groups/External")
                                .header("Authorization", "Bearer " + hubUaa.zone().getZoneAdminToken())
                                .header(IdentityZoneSwitchingFilter.HEADER, hubUaa.zone().getIdentityZone().getId())
                                .contentType(APPLICATION_JSON)
                )
                .andDo(print())
                .andExpect(status().isOk());


    }



}
