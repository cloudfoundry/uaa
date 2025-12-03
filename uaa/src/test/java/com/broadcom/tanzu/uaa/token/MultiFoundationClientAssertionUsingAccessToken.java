package com.broadcom.tanzu.uaa.token;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.Curve;
import com.nimbusds.jose.jwk.ECKey;
import com.nimbusds.jose.jwk.JWK;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.gen.ECKeyGenerator;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.extensions.PollutionPreventionExtension;
import org.cloudfoundry.identity.uaa.oauth.KeyInfo;
import org.cloudfoundry.identity.uaa.oauth.client.ClientDetailsCreation;
import org.cloudfoundry.identity.uaa.oauth.client.ClientJwtCredential;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtClientAuthentication;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtHelper;
import org.cloudfoundry.identity.uaa.oauth.token.Claims;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.MultitenantJdbcClientDetailsService;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.MethodOrderer;
import org.junit.jupiter.api.Order;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import org.junit.jupiter.api.TestMethodOrder;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.test.web.servlet.request.MockMvcRequestBuilders;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static com.broadcom.tanzu.uaa.token.TokenExchangeAuthenticationManager.CONFIG_ORIGIN_OVERRIDE;
import static org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils.CLIENT_ID;
import static org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils.GRANT_TYPE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_CLIENT_CREDENTIALS;
import static org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.restdocs.mockmvc.RestDocumentationRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@ExtendWith(PollutionPreventionExtension.class)
@TestMethodOrder(MethodOrderer.OrderAnnotation.class)
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
public class MultiFoundationClientAssertionUsingAccessToken extends MultiFoundationTokenExchangeMockMvcBase {

    ApplicationContext applicationContext;

    @Autowired
    MultitenantJdbcClientDetailsService clientDetailsService;
    ECKey clientKey = null;

    //has one hub and two foundations
    MultiFoundationLandscape multiAuthSetup; //has one hub and two foundations

    //Third Foundation that we onboard later

    Map<String, String> adminClientTokens = new HashMap<>();

    ClientJwtCredential hubJwtClientCredential = new ClientJwtCredential(
            "App-1",
            "http://hub.localhost:8080/uaa/oauth/token",
            "App-1"
    );
    String hubUaaApp1AccessToken = null;

    HubUaaServer hubUaa;
    FoundationUaaServer foundationOne;
    FoundationUaaServer foundationTwo;
    //Third Foundation that we onboard later
    FoundationUaaServer foundationThree;

    @BeforeEach
    @Override
    public void setupZoneSeeders(ApplicationContext applicationContext) {
        //we are running @BeforeAll and @AfterAll
        //to be able to show case a use case flow
        //skip this method
    }

    @AfterEach
    @Override
    public void deleteAllCreatedZones() {
        //we are running @BeforeAll and @AfterAll
        //to be able to show case a use case flow
        //skip this method
    }

    @AfterAll
    public void deleteAllZones() {
        super.deleteAllCreatedZones();
    }

    @BeforeAll
    public void setupMultiFoundation(ApplicationContext applicationContext) throws Exception{
        this.applicationContext = applicationContext;
        /*
        Create a multi foundation. 1x HUB, 2x Foundations.
         */
        super.setupZoneSeeders(applicationContext);
        multiAuthSetup = getOidcIdpMultiFoundationLandscape();
        hubUaa = multiAuthSetup.hubUaa();
        foundationOne = multiAuthSetup.foundationStagingUaa();
        foundationTwo = multiAuthSetup.foundationProductionUaa();
        /*
        We need `clients.admin` as a minimum to manage clients.
        We will create a client called `mfadmin` in all UAA servers
        Please note, that even though mfadmin is client_credentials, it needs to have at least one scope
        due to a bug in the UAA. We name this scope "uaa.none"
         */
        UaaClientDetails adminClient = new UaaClientDetails("mfadmin", "", "uaa.none", "client_credentials", "clients.admin");
        adminClient.setClientSecret("mfadminclientsecret");

        /*
        Create mfadmin client in the HUB
         */
        IdentityZone zone = hubUaa.zone().getIdentityZone();
        hubUaa.seeder().getJdbcClientDetailsService().create(
                adminClient, zone.getId()
        );
        adminClientTokens.put(zone.getId(), getClientCredentialsToken(adminClient.getClientId(), adminClient.getClientSecret(), false, zone));

        /*
        Create mfadmin client in the Foundation 1
         */
        zone = foundationOne.zone().getIdentityZone();
        foundationOne.seeder().getJdbcClientDetailsService().create(
                adminClient, zone.getId()
        );
        adminClientTokens.put(zone.getId(), getClientCredentialsToken(adminClient.getClientId(), adminClient.getClientSecret(), false, zone));

        /*
        Create mfadmin client in the Foundation 2
         */
        zone = foundationTwo.zone().getIdentityZone();
        foundationTwo.seeder().getJdbcClientDetailsService().create(
                adminClient, zone.getId()
        );
        adminClientTokens.put(zone.getId(), getClientCredentialsToken(adminClient.getClientId(), adminClient.getClientSecret(), false, zone));

    }

    @Test
    @Order(1)
    public void createApp_1_In_Foundation_One_and_Two() throws Exception {
        /*
        When the request to create App_1 comes in, we create a keypair
        so that the client for the app can generate client assertions
         */
        clientKey = generateES256Key("foundation-key");

        /*
        Inside HUB, we create App_1 client
        We store the clientKey("foundation-key") inside this client so that the
        client process can request tokens from the HUB UAA servers
         */
        ClientDetailsCreation hubApp1Client = new ClientDetailsCreation();
        hubApp1Client.setClientId("App-1");
        hubApp1Client.setAuthorizedGrantTypes(Arrays.asList(GRANT_TYPE_CLIENT_CREDENTIALS));
        hubApp1Client.setAuthorities(Arrays.asList(new SimpleGrantedAuthority("scim.read")));
        hubApp1Client.setClientSecret(UUID.randomUUID().toString());
        hubApp1Client.setJsonWebKeySet(
                /*
                The only public key on HUB UAA is that of the client
                 */
                generatePublicJWKSetString(false, clientKey)
        );


        IdentityZone zone = hubUaa.zone().getIdentityZone();
        String adminToken = adminClientTokens.get(zone.getId());
        mockMvc.perform(MockMvcRequestBuilders.post("/oauth/clients")
                        .header("Host", zone.getSubdomain()+".localhost")
                        .header("Authorization", "Bearer " + adminToken)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(hubApp1Client)))
                .andDo(print())
                .andExpect(status().isCreated());

        /*
         * We create the same client as we did on HUB for App_1
         * on both foundations
         * But this client has TWO public keys
         * 1. The first key is that of the outside client/process
         * 2. The second key is the public key of HUB (created in test "1")
         */
        ClientDetailsCreation foundationApp1Client = new ClientDetailsCreation();
        foundationApp1Client.setClientId("App-1");
        foundationApp1Client.setAuthorizedGrantTypes(Arrays.asList(GRANT_TYPE_CLIENT_CREDENTIALS));
        foundationApp1Client.setAuthorities(Arrays.asList(new SimpleGrantedAuthority("scim.read")));
        foundationApp1Client.setScope(Collections.singletonList("uaa.none"));
        foundationApp1Client.setClientSecret(UUID.randomUUID().toString());
        foundationApp1Client.setJsonWebKeySet(
                /*
                The App_1 client has a public key for the client
                 */
                generatePublicJWKSetString(false, clientKey)
        );
        /*
        In addition to the public key, we also configure a JWT credential to trust HUB UAA
         */
        foundationApp1Client.setClientJwtConfig(
                JsonUtils.writeValueAsString(List.of(hubJwtClientCredential))
        );
        String foundationApp1ClientJson = JsonUtils.writeValueAsString(foundationApp1Client);
        for (FoundationUaaServer uaaServer : Arrays.asList(foundationOne, foundationTwo)) {
            zone = uaaServer.zone().getIdentityZone();
            adminToken = adminClientTokens.get(zone.getId());

            mockMvc.perform(MockMvcRequestBuilders.post("/oauth/clients")
                            .header("Host", zone.getSubdomain() + ".localhost")
                            .header("Authorization", "Bearer " + adminToken)
                            .characterEncoding(StandardCharsets.UTF_8)
                            .accept(APPLICATION_JSON)
                            .contentType(APPLICATION_JSON)
                            .content(foundationApp1ClientJson))
                    .andDo(print())
                    .andExpect(status().isCreated());
            clientDetailsService.addClientJwtCredential(
                    foundationApp1Client.getClientId(),
                    hubJwtClientCredential,
                    zone.getId(),
                    false
            );
        }
    }

    @Test
    @Order(2)
    public void clientToken_From_Foundation_1() throws Exception {
        /*
        The client can get a token directly from a foundation 1
        The client signs the client assertion with their own key
         */
        getClientCredentialsToken(
                null,
                clientAssertion(
                        foundationOne.zone().getIdentityZone().getSubdomain(),
                        "App-1",
                        clientKey
                ),
                true,
                foundationOne.zone().getIdentityZone()
        );
    }

    @Test
    @Order(3)
    public void clientToken_From_Foundation_2() throws Exception {
        /*
        The client can get a token directly from a foundation 2
        The client signs the client assertion with their own key
         */
        getClientCredentialsToken(
                null,
                clientAssertion(
                        foundationTwo.zone().getIdentityZone().getSubdomain(),
                        "App-1",
                        clientKey
                ),
                true,
                foundationTwo.zone().getIdentityZone()
        );
    }

    @Test
    @Order(4)
    public void clientToken_From_Hub() throws Exception {
        /*
        The client can get a token directly from HUB
        The client signs the client assertion with their own key
         */
        hubUaaApp1AccessToken = getClientCredentialsToken(
                null,
                clientAssertion(
                        hubUaa.zone().getIdentityZone().getSubdomain(),
                        "App-1",
                        clientKey
                ),
                true,
                hubUaa.zone().getIdentityZone()
        );
    }

    @Test
    @Order(5)
    public void hub_ClientToken_From_Foundation_1() throws Exception {
        /*
        HUB can also get a token from each foundation on behalf of App_1 (Foundation 1)
        This is essentially a "client_token_exchange" grant using client credentials
        This client assertion is signed using HUBs own key
         */
        getClientCredentialsToken(
                "App-1",
                hubUaaApp1AccessToken,
                true,
                foundationOne.zone().getIdentityZone()
        );
    }

    @Test
    @Order(6)
    public void hub_ClientToken_From_Foundation_2() throws Exception {
        /*
        HUB can also get a token from each foundation on behalf of App_1 (Foundation 2)
        This is essentially a "client_token_exchange" grant using client credentials
        This client assertion is signed using HUBs own key
         */
        getClientCredentialsToken(
                "App-1",
                hubUaaApp1AccessToken,
                true,
                foundationOne.zone().getIdentityZone()
        );
    }

    @Test
    @Order(7)
    public void onBoard_Foundation_3() throws Exception {
        /*
        When we onboard a new foundation, Foundation 3,
        we also have to install the mfadmin client in that foundation.
        We use this client to manage clients for App_1 and in the future App_2 etc
         */
        MultiFoundationZoneSeeder foundation3Seeder = new MultiFoundationZoneSeeder(this.applicationContext);
        foundation3Seeder.withDomain("foundation-prod-3")
                .withOidcIdentityProvider(pointToHubUaa -> {
                    pointToHubUaa.setOriginKey(ORIGIN_HUB_UAA);
                    pointToHubUaa.getConfig().setLinkText("OIDC Provider Pointing To: " + hubUaa.domain());
                    pointToHubUaa.getConfig().setTokenKey(getTokenVerificationKey(hubUaa.zone().getIdentityZone()));
                    pointToHubUaa.getConfig().setRelyingPartyId("any-random-id-not-used");
                    pointToHubUaa.getConfig().setRelyingPartySecret(null);
                    pointToHubUaa.getConfig().setIssuer("http://" + hubUaa.zone().getIdentityZone().getSubdomain() + ".localhost:8080/uaa/oauth/token");
                    pointToHubUaa.getConfig().setResponseType("token id_token");
                    pointToHubUaa.getConfig().setStoreCustomAttributes(true);
                    pointToHubUaa.getConfig().setExternalGroupsWhitelist(List.of("ext.*.*"));
                    pointToHubUaa.getConfig().addAttributeMapping("external_groups", "roles");
                    pointToHubUaa.getConfig().addAttributeMapping("user_name", "user_name");
                    pointToHubUaa.getConfig().addAttributeMapping("email", "email");
                    if (pointToHubUaa.getConfig().getAdditionalConfiguration() == null) {
                        pointToHubUaa.getConfig().setAdditionalConfiguration(new HashMap<>());
                    }
                    Map<String, String> originMappings = Map.of(
                            ORIGIN_EXTERNAL_IDP, ORIGIN_FOUNDATION_PRODUCTION,
                            OriginKeys.UAA, OriginKeys.UAA
                    );
                    pointToHubUaa.getConfig().getAdditionalConfiguration().put(CONFIG_ORIGIN_OVERRIDE, originMappings );
                    return pointToHubUaa;
                })
                .withClient(client -> {
                    client.setClientId("mfadmin");
                    client.setScope(List.of("uaa.none"));
                    client.setAutoApproveScopes(client.getScope());
                    client.setAuthorizedGrantTypes(List.of(GRANT_TYPE_CLIENT_CREDENTIALS));
                    client.setAuthorities(List.of(new SimpleGrantedAuthority("clients.admin")));
                    client.setClientSecret("mfadminclientsecret");
                    return client;
                })
                .seed(this.mockMvc);

        this.foundationThree = new FoundationUaaServer(FoundationType.PRODUCTION, foundation3Seeder);

        IdentityZone zone = foundationThree.zone().getIdentityZone();
        adminClientTokens.put(
                zone.getId(),
                getClientCredentialsToken(
                        "mfadmin",
                        "mfadminclientsecret",
                        false,
                        zone
                )
        );
    }

    @Test
    @Order(8)
    public void createApp_1_in_Foundation_3() throws Exception {
        /*
        Once Foundation 3 has been onboarded, we can create App_1 the
        same way we did for Foundation 1 and 2
         */
        ClientDetailsCreation foundationApp1Client = new ClientDetailsCreation();
        foundationApp1Client.setClientId("App-1");
        foundationApp1Client.setAuthorizedGrantTypes(Arrays.asList(GRANT_TYPE_CLIENT_CREDENTIALS));
        foundationApp1Client.setAuthorities(Arrays.asList(new SimpleGrantedAuthority("scim.read")));
        foundationApp1Client.setScope(Collections.singletonList("uaa.none"));
        foundationApp1Client.setClientSecret(UUID.randomUUID().toString());
        foundationApp1Client.setJsonWebKeySet(
                /*
                The App_1 client has a public key for the client
                 */
                generatePublicJWKSetString(false, clientKey)
        );
        /*
        In addition to the public key, we also configure a JWT credential to trust HUB UAA
         */
        foundationApp1Client.setClientJwtConfig(
                JsonUtils.writeValueAsString(List.of(hubJwtClientCredential))
        );
        String foundationApp1ClientJson = JsonUtils.writeValueAsString(foundationApp1Client);

        IdentityZone zone = foundationThree.zone().getIdentityZone();
        adminToken = adminClientTokens.get(zone.getId());
        mockMvc.perform(MockMvcRequestBuilders.post("/oauth/clients")
                        .header("Host", zone.getSubdomain() + ".localhost")
                        .header("Authorization", "Bearer " + adminToken)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(foundationApp1ClientJson))
                .andDo(print())
                .andExpect(status().isCreated());
        Map<String, Object> federatedJwtCredentials = Map.of(
                "client_id", foundationApp1Client.getClientId(),
                "sub", hubJwtClientCredential.getSubject(),
                "aud", hubJwtClientCredential.getAudience(),
                "iss", hubJwtClientCredential.getIssuer(),
                "changeMode", "ADD"
        );
        mockMvc.perform(MockMvcRequestBuilders.put("/oauth/clients/{client_id}/clientjwt", foundationApp1Client.getClientId())
                        .header("Host", zone.getSubdomain() + ".localhost")
                        .header("Authorization", "Bearer " + adminToken)
                        .characterEncoding(StandardCharsets.UTF_8)
                        .accept(APPLICATION_JSON)
                        .contentType(APPLICATION_JSON)
                        .content(JsonUtils.writeValueAsString(federatedJwtCredentials)))
                .andDo(print())
                .andExpect(status().isOk());
    }


    @Test
    @Order(9)
    public void clientToken_From_Foundation_3() throws Exception {
        /*
        The client can get a token directly from Foundation 3
         */
        getClientCredentialsToken(
                null,
                clientAssertion(
                        foundationThree.zone().getIdentityZone().getSubdomain(),
                        "App-1",
                        clientKey
                ),
                true,
                foundationThree.zone().getIdentityZone()
        );
    }

    @Test
    @Order(10)
    public void hub_clientToken_From_Foundation_3() throws Exception {
        /*
        HUB can also get a token from Foundation 3
         */
        getClientCredentialsToken(
                "App-1",
                hubUaaApp1AccessToken,
                true,
                foundationThree.zone().getIdentityZone()
        );
    }

    @Test
    @Order(11)
    public void print_HUB_App_1_Client() throws Exception {
        IdentityZone zone = hubUaa.zone().getIdentityZone();
        String token = this.adminClientTokens.get(
                zone.getId()
        );

        this.mockMvc.perform(
                        MockMvcRequestBuilders.get("/oauth/clients/App-1")
                                .header("Host", zone.getSubdomain()+ ".localhost")
                                .header("Authorization", "Bearer " + token)
                                .accept(APPLICATION_JSON)
                                .characterEncoding(StandardCharsets.UTF_8)
                )
                .andDo(print())
                .andExpect(status().isOk());
    }

    @Test
    @Order(12)
    public void print_Foundation_App_1_Client() throws Exception {
        IdentityZone zone = foundationOne.zone().getIdentityZone();
        String token = this.adminClientTokens.get(
                zone.getId()
        );

        this.mockMvc.perform(
                        MockMvcRequestBuilders.get("/oauth/clients/App-1")
                                .header("Host", zone.getSubdomain()+ ".localhost")
                                .header("Authorization", "Bearer " + token)
                                .accept(APPLICATION_JSON)
                                .characterEncoding(StandardCharsets.UTF_8)
                )
                .andDo(print())
                .andExpect(status().isOk());
    }

    static String clientAssertion(
            String subdomain,
            String clientId,
            ECKey key
    ) throws Exception {
        String sub = clientId;
        String audience = "http://" + subdomain + ".localhost:8080/uaa/oauth/token";
        Claims claims = new Claims();
        claims.setAud(Collections.singletonList(audience));
        claims.setSub(sub);
        claims.setIss(sub);
        claims.setJti(UUID.randomUUID().toString().replace("-", ""));
        claims.setIat((int) Instant.now().minusSeconds(120).getEpochSecond());
        claims.setExp(Instant.now().plusSeconds(300).getEpochSecond());
        KeyInfo signingKeyInfo = new KeyInfo(key.getKeyID(), toPemFormat(key), audience);
        return signingKeyInfo.verifierCertificate().isPresent() ?
                JwtHelper.encodePlusX5t(claims.getClaimMap(), signingKeyInfo, signingKeyInfo.verifierCertificate().orElseThrow()).getEncoded() :
                JwtHelper.encode(claims.getClaimMap(), signingKeyInfo).getEncoded();
    }

    static String toPemFormat(ECKey key) throws JOSEException {
        return "-----BEGIN PRIVATE KEY-----\n" +
                Base64.getMimeEncoder().encodeToString(key.toPrivateKey().getEncoded()) +
                "\n-----END PRIVATE KEY-----" +
                "\n-----BEGIN PUBLIC KEY-----\n" +
                Base64.getMimeEncoder().encodeToString(key.toPublicKey().getEncoded()) +
                "\n-----END PUBLIC KEY-----\n";

    }

    static ECKey generateES256Key(String keyId) throws Exception {
        return new ECKeyGenerator(Curve.P_256)
                .keyUse(KeyUse.SIGNATURE)
                .keyID(keyId)
                .generate();
    }

    static String generatePublicJWKSetString(boolean escape, JWK... keys) throws Exception {
        JWKSet jwkSet = new JWKSet(
                Arrays.asList(keys)
                        .stream()
                        .map(JWK::toPublicJWK)
                        .toList()
        );
        String json = jwkSet.toString(true);
        if (escape) {
            json = JsonUtils.writeValueAsString(json);
        }
        return json;
    }

    String getClientCredentialsToken(
            String clientId,
            String clientCredential,
            boolean isClientAssertion,
            IdentityZone zone
    ) throws Exception{

        MockHttpServletRequestBuilder clientCredentalsGrant = post("/oauth/token")
                .header("Host", zone.getSubdomain() + ".localhost")
                .accept(APPLICATION_JSON)
                .contentType(APPLICATION_FORM_URLENCODED)
                .characterEncoding(StandardCharsets.UTF_8)
                .param(GRANT_TYPE, GRANT_TYPE_CLIENT_CREDENTIALS)
                .param(CLIENT_ID, clientId);
        if (isClientAssertion) {
            clientCredentalsGrant = clientCredentalsGrant
                    .param("client_assertion", clientCredential)
                    .param("client_assertion_type", JwtClientAuthentication.GRANT_TYPE);
        } else {
            clientCredentalsGrant = clientCredentalsGrant
                    .param("client_secret", clientCredential);
        }
        ResultActions pclientCredentalsGrantResult = this.mockMvc.perform(clientCredentalsGrant)
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(jsonPath(".access_token").isNotEmpty());

        return JsonUtils.readValueAsMap(pclientCredentalsGrantResult.andReturn().getResponse().getContentAsString())
                .get("access_token").toString();
    }
}
