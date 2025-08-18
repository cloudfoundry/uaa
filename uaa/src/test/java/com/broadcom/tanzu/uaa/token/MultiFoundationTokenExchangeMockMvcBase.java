package com.broadcom.tanzu.uaa.token;

import org.apache.commons.codec.binary.Base64;
import org.cloudfoundry.identity.uaa.client.ClientJwtConfiguration;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.mock.token.AbstractTokenMockMvcTests;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.oauth.KeyInfo;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoBuilder;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoService;
import org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils;
import org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKey;
import org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKeySet;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtClientAuthentication;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtHelper;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.cloudfoundry.identity.uaa.oauth.token.Claims;
import org.cloudfoundry.identity.uaa.oauth.token.TokenConstants;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.UaaIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.scim.ScimUserProvisioning;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.springframework.context.ApplicationContext;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.ResultActions;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;

import java.time.Instant;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static com.broadcom.tanzu.uaa.token.TokenExchangeAuthenticationManager.CONFIG_ORIGIN_OVERRIDE;
import static org.cloudfoundry.identity.uaa.oauth.TokenTestSupport.GRANT_TYPE;
import static org.cloudfoundry.identity.uaa.oauth.jwk.RsaJsonWebKeyTestUtils.SAMPLE_RSA_PRIVATE_KEY;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_JWT_BEARER;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_PASSWORD;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_REFRESH_TOKEN;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_TOKEN_EXCHANGE;
import static org.springframework.http.MediaType.APPLICATION_FORM_URLENCODED;
import static org.springframework.http.MediaType.APPLICATION_JSON;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.util.StringUtils.hasText;

public abstract class MultiFoundationTokenExchangeMockMvcBase extends AbstractTokenMockMvcTests {
    public static final String ORIGIN_FOUNDATION_STAGING = "external-found-staging";
    public static final String ORIGIN_FOUNDATION_PRODUCTION = "external-found-prod";
    public static final String ORIGIN_HUB_UAA = "hub-uaa";
    public static final String EXTERNAL_IDP_CLIENT_ID = "external-idp-client";
    public static final String EXTERNAL_IDP_USER_OPERATOR = "operator";
    public static final String EXTERNAL_IDP_USER_DEVELOPER = "developer";
    public static final String EXTERNAL_IDP_USER_OBSERVER = "observer";
    public static final String ORIGIN_EXTERNAL_IDP = "external-idp";


    enum ClientAuthType {
        BASIC, FORM, CLIENT_ASSERTION
    }

    enum FoundationType {
        STAGING, PRODUCTION
    }

    private MultiFoundationZoneSeeder externalIdpSeeder;
    private MultiFoundationZoneSeeder hubSeeder;
    private MultiFoundationZoneSeeder foundationStagingSeeder;
    private MultiFoundationZoneSeeder foundationProdSeeder;

    @BeforeEach
    public void setupZoneSeeders(ApplicationContext applicationContext) {
        this.externalIdpSeeder = new MultiFoundationZoneSeeder(applicationContext);
        this.hubSeeder= new MultiFoundationZoneSeeder(applicationContext);
        this.foundationStagingSeeder = new MultiFoundationZoneSeeder(applicationContext);
        this.foundationProdSeeder = new MultiFoundationZoneSeeder(applicationContext);
    }

    @AfterEach
    public void deleteAllCreatedZones() {
        this.externalIdpSeeder.destroy();
        this.hubSeeder.destroy();
        this.foundationStagingSeeder.destroy();
        this.foundationProdSeeder.destroy();
    }

    public record ExternalIdpServer(
            MultiFoundationZoneSeeder seeder
    ) {
        public String domain() {
            return seeder.getDomain();
        }

        public MockMvcUtils.IdentityZoneCreationResult zone() {
            return seeder.getIdentityZone();
        }

        public ClientDetails client() {
            return seeder.getClientById(EXTERNAL_IDP_CLIENT_ID);
        }

        public ScimUser user(String prefix) {
            return seeder.getUserByPrefix(prefix);
        }

        public ScimUser getDeveloper() {
            return user(EXTERNAL_IDP_USER_DEVELOPER);
        }

        public ScimUser getOperator() {
            return user(EXTERNAL_IDP_USER_OPERATOR);
        }

        public ScimUser getObserver() {
            return user(EXTERNAL_IDP_USER_OBSERVER);
        }
    }

    public record HubUaaServer(
            MultiFoundationZoneSeeder seeder
    ) {
        public String domain() {
            return seeder.getDomain();
        }

        public MockMvcUtils.IdentityZoneCreationResult zone() {
            return seeder.getIdentityZone();
        }

        public ClientDetails client() {
            return seeder.getClientById("hub-uaa-client");
        }

        public ScimUser user(String prefix) {
            return seeder.getUserByPrefix(prefix);
        }

        public ScimUser getDeveloper() {
            return user(EXTERNAL_IDP_USER_DEVELOPER);
        }

        public ScimUser getOperator() {
            return user(EXTERNAL_IDP_USER_OPERATOR);
        }

        public ScimUser getObserver() {
            return user(EXTERNAL_IDP_USER_OBSERVER);
        }

        public IdentityProvider<OIDCIdentityProviderDefinition> externalIdentityProvider() {
            return seeder.getOidcIdentityProvider(ORIGIN_EXTERNAL_IDP);
        }
    }

    public record FoundationUaaServer(
            FoundationType type,
            MultiFoundationZoneSeeder seeder
    ) {
        public String domain() {
            return seeder.getDomain();
        }

        public MockMvcUtils.IdentityZoneCreationResult zone() {
            return seeder.getIdentityZone();
        }

        public ClientDetails client() {
            return type == FoundationType.PRODUCTION ?
                    seeder.getClientById("foundation-prod-client") :
                    seeder.getClientById("foundation-staging-client");

        }

        public IdentityProvider<OIDCIdentityProviderDefinition> hubUaaIdentityProvider() {
            return seeder.getOidcIdentityProvider(ORIGIN_HUB_UAA);
        }

        public IdentityProvider<OIDCIdentityProviderDefinition> externalIdentityProvider() {
            return seeder.getOidcIdentityProvider(ORIGIN_EXTERNAL_IDP);
        }

    }

    public record UserTokens(
            String userName,
            Map<String, Object> tokens
    ){}

    public record MultiFoundationLandscape(
            ExternalIdpServer externalIdentityProvider,
            Map<String, UserTokens> externalIdpTokens,
            HubUaaServer hubUaa,
            Map<String, UserTokens> hubUaaTokens,
            FoundationUaaServer foundationProductionUaa,
            FoundationUaaServer foundationStagingUaa

    ) {
        public Map<String, Object> hubUaaTokens(String userName) {
            return hubUaaTokens().get(userName).tokens();
        }

        public Map<String, Object> externalIdpTokens(String userName) {
            return externalIdpTokens().get(userName).tokens();
        }
    }

    MultiFoundationLandscape getOidcIdpMultiFoundationLandscape() throws Exception {
        //simulate an external IDP -as a UAA zone
        externalIdpSeeder = externalIdpSeeder
                .withDomain(ORIGIN_EXTERNAL_IDP)
                //internal user IDP origin="uaa"
                .withUaaIdentityProvider(provider -> provider)
                //client to do a password grant at external IDP
                .withClient(client -> {
                    client.setClientId(EXTERNAL_IDP_CLIENT_ID);
                    client.setScope(List.of(
                            "openid", "profile", "email", "phone", "roles",
                            "user_attributes", "ext.*.*")
                    );
                    client.setAuthorizedGrantTypes(List.of("password", "refresh_token"));
                    return client;
                })
                //developer user has external groups -> ext.grp.dev and ext.grp.obs
                .withUserWhoBelongsToGroups(
                        user -> {
                            user.setUserName(user.getUserName().replace("user-", "developer-"));
                            return user;
                            },
                        List.of("ext.grp.dev", "ext.grp.obs", "openid", "profile", "email", "phone", "roles", "user_attributes")
                )
                //operator user has external groups -> ext.grp.admin
                .withUserWhoBelongsToGroups(
                        user -> {
                            user.setUserName(user.getUserName().replace("user-", "operator-"));
                            return user;
                        },
                        List.of("ext.grp.adm", "openid", "profile", "email", "phone", "roles", "user_attributes")
                )
                //observer user has external groups -> ext.grp.obs
                .withUserWhoBelongsToGroups(
                        user -> {
                            user.setUserName(user.getUserName().replace("user-", "observer-"));
                            return user;
                        },
                        List.of("ext.grp.obs", "openid", "profile", "email", "phone", "roles", "user_attributes")
                )
                .seed(this.mockMvc);
        ExternalIdpServer externalIdp = new ExternalIdpServer(externalIdpSeeder);

        //create HUB UAA - can only authenticate with external IDP (single IDP)
        hubSeeder = hubSeeder.withDomain("hub")
                //no internal user store on hub-uaa
                .withUaaIdentityProvider(p -> {
                    UaaIdentityProviderDefinition config = p.getConfig();
                    config.setDisableInternalUserManagement(true);
                    p.setConfig(config);
                    return p;
                })
                //create an IDP pointing to the third party provider origin=external-idp
                .withOidcIdentityProvider(pointToExternalIdp -> {
                    pointToExternalIdp.getConfig().setLinkText("OIDC Provider Pointing To: " + externalIdp.domain());
                    pointToExternalIdp.setOriginKey(ORIGIN_EXTERNAL_IDP);
                    pointToExternalIdp.getConfig().setTokenKey(getTokenVerificationKey(externalIdp.zone().getIdentityZone()));
                    pointToExternalIdp.getConfig().setRelyingPartyId(externalIdp.client().getClientId());
                    pointToExternalIdp.getConfig().setRelyingPartySecret(externalIdp.client().getClientSecret());
                    pointToExternalIdp.getConfig().setIssuer("http://" + externalIdp.zone().getIdentityZone().getSubdomain() + ".localhost:8080/uaa/oauth/token");
                    pointToExternalIdp.getConfig().setResponseType("token");
                    pointToExternalIdp.getConfig().setStoreCustomAttributes(true);
                    pointToExternalIdp.getConfig().setExternalGroupsWhitelist(List.of("ext.*.*"));
                    pointToExternalIdp.getConfig().addAttributeMapping("external_groups", "scope");
                    pointToExternalIdp.getConfig().addAttributeMapping("user_name", "user_name");
                    pointToExternalIdp.getConfig().addAttributeMapping("email", "email");
                    return pointToExternalIdp;
                })
                //the hub-uaa has different mappings than the foundation uaa
                .mapExternalGroup("hub.admin", "ext.grp.adm", ORIGIN_EXTERNAL_IDP)
                .mapExternalGroup("hub.developer", "ext.grp.dev", ORIGIN_EXTERNAL_IDP)
                .mapExternalGroup("hub.observer", "ext.grp.obs", ORIGIN_EXTERNAL_IDP)
                .withClient(client -> {
                    client.setClientId("hub-uaa-client");
                    client.setScope(List.of(
                            "openid", "profile", "email", "phone", "roles",
                            "user_attributes",
                            "hub.*")
                    );
                    client.setAutoApproveScopes(client.getScope());
                    client.setAuthorizedGrantTypes(List.of(TokenConstants.GRANT_TYPE_JWT_BEARER, GRANT_TYPE_PASSWORD));
                    return client;
                })
                //developer internal user has groups -> hub.developer and hub.observer
                .withUserWhoBelongsToGroups(
                        user -> {
                            user.setUserName(user.getUserName().replace("user-", "internal-u1-"));
                            return user;
                        },
                        List.of("hub.developer", "hub.observer", "openid", "profile", "email", "phone", "roles", "user_attributes")
                )
                .withUserWhoBelongsToGroups(
                        user -> {
                            user.setUserName(user.getUserName().replace("user-", "internal-u2-"));
                            return user;
                        },
                        List.of("hub.developer", "hub.observer", "openid", "profile", "email", "phone", "roles", "user_attributes")
                )
                .seed(this.mockMvc);

        HubUaaServer hubUaaServer = new HubUaaServer(hubSeeder);

        //create production foundation UAA
        foundationProdSeeder = foundationProdSeeder.withDomain("foundation-prod")
                .withUaaIdentityProvider(p -> {
                    p.getConfig().setDisableInternalUserManagement(true);
                    return p;
                })
                //the foundation-uaa already has an IDP configured to the third party IDP
                .withOidcIdentityProvider(pointToExternalIdp -> {
                    pointToExternalIdp.setOriginKey(ORIGIN_FOUNDATION_PRODUCTION);
                    pointToExternalIdp.getConfig().setLinkText("OIDC Provider Pointing To: " + externalIdp.domain());
                    pointToExternalIdp.getConfig().setTokenKey(getTokenVerificationKey(externalIdp.zone().getIdentityZone()));
                    pointToExternalIdp.getConfig().setRelyingPartyId(externalIdp.client().getClientId());
                    pointToExternalIdp.getConfig().setRelyingPartySecret(externalIdp.client().getClientSecret());
                    pointToExternalIdp.getConfig().setIssuer("http://" + externalIdp.zone().getIdentityZone().getSubdomain() + ".localhost:8080/uaa/oauth/token");
                    pointToExternalIdp.getConfig().setResponseType("token id_token");
                    pointToExternalIdp.getConfig().setStoreCustomAttributes(true);
                    pointToExternalIdp.getConfig().setExternalGroupsWhitelist(List.of("ext.*.*"));
                    pointToExternalIdp.getConfig().addAttributeMapping("external_groups", "scope");
                    pointToExternalIdp.getConfig().addAttributeMapping("user_name", "user_name");
                    pointToExternalIdp.getConfig().addAttributeMapping("email", "email");
                    return pointToExternalIdp;
                })
                //production mappings to external IDP
                .mapExternalGroup("cc.admin", "ext.grp.adm", ORIGIN_FOUNDATION_PRODUCTION)
                .mapExternalGroup("cc.read", "ext.grp.adm", ORIGIN_FOUNDATION_PRODUCTION)
                .mapExternalGroup("cc.write", "ext.grp.adm", ORIGIN_FOUNDATION_PRODUCTION)
                .mapExternalGroup("cc.read", "ext.grp.dev", ORIGIN_FOUNDATION_PRODUCTION)
                .mapExternalGroup("cc.read", "ext.grp.obs", ORIGIN_FOUNDATION_PRODUCTION)
                //we add an IDP so that foundation can validate JWT tokens with the hub-uaa
                //this is how token exchange validates the incoming subject_token
                .withOidcIdentityProvider(pointToHubUaa -> {
                    pointToHubUaa.setOriginKey(ORIGIN_HUB_UAA);
                    pointToHubUaa.getConfig().setLinkText("OIDC Provider Pointing To: " + hubUaaServer.domain());
                    pointToHubUaa.getConfig().setTokenKey(getTokenVerificationKey(hubUaaServer.zone().getIdentityZone()));
                    pointToHubUaa.getConfig().setRelyingPartyId("any-random-id-not-used");
                    pointToHubUaa.getConfig().setRelyingPartySecret(null);
                    pointToHubUaa.getConfig().setIssuer("http://" + hubUaaServer.zone().getIdentityZone().getSubdomain() + ".localhost:8080/uaa/oauth/token");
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
                //production mappings to external-idp
                .mapExternalGroup("cc.admin", "ext.grp.adm", ORIGIN_FOUNDATION_PRODUCTION)
                .mapExternalGroup("cc.read", "ext.grp.adm", ORIGIN_FOUNDATION_PRODUCTION)
                .mapExternalGroup("cc.write", "ext.grp.adm", ORIGIN_FOUNDATION_PRODUCTION)
                .mapExternalGroup("cc.read", "ext.grp.dev", ORIGIN_FOUNDATION_PRODUCTION)
                .mapExternalGroup("cc.read", "ext.grp.obs", ORIGIN_FOUNDATION_PRODUCTION)
                .withClient(client -> {
                    client.setClientId("foundation-prod-client");
                    client.setScope(List.of(
                            "openid", "profile", "email", "phone", "roles",
                            "user_attributes",
                            "cc.admin", "cc.write", "cc.read")
                    );
                    client.setAutoApproveScopes(client.getScope());
                    client.setAuthorizedGrantTypes(List.of(TokenConstants.GRANT_TYPE_TOKEN_EXCHANGE, GRANT_TYPE_REFRESH_TOKEN));
                    JsonWebKeySet<JsonWebKey> jwkKeySet = new JsonWebKeySet<>(List.of(getJsonWebKey()));
                    ClientJwtConfiguration jwtConfiguration = new ClientJwtConfiguration(null, jwkKeySet);
                    client.setClientJwtConfig(JsonUtils.writeValueAsString(jwtConfiguration));
                    return client;
                })
                //create a user in foundation that has the same username in prod
                .withUserWhoBelongsToGroups(
                        user -> {
                            user.setUserName("internal-u2-hub");
                            return user;
                        },
                        List.of("hub.developer", "hub.observer", "openid", "profile", "email", "phone", "roles", "user_attributes")
                )
                .seed(this.mockMvc);
        FoundationUaaServer foundationProdServer = new FoundationUaaServer(FoundationType.PRODUCTION, foundationProdSeeder);


        //create staging foundation UAA
        foundationStagingSeeder = foundationStagingSeeder.withDomain("foundation-staging")
                .withUaaIdentityProvider(p -> {
                    p.getConfig().setDisableInternalUserManagement(true);
                    return p;
                })
                //the foundation-uaa already has an IDP configured to the third party IDP
                .withOidcIdentityProvider(pointToExternalIdp -> {
                    pointToExternalIdp.setOriginKey(ORIGIN_FOUNDATION_STAGING);
                    pointToExternalIdp.getConfig().setLinkText("OIDC Provider Pointing To: " + externalIdp.domain());
                    pointToExternalIdp.getConfig().setTokenKey(getTokenVerificationKey(externalIdp.zone().getIdentityZone()));
                    pointToExternalIdp.getConfig().setRelyingPartyId(externalIdp.client().getClientId());
                    pointToExternalIdp.getConfig().setRelyingPartySecret(externalIdp.client().getClientSecret());
                    pointToExternalIdp.getConfig().setIssuer("http://" + externalIdp.zone().getIdentityZone().getSubdomain() + ".localhost:8080/uaa/oauth/token");
                    pointToExternalIdp.getConfig().setResponseType("token id_token");
                    pointToExternalIdp.getConfig().setStoreCustomAttributes(true);
                    pointToExternalIdp.getConfig().setExternalGroupsWhitelist(List.of("ext.*.*"));
                    pointToExternalIdp.getConfig().addAttributeMapping("external_groups", "scope");
                    pointToExternalIdp.getConfig().addAttributeMapping("user_name", "user_name");
                    pointToExternalIdp.getConfig().addAttributeMapping("email", "email");
                    return pointToExternalIdp;
                })
                //staging mappings to external IDP - different from production mappings
                .mapExternalGroup("cc.admin", "ext.grp.adm", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.read", "ext.grp.adm", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.write", "ext.grp.adm", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.read", "ext.grp.dev", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.write", "ext.grp.dev", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.read", "ext.grp.obs", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.write", "ext.grp.obs", ORIGIN_FOUNDATION_STAGING)
                //we add an IDP so that foundation can validate JWT tokens with the hub-uaa
                //this is how token exchange validates the incoming subject_token
                .withOidcIdentityProvider(pointToHubUaa -> {
                    pointToHubUaa.setOriginKey(ORIGIN_HUB_UAA);
                    pointToHubUaa.getConfig().setLinkText("OIDC Provider Pointing To: " + hubUaaServer.domain());
                    pointToHubUaa.getConfig().setTokenKey(getTokenVerificationKey(hubUaaServer.zone().getIdentityZone()));
                    pointToHubUaa.getConfig().setRelyingPartyId("any-random-id-not-used");
                    pointToHubUaa.getConfig().setRelyingPartySecret(null);
                    pointToHubUaa.getConfig().setIssuer("http://" + hubUaaServer.zone().getIdentityZone().getSubdomain() + ".localhost:8080/uaa/oauth/token");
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
                            ORIGIN_EXTERNAL_IDP, ORIGIN_FOUNDATION_STAGING,
                            OriginKeys.UAA, OriginKeys.UAA
                    );
                    pointToHubUaa.getConfig().getAdditionalConfiguration().put(CONFIG_ORIGIN_OVERRIDE, originMappings );
                    return pointToHubUaa;
                })
                //staging mappings to external-idp
                .mapExternalGroup("cc.admin", "ext.grp.adm", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.read", "ext.grp.adm", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.write", "ext.grp.adm", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.read", "ext.grp.dev", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.write", "ext.grp.dev", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.read", "ext.grp.obs", ORIGIN_FOUNDATION_STAGING)
                .mapExternalGroup("cc.write", "ext.grp.obs", ORIGIN_FOUNDATION_STAGING)
                .withClient(client -> {
                    client.setClientId("foundation-staging-client");
                    client.setScope(List.of(
                            "openid", "profile", "email", "phone", "roles",
                            "user_attributes",
                            "cc.admin", "cc.write", "cc.read")
                    );
                    client.setAutoApproveScopes(client.getScope());
                    client.setAuthorizedGrantTypes(List.of(TokenConstants.GRANT_TYPE_TOKEN_EXCHANGE, GRANT_TYPE_REFRESH_TOKEN));
                    JsonWebKeySet<JsonWebKey> jwkKeySet = new JsonWebKeySet<>(List.of(getJsonWebKey()));
                    ClientJwtConfiguration jwtConfiguration = new ClientJwtConfiguration(null, jwkKeySet);
                    client.setClientJwtConfig(JsonUtils.writeValueAsString(jwtConfiguration));
                    return client;
                })
                .seed(this.mockMvc);
        FoundationUaaServer foundationStagingServer = new FoundationUaaServer(FoundationType.STAGING, foundationStagingSeeder);

        Map<String, UserTokens> hubUserTokens = new HashMap<>();
        Map<String, UserTokens> externalIdpUserTokens = new HashMap<>();
        for (ScimUser user : List.of(externalIdp.getDeveloper(), externalIdp.getOperator(), externalIdp.getObserver())) {
            //get tokens from third party provider, in this case an UAA with an internal user store
            //STEP 3 and STEP 4 in
            // https://docs.google.com/document/d/1wjFACC3MHNRZFYRV2pxRC3nIAAUgvxv5Hka3ohbDRIY/edit?tab=t.0#heading=h.uyww4uye0ans

            String externalIdpTokenResult = mockMvc.perform(
                            post("/oauth/token")
                                    .header("Host", externalIdp.zone().getIdentityZone().getSubdomain() + ".localhost")
                                    .param("client_id", externalIdp.client().getClientId())
                                    .param("client_secret", externalIdp.client().getClientSecret())
                                    .param(OAuth2Utils.GRANT_TYPE, GRANT_TYPE_PASSWORD)
                                    .param("username", user.getUserName())
                                    .param("password", user.getPassword())
                                    .param("response_type", "token id_token refresh_token")
                                    .accept(APPLICATION_JSON)
                                    .contentType(APPLICATION_FORM_URLENCODED))
                    .andDo(print())
                    .andExpect(status().isOk())
                    .andExpect(jsonPath("$.access_token").isNotEmpty())
                    .andExpect(jsonPath("$.id_token").isNotEmpty())
                    .andExpect(jsonPath("$.refresh_token").isNotEmpty())
                    .andReturn().getResponse().getContentAsString();
            Map<String, Object> externalIdpTokens = JsonUtils.readValueAsMap(externalIdpTokenResult);

            //do a JWT bearer grant on hub UAA, this results in access_token(hub)
            //Simulate STEP 2 and STEP 5 in
            //https://docs.google.com/document/d/1wjFACC3MHNRZFYRV2pxRC3nIAAUgvxv5Hka3ohbDRIY/edit?tab=t.0#heading=h.uyww4uye0ans
            //Get tokens from the HUB UAA that can be exchanged later
            Map<String, Object> hubTokens = performJWTBearerGrantForJWT(
                    hubUaaServer.zone().getIdentityZone(),
                    hubUaaServer.client(),
                    (String) externalIdpTokens.get("access_token")
            );
            externalIdpUserTokens.put(user.getUserName(), new UserTokens(user.getUserName(), externalIdpTokens));
            hubUserTokens.put(user.getUserName(), new UserTokens(user.getUserName(), hubTokens));
        }


        return new MultiFoundationLandscape(
                externalIdp,
                externalIdpUserTokens,
                hubUaaServer,
                hubUserTokens,
                foundationProdServer,
                foundationStagingServer
        );
    }

    public ScimUser createUser(ScimUser user, IdentityZone zone) {
        IdentityZoneHolder.set(zone);
        try {
            return webApplicationContext.getBean(ScimUserProvisioning.class).createUser(user, SECRET, IdentityZoneHolder.get().getId());
        } finally {
            IdentityZoneHolder.clear();
        }
    }

    Map<String, Object> performJWTBearerGrantForJWT(IdentityZone theZone, ClientDetails client, String assertion) throws Exception {
        MockHttpServletRequestBuilder jwtBearerGrant = post("/oauth/token")
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                .param("client_id", client.getClientId())
                .param("client_secret", client.getClientSecret())
                .param(GRANT_TYPE, GRANT_TYPE_JWT_BEARER)
                .param(TokenConstants.REQUEST_TOKEN_FORMAT, TokenConstants.TokenFormat.JWT.getStringValue())
                .param("response_type", "token id_token")
                .param("assertion", assertion);
        if (hasText(theZone.getSubdomain())) {
            jwtBearerGrant = jwtBearerGrant.header("Host", theZone.getSubdomain() + ".localhost");
        }
        String tokenResponse = mockMvc.perform(jwtBearerGrant)
                .andDo(print())
                .andExpect(jsonPath("$.access_token").isNotEmpty())
                .andReturn()
                .getResponse()
                .getContentAsString();
        return JsonUtils.readValueAsMap(tokenResponse);
    }

    ResultActions performTokenExchangeGrantForJWT(
            IdentityZone theZone,
            String subjectToken,
            String subjectTokenType,
            String requestTokenType,
            String audience,
            String scope,
            ClientDetails client,
            ClientAuthType clientAuthType,
            String responseTypes
    ) throws Exception {

        MockHttpServletRequestBuilder tokenExchange = post("/oauth/token")
                .header(HttpHeaders.ACCEPT, MediaType.APPLICATION_JSON_VALUE)
                .header(HttpHeaders.CONTENT_TYPE, MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                .param(GRANT_TYPE, GRANT_TYPE_TOKEN_EXCHANGE)
                .param("subject_token", subjectToken)
                .param("subject_token_type", subjectTokenType)
                .param("requested_token_type", requestTokenType)
                .param("audience", audience)
                .param("scope", scope)
                .param("token_format", "jwt")
                ;
        switch (clientAuthType) {
            case BASIC -> {
                String authHeader = new String(Base64.encodeBase64((client.getClientId()+":"+client.getClientSecret()).getBytes()));
                tokenExchange = tokenExchange
                        .header("Authorization", "Basic " + authHeader)
                        .param("client_id", client.getClientId());
                break;
            }
            case FORM -> {
                tokenExchange = tokenExchange
                        .param("client_id", client.getClientId())
                        .param("client_secret", client.getClientSecret());
                break;
            }
            case CLIENT_ASSERTION -> {
                String clientAssertion = getClientAssertion(theZone, "http://some.url", (UaaClientDetails) client);
                tokenExchange = tokenExchange
                        .param("client_assertion", clientAssertion)
                        .param("client_assertion_type", JwtClientAuthentication.GRANT_TYPE);
                break;
            }
        }
        if (hasText(theZone.getSubdomain())) {
            tokenExchange = tokenExchange.header("Host", theZone.getSubdomain() + ".localhost");
        }
        if (hasText(responseTypes)) {
            tokenExchange = tokenExchange.param("response_type", responseTypes);
        }
        return mockMvc.perform(tokenExchange)
                .andDo(print());
    }

    KeyInfo getPrivateKey(String issuer) {
        return KeyInfoBuilder.build("id", SAMPLE_RSA_PRIVATE_KEY, issuer);
    }
    JsonWebKey getJsonWebKey() {
        String ISSUER = "http://localhost:8080/uaa/oauth/token";

        return new JsonWebKey(getPrivateKey(ISSUER).getJwkMap()).setKid("id");
    }

    String getClientAssertion(IdentityZone zone, String issuer, UaaClientDetails client) {
        String sub = client.getClientId();
        String audience = "http://" + zone.getSubdomain() + ".localhost:8080/uaa/oauth/token";
        ClientJwtConfiguration clientJwtConfiguration = JsonUtils.readValue(
                client.getClientJwtConfig(),
                ClientJwtConfiguration.class
        );
        Claims claims = new Claims();
        claims.setAud(Collections.singletonList(audience));
        claims.setSub(sub);
        claims.setIss(sub);
        claims.setJti(UUID.randomUUID().toString().replace("-", ""));
        claims.setIat((int) Instant.now().minusSeconds(120).getEpochSecond());
        claims.setExp(Instant.now().plusSeconds(300).getEpochSecond());
        JsonWebKey jsonWebKey = clientJwtConfiguration.getJwkSet().getKeys().get(0);
        KeyInfo signingKeyInfo = getPrivateKey(issuer);
        return signingKeyInfo.verifierCertificate().isPresent() ?
                JwtHelper.encodePlusX5t(claims.getClaimMap(), signingKeyInfo, signingKeyInfo.verifierCertificate().orElseThrow()).getEncoded() :
                JwtHelper.encode(claims.getClaimMap(), signingKeyInfo).getEncoded();

    }

    String getTokenVerificationKey(IdentityZone zone) {
        IdentityZoneHolder.set(zone);
        try {
            return new KeyInfoService("https://someurl").getActiveKey().verifierKey();
        } finally {
            IdentityZoneHolder.clear();
        }
    }
}
