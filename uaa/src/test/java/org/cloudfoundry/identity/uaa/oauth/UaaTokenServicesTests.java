package org.cloudfoundry.identity.uaa.oauth;

import tools.jackson.core.type.TypeReference;
import com.google.common.collect.Lists;
import com.google.common.collect.Maps;
import com.google.common.collect.Sets;
import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Configurator;
import org.assertj.core.api.InstanceOfAssertFactories;
import org.cloudfoundry.identity.uaa.DefaultTestContext;
import org.cloudfoundry.identity.uaa.approval.Approval;
import org.cloudfoundry.identity.uaa.approval.JdbcApprovalStore;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthentication;
import org.cloudfoundry.identity.uaa.authentication.UaaPrincipal;
import org.cloudfoundry.identity.uaa.client.InvalidClientDetailsException;
import org.cloudfoundry.identity.uaa.client.TlsClientAuthConfiguration;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.oauth.common.OAuth2AccessToken;
import org.cloudfoundry.identity.uaa.oauth.jwt.Jwt;
import org.cloudfoundry.identity.uaa.oauth.jwt.JwtHelper;
import org.cloudfoundry.identity.uaa.oauth.tls.MtlsClaimsEnhancer;
import org.cloudfoundry.identity.uaa.oauth.tls.TlsClientAuthentication;
import org.cloudfoundry.identity.uaa.oauth.openid.IdTokenClaimEnhancer;
import org.cloudfoundry.identity.uaa.oauth.openid.IdTokenEnhancer;
import org.cloudfoundry.identity.uaa.oauth.provider.AuthorizationRequest;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetailsService;
import org.cloudfoundry.identity.uaa.oauth.provider.OAuth2Authentication;
import org.cloudfoundry.identity.uaa.oauth.provider.OAuth2Request;
import org.cloudfoundry.identity.uaa.oauth.provider.TokenRequest;
import org.cloudfoundry.identity.uaa.oauth.refresh.CompositeExpiringOAuth2RefreshToken;
import org.cloudfoundry.identity.uaa.oauth.refresh.RefreshTokenCreator;
import org.cloudfoundry.identity.uaa.oauth.refresh.RefreshTokenRequestData;
import org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants;
import org.cloudfoundry.identity.uaa.oauth.token.CompositeToken;
import org.cloudfoundry.identity.uaa.oauth.token.TokenClaims;
import org.cloudfoundry.identity.uaa.provider.NoSuchClientException;
import org.cloudfoundry.identity.uaa.user.JdbcUaaUserDatabase;
import org.cloudfoundry.identity.uaa.user.UaaUser;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.util.TimeService;
import org.cloudfoundry.identity.uaa.util.UaaTokenUtils;
import org.cloudfoundry.identity.uaa.zone.MultitenantClientServices;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.TestPropertySource;

import java.time.Instant;
import java.time.LocalDate;
import java.time.LocalTime;
import java.time.Month;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Date;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;

import static org.apache.logging.log4j.Level.DEBUG;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.cloudfoundry.identity.uaa.oauth.TokenTestSupport.GRANT_TYPE;
import static org.cloudfoundry.identity.uaa.oauth.TokenTestSupport.ISSUER_URI;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.CLIENT_AUTH_NONE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_AUTHORIZATION_CODE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_CLIENT_CREDENTIALS;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_IMPLICIT;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_PASSWORD;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_REFRESH_TOKEN;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_TOKEN_EXCHANGE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.ISSUED_TOKEN_TYPE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.TOKEN_TYPE_ACCESS;
import static org.junit.jupiter.api.Assumptions.assumeTrue;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

@DisplayName("Uaa Token Services Tests")
@DefaultTestContext
@TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa", "jwt.token.refresh.format=jwt"})
class UaaTokenServicesTests {
    @Autowired
    private UaaTokenServices tokenServices;

    private String clientId = "jku_test";
    private static final String CLIENT_SCOPES = "openid,oauth.approvals,user_attributes";

    @Autowired
    private JdbcUaaUserDatabase jdbcUaaUserDatabase;
    @Autowired
    private MultitenantClientServices jdbcClientDetailsService;

    @Nested
    class WithAdminTokenNetworkPolicy {
        @Autowired
        private AdminTokenNetworkPolicy originalPolicy;
        @Autowired
        private RefreshTokenCreator refreshTokenCreator;

        @BeforeEach
        void enablePolicy() {
            tokenServices.setAdminTokenNetworkPolicy(new AdminTokenNetworkPolicy(
                    new org.cloudfoundry.identity.uaa.UaaProperties.AdminTokenNetworkPolicy(
                            true, List.of("192.0.2.0/24"), List.of())));
        }

        @AfterEach
        void restorePolicy() {
            tokenServices.setAdminTokenNetworkPolicy(originalPolicy);
            tokenServices.setUaaTokenEnhancers(List.of());
            org.springframework.web.context.request.RequestContextHolder.resetRequestAttributes();
        }

        @ParameterizedTest
        @ValueSource(strings = {GRANT_TYPE_PASSWORD, GRANT_TYPE_AUTHORIZATION_CODE, GRANT_TYPE_IMPLICIT, GRANT_TYPE_TOKEN_EXCHANGE})
        void deniesAdministrativeUserGrantsButPreservesOrdinaryTokens(String grantType) {
            AuthorizationRequest admin = constructAuthorizationRequest(clientId, grantType, "uaa.admin");
            assertThatThrownBy(() -> tokenServices.createAccessToken(constructUserAuthenticationFromAuthzRequest(admin, "admin", "uaa")))
                    .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
            AuthorizationRequest ordinary = constructAuthorizationRequest(clientId, grantType, "openid");
            assertThat(tokenServices.createAccessToken(constructUserAuthenticationFromAuthzRequest(ordinary, "admin", "uaa"))).isNotNull();
        }

        @Test
        void allowsAdministrativeIssuanceFromCurrentAllowedRequest() {
            org.springframework.mock.web.MockHttpServletRequest request = new org.springframework.mock.web.MockHttpServletRequest();
            request.setRemoteAddr("192.0.2.10");
            org.springframework.web.context.request.RequestContextHolder.setRequestAttributes(
                    new org.springframework.web.context.request.ServletRequestAttributes(request));
            AuthorizationRequest admin = constructAuthorizationRequest(clientId, GRANT_TYPE_PASSWORD, "uaa.admin");
            assertThat(tokenServices.createAccessToken(constructUserAuthenticationFromAuthzRequest(admin, "admin", "uaa"))).isNotNull();
        }

        @Test
        void deniesDownscopedClientCredentialsWhenAuthoritiesRemainAdministrative() {
            AuthorizationRequest request = constructAuthorizationRequest("admin", GRANT_TYPE_CLIENT_CREDENTIALS, "openid");
            assertThatThrownBy(() -> tokenServices.createAccessToken(new OAuth2Authentication(request.createOAuth2Request(), null)))
                    .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        }

        @Test
        void deniesRefreshWithRetainedAdministrativeScopesEvenWhenDownscoped() {
            String refreshClientId = "network-policy-" + java.util.UUID.randomUUID();
            UaaClientDetails client = new UaaClientDetails(jdbcClientDetailsService.loadClientByClientId(clientId));
            client.setClientId(refreshClientId);
            client.setScope(Set.of("openid", "uaa.admin"));
            jdbcClientDetailsService.addClientDetails(client);
            try {
                RefreshTokenRequestData data = new RefreshTokenRequestData(
                        GRANT_TYPE_AUTHORIZATION_CODE, Set.of("openid", "uaa.admin"), null, "",
                        Set.of(refreshClientId), refreshClientId, false, new Date(), null, Map.of());
                var refresh = refreshTokenCreator.createRefreshToken(jdbcUaaUserDatabase.retrieveUserByName("admin", "uaa"),
                        data, null, System.currentTimeMillis());
                assertThatThrownBy(() -> tokenServices.refreshAccessToken(refresh.getValue(),
                        new TokenRequest(Map.of(), refreshClientId, List.of("openid"), GRANT_TYPE_REFRESH_TOKEN)))
                        .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
            } finally {
                jdbcClientDetailsService.removeClientDetails(refreshClientId);
            }
        }

        @Test
        void checksFinalClaimsAfterEnhancerOverrides() {
            UaaTokenEnhancer enhancer = new UaaTokenEnhancer() {
                @Override
                public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                    return Map.of();
                }

                @Override
                public Set<String> getLateOverrideClaims() {
                    return Set.of("scope");
                }

                @Override
                public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                    return Map.of("scope", List.of("cloud_controller.admin"));
                }
            };
            tokenServices.setUaaTokenEnhancers(List.of(enhancer));
            AuthorizationRequest ordinary = constructAuthorizationRequest(clientId, GRANT_TYPE_PASSWORD, "openid");
            assertThatThrownBy(() -> tokenServices.createAccessToken(constructUserAuthenticationFromAuthzRequest(ordinary, "admin", "uaa")))
                    .isInstanceOf(org.springframework.security.access.AccessDeniedException.class);
        }
    }

    @Nested
    @DisplayName("when performing a token exchange")
    @DefaultTestContext
    class WhenPerformingATokenExchange {
        private String requestedScope;

        @BeforeEach
        void setupRequest() {
            requestedScope = "openid";
            assumeTrue(waitForClient(clientId, 3), "Test client jku_test not up yet");
        }

        @DisplayName("issued_token_type is set")
        @Test
        void issuedTokenTypeIsSet() {
            AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, GRANT_TYPE_TOKEN_EXCHANGE, requestedScope);

            OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

            CompositeToken accessToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);

            String issuedTokenType = (String) accessToken.getAdditionalInformation().get(ISSUED_TOKEN_TYPE);
            assertThat(issuedTokenType)
                    .isNotNull()
                    .isEqualTo(TOKEN_TYPE_ACCESS);
        }
    }

    @Nested
    @DisplayName("when building an id token")
    @DefaultTestContext
    @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa"})
    class WhenRequestingAnIdToken {
        private String requestedScope;

        @BeforeEach
        void setupRequest() {
            requestedScope = "openid";
            assumeTrue(waitForClient(clientId, 3), "Test client jku_test not up yet");
        }

        @DisplayName("id token should contain jku header")
        @Test
        void ensureJKUHeaderIsSetWhenBuildingAnIdToken() {
            AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, GRANT_TYPE_PASSWORD, requestedScope);

            OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

            CompositeToken accessToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);

            Jwt jwtToken = JwtHelper.decode(accessToken.getIdTokenValue());
            assertThat(jwtToken.getHeader().getJku()).isEqualTo("https://uaa.some.test.domain.com:555/uaa/token_keys");
        }

        @DisplayName("ensureIdToken Returned when Client Has OpenId Scope and Scope=OpenId withGrantType")
        @ParameterizedTest
        @ValueSource(strings = {GRANT_TYPE_PASSWORD, GRANT_TYPE_AUTHORIZATION_CODE, GRANT_TYPE_IMPLICIT})
        void ensureIdTokenReturned_withGrantType(String grantType) {
            AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, grantType, requestedScope);

            OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

            CompositeToken accessToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);

            assertThat(accessToken.getIdTokenValue()).isNotNull();
            JwtHelper.decode(accessToken.getIdTokenValue());
        }

        @Nested
        @DisplayName("when the user doesn't request the 'openid' scope")
        @DefaultTestContext
        @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa"})
        class WhenUserDoesntRequestOpenIdScope {
            private final List<String> logEvents = new ArrayList<>();
            private AbstractAppender appender;
            private Level originalLevel;

            @BeforeEach
            void addLoggerAppender() {
                appender = new AbstractAppender("", null, null) {
                    @Override
                    public void append(LogEvent event) {
                        logEvents.add(event.getMessage().getFormattedMessage());
                    }
                };
                appender.start();

                LoggerContext context = (LoggerContext) LogManager.getContext(false);
                originalLevel = context.getRootLogger().getLevel();
                Configurator.setRootLevel(DEBUG);
                context.getRootLogger().addAppender(appender);
            }

            @AfterEach
            void removeAppender() {
                LoggerContext context = (LoggerContext) LogManager.getContext(false);
                if (appender != null) {
                    context.getRootLogger().removeAppender(appender);
                }
                Configurator.setRootLevel(originalLevel);
            }

            @BeforeEach
            void setupRequest() {
                requestedScope = "uaa.admin";
            }

            @DisplayName("id token should not be returned")
            @ParameterizedTest
            @ValueSource(strings = {GRANT_TYPE_PASSWORD, GRANT_TYPE_AUTHORIZATION_CODE, GRANT_TYPE_IMPLICIT})
            void ensureAnIdTokenIsNotReturned(String grantType) {
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, grantType, requestedScope);

                OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

                CompositeToken accessToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);
                // id token is not returned, and a useful log message is printed
                assertThat(accessToken.getIdTokenValue()).isNull();
                assertThat(logEvents).as("Useful log message").contains("an ID token was requested but 'openid' is missing from the requested scopes");
            }
        }

        @Nested
        @DisplayName("when multiple token enhancers are provided")
        @DefaultTestContext
        @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa"})
        class WhenMultipleTokenEnhancersAreProvided {

            @DisplayName("claims from all enhancers are merged into the token")
            @ParameterizedTest
            @ValueSource(strings = {GRANT_TYPE_PASSWORD, GRANT_TYPE_AUTHORIZATION_CODE})
            void claimsAreMerged(String grantType) {
                UaaTokenEnhancer enhancer1 = new UaaTokenEnhancer() {
                    @Override
                    public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                        return Map.of();
                    }

                    @Override
                    public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                        return Map.of("claim1", "value1");
                    }
                };

                UaaTokenEnhancer enhancer2 = new UaaTokenEnhancer() {
                    @Override
                    public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                        return Map.of();
                    }

                    @Override
                    public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                        return Map.of("claim2", "value2");
                    }
                };

                tokenServices.setUaaTokenEnhancers(Arrays.asList(enhancer1, enhancer2));

                try {
                    AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, grantType, "openid", "user_attributes");
                    OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

                    CompositeToken accessToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);
                    
                    String jwt = accessToken.getValue();
                    Jwt parsedToken = JwtHelper.decode(jwt);
                    Map<String, Object> claims = JsonUtils.readValue(parsedToken.getClaims(), new TypeReference<Map<String, Object>>() {});

                    assertThat(claims)
                            .containsEntry("claim1", "value1")
                            .containsEntry("claim2", "value2");
                } finally {
                    tokenServices.setUaaTokenEnhancers(new ArrayList<>());
                }
            }

            @DisplayName("claims are passed to subsequent enhancers")
            @ParameterizedTest
            @ValueSource(strings = {GRANT_TYPE_PASSWORD, GRANT_TYPE_AUTHORIZATION_CODE})
            void claimsArePassedToSubsequentEnhancers(String grantType) {
                UaaTokenEnhancer enhancer1 = new UaaTokenEnhancer() {
                    @Override
                    public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                        return Map.of();
                    }

                    @Override
                    public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                        return Map.of("claim1", "value1");
                    }
                };

                UaaTokenEnhancer enhancer2 = new UaaTokenEnhancer() {
                    @Override
                    public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                        return Map.of();
                    }

                    @Override
                    public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                        if (claims.containsKey("claim1")) {
                            return Map.of("claim2", claims.get("claim1") + "_modified");
                        }
                        return Map.of("claim2", "value2");
                    }
                };

                tokenServices.setUaaTokenEnhancers(Arrays.asList(enhancer1, enhancer2));

                try {
                    AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, grantType, "openid", "user_attributes");
                    OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

                    CompositeToken accessToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);

                    String jwt = accessToken.getValue();
                    Jwt parsedToken = JwtHelper.decode(jwt);
                    Map<String, Object> claims = JsonUtils.readValue(parsedToken.getClaims(), new TypeReference<Map<String, Object>>() {});

                    assertThat(claims)
                            .containsEntry("claim1", "value1")
                            .containsEntry("claim2", "value1_modified");
                } finally {
                    tokenServices.setUaaTokenEnhancers(new ArrayList<>());
                }
            }

            @DisplayName("claims from later enhancers override claims from earlier enhancers")
            @ParameterizedTest
            @ValueSource(strings = {GRANT_TYPE_PASSWORD, GRANT_TYPE_AUTHORIZATION_CODE})
            void claimsAreOverriddenBySubsequentEnhancers(String grantType) {
                UaaTokenEnhancer enhancer1 = new UaaTokenEnhancer() {
                    @Override
                    public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                        return Map.of();
                    }

                    @Override
                    public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                        return Map.of("shared_claim", "original_value");
                    }
                };

                UaaTokenEnhancer enhancer2 = new UaaTokenEnhancer() {
                    @Override
                    public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                        return Map.of();
                    }

                    @Override
                    public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                        return Map.of("shared_claim", "overridden_value");
                    }
                };

                tokenServices.setUaaTokenEnhancers(Arrays.asList(enhancer1, enhancer2));

                try {
                    AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, grantType, "openid", "user_attributes");
                    OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

                    CompositeToken accessToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);

                    String jwt = accessToken.getValue();
                    Jwt parsedToken = JwtHelper.decode(jwt);
                    Map<String, Object> claims = JsonUtils.readValue(parsedToken.getClaims(), new TypeReference<Map<String, Object>>() {});

                    assertThat(claims).containsEntry("shared_claim", "overridden_value");
                } finally {
                    tokenServices.setUaaTokenEnhancers(new ArrayList<>());
                }
            }
        }

        @Nested
        @DisplayName("when the hasn't approved the 'openid' scope")
        @DefaultTestContext
        @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa"})
        class WhenUserHasNotApprovedOpenIdScope {

            @Autowired
            private JdbcApprovalStore jdbcApprovalStore;

            @BeforeEach
            void setupRequest() {
                clientId = "jku_test_without_autoapprove";

                Approval approvedNonOpenIdScope = new Approval().setUserId("admin").setScope("oauth.approvals").setClientId(clientId).setExpiresAt(Date.from(Instant.now().plus(1, ChronoUnit.DAYS))).setStatus(Approval.ApprovalStatus.APPROVED);
                jdbcApprovalStore.addApproval(approvedNonOpenIdScope, "uaa");
            }

            @AfterEach
            void resetUserApproval() {
                jdbcApprovalStore.deleteByUser("admin", "uaa");
            }

            @DisplayName("id token should not be returned")
            @ParameterizedTest
            @ValueSource(strings = {GRANT_TYPE_AUTHORIZATION_CODE, GRANT_TYPE_IMPLICIT})
            void ensureAnIdTokenIsNotReturned(String grantType) {
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, grantType, requestedScope);

                OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

                CompositeToken accessToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);
                assertThat(accessToken.getIdTokenValue()).isNull();
            }

            @DisplayName("id token should returned when grant type is password")
            @Test
            void ensureAnIdTokenIsReturned() {
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, GRANT_TYPE_PASSWORD, requestedScope);

                OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

                CompositeToken accessToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);
                assertThat(accessToken.getIdTokenValue()).isNotNull();
            }
        }
    }

    @Test
    void ensureJKUHeaderIsSetWhenBuildingAnAccessToken() {
        AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, GRANT_TYPE_CLIENT_CREDENTIALS, CLIENT_SCOPES.split(","));

        OAuth2Authentication authentication = new OAuth2Authentication(authorizationRequest.createOAuth2Request(), null);

        OAuth2AccessToken accessToken = tokenServices.createAccessToken(authentication);

        Jwt decode = JwtHelper.decode(accessToken.getValue());
        assertThat(decode.getHeader().getJku()).isEqualTo("https://uaa.some.test.domain.com:555/uaa/token_keys");
    }

    @Test
    void ensureJKUHeaderIsSetWhenBuildingARefreshToken() {
        AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, GRANT_TYPE_PASSWORD, "oauth.approvals");

        OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

        CompositeToken accessToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);

        Jwt jwtToken = JwtHelper.decode(accessToken.getRefreshToken().getValue());
        assertThat(jwtToken.getHeader().getJku()).isEqualTo("https://uaa.some.test.domain.com:555/uaa/token_keys");
    }

    @Nested
    @DisplayName("when performing the refresh grant type")
    @DefaultTestContext
    @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa", "jwt.token.refresh.rotate=true"})
    @DirtiesContext
    class WhenRefreshGrant {
        @Autowired
        private RefreshTokenCreator refreshTokenCreator;
        @Autowired
        private KeyInfoService keyInfoService;

        private CompositeExpiringOAuth2RefreshToken refreshToken;

        @AfterEach
        void cleanup() {
            SecurityContextHolder.clearContext();
        }

        @Test
        void inactiveMtlsEnhancerDoesNotCopyRefreshOnlyClaimsIntoAccessTokens() {
            assertThat(waitForClient("jku_test", 5)).as("refresh client fixture must exist").isTrue();
            TlsClientAuthentication noCertificate = mock(TlsClientAuthentication.class);
            tokenServices.setUaaTokenEnhancers(List.of(new MtlsClaimsEnhancer(
                    noCertificate,
                    jdbcClientDetailsService,
                    new org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManagerImpl())));
            try {
                RefreshTokenRequestData data = new RefreshTokenRequestData(
                        GRANT_TYPE_AUTHORIZATION_CODE, Sets.newHashSet("openid", "user_attributes"), null, "",
                        Sets.newHashSet(""), "jku_test", false, new Date(), null,
                        Map.of(ClaimConstants.CLIENT_AUTH_METHOD, CLIENT_AUTH_NONE, "refresh_only_marker", "private"));
                var user = jdbcUaaUserDatabase.retrieveUserByName("admin", "uaa");
                refreshToken = refreshTokenCreator.createRefreshToken(user, data, null, System.currentTimeMillis());
                assertThat(UaaTokenUtils.getClaims(refreshToken.getValue(), Map.class))
                        .containsEntry("refresh_only_marker", "private");
                OAuth2Authentication authentication = mock(OAuth2Authentication.class);
                OAuth2Request request = mock(OAuth2Request.class);
                when(authentication.getOAuth2Request()).thenReturn(request);
                when(request.getExtensions()).thenReturn(Map.of(ClaimConstants.CLIENT_AUTH_METHOD, CLIENT_AUTH_NONE));
                SecurityContextHolder.getContext().setAuthentication(authentication);
                var token = tokenServices.refreshAccessToken(refreshToken.getValue(),
                        new TokenRequest(new HashMap<>(), "jku_test", List.of("openid"), GRANT_TYPE_REFRESH_TOKEN));
                assertThat(UaaTokenUtils.getClaims(token.getValue(), Map.class))
                        .containsEntry(ClaimConstants.SCOPE, List.of("openid"))
                        .doesNotContainKeys("refresh_only_marker", "cnf");
            } finally {
                tokenServices.setUaaTokenEnhancers(new ArrayList<>());
            }
        }

        @Test
        void happyCase() {
            assumeTrue(waitForClient("jku_test", 5), "Test client needs to be setup for this test");
            RefreshTokenRequestData refreshTokenRequestData = new RefreshTokenRequestData(
                    GRANT_TYPE_AUTHORIZATION_CODE,
                    Sets.newHashSet("openid", "user_attributes"),
                    null,
                    "",
                    Sets.newHashSet(""),
                    "jku_test",
                    false,
                    new Date(),
                    null,
                    Map.of(ClaimConstants.CLIENT_AUTH_METHOD, CLIENT_AUTH_NONE)
            );
            UaaUser uaaUser = jdbcUaaUserDatabase.retrieveUserByName("admin", "uaa");
            refreshToken = refreshTokenCreator.createRefreshToken(uaaUser, refreshTokenRequestData, null, System.currentTimeMillis());
            assertThat(refreshToken).isNotNull();
            OAuth2Authentication authentication = mock(OAuth2Authentication.class);
            SecurityContextHolder.getContext().setAuthentication(authentication);
            OAuth2Request auth2Request = mock(OAuth2Request.class);
            when(authentication.getOAuth2Request()).thenReturn(auth2Request);
            when(auth2Request.getExtensions()).thenReturn(Map.of(ClaimConstants.CLIENT_AUTH_METHOD, CLIENT_AUTH_NONE));
            OAuth2AccessToken refreshedToken = tokenServices.refreshAccessToken(this.refreshToken.getValue(), new TokenRequest(new HashMap<>(), "jku_test", Lists.newArrayList("openid", "user_attributes"), GRANT_TYPE_REFRESH_TOKEN));

            assertThat(refreshedToken).isNotNull();
            Map<String, Object> claims = UaaTokenUtils.getClaims(refreshedToken.getValue(), Map.class);
            assertThat(claims).containsEntry(ClaimConstants.CLIENT_AUTH_METHOD, CLIENT_AUTH_NONE);
        }

        /**
         * The mTLS enhancer is active in every zone that enables mTLS, but it only contributes to tokens issued
         * at /oauth/mtls/token, which never returns a refresh token. Its presence must not change what an
         * ordinary client's refreshed access token contains.
         */
        @Test
        void anActiveMtlsEnhancerDoesNotChangeRefreshedAccessTokens() {
            assumeTrue(waitForClient("jku_test", 5), "Test client needs to be setup for this test");
            TlsClientAuthentication mtlsOn = mock(TlsClientAuthentication.class);
            when(mtlsOn.isMtlsEnabled()).thenReturn(true);
            MtlsClaimsEnhancer mtlsEnhancer = new MtlsClaimsEnhancer(
                    mtlsOn,
                    mock(ClientDetailsService.class),
                    new org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManagerImpl());
            assertThat(mtlsEnhancer.isEnabled()).isTrue();
            try {
                Map<String, Object> withoutEnhancer = refreshedClaimsWith(List.of());
                Map<String, Object> withMtlsEnhancer = refreshedClaimsWith(List.of(mtlsEnhancer));

                assertThat(withMtlsEnhancer)
                        .as("enabling mTLS in a zone must not change refreshed access tokens of other clients")
                        .containsOnlyKeys(withoutEnhancer.keySet());
            } finally {
                tokenServices.setUaaTokenEnhancers(new ArrayList<>());
            }
        }

        /** Pins develop's behaviour for deployments that register their own enhancer, so the fix stays narrow. */
        @Test
        void aCustomEnhancerStillReceivesRefreshTokenClaimsOnTheRefreshedAccessToken() {
            assumeTrue(waitForClient("jku_test", 5), "Test client needs to be setup for this test");
            try {
                Map<String, Object> claims = refreshedClaimsWith(List.of(new UaaTokenEnhancer() {
                    @Override
                    public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                        return Map.of();
                    }

                    @Override
                    public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                        return new HashMap<>();
                    }
                }));

                assertThat(claims).containsEntry(ClaimConstants.AMR, List.of("pwd"))
                        .containsEntry("ext_custom", "v")
                        .doesNotContainKey(ClaimConstants.GRANTED_SCOPES);
            } finally {
                tokenServices.setUaaTokenEnhancers(new ArrayList<>());
            }
        }

        private Map<String, Object> refreshedClaimsWith(List<UaaTokenEnhancer> enhancers) {
            tokenServices.setUaaTokenEnhancers(enhancers);
            RefreshTokenRequestData refreshTokenRequestData = new RefreshTokenRequestData(
                    GRANT_TYPE_AUTHORIZATION_CODE,
                    Sets.newHashSet("openid", "user_attributes"),
                    Sets.newHashSet("pwd"),
                    "",
                    Sets.newHashSet(""),
                    "jku_test",
                    false,
                    new Date(1_700_000_000_000L),
                    Sets.newHashSet("urn:example:acr"),
                    Map.of(ClaimConstants.CLIENT_AUTH_METHOD, CLIENT_AUTH_NONE, "ext_custom", "v")
            );
            UaaUser uaaUser = jdbcUaaUserDatabase.retrieveUserByName("admin", "uaa");
            CompositeExpiringOAuth2RefreshToken issued =
                    refreshTokenCreator.createRefreshToken(uaaUser, refreshTokenRequestData, null, System.currentTimeMillis());
            OAuth2Authentication authentication = mock(OAuth2Authentication.class);
            SecurityContextHolder.getContext().setAuthentication(authentication);
            OAuth2Request auth2Request = mock(OAuth2Request.class);
            when(authentication.getOAuth2Request()).thenReturn(auth2Request);
            when(auth2Request.getExtensions()).thenReturn(Map.of(ClaimConstants.CLIENT_AUTH_METHOD, CLIENT_AUTH_NONE));
            OAuth2AccessToken refreshed = tokenServices.refreshAccessToken(issued.getValue(),
                    new TokenRequest(new HashMap<>(), "jku_test", Lists.newArrayList("openid"), GRANT_TYPE_REFRESH_TOKEN));
            return UaaTokenUtils.getClaims(refreshed.getValue(), Map.class);
        }

        @Test
        @DisplayName("an access token issued by a refresh does not carry granted_scopes")
        void refreshedAccessTokenDoesNotCarryGrantedScopes() {
            assumeTrue(waitForClient("jku_test", 5), "Test client needs to be setup for this test");
            // The claim copy only runs when the enhancer list is non-empty (see below), and stock UAA
            // registers no enhancer, so register one for the duration of the test. Without it this
            // test would pass whether or not GRANTED_SCOPES is filtered.
            tokenServices.setUaaTokenEnhancers(List.of(new UaaTokenEnhancer() {
                @Override
                public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                    return Map.of();
                }

                @Override
                public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                    return new HashMap<>();
                }
            }));
            try {
                // The refresh token is minted for the FULL consented scope set...
                RefreshTokenRequestData refreshTokenRequestData = new RefreshTokenRequestData(
                        GRANT_TYPE_AUTHORIZATION_CODE,
                        Sets.newHashSet("openid", "user_attributes"),
                        null,
                        "",
                        Sets.newHashSet(""),
                        "jku_test",
                        false,
                        new Date(),
                        null,
                        Map.of(ClaimConstants.CLIENT_AUTH_METHOD, CLIENT_AUTH_NONE)
                );
                UaaUser uaaUser = jdbcUaaUserDatabase.retrieveUserByName("admin", "uaa");
                refreshToken = refreshTokenCreator.createRefreshToken(uaaUser, refreshTokenRequestData, null, System.currentTimeMillis());
                assertThat(refreshToken).isNotNull();
                OAuth2Authentication authentication = mock(OAuth2Authentication.class);
                SecurityContextHolder.getContext().setAuthentication(authentication);
                OAuth2Request auth2Request = mock(OAuth2Request.class);
                when(authentication.getOAuth2Request()).thenReturn(auth2Request);
                when(auth2Request.getExtensions()).thenReturn(Map.of(ClaimConstants.CLIENT_AUTH_METHOD, CLIENT_AUTH_NONE));

                // ...and this refresh requests a narrower scope, "openid" only.
                OAuth2AccessToken refreshedToken = tokenServices.refreshAccessToken(
                        this.refreshToken.getValue(),
                        new TokenRequest(new HashMap<>(), "jku_test",
                                Lists.newArrayList("openid"), GRANT_TYPE_REFRESH_TOKEN));

                assertThat(refreshedToken).isNotNull();
                Map<String, Object> claims = UaaTokenUtils.getClaims(refreshedToken.getValue(), Map.class);
                assertThat(claims).containsEntry(ClaimConstants.SCOPE, Lists.newArrayList("openid"));

                // UaaTokenServices states the invariant itself at the `refreshTokenClaims.remove(
                // GRANTED_SCOPES)` call: "granted_scopes claim should not be present in an access
                // token". That removal runs AFTER the copy loop in getAdditionalRootClaims(), so on its
                // own it has no effect; GRANTED_SCOPES being in NON_ADDITIONAL_ROOT_CLAIMS is what keeps
                // it out of the copy.
                //
                // The whole block is guarded by `if (!uaaTokenEnhancers.isEmpty())`, so without this
                // filter any deployment that registers an enhancer copies
                // granted_scopes=[openid, user_attributes] onto the access token as well.
                assertThat(claims)
                        .as("granted_scopes belongs on the refresh token only")
                        .doesNotContainKey(ClaimConstants.GRANTED_SCOPES);
            } finally {
                tokenServices.setUaaTokenEnhancers(new ArrayList<>());
            }
        }

        /**
         * Refresh token with only client_id (no cid) is accepted and exchange succeeds.
         * Legacy or external tokens may omit the cid claim; we fall back to client_id.
         */
        @Test
        void refreshAccessToken_succeedsWhenRefreshTokenHasClientIdButNoCid() {
            assumeTrue(waitForClient("jku_test", 5), "Test client needs to be setup for this test");
            RefreshTokenRequestData refreshTokenRequestData = new RefreshTokenRequestData(
                    GRANT_TYPE_AUTHORIZATION_CODE,
                    Sets.newHashSet("openid", "user_attributes"),
                    null,
                    "",
                    Sets.newHashSet(""),
                    "jku_test",
                    false,
                    new Date(),
                    null,
                    null
            );
            UaaUser uaaUser = jdbcUaaUserDatabase.retrieveUserByName("admin", "uaa");
            refreshToken = refreshTokenCreator.createRefreshToken(uaaUser, refreshTokenRequestData, null, System.currentTimeMillis());
            assertThat(refreshToken).isNotNull();
            String refreshTokenJwt = refreshToken.getValue();

            Jwt decoded = JwtHelper.decode(refreshTokenJwt);
            String kid = decoded.getHeader().getKid();
            Map<String, Object> claimsMap = JsonUtils.readValue(decoded.getClaims(), new TypeReference<HashMap<String, Object>>() {
            });
            claimsMap.remove(ClaimConstants.CID);
            assertThat(claimsMap).containsKey(ClaimConstants.CLIENT_ID);

            Map<String, Object> headerMap = new HashMap<>();
            headerMap.put("alg", decoded.getHeader().getAlg());
            headerMap.put("kid", kid);
            headerMap.put("typ", decoded.getHeader().getTyp());
            String refreshTokenWithOnlyClientId = UaaTokenUtils.constructToken(headerMap, claimsMap,
                    keyInfoService.getKey(kid).getSigner());

            OAuth2AccessToken refreshedAccessToken = tokenServices.refreshAccessToken(refreshTokenWithOnlyClientId,
                    new TokenRequest(new HashMap<>(), "jku_test", Lists.newArrayList("openid", "user_attributes"), GRANT_TYPE_REFRESH_TOKEN));

            assertThat(refreshedAccessToken).isNotNull();
            assertThat(refreshedAccessToken.getScope()).containsExactlyInAnyOrder("openid", "user_attributes");
            assertThat(TokenClaims.issuerUri(refreshedAccessToken)).isEqualTo(ISSUER_URI);
        }

        @MethodSource("org.cloudfoundry.identity.uaa.oauth.UaaTokenServicesTests#dates")
        @ParameterizedTest
        void authTime(Date authTimeDate) {
            assumeTrue(waitForClient("jku_test", 5), "Test client needs to be setup for this test");
            RefreshTokenRequestData refreshTokenRequestData = new RefreshTokenRequestData(
                    GRANT_TYPE_AUTHORIZATION_CODE,
                    Sets.newHashSet("openid", "user_attributes"),
                    null,
                    "",
                    Sets.newHashSet(""),
                    "jku_test",
                    false,
                    authTimeDate,
                    null,
                    null
            );
            UaaUser uaaUser = jdbcUaaUserDatabase.retrieveUserByName("admin", "uaa");
            refreshToken = refreshTokenCreator.createRefreshToken(uaaUser, refreshTokenRequestData, null, System.currentTimeMillis());
            assertThat(refreshToken).isNotNull();
            OAuth2AccessToken refreshedToken = tokenServices.refreshAccessToken(this.refreshToken.getValue(), new TokenRequest(new HashMap<>(), "jku_test", Lists.newArrayList("openid", "user_attributes"), GRANT_TYPE_REFRESH_TOKEN));

            assertThat(refreshedToken).isNotNull();
        }

        @Nested
        @DisplayName("when ACR claim is present")
        @DefaultTestContext
        @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa"})
        class WhenAcrClaimIsPresent {

            void setup(Set<String> acrs) {
                RefreshTokenRequestData refreshTokenRequestData = new RefreshTokenRequestData(
                        GRANT_TYPE_AUTHORIZATION_CODE,
                        Sets.newHashSet("openid", "user_attributes"),
                        null,
                        "",
                        Sets.newHashSet(""),
                        "jku_test",
                        false,
                        new Date(),
                        acrs,
                        null
                );
                UaaUser uaaUser = jdbcUaaUserDatabase.retrieveUserByName("admin", "uaa");
                refreshToken = refreshTokenCreator.createRefreshToken(uaaUser, refreshTokenRequestData, null, System.currentTimeMillis());
                assertThat(refreshToken).isNotNull();
            }

            @ParameterizedTest
            @MethodSource("org.cloudfoundry.identity.uaa.oauth.UaaTokenServicesTests#authenticationTestParams")
            @DisplayName("an ID token is returned with ACR claim")
            void happyCase(List<String> acrs) {
                setup(new HashSet<>(acrs));
                assumeTrue(waitForClient("jku_test", 5), "Test client needs to be setup for this test");
                CompositeToken refreshedToken = (CompositeToken) tokenServices.refreshAccessToken(
                        refreshToken.getValue(),
                        new TokenRequest(
                                Maps.newHashMap(), "jku_test", Lists.newArrayList("openid", "user_attributes"), GRANT_TYPE_REFRESH_TOKEN
                        )
                );

                assertThat(refreshedToken).isNotNull();

                Map<String, Object> claims = UaaTokenUtils.getClaims(refreshedToken.getIdTokenValue(), Map.class);
                assertThat(claims)
                        .containsKey(ClaimConstants.ACR)
                        .containsKey(ClaimConstants.ACR);
                assertThat((Map<String, Object>) claims.get(ClaimConstants.ACR)).containsKey("values");
                List<String> values = (List<String>) ((Map<String, Object>) claims.get(ClaimConstants.ACR)).get("values");
                assertThat(values).containsExactlyInAnyOrderElementsOf(acrs);
            }
        }

        @Nested
        @DisplayName("when 'openid' scope was not requested in original token grant")
        @DefaultTestContext
        @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa"})
        class WhenOpenIdScopeNotRequested {
            @ParameterizedTest
            @ValueSource(strings = {GRANT_TYPE_PASSWORD, GRANT_TYPE_AUTHORIZATION_CODE})
            @DisplayName("an ID token is not returned")
            void idTokenNotReturned(String grantType) {
                String nonOpenIdScope = "user_attributes";
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, grantType, nonOpenIdScope);
                OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");
                CompositeToken compositeToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);

                CompositeToken refreshedToken = (CompositeToken) tokenServices.refreshAccessToken(
                        compositeToken.getRefreshToken().getValue(),
                        new TokenRequest(
                                Maps.newHashMap(), "jku_test", null, GRANT_TYPE_REFRESH_TOKEN
                        )
                );

                assertThat(refreshedToken.getIdTokenValue()).isNull();
            }
        }

        @Nested
        @DisplayName("when client does not have 'openid' scope")
        @DefaultTestContext
        @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa"})
        class WhenClientDoesNotHaveOpenIdScope {
            @ParameterizedTest
            @ValueSource(strings = {GRANT_TYPE_PASSWORD, GRANT_TYPE_AUTHORIZATION_CODE})
            @DisplayName("an ID token is not returned")
            void idTokenNotReturned(String grantType) {
                String nonOpenIdScope = "password.write";
                assumeTrue(waitForClient("client_without_openid", 5), "Test client needs to be setup for this test");
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest("client_without_openid", grantType, nonOpenIdScope);
                OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");
                CompositeToken compositeToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);
                assertThat(compositeToken.getIdTokenValue()).isNull();

                CompositeToken refreshedToken = (CompositeToken) tokenServices.refreshAccessToken(
                        compositeToken.getRefreshToken().getValue(),
                        new TokenRequest(
                                Maps.newHashMap(), "client_without_openid", null, GRANT_TYPE_REFRESH_TOKEN
                        )
                );

                assertThat(refreshedToken.getIdTokenValue()).isNull();
            }
        }

        @Nested
        @DisplayName("when scoping down the refresh token to exclude 'openid' scope")
        @DefaultTestContext
        @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa"})
        class WhenScopingDownToExcludeOpenIdScope {
            @ParameterizedTest
            @ValueSource(strings = {GRANT_TYPE_PASSWORD, GRANT_TYPE_AUTHORIZATION_CODE})
            @DisplayName("an ID token is not returned")
            void idTokenNotReturned(String grantType) {
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest("jku_test", grantType, "openid", "user_attributes");
                OAuth2Authentication auth2Authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");
                CompositeToken compositeToken = (CompositeToken) tokenServices.createAccessToken(auth2Authentication);
                assertThat(compositeToken.getIdTokenValue()).isNotNull();

                CompositeToken refreshedToken = (CompositeToken) tokenServices.refreshAccessToken(
                        compositeToken.getRefreshToken().getValue(),
                        new TokenRequest(
                                Maps.newHashMap(), "jku_test", Sets.newHashSet("user_attributes"), GRANT_TYPE_REFRESH_TOKEN
                        )
                );

                assertThat(refreshedToken.getIdTokenValue()).isNull();
            }
        }

        @Nested
        @DisplayName("when AMR claim is present")
        @DefaultTestContext
        @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa"})
        class WhenAmrClaimIsPresent {

            public void setup(List<String> amrs) {
                RefreshTokenRequestData refreshTokenRequestData = new RefreshTokenRequestData(
                        GRANT_TYPE_AUTHORIZATION_CODE,
                        Sets.newHashSet("openid", "user_attributes"),
                        Sets.newHashSet(amrs),
                        null,
                        Sets.newHashSet(""),
                        "jku_test",
                        false,
                        new Date(),
                        null,
                        null
                );
                UaaUser uaaUser = jdbcUaaUserDatabase.retrieveUserByName("admin", "uaa");
                refreshToken = refreshTokenCreator.createRefreshToken(uaaUser, refreshTokenRequestData, null, System.currentTimeMillis());
                assertThat(refreshToken).isNotNull();
            }

            @DisplayName("an ID token is returned with AMR claim")
            @ParameterizedTest
            @MethodSource("org.cloudfoundry.identity.uaa.oauth.UaaTokenServicesTests#authenticationTestParams")
            void happyCase(List<String> amrs) {
                setup(amrs);
                assumeTrue(waitForClient("jku_test", 5), "Test client needs to be setup for this test");
                CompositeToken refreshedToken = (CompositeToken) tokenServices.refreshAccessToken(
                        refreshToken.getValue(),
                        new TokenRequest(Maps.newHashMap(), "jku_test", Lists.newArrayList("openid", "user_attributes"), GRANT_TYPE_REFRESH_TOKEN)
                );
                assertThat(refreshedToken).isNotNull();

                Map<String, Object> claims = UaaTokenUtils.getClaims(refreshedToken.getIdTokenValue(), Map.class);
                assertThat(claims)
                        .containsKey(ClaimConstants.AMR)
                        .containsKey(ClaimConstants.AMR);
                List<String> actualAmrs = (List<String>) claims.get(ClaimConstants.AMR);
                assertThat(actualAmrs).containsExactlyInAnyOrderElementsOf(amrs);
            }
        }
    }

    @Nested
    @DisplayName("when the client was created with refresh_token_validity specified")
    @DefaultTestContext
    @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa"})
    @DirtiesContext
    class WhenRefreshTokenValidityIsSpecified {
        private RefreshTokenRequestData refreshTokenRequestData;
        private UaaUser uaaUser;
        private TokenRequest tokenRequest;

        @Autowired
        private TokenEndpointBuilder tokenEndpointBuilder;
        @Autowired
        private TimeService timeService;
        @Autowired
        private KeyInfoService keyInfoService;

        @BeforeEach
        void init() {
            assumeTrue(waitForClient(clientId, 3), "Test client jku_test not up yet");
            refreshTokenRequestData = new RefreshTokenRequestData(
                    GRANT_TYPE_AUTHORIZATION_CODE,
                    Sets.newHashSet("openid", "user_attributes"),
                    null,
                    "",
                    Sets.newHashSet(""),
                    "jku_test",
                    false,
                    new Date(),
                    null,
                    null
            );
            uaaUser = jdbcUaaUserDatabase.retrieveUserByName("admin", "uaa");
            tokenRequest = new TokenRequest(new HashMap<>(), "jku_test",
                    Lists.newArrayList("openid", "user_attributes"),
                    GRANT_TYPE_REFRESH_TOKEN);
        }

        @ParameterizedTest
        @ValueSource(ints = {3600, 24 * 3600 * 15, Integer.MAX_VALUE})
        void validExpClaim(int validitySeconds) {
            RefreshTokenCreator refreshTokenCreator = createRefreshTokenCreator(
                    validitySeconds);
            CompositeExpiringOAuth2RefreshToken refreshToken =
                    refreshTokenCreator.createRefreshToken(uaaUser,
                            refreshTokenRequestData, null, timeService.getCurrentTimeMillis());
            assertThat(refreshToken).isNotNull();

            OAuth2AccessToken accessToken = tokenServices.refreshAccessToken(
                    refreshToken.getValue(), tokenRequest);
            assertThat(accessToken).isNotNull();
        }

        @ParameterizedTest
        @ValueSource(ints = {-3600, Integer.MIN_VALUE})
        void invalidExpClaim(int validitySeconds) {
            RefreshTokenCreator refreshTokenCreator = createRefreshTokenCreator(
                    validitySeconds);
            CompositeExpiringOAuth2RefreshToken refreshToken =
                    refreshTokenCreator.createRefreshToken(uaaUser,
                            refreshTokenRequestData, null, timeService.getCurrentTimeMillis());
            assertThat(refreshToken).isNotNull();

            // Verifying with generic Exception instead of specific type because
            // refreshAccessToken() throws an Exception of which type is
            // different from the one that is declared in its method signature
            assertThatThrownBy(() ->
                    tokenServices.refreshAccessToken(refreshToken.getValue(),
                            tokenRequest)).asInstanceOf(InstanceOfAssertFactories.throwable(Exception.class));
        }

        private RefreshTokenCreator createRefreshTokenCreator(
                int validitySeconds) {
            TokenValidityResolver tokenValidityResolver =
                    new TokenValidityResolver(
                            new ClientTokenValidity() {
                                public Integer getValiditySeconds(String clientId) {
                                    return validitySeconds;
                                }

                                public Integer getZoneValiditySeconds() {
                                    return 2592000;
                                }
                            }, 2592000, timeService);
            return new RefreshTokenCreator(false, tokenValidityResolver,
                    tokenEndpointBuilder, timeService, keyInfoService);
        }
    }

    @Nested
    @DisplayName("when an id_token enhancer is provided")
    @DefaultTestContext
    @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa", "jwt.token.refresh.format=jwt"})
    class WhenAnIdTokenEnhancerIsProvided {

        @BeforeEach
        void ensureClientIsUp() {
            assumeTrue(waitForClient(clientId, 3), "Test client jku_test not up yet");
        }

        @DisplayName("the enhancer adds a complex auth_info claim to the id_token")
        @ParameterizedTest
        @ValueSource(strings = {GRANT_TYPE_PASSWORD, GRANT_TYPE_AUTHORIZATION_CODE})
        void enhancerAddsAuthInfoClaim(String grantType) {
            IdTokenEnhancer authInfoEnhancer = enhancementContext -> {
                Map<String, Object> authInfo = new HashMap<>();
                authInfo.put("access_token_id", enhancementContext.getAccessTokenClaim("jti"));
                authInfo.put("access_token_expiration", enhancementContext.getAccessTokenClaim("exp"));
                authInfo.put("refresh_token_id", enhancementContext.getRefreshTokenClaim("jti"));
                authInfo.put("refresh_token_expiration", enhancementContext.getRefreshTokenClaim("exp"));
                enhancementContext.setClaim("auth_info", authInfo);
            };
            tokenServices.setIdTokenClaimEnhancer(new IdTokenClaimEnhancer(List.of(authInfoEnhancer), false));

            try {
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, grantType, "openid");
                OAuth2Authentication authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

                CompositeToken token = (CompositeToken) tokenServices.createAccessToken(authentication);

                Map<String, Object> idClaims = decodeClaims(token.getIdTokenValue());
                assertThat(idClaims).containsKey("auth_info");

                @SuppressWarnings("unchecked")
                Map<String, Object> authInfo = (Map<String, Object>) idClaims.get("auth_info");
                assertThat(authInfo).containsKeys(
                        "access_token_id", "access_token_expiration", "refresh_token_id", "refresh_token_expiration");

                // access-token linkage is real: the claim equals the issued access token's jti
                Map<String, Object> accessClaims = decodeClaims(token.getValue());
                assertThat(authInfo.get("access_token_id")).isEqualTo(accessClaims.get("jti"));
                assertThat(authInfo.get("access_token_expiration")).isNotNull();

                // refresh-token linkage: the claim equals the issued refresh token's jti.
                // NOTE: this drives the remaining wiring change -- createCompositeToken currently passes
                // additionalRootClaims as the refresh-token claims, which does NOT contain the refresh
                // token's own jti/exp. Feed the issued refresh token's real claims to the context to
                // make these two assertions pass.
                assertThat(token.getRefreshToken()).isNotNull();
                Map<String, Object> refreshClaims = decodeClaims(token.getRefreshToken().getValue());
                assertThat(authInfo.get("refresh_token_id")).isEqualTo(refreshClaims.get("jti"));
                assertThat(authInfo.get("refresh_token_expiration")).isNotNull();
            } finally {
                tokenServices.setIdTokenClaimEnhancer(IdTokenClaimEnhancer.noOp());
            }
        }

        @DisplayName("the enhancer receives empty refresh token claims when no refresh token is issued")
        @Test
        void enhancerReceivesEmptyRefreshTokenClaimsWhenNoneIssued() {
            IdTokenEnhancer authInfoEnhancer = enhancementContext -> {
                enhancementContext.setClaim("refresh_token_claims_size", enhancementContext.getRefreshTokenClaims().size());
            };
            tokenServices.setIdTokenClaimEnhancer(new IdTokenClaimEnhancer(List.of(authInfoEnhancer), false));

            try {
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest(clientId, GRANT_TYPE_IMPLICIT, "openid");
                OAuth2Authentication authentication = constructUserAuthenticationFromAuthzRequest(authorizationRequest, "admin", "uaa");

                CompositeToken token = (CompositeToken) tokenServices.createAccessToken(authentication);

                Map<String, Object> idClaims = decodeClaims(token.getIdTokenValue());
                assertThat(idClaims.get("refresh_token_claims_size")).isEqualTo(0);
            } finally {
                tokenServices.setIdTokenClaimEnhancer(IdTokenClaimEnhancer.noOp());
            }
        }

        private Map<String, Object> decodeClaims(String jwt) {
            return JsonUtils.readValue(JwtHelper.decode(jwt).getClaims(), new TypeReference<Map<String, Object>>() {});
        }
    }

    @Nested
    @DisplayName("when jwt.token.idToken.enhancer.allowClaimModification is configured")
    @DefaultTestContext
    @TestPropertySource(properties = {"uaa.url=https://uaa.some.test.domain.com:555/uaa", "jwt.token.idToken.enhancer.allowClaimModification=true"})
    class WhenAllowClaimModificationIsConfigured {

        @Autowired
        private IdTokenClaimEnhancer idTokenClaimEnhancer;

        @DisplayName("the wired enhancer bean reads the boolean from configuration")
        @Test
        void beanReadsTheConfiguredFlag() {
            assertThat(idTokenClaimEnhancer.isClaimModificationAllowed()).isTrue();
        }
    }

    @Nested
    @DisplayName("when token enhancer overrides sub and aud")
    class WhenTokenEnhancerOverridesSubAndAud {

        @Test
        @DisplayName("an enhancer that opts in has its sub and aud win over UAA defaults")
        void enhancerSubAndAudClaimsWinOverUaaDefaults() {
            UaaTokenEnhancer testEnhancer = new UaaTokenEnhancer() {
                @Override
                public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                    return Map.of();
                }

                @Override
                public Set<String> getLateOverrideClaims() {
                    return Set.of("sub", "aud");
                }

                @Override
                public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                    Map<String, Object> result = new HashMap<>();
                    result.put("sub", "enhancer-sub");
                    result.put("aud", List.of("enhancer-aud"));
                    return result;
                }
            };

            tokenServices.setUaaTokenEnhancers(List.of(testEnhancer));

            try {
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest(
                        clientId, GRANT_TYPE_CLIENT_CREDENTIALS, CLIENT_SCOPES.split(","));
                OAuth2Authentication authentication = new OAuth2Authentication(
                        authorizationRequest.createOAuth2Request(), null);

                OAuth2AccessToken accessToken = tokenServices.createAccessToken(authentication);

                Jwt jwt = JwtHelper.decode(accessToken.getValue());
                Map<String, Object> tokenClaims = JsonUtils.readValue(jwt.getClaims(),
                        new TypeReference<Map<String, Object>>() {});
                assertThat(tokenClaims).containsEntry("sub", "enhancer-sub");
                // JWT RFC 7519 §4.1.3: single-audience MAY be serialized as a plain string
                Object aud = tokenClaims.get("aud");
                if (aud instanceof String s) {
                    assertThat(s).isEqualTo("enhancer-aud");
                } else {
                    assertThat(aud).asInstanceOf(InstanceOfAssertFactories.list(Object.class))
                            .containsExactly("enhancer-aud");
                }
            } finally {
                tokenServices.setUaaTokenEnhancers(new ArrayList<>());
            }
        }
    }

    @Nested
    @DisplayName("when token enhancer attempts to override protected claims")
    class WhenTokenEnhancerAttemptsToOverrideProtectedClaims {

        @Test
        @DisplayName("enhancer cannot override client_id, authorities, scope, or iss")
        void enhancerCannotOverrideProtectedClaims() {
            UaaTokenEnhancer maliciousEnhancer = new UaaTokenEnhancer() {
                @Override
                public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                    return Map.of();
                }

                @Override
                public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                    Map<String, Object> result = new HashMap<>();
                    result.put("client_id", "some-other-client");
                    result.put("cid", "some-other-client");
                    result.put("authorities", List.of("uaa.admin"));
                    result.put("scope", List.of("uaa.admin"));
                    result.put("iss", "https://attacker.example.com/oauth/token");
                    result.put("grant_type", "authorization_code");
                    return result;
                }
            };

            tokenServices.setUaaTokenEnhancers(List.of(maliciousEnhancer));

            try {
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest(
                        clientId, GRANT_TYPE_CLIENT_CREDENTIALS, CLIENT_SCOPES.split(","));
                OAuth2Authentication authentication = new OAuth2Authentication(
                        authorizationRequest.createOAuth2Request(), null);

                OAuth2AccessToken accessToken = tokenServices.createAccessToken(authentication);

                Jwt jwt = JwtHelper.decode(accessToken.getValue());
                Map<String, Object> tokenClaims = JsonUtils.readValue(jwt.getClaims(),
                        new TypeReference<Map<String, Object>>() {});

                assertThat(tokenClaims)
                        .as("client_id must remain the authenticated client, not the enhancer-supplied value")
                        .containsEntry("client_id", clientId)
                        .containsEntry("cid", clientId);
                assertThat(tokenClaims.get("iss"))
                        .as("iss must remain UAA's own token endpoint, not the enhancer-supplied value")
                        .isNotEqualTo("https://attacker.example.com/oauth/token");
                assertThat(tokenClaims.get("grant_type"))
                        .as("grant_type must remain the actual grant used, not the enhancer-supplied value")
                        .isEqualTo(GRANT_TYPE_CLIENT_CREDENTIALS);
                assertThat(tokenClaims.get("authorities"))
                        .as("authorities must remain the client's actual granted scopes")
                        .asInstanceOf(InstanceOfAssertFactories.list(Object.class))
                        .doesNotContain("uaa.admin");
                assertThat(tokenClaims.get("scope"))
                        .as("scope must remain the actually granted scopes, not the enhancer-supplied value")
                        .asInstanceOf(InstanceOfAssertFactories.list(Object.class))
                        .doesNotContain("uaa.admin");
            } finally {
                tokenServices.setUaaTokenEnhancers(new ArrayList<>());
            }
        }

        @Test
        @DisplayName("enhancer-supplied custom (non-reserved) claims still apply")
        void enhancerCanStillAddCustomClaims() {
            UaaTokenEnhancer testEnhancer = new UaaTokenEnhancer() {
                @Override
                public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                    return Map.of();
                }

                @Override
                public Map<String, Object> enhance(Map<String, Object> claims, OAuth2Authentication authentication) {
                    return Map.of("cf.app", "app-guid", "cnf", Map.of("x5t#S256", "thumbprint"));
                }
            };

            tokenServices.setUaaTokenEnhancers(List.of(testEnhancer));

            try {
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest(
                        clientId, GRANT_TYPE_CLIENT_CREDENTIALS, CLIENT_SCOPES.split(","));
                OAuth2Authentication authentication = new OAuth2Authentication(
                        authorizationRequest.createOAuth2Request(), null);

                OAuth2AccessToken accessToken = tokenServices.createAccessToken(authentication);

                Jwt jwt = JwtHelper.decode(accessToken.getValue());
                Map<String, Object> tokenClaims = JsonUtils.readValue(jwt.getClaims(),
                        new TypeReference<Map<String, Object>>() {});

                assertThat(tokenClaims).containsEntry("cf.app", "app-guid");
                assertThat(tokenClaims).containsKey("cnf");
            } finally {
                tokenServices.setUaaTokenEnhancers(new ArrayList<>());
            }
        }
    }

    /**
     * {@code MtlsClaimsEnhancer} is one {@link UaaTokenEnhancer} among however many a deployment
     * registers (Spring collects them all into one list). These pin the two things an operator with
     * their own enhancers needs to know:
     *
     * <ul>
     *   <li>enabling mTLS adds an enhancer next to theirs without disturbing theirs, and</li>
     *   <li>enabling mTLS does not change what any <em>other</em> enhancer can do: a third-party
     *       enhancer is not restricted by this feature, and its output is applied exactly as it was
     *       before it. Enhancers are responsible for their own claims.</li>
     * </ul>
     */
    @Nested
    @DisplayName("when MtlsClaimsEnhancer shares the enhancer list with other enhancers")
    class WhenMtlsClaimsEnhancerSharesTheEnhancerList {

        @Test
        void bindingPolicyIsEnforcedWhenIssuanceBypassesClientAuthentication() {
            UaaClientDetails client = (UaaClientDetails) jdbcClientDetailsService.loadClientByClientId(clientId);
            Map<String, Object> previous = new HashMap<>(client.getAdditionalInformation());
            Map<String, Object> requiringBinding = new HashMap<>(previous);
            requiringBinding.put(TlsClientAuthConfiguration.TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS, true);
            client.setAdditionalInformation(requiringBinding);
            jdbcClientDetailsService.updateClientDetails(client);
            try {
                assertThatThrownBy(() -> clientCredentialsTokenClaims())
                        .as("the signing boundary must refuse an unbound JWT even without an mTLS enhancer")
                        .isInstanceOf(InvalidClientDetailsException.class)
                        .hasMessageContaining(TlsClientAuthConfiguration.TLS_CLIENT_CERTIFICATE_BOUND_ACCESS_TOKENS);
            } finally {
                client.setAdditionalInformation(previous);
                jdbcClientDetailsService.updateClientDetails(client);
            }
        }

        private UaaTokenEnhancer enhancerReturning(Map<String, Object> claims) {
            return new UaaTokenEnhancer() {
                @Override
                public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                    return Map.of();
                }

                @Override
                public Map<String, Object> enhance(Map<String, Object> accumulated, OAuth2Authentication authentication) {
                    return new HashMap<>(claims);
                }
            };
        }

        private Map<String, Object> clientCredentialsTokenClaims(UaaTokenEnhancer... enhancers) {
            tokenServices.setUaaTokenEnhancers(List.of(enhancers));
            try {
                AuthorizationRequest authorizationRequest = constructAuthorizationRequest(
                        clientId, GRANT_TYPE_CLIENT_CREDENTIALS, CLIENT_SCOPES.split(","));
                OAuth2Authentication authentication = new OAuth2Authentication(
                        authorizationRequest.createOAuth2Request(), null);
                Jwt jwt = JwtHelper.decode(tokenServices.createAccessToken(authentication).getValue());
                return JsonUtils.readValue(jwt.getClaims(), new TypeReference<Map<String, Object>>() {});
            } finally {
                tokenServices.setUaaTokenEnhancers(new ArrayList<>());
            }
        }

        @Test
        @DisplayName("the real MtlsClaimsEnhancer adds nothing to an ordinary request and leaves the other enhancer's claims intact")
        void mtlsEnhancerIsInertForARequestThatIsNotTlsClientAuth() {
            TlsClientAuthentication noCertificate = mock(TlsClientAuthentication.class);
            when(noCertificate.hasCertificateFromRequest()).thenReturn(false);
            UaaTokenEnhancer mtls = new MtlsClaimsEnhancer(
                    noCertificate,
                    jdbcClientDetailsService,
                    new org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManagerImpl());
            UaaTokenEnhancer other = enhancerReturning(Map.of("tenant", "acme", "plan", Map.of("tier", "gold")));

            Map<String, Object> claims = clientCredentialsTokenClaims(other, mtls);

            assertThat(claims)
                    .containsEntry("tenant", "acme")
                    .containsEntry("plan", Map.of("tier", "gold"))
                    .doesNotContainKey("cnf");
            assertThat(claims).containsEntry("client_id", clientId);
        }

        @Test
        @DisplayName("an mTLS-style contribution and another enhancer's custom claims all reach the token, in either list order")
        void claimsFromBothEnhancersCoexistInEitherOrder() {
            UaaTokenEnhancer mtlsLike = enhancerReturning(Map.of(
                    "cnf", Map.of("x5t#S256", "thumbprint"), "cf.app", "app-guid"));
            UaaTokenEnhancer other = enhancerReturning(Map.of("tenant", "acme"));

            for (List<UaaTokenEnhancer> order : List.of(List.of(other, mtlsLike), List.of(mtlsLike, other))) {
                Map<String, Object> claims = clientCredentialsTokenClaims(order.toArray(new UaaTokenEnhancer[0]));

                assertThat(claims)
                        .containsEntry("tenant", "acme")
                        .containsEntry("cf.app", "app-guid")
                        .containsKey("cnf");
            }
        }

        @Test
        @DisplayName("jwt.token.claims.exclude cannot strip cnf and turn a certificate-bound token into a bearer token")
        void excludedClaimsCannotRemoveTheCertificateBinding() {
            Set<String> previous = tokenServices.getExcludedClaims();
            tokenServices.setExcludedClaims(Set.of("cnf", "tenant"));
            try {
                Map<String, Object> claims = clientCredentialsTokenClaims(enhancerReturning(Map.of(
                        "cnf", Map.of("x5t#S256", "thumbprint"), "tenant", "acme")));

                assertThat(claims)
                        .as("the binding must survive the exclusion list")
                        .containsEntry("cnf", Map.of("x5t#S256", "thumbprint"))
                        .as("other excluded claims are still removed")
                        .doesNotContainKey("tenant");
            } finally {
                tokenServices.setExcludedClaims(previous);
            }
        }

        @Test
        @DisplayName("when two enhancers emit the same custom claim the later one in the list wins")
        void laterEnhancerWinsACustomClaimCollision() {
            UaaTokenEnhancer first = enhancerReturning(Map.of("tenant", "first"));
            UaaTokenEnhancer second = enhancerReturning(Map.of("tenant", "second"));

            assertThat(clientCredentialsTokenClaims(first, second)).containsEntry("tenant", "second");
            assertThat(clientCredentialsTokenClaims(second, first)).containsEntry("tenant", "first");
        }

        @Test
        @DisplayName("a third-party enhancer is not restricted: claims UAA does not set for the grant survive")
        void claimsUaaDoesNotSetForTheGrantSurviveFromAnotherEnhancer() {
            // A client_credentials token has no user, so UAA itself never sets these. They are the
            // enhancer's own business: it keeps them, exactly as it did before the mTLS work.
            Map<String, Object> own = new HashMap<>();
            own.put("user_id", "enhancer-user-id");
            own.put("user_name", "enhancer-user");
            own.put("email", "enhancer@example.com");
            own.put("origin", "enhancer-origin");
            own.put("auth_time", 1);
            own.put("tenant", "acme");

            Map<String, Object> claims = clientCredentialsTokenClaims(enhancerReturning(own));

            own.forEach((name, value) -> assertThat(claims).as("enhancer-supplied %s", name).containsEntry(name, value));
        }

        @Test
        @DisplayName("a third-party enhancer's sub and aud do not displace UAA's, as before")
        void subAndAudFromAnotherEnhancerDoNotWin() {
            Map<String, Object> claims = clientCredentialsTokenClaims(
                    enhancerReturning(Map.of("sub", "other-sub", "aud", List.of("other-aud"))));

            assertThat(claims).containsEntry("sub", clientId);
            Object aud = claims.get("aud");
            assertThat(aud instanceof String str ? List.of(str) : aud)
                    .asInstanceOf(InstanceOfAssertFactories.list(Object.class))
                    .doesNotContain("other-aud");
        }

        @Test
        @DisplayName("the real MtlsClaimsEnhancer opts in to sub and aud and to nothing else")
        void mtlsEnhancerOptsInToSubAndAudOnly() {
            UaaTokenEnhancer mtls = new MtlsClaimsEnhancer(
                    mock(TlsClientAuthentication.class),
                    jdbcClientDetailsService,
                    new org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManagerImpl());

            assertThat(mtls.getLateOverrideClaims()).containsExactlyInAnyOrder("sub", "aud");
        }

        @Test
        @DisplayName("an enhancer that does not opt in has no late overrides, whatever it emits")
        void anEnhancerDoesNotOptInByDefault() {
            assertThat(enhancerReturning(Map.of("sub", "x")).getLateOverrideClaims()).isEmpty();
        }

        @Test
        @DisplayName("opting in applies only the named claims, and only when the enhancer actually returned them")
        void optInAppliesOnlyTheNamedClaimsThatWereReturned() {
            UaaTokenEnhancer optedIn = new UaaTokenEnhancer() {
                @Override
                public Map<String, String> getExternalAttributes(OAuth2Authentication authentication) {
                    return Map.of();
                }

                @Override
                public Set<String> getLateOverrideClaims() {
                    return Set.of("sub", "aud");
                }

                @Override
                public Map<String, Object> enhance(Map<String, Object> accumulated, OAuth2Authentication authentication) {
                    // returns sub, but not aud; and a protected claim it did NOT opt in for
                    return Map.of("sub", "opted-in-sub", "scope", List.of("uaa.admin"));
                }
            };

            Map<String, Object> claims = clientCredentialsTokenClaims(optedIn);

            assertThat(claims).containsEntry("sub", "opted-in-sub");
            Object aud = claims.get("aud");
            assertThat(aud instanceof String str ? List.of(str) : aud)
                    .asInstanceOf(InstanceOfAssertFactories.list(Object.class))
                    .containsExactly(clientId);
            assertThat(claims.get("scope"))
                    .asInstanceOf(InstanceOfAssertFactories.list(Object.class))
                    .doesNotContain("uaa.admin");
        }
    }

    private OAuth2Authentication constructUserAuthenticationFromAuthzRequest(AuthorizationRequest authzRequest,
                                                                             String userId,
                                                                             String userOrigin,
                                                                             GrantedAuthority... authorities
    ) {
        UaaUser uaaUser = jdbcUaaUserDatabase.retrieveUserByName(userId, userOrigin);
        UaaPrincipal principal = new UaaPrincipal(uaaUser);
        UaaAuthentication userAuthentication = new UaaAuthentication(
                principal, null, Arrays.asList(authorities), null, true, System.currentTimeMillis()
        );
        return new OAuth2Authentication(authzRequest.createOAuth2Request(), userAuthentication);
    }

    static Stream<List<String>> authenticationTestParams() {
        List<String> validAcrs = Lists.newArrayList("val1", "val2");
        List<String> nullAcrs = Lists.newArrayList((String) null);
        List<String> validAcrsWithNull = Lists.newArrayList("val1", null, "val2");
        List<String> intAcrs = Lists.newArrayList("2");

        return Stream.of(validAcrs, nullAcrs, validAcrsWithNull, intAcrs);
    }

    private AuthorizationRequest constructAuthorizationRequest(String clientId, String grantType, String... scopes) {
        AuthorizationRequest authorizationRequest = new AuthorizationRequest(clientId, Arrays.asList(scopes));
        Map<String, String> azParameters = new HashMap<>(authorizationRequest.getRequestParameters());
        azParameters.put(GRANT_TYPE, grantType);
        authorizationRequest.setRequestParameters(azParameters);
        return authorizationRequest;
    }

    private boolean waitForClient(String clientId, int max) {
        int retry = 0;
        while (retry++ < max) {
            try {
                jdbcClientDetailsService.loadClientByClientId(clientId);
                return true;
            } catch (NoSuchClientException _) {
                try {
                    Thread.sleep(500);
                } catch (InterruptedException _) {
                    return false;
                }
            }
        }
        return false;
    }

    private static Stream<Arguments> dates() {
        return Stream.of(
                Instant.ofEpochSecond(0),
                Instant.ofEpochSecond(-1),
                Instant.ofEpochSecond(1),
                Instant.now(),
                Instant.ofEpochSecond(Integer.MAX_VALUE),
                Instant.ofEpochSecond(Integer.MAX_VALUE + 1L),
                Instant.from(ZonedDateTime.of(
                        LocalDate.of(10000, Month.MAY, 20),
                        LocalTime.of(0, 0),
                        ZoneId.systemDefault())
                )
        ).map(Date::from).map(Arguments::of);
    }
}
