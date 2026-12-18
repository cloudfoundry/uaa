package org.cloudfoundry.identity.uaa.mock.token;

import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils;
import org.cloudfoundry.identity.uaa.oauth.token.JdbcRevocableTokenProvisioning;
import org.cloudfoundry.identity.uaa.oauth.token.TokenConstants;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.MediaType;
import org.springframework.test.context.bean.override.mockito.MockitoSpyBean;
import org.springframework.test.web.servlet.MvcResult;

import java.util.List;
import java.util.Map;
import java.util.concurrent.Callable;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicBoolean;

import static java.util.concurrent.TimeUnit.SECONDS;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.SoftAssertions.assertSoftly;
import static org.cloudfoundry.identity.uaa.oauth.common.OAuth2AccessToken.REFRESH_TOKEN;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_CLIENT_CREDENTIALS;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_PASSWORD;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.doAnswer;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;

/**
 * Requests that change the stored refresh tokens of one user and client at the same time: refreshes with a rotated
 * refresh token and logins with a session limit (POST /oauth/token), and the revoke of all their tokens while another
 * request deletes one of them. Refresh tokens are opaque here, so they are stored and checked against the store on
 * every use.
 */
class RefreshTokenConcurrencyMockMvcTests extends AbstractTokenMockMvcTests {

    @MockitoSpyBean
    private JdbcRevocableTokenProvisioning tokenStore;

    private UaaClientDetails client;
    private UaaClientDetails revoker;
    private ScimUser user;

    @AfterEach
    void deleteClientsAndUser() {
        if (client != null) {
            deleteClient(client.getClientId(), zone.getId());
        }
        if (revoker != null) {
            deleteClient(revoker.getClientId(), zone.getId());
        }
        if (user != null) {
            deleteUser(user, zone.getId());
        }
        IdentityZoneHolder.clear();
    }

    // Rotation makes a refresh token single use. Two refreshes with the same refresh token that arrive at the same time:
    // one gets new tokens, the other is refused, and the refresh token of the one that got new tokens is the only one
    // left for the user and the client.
    @Test
    void twoRefreshesWithOneRotatedRefreshTokenAtTheSameTimeLeaveOneRefreshToken() throws Exception {
        setUpZone(true, 0);
        String refreshToken = refreshTokenOf(login().call());
        holdEachRefreshAfterTheStoreCheckOfItsRefreshToken(refreshToken);

        List<MvcResult> results = runBoth(refresh(refreshToken), refresh(refreshToken));

        assertSoftly(softly -> {
            softly.assertThat(statusesOf(results)).as("statuses of the two refreshes").containsExactlyInAnyOrder(200, 401);
            softly.assertThat(storedRefreshTokens()).as("refresh tokens left for the user and client")
                    .hasSize(1).isSubsetOf(refreshTokensOf(results));
        });
    }

    // The same, when both refreshes read the rotated refresh token for deleting it before either has deleted it.
    @Test
    void twoRefreshesThatBothReadTheRotatedRefreshTokenBeforeItIsDeletedLeaveOneRefreshToken() throws Exception {
        setUpZone(true, 0);
        String refreshToken = refreshTokenOf(login().call());
        holdEachRefreshAfterTheStoreCheckOfItsRefreshToken(refreshToken);
        holdEachRefreshAfterTheDeleteHasReadItsRefreshToken(refreshToken);

        List<MvcResult> results = runBoth(refresh(refreshToken), refresh(refreshToken));

        assertSoftly(softly -> {
            softly.assertThat(statusesOf(results)).as("statuses of the two refreshes").containsExactlyInAnyOrder(200, 401);
            softly.assertThat(storedRefreshTokens()).as("refresh tokens left for the user and client")
                    .hasSize(1).isSubsetOf(refreshTokensOf(results));
        });
    }

    // Guard: with rotation, a refresh token is refused once it was used, and the new one is the one left.
    @Test
    void aRotatedRefreshTokenIsRefusedOnceItWasUsed() throws Exception {
        setUpZone(true, 0);
        String refreshToken = refreshTokenOf(login().call());

        MvcResult first = refresh(refreshToken).call();
        MvcResult second = refresh(refreshToken).call();

        assertThat(first.getResponse().getStatus()).isEqualTo(200);
        assertThat(second.getResponse().getStatus()).isEqualTo(401);
        assertThat(storedRefreshTokens()).containsExactly(refreshTokenOf(first));
    }

    // Guard: without rotation a refresh token can be used again, also by two refreshes at the same time, and it stays.
    @Test
    void twoRefreshesWithoutRotationAtTheSameTimeBothGetTokens() throws Exception {
        setUpZone(false, 0);
        String refreshToken = refreshTokenOf(login().call());
        holdEachRefreshAfterTheStoreCheckOfItsRefreshToken(refreshToken);

        List<MvcResult> results = runBoth(refresh(refreshToken), refresh(refreshToken));

        assertThat(statusesOf(results)).containsExactly(200, 200);
        assertThat(storedRefreshTokens()).containsExactly(refreshToken);
    }

    // With a session limit of 1, two logins of one user and client that arrive at the same time are both answered and
    // leave one refresh token, with or without an earlier session.
    @ParameterizedTest(name = "earlier sessions: {0}")
    @ValueSource(ints = {0, 1})
    void twoLoginsAtTheSameTimeWithASessionLimitOfOneLeaveOneRefreshToken(int earlierSessions) throws Exception {
        setUpZone(false, 1);
        for (int i = 0; i < earlierSessions; i++) {
            assertThat(login().call().getResponse().getStatus()).isEqualTo(200);
        }
        holdEachLoginAfterItHasReadTheSessions();

        List<MvcResult> results = runBoth(login(), login());

        assertSoftly(softly -> {
            softly.assertThat(statusesOf(results)).as("statuses of the two logins").containsExactly(200, 200);
            softly.assertThat(storedRefreshTokens()).as("refresh tokens left for the user and client")
                    .hasSize(1).isSubsetOf(refreshTokensOf(results));
        });
    }

    // Guard: logins one after the other with a session limit of 1 keep the refresh token of the last one.
    @Test
    void loginsOneAfterTheOtherWithASessionLimitOfOneKeepTheRefreshTokenOfTheLastOne() throws Exception {
        setUpZone(false, 1);
        assertThat(login().call().getResponse().getStatus()).isEqualTo(200);

        MvcResult last = login().call();

        assertThat(last.getResponse().getStatus()).isEqualTo(200);
        assertThat(storedRefreshTokens()).containsExactly(refreshTokenOf(last));
    }

    // Guard: revoking all tokens of a user and client deletes all their stored refresh tokens.
    @Test
    void revokingAllTokensOfAUserAndClientDeletesTheirRefreshTokens() throws Exception {
        setUpZone(false, 0);
        login().call();
        login().call();
        assertThat(storedRefreshTokens()).hasSize(2);

        MvcResult result = revokeAllTokensOfUserAndClient();

        assertThat(result.getResponse().getStatus()).isEqualTo(200);
        assertThat(storedRefreshTokens()).isEmpty();
    }

    // Another request (a refresh with rotation, a revoke, the removal of expired tokens) deletes one of the tokens after
    // the revoke has listed them. A token that is gone is revoked, so the revoke goes on and deletes the others.
    @Test
    void revokingAllTokensOfAUserAndClientGoesOnWhenOneTokenWasDeletedAfterTheyWereListed() throws Exception {
        setUpZone(false, 0);
        login().call();
        login().call();
        deleteTheFirstTokenToBeDeletedBeforeTheDeleteReadsIt();

        MvcResult result = revokeAllTokensOfUserAndClient();

        assertSoftly(softly -> {
            softly.assertThat(result.getResponse().getStatus()).as("status of the revoke").isEqualTo(200);
            softly.assertThat(storedRefreshTokens()).as("refresh tokens left for the user and client").isEmpty();
        });
    }

    // The same, when the token is deleted after the revoke has read it for deleting it and before it deletes it.
    @Test
    void revokingAllTokensOfAUserAndClientGoesOnWhenOneTokenWasDeletedAfterItWasRead() throws Exception {
        setUpZone(false, 0);
        login().call();
        login().call();
        deleteTheFirstTokenToBeDeletedAfterTheDeleteHasReadIt();

        MvcResult result = revokeAllTokensOfUserAndClient();

        assertSoftly(softly -> {
            softly.assertThat(result.getResponse().getStatus()).as("status of the revoke").isEqualTo(200);
            softly.assertThat(storedRefreshTokens()).as("refresh tokens left for the user and client").isEmpty();
        });
    }

    // A zone with opaque (stored) refresh tokens, a client with the password and refresh_token grants, and a user. A
    // session limit of 0 means no limit.
    private void setUpZone(boolean rotateRefreshTokens, int sessionLimit) {
        zone = setupIdentityZone(generator.generate().toLowerCase());
        IdentityZoneHolder.set(zone);
        setupIdentityProvider();
        IdentityZoneHolder.clear();
        zone.getConfig().getTokenPolicy().setRefreshTokenFormat(TokenConstants.TokenFormat.OPAQUE.getStringValue());
        zone.getConfig().getTokenPolicy().setRefreshTokenRotate(rotateRefreshTokens);
        zone.getConfig().getTokenPolicy().setMaxSessionLimit(sessionLimit);
        zone = identityZoneProvisioning.update(zone);
        client = setUpClients("refreshclient", "uaa.resource", "uaa.user,openid", "password,refresh_token", true,
                TEST_REDIRECT_URI, List.of(OriginKeys.UAA), 30 * 60, zone);
        user = setUpUser(jdbcScimUserProvisioning, jdbcScimGroupMembershipManager, jdbcScimGroupProvisioning, "testuser", "",
                OriginKeys.UAA, zone.getId());
    }

    private Callable<MvcResult> login() {
        return () -> mockMvc.perform(post("/oauth/token")
                        .header("Host", zone.getSubdomain() + ".localhost")
                        .accept(MediaType.APPLICATION_JSON)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                        .param(OAuth2Utils.GRANT_TYPE, GRANT_TYPE_PASSWORD)
                        .param("username", user.getUserName())
                        .param("password", SECRET)
                        .param(OAuth2Utils.CLIENT_ID, client.getClientId())
                        .param("client_secret", SECRET))
                .andReturn();
    }

    private Callable<MvcResult> refresh(String refreshToken) {
        return () -> mockMvc.perform(post("/oauth/token")
                        .header("Host", zone.getSubdomain() + ".localhost")
                        .accept(MediaType.APPLICATION_JSON)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                        .param(OAuth2Utils.GRANT_TYPE, REFRESH_TOKEN)
                        .param(REFRESH_TOKEN, refreshToken)
                        .param(OAuth2Utils.CLIENT_ID, client.getClientId())
                        .param("client_secret", SECRET))
                .andReturn();
    }

    private MvcResult revokeAllTokensOfUserAndClient() throws Exception {
        return mockMvc.perform(get("/oauth/token/revoke/user/" + user.getId() + "/client/" + client.getClientId())
                        .header("Host", zone.getSubdomain() + ".localhost")
                        .header("Authorization", "Bearer " + accessTokenWithTheAuthorityToRevoke())
                        .accept(MediaType.APPLICATION_JSON))
                .andReturn();
    }

    // The access token of a client with the authority tokens.revoke, which may revoke the tokens of any user and client.
    private String accessTokenWithTheAuthorityToRevoke() throws Exception {
        revoker = setUpClients("revoker", "tokens.revoke", "uaa.none", GRANT_TYPE_CLIENT_CREDENTIALS, true,
                TEST_REDIRECT_URI, List.of(OriginKeys.UAA), 30 * 60, zone);
        MvcResult result = mockMvc.perform(post("/oauth/token")
                        .header("Host", zone.getSubdomain() + ".localhost")
                        .accept(MediaType.APPLICATION_JSON)
                        .contentType(MediaType.APPLICATION_FORM_URLENCODED_VALUE)
                        .param(OAuth2Utils.GRANT_TYPE, GRANT_TYPE_CLIENT_CREDENTIALS)
                        .param(OAuth2Utils.CLIENT_ID, revoker.getClientId())
                        .param("client_secret", SECRET))
                .andReturn();
        return valueOf(result, "access_token");
    }

    // Deletes the first token that the revoke goes to delete, after the revoke has listed the tokens and before the
    // delete has read the token.
    private void deleteTheFirstTokenToBeDeletedBeforeTheDeleteReadsIt() {
        AtomicBoolean first = new AtomicBoolean(true);
        doAnswer(invocation -> {
            if (calledFrom("delete") && first.getAndSet(false)) {
                deleteStoredToken(invocation.getArgument(0));
            }
            return invocation.callRealMethod();
        }).when(tokenStore).retrieve(anyString(), eq(false), anyString());
    }

    // Deletes the first token that the revoke goes to delete, after the delete has read the token and before it deletes it.
    private void deleteTheFirstTokenToBeDeletedAfterTheDeleteHasReadIt() {
        AtomicBoolean first = new AtomicBoolean(true);
        doAnswer(invocation -> {
            Object stored = invocation.callRealMethod();
            if (calledFrom("delete") && first.getAndSet(false)) {
                deleteStoredToken(invocation.getArgument(0));
            }
            return stored;
        }).when(tokenStore).retrieve(anyString(), eq(false), anyString());
    }

    private void deleteStoredToken(String tokenId) {
        jdbcTemplate.update("delete from revocable_tokens where token_id = ? and identity_zone_id = ?", tokenId, zone.getId());
    }

    // Holds each refresh right after the store check of the refresh token it presents (nothing is written yet), until
    // both have passed it, or 3 seconds have passed, which lets a fix that orders the two refreshes finish.
    private void holdEachRefreshAfterTheStoreCheckOfItsRefreshToken(String refreshToken) {
        CountDownLatch bothChecked = new CountDownLatch(2);
        doAnswer(invocation -> {
            Object stored = invocation.callRealMethod();
            if (calledFrom("checkRevocableToken")) {
                bothChecked.countDown();
                bothChecked.await(3, SECONDS);
            }
            return stored;
        }).when(tokenStore).retrieve(eq(refreshToken), anyString());
    }

    // Holds each refresh right after the delete of its rotated refresh token has read the token, before the token is
    // deleted, until both have read it, or 3 seconds have passed.
    private void holdEachRefreshAfterTheDeleteHasReadItsRefreshToken(String refreshToken) {
        CountDownLatch bothRead = new CountDownLatch(2);
        doAnswer(invocation -> {
            Object stored = invocation.callRealMethod();
            if (calledFrom("delete")) {
                bothRead.countDown();
                bothRead.await(3, SECONDS);
            }
            return stored;
        }).when(tokenStore).retrieve(eq(refreshToken), eq(false), anyString());
    }

    // Holds each login right after it has read the refresh tokens of the user and client for the session limit, until
    // both have read them, or 3 seconds have passed.
    private void holdEachLoginAfterItHasReadTheSessions() {
        CountDownLatch bothRead = new CountDownLatch(2);
        doAnswer(invocation -> {
            Object tokens = invocation.callRealMethod();
            if (calledFrom("enforceConcurrentSessionLimit")) {
                bothRead.countDown();
                bothRead.await(3, SECONDS);
            }
            return tokens;
        }).when(tokenStore).getUserTokens(eq(user.getId()), eq(client.getClientId()), eq(zone.getId()));
    }

    private static boolean calledFrom(String methodName) {
        return StackWalker.getInstance().walk(frames -> frames.anyMatch(frame -> frame.getMethodName().equals(methodName)));
    }

    private static List<MvcResult> runBoth(Callable<MvcResult> first, Callable<MvcResult> second) throws Exception {
        ExecutorService executor = Executors.newFixedThreadPool(2);
        try {
            Future<MvcResult> firstResult = executor.submit(first);
            Future<MvcResult> secondResult = executor.submit(second);
            return List.of(firstResult.get(30, SECONDS), secondResult.get(30, SECONDS));
        } finally {
            executor.shutdownNow();
        }
    }

    private static List<Integer> statusesOf(List<MvcResult> results) {
        return results.stream().map(result -> result.getResponse().getStatus()).toList();
    }

    // The refresh tokens of the responses that issued tokens.
    private static List<String> refreshTokensOf(List<MvcResult> results) {
        return results.stream()
                .filter(result -> result.getResponse().getStatus() == 200)
                .map(RefreshTokenConcurrencyMockMvcTests::refreshTokenOf)
                .toList();
    }

    private static String refreshTokenOf(MvcResult result) {
        return valueOf(result, REFRESH_TOKEN);
    }

    private static String valueOf(MvcResult result, String field) {
        try {
            Map<?, ?> body = JsonUtils.readValue(result.getResponse().getContentAsString(), Map.class);
            return (String) body.get(field);
        } catch (java.io.UnsupportedEncodingException e) {
            throw new IllegalStateException(e);
        }
    }

    // The refresh tokens stored for the user and client; a refresh checks the refresh token it presents against these.
    private List<String> storedRefreshTokens() {
        return jdbcTemplate.queryForList("""
                select token_id from revocable_tokens
                where user_id = ? and client_id = ? and identity_zone_id = ? and response_type = 'REFRESH_TOKEN'""",
                String.class, user.getId(), client.getClientId(), zone.getId());
    }
}
