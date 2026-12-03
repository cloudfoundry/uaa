package org.cloudfoundry.identity.uaa.oauth;

import org.assertj.core.api.InstanceOfAssertFactories;
import org.cloudfoundry.identity.uaa.annotations.WithDatabaseContext;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthentication;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthenticationDetails;
import org.cloudfoundry.identity.uaa.authentication.UaaPrincipal;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidGrantException;
import org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils;
import org.cloudfoundry.identity.uaa.oauth.provider.OAuth2Authentication;
import org.cloudfoundry.identity.uaa.oauth.provider.TokenRequest;
import org.cloudfoundry.identity.uaa.oauth.provider.code.JdbcAuthorizationCodeServices;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.util.TimeService;
import org.cloudfoundry.identity.uaa.util.TimeServiceImpl;
import org.cloudfoundry.identity.uaa.util.UaaStringUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManagerImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.env.Environment;
import org.springframework.core.io.ClassPathResource;
import org.springframework.dao.DeadlockLoserDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.support.SqlLobValue;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.util.LinkedMultiValueMap;
import org.springframework.util.MultiValueMap;
import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;

import javax.sql.DataSource;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.ObjectOutputStream;
import java.io.PrintWriter;
import java.io.Serial;
import java.io.Serializable;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.Types;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Stream;
import java.util.logging.Logger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.assertj.core.api.SoftAssertions.assertSoftly;
import static org.mockito.Mockito.atMost;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;

@WithDatabaseContext
class UaaTokenStoreTests {

    private UaaTokenStore store;
    private JdbcAuthorizationCodeServices legacyCodeServices;
    private OAuth2Authentication clientAuthentication;
    private OAuth2Authentication usernamePasswordAuthentication;
    private OAuth2Authentication uaaAuthentication;
    private TimeService timeService;

    private final UaaPrincipal principal = new UaaPrincipal("userid", "username", "username@test.org", OriginKeys.UAA, null, IdentityZone.getUaaZoneId());

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private DataSource dataSource;

    @BeforeEach
    void setUp() {
        jdbcTemplate.update("delete from oauth_code");

        List<GrantedAuthority> userAuthorities = Collections.singletonList(new SimpleGrantedAuthority(
                "openid"));

        timeService = givenMockedTime();
        store = new UaaTokenStore(dataSource, timeService, new IdentityZoneManagerImpl());
        legacyCodeServices = new JdbcAuthorizationCodeServices(dataSource);
        UaaClientDetails client = new UaaClientDetails("clientid", null, "openid", "client_credentials,password", "oauth.login", null);
        Map<String, String> parameters = new HashMap<>();
        parameters.put(OAuth2Utils.CLIENT_ID, client.getClientId());

        TokenRequest clientRequest = new TokenRequest(new HashMap<>(parameters), client.getClientId(), UaaStringUtils.getStringsFromAuthorities(client.getAuthorities()), "client_credentials");
        clientAuthentication = new OAuth2Authentication(clientRequest.createOAuth2Request(client), null);

        parameters.put("scope", "openid");
        parameters.put("grant_type", "password");
        UsernamePasswordAuthenticationToken usernamePasswordAuthenticationToken = new UsernamePasswordAuthenticationToken(principal, null, userAuthorities);

        clientRequest = new TokenRequest(new HashMap<>(parameters), client.getClientId(), client.getScope(), "password");
        usernamePasswordAuthentication = new OAuth2Authentication(clientRequest.createOAuth2Request(client), usernamePasswordAuthenticationToken);

        MockHttpServletRequest request = new MockHttpServletRequest();
        request.setRemoteAddr("127.0.0.1");

        UaaAuthentication authentication = new UaaAuthentication(principal, userAuthorities, new UaaAuthenticationDetails(request));
        uaaAuthentication = new OAuth2Authentication(clientRequest.createOAuth2Request(client), authentication);
    }

    @Test
    void deserializationOfUaaAuthentication() {
        UaaAuthentication modifiedAuthentication = (UaaAuthentication) uaaAuthentication.getUserAuthentication();
        MultiValueMap<String, String> userAttributes = new LinkedMultiValueMap<>();
        userAttributes.put("atest", Arrays.asList("test1", "test2", "test3"));
        userAttributes.put("btest", Arrays.asList("test1", "test2", "test3"));
        modifiedAuthentication.setUserAttributes(userAttributes);

        Set<String> externalGroups = new HashSet<>(Arrays.asList("group1", "group2", "group3"));
        modifiedAuthentication.setExternalGroups(externalGroups);

        String code = store.createAuthorizationCode(uaaAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
        OAuth2Authentication authentication = store.consumeAuthorizationCode(code);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isZero();
        assertThat(authentication).isNotNull();

        UaaAuthentication userAuthentication = (UaaAuthentication) authentication.getUserAuthentication();
        assertThat(userAuthentication.getUserAttributes()).hasSize(2);
        assertThat(userAuthentication.getUserAttributes().get("atest")).containsExactlyInAnyOrder("test1", "test2", "test3");
        assertThat(userAuthentication.getUserAttributes().get("btest")).containsExactlyInAnyOrder("test1", "test2", "test3");

        assertThat(userAuthentication.getExternalGroups())
                .containsExactlyInAnyOrder("group1", "group2", "group3");
    }

    @ParameterizedTest
    @CsvSource({"first, object", "last, object", "first, array", "last, array"})
    void consumesStoredJsonWithoutChangingAuthentication(String placement, String shape) throws IOException {
        // A fixed wire fixture, independent of the current UaaAuthentication serializer.
        String json = new ClassPathResource("org/cloudfoundry/identity/uaa/oauth/stored-uaa-authentication.json")
                .getContentAsString(StandardCharsets.UTF_8).strip();
        String nested = """
                {"principal":{"id":"userid","zoneId":"other-zone"},"authorities":["uaa.admin"],
                 "authenticated":false,"authenticationMethods":[],"idpIdToken":"replacement"}
                """.strip();
        String extension = "\"future\":" + ("array".equals(shape) ? "[" + nested + "]" : nested);
        String body = "first".equals(placement)
                ? "{" + extension + "," + json.substring(1)
                : json.substring(0, json.length() - 1) + "," + extension + "}";
        insertStoredJsonCode(body);

        UaaTokenStore zoneStore = storeInZone("zone-a");
        OAuth2Authentication result = zoneStore.consumeAuthorizationCode("stored-json-code");
        UaaAuthentication authentication = (UaaAuthentication) result.getUserAuthentication();

        // UaaPrincipal.equals only compares IDs; assert the remaining identity fields explicitly.
        assertThat(authentication.getPrincipal())
                .returns("userid", UaaPrincipal::getId)
                .returns("username", UaaPrincipal::getName)
                .returns("username@test.org", UaaPrincipal::getEmail)
                .returns("uaa", UaaPrincipal::getOrigin)
                .returns(null, UaaPrincipal::getExternalId)
                .returns("zone-a", UaaPrincipal::getZoneId);
        assertThat(authentication.getAuthorities()).extracting(GrantedAuthority::getAuthority)
                .containsExactlyInAnyOrder("openid", "uaa.user");
        assertThat(authentication.getUaaAuthenticationDetails())
                .returns("clientid", UaaAuthenticationDetails::getClientId)
                .returns("127.0.0.1", UaaAuthenticationDetails::getOrigin)
                .returns("session-id", UaaAuthenticationDetails::getSessionId)
                .returns(false, UaaAuthenticationDetails::isAddNew);
        assertThat(authentication)
                .returns(true, UaaAuthentication::isAuthenticated)
                .returns(1485314434675L, UaaAuthentication::getAuthenticatedTime)
                .returns(4102444800000L, UaaAuthentication::getExpiresAt)
                .returns(1485305759366L, UaaAuthentication::getLastLoginSuccessTime)
                .returns("id-token", UaaAuthentication::getIdpIdToken);
        assertThat(authentication.getExternalGroups()).containsExactly("external-group");
        assertThat(authentication.getAuthenticationMethods()).containsExactlyInAnyOrder("pwd", "mfa");
        assertThat(authentication.getAuthContextClassRef()).containsExactly("test:uri");
        assertThat(authentication.getUserAttributesAsMap())
                .containsExactlyEntriesOf(Map.of("department", List.of("engineering", "platform")));
        assertThat(result.getOAuth2Request().getClientId()).isEqualTo("clientid");
        assertThat(result.getOAuth2Request().getScope()).containsExactly("openid");
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?",
                Integer.class, "stored-json-code")).isZero();
        assertThatThrownBy(() -> zoneStore.consumeAuthorizationCode("stored-json-code"))
                .isInstanceOf(InvalidGrantException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "{\"authenticated\":true}", "{\"principal\":[]}", "null", " \nnull\t"})
    void malformedStoredAuthenticationIsRejected(String json) {
        insertStoredJsonCode(json);

        assertThatThrownBy(() -> storeInZone("zone-a").consumeAuthorizationCode("stored-json-code"))
                .isInstanceOf(InvalidGrantException.class)
                .hasMessage("Invalid authorization code")
                .hasCauseInstanceOf(JsonUtils.JsonUtilException.class)
                .hasRootCauseInstanceOf(JacksonException.class);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?",
                Integer.class, "stored-json-code")).isZero();
    }

    @ParameterizedTest(name = "[{index}] field={0}, JSON={1}")
    @MethodSource("invalidStoredRequestFields")
    void invalidStoredRequestStructureIsRejected(String field, String json) {
        Map<String, Object> stored = JsonUtils.readValue(UAA_AUTHENTICATION_DATA_OLD_STYLE, new TypeReference<>() {});
        if (json == null) {
            stored.remove(field);
        } else {
            stored.put(field, JsonUtils.readValue(json, Object.class));
        }
        insertStoredJsonCode(stored);
        UaaTokenStore zoneStore = storeInZone("zone-a");

        assertThatThrownBy(() -> zoneStore.consumeAuthorizationCode("stored-json-code"))
                .isInstanceOf(InvalidGrantException.class)
                .hasMessage("Invalid authorization code");
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?",
                Integer.class, "stored-json-code")).isZero();
        assertThatThrownBy(() -> zoneStore.consumeAuthorizationCode("stored-json-code"))
                .isInstanceOf(InvalidGrantException.class);
    }

    private static Stream<Arguments> invalidStoredRequestFields() {
        Stream<Arguments> missingOrNull = Stream.of(
                        UaaTokenStore.OAUTH2_REQUEST_PARAMETERS, UaaTokenStore.OAUTH2_REQUEST_CLIENT_ID,
                        UaaTokenStore.OAUTH2_REQUEST_AUTHORITIES, UaaTokenStore.OAUTH2_REQUEST_APPROVED,
                        UaaTokenStore.OAUTH2_REQUEST_SCOPE, UaaTokenStore.OAUTH2_REQUEST_RESOURCE_IDS,
                        UaaTokenStore.OAUTH2_REQUEST_RESPONSE_TYPES, UaaTokenStore.USER_AUTHENTICATION_AUTHORITIES,
                        UaaTokenStore.USER_AUTHENTICATION_UAA_PRINCIPAL)
                .flatMap(field -> Stream.of(Arguments.of(field, null), Arguments.of(field, "null")));
        Stream<Arguments> invalidArrays = Stream.of(
                        UaaTokenStore.OAUTH2_REQUEST_AUTHORITIES, UaaTokenStore.OAUTH2_REQUEST_SCOPE,
                        UaaTokenStore.OAUTH2_REQUEST_RESOURCE_IDS, UaaTokenStore.OAUTH2_REQUEST_RESPONSE_TYPES,
                        UaaTokenStore.USER_AUTHENTICATION_AUTHORITIES)
                .flatMap(field -> Stream.of("123", "true", "\"openid\"", "{}", "[null]", "[123]", "[true]",
                                "[{}]", "[[\"nested\"]]", "[\"openid\",123]")
                        .map(json -> Arguments.of(field, json)));
        Stream<Arguments> invalidValues = Stream.of(
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_APPROVED, "\"true\""),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_APPROVED, "1"),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_APPROVED, "[]"),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_CLIENT_ID, "123"),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_CLIENT_ID, "{}"),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_CLIENT_ID, "\"\""),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_CLIENT_ID, "\" \""),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_REDIRECT_URI, "123"),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_REDIRECT_URI, "[]"),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_PARAMETERS, "[]"),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_PARAMETERS, "\"invalid\""),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_PARAMETERS, "{\"response_type\":123}"),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_PARAMETERS, "{\"response_type\":null}"),
                Arguments.of(UaaTokenStore.OAUTH2_REQUEST_PARAMETERS, "{\"scope\":[\"openid\"]}"));
        return Stream.of(missingOrNull, invalidArrays, invalidValues).flatMap(stream -> stream);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void emptyRequestCollectionsAndOptionalRedirectRemainSupported(boolean omitRedirect) {
        Map<String, Object> stored = JsonUtils.readValue(UAA_AUTHENTICATION_DATA_OLD_STYLE, new TypeReference<>() {});
        stored.put(UaaTokenStore.OAUTH2_REQUEST_PARAMETERS, Map.of());
        stored.put(UaaTokenStore.OAUTH2_REQUEST_AUTHORITIES, List.of());
        stored.put(UaaTokenStore.OAUTH2_REQUEST_APPROVED, false);
        stored.put(UaaTokenStore.OAUTH2_REQUEST_SCOPE, List.of());
        stored.put(UaaTokenStore.OAUTH2_REQUEST_RESOURCE_IDS, List.of());
        stored.put(UaaTokenStore.OAUTH2_REQUEST_RESPONSE_TYPES, List.of());
        stored.put(UaaTokenStore.USER_AUTHENTICATION_AUTHORITIES, List.of());
        stored.put("future", Map.of("nested", List.of(1)));
        if (omitRedirect) {
            stored.remove(UaaTokenStore.OAUTH2_REQUEST_REDIRECT_URI);
        }
        insertStoredJsonCode(stored);

        OAuth2Authentication result = storeInZone("zone-a").consumeAuthorizationCode("stored-json-code");
        var request = result.getOAuth2Request();
        assertThat(request.getClientId()).isEqualTo("clientid");
        assertThat(request.isApproved()).isFalse();
        assertThat(request.getRedirectUri()).isNull();
        assertThat(request.getRequestParameters()).isEmpty();
        assertThat(request.getAuthorities()).isEmpty();
        assertThat(request.getScope()).isEmpty();
        assertThat(request.getResourceIds()).isEmpty();
        assertThat(request.getResponseTypes()).isEmpty();
        assertThat(result.getUserAuthentication().getAuthorities()).isEmpty();
        assertThat(result.isClientOnly()).isFalse();
    }

    @ParameterizedTest
    @MethodSource("invalidStoredUserData")
    void presentButInvalidUserDataCannotBecomeClientOnly(String field, Object value) {
        insertStoredJsonCode(field, value);

        assertThatThrownBy(() -> storeInZone("zone-a").consumeAuthorizationCode("stored-json-code"))
                .isInstanceOf(InvalidGrantException.class);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?",
                Integer.class, "stored-json-code")).isZero();
    }

    private static Stream<Arguments> invalidStoredUserData() {
        return Stream.of(UaaTokenStore.USER_AUTHENTICATION_UAA_AUTHENTICATION, UaaTokenStore.USER_AUTHENTICATION_UAA_PRINCIPAL)
                .flatMap(field -> Stream.of(null, "", " \t\n", false, Map.of("id", "userid"))
                        .map(value -> Arguments.of(field, value)));
    }

    @Test
    void rootNullLegacyPrincipalIsRejected() {
        insertStoredJsonCode(UaaTokenStore.USER_AUTHENTICATION_UAA_PRINCIPAL, "null");

        assertThatThrownBy(() -> storeInZone("zone-a").consumeAuthorizationCode("stored-json-code"))
                .isInstanceOf(InvalidGrantException.class);
    }

    @ParameterizedTest
    @NullAndEmptySource
    void invalidUaaAuthenticationDoesNotFallBackToLegacyPrincipal(String value) {
        Map<String, Object> stored = JsonUtils.readValue(UAA_AUTHENTICATION_DATA_OLD_STYLE, new TypeReference<>() {});
        stored.put(UaaTokenStore.USER_AUTHENTICATION_UAA_AUTHENTICATION, value);

        assertThatThrownBy(() -> store.deserializeOauth2Authentication(JsonUtils.writeValueAsBytes(stored)))
                .isInstanceOf(InvalidGrantException.class);
    }

    @Test
    void absentUserDataStillAllowsClientOnlyAuthentication() {
        String code = store.createAuthorizationCode(clientAuthentication);
        OAuth2Authentication result = store.consumeAuthorizationCode(code);

        assertThat(result.isClientOnly()).isTrue();
        assertThat(result.getUserAuthentication()).isNull();
        assertThat(result.getPrincipal()).isEqualTo(clientAuthentication.getPrincipal());
        assertThat(result.getAuthorities()).containsExactlyElementsOf(clientAuthentication.getAuthorities());
    }

    // A code of the old store is a row without expiresat, with a Java serialized authentication. It is not redeemed, and
    // stays until the cleanup removes it, see cleanUpLegacyCodesCodesWithoutExpiresAtAfter3Days.
    @Test
    void consumeClientCredentialsFromOldStoreIsRejected() {
        String code = legacyCodeServices.createAuthorizationCode(clientAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
        assertThatThrownBy(() -> store.consumeAuthorizationCode(code)).isInstanceOf(InvalidGrantException.class);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
    }

    // The stored object of a code of the old store is never read: whatever it contains, the code is rejected.
    @Test
    void aCodeFromTheOldStoreIsRejectedWithoutDeserializingIt() throws Exception {
        ByteArrayOutputStream serialized = new ByteArrayOutputStream();
        try (ObjectOutputStream out = new ObjectOutputStream(serialized)) {
            out.writeObject(new DeserializationMarker());
        }
        insertLegacyCode("legacy-code", serialized.toByteArray());
        DeserializationMarker.DESERIALIZED.set(false);

        Throwable thrown = catchThrowable(() -> store.consumeAuthorizationCode("legacy-code"));

        assertSoftly(softly -> {
            softly.assertThat(DeserializationMarker.DESERIALIZED).as("the stored object was deserialized").isFalse();
            softly.assertThat(thrown).as("consuming the code").isInstanceOf(InvalidGrantException.class);
        });
    }

    @Test
    void storeTokenClientCredentials() {
        String code = store.createAuthorizationCode(clientAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
        assertThat(code).isNotNull();
    }

    @Test
    void storeTokenPasswordGrantUsernamePasswordAuthentication() {
        String code = store.createAuthorizationCode(usernamePasswordAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
        assertThat(code).isNotNull();
    }

    @Test
    void storeTokenPasswordGrantUaaAuthentication() {
        String code = store.createAuthorizationCode(uaaAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
        assertThat(code).isNotNull();
    }

    @Test
    void deserializeFromOldFormat() {
        OAuth2Authentication authentication = store.deserializeOauth2Authentication(UAA_AUTHENTICATION_DATA_OLD_STYLE);
        assertThat(authentication).isNotNull();
        assertThat(authentication.getUserAuthentication().getPrincipal()).isEqualTo(principal);
    }

    @Test
    void retrieveToken() {
        String code = store.createAuthorizationCode(clientAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
        OAuth2Authentication authentication = store.consumeAuthorizationCode(code);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isZero();
        assertThat(authentication).isNotNull();

        code = store.createAuthorizationCode(usernamePasswordAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
        authentication = store.consumeAuthorizationCode(code);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isZero();
        assertThat(authentication).isNotNull();

        code = store.createAuthorizationCode(uaaAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
        authentication = store.consumeAuthorizationCode(code);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isZero();
        assertThat(authentication).isNotNull();
    }

    @Test
    void consumeAuthorizationCodeConcurrently() throws Exception {
        String code = store.createAuthorizationCode(clientAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();

        int numThreads = 5;
        java.util.concurrent.ExecutorService executor = java.util.concurrent.Executors.newFixedThreadPool(numThreads);
        java.util.concurrent.CountDownLatch latch = new java.util.concurrent.CountDownLatch(1);
        java.util.concurrent.atomic.AtomicInteger successCount = new java.util.concurrent.atomic.AtomicInteger(0);
        java.util.concurrent.atomic.AtomicInteger exceptionCount = new java.util.concurrent.atomic.AtomicInteger(0);

        java.util.List<java.util.concurrent.Future<Void>> futures = new java.util.ArrayList<>();
        for (int i = 0; i < numThreads; i++) {
            futures.add(executor.submit(() -> {
                latch.await();
                try {
                    store.consumeAuthorizationCode(code);
                    successCount.incrementAndGet();
                } catch (InvalidGrantException e) {
                    exceptionCount.incrementAndGet();
                }
                return null;
            }));
        }

        latch.countDown();
        for (java.util.concurrent.Future<Void> future : futures) {
            future.get();
        }
        executor.shutdown();

        assertThat(successCount.get()).isEqualTo(1);
        assertThat(exceptionCount.get()).isEqualTo(numThreads - 1);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isZero();
    }

    @Test
    void retrieveExpiredToken() {
        String code = store.createAuthorizationCode(clientAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
        doReturn(Instant.now().plus(UaaTokenStore.DEFAULT_EXPIRATION_TIME)).when(timeService).getCurrentInstant();
        assertThatThrownBy(() -> store.consumeAuthorizationCode(code)).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidGrantException.class));
    }

    @Test
    void retrieveNonExistentToken() {
        String code = store.createAuthorizationCode(clientAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, new Object[]{code})).isOne();
        assertThatThrownBy(() -> store.consumeAuthorizationCode("non-existent")).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidGrantException.class));
    }

    // A code is consumed in the zone that issued it, and only there: another zone neither gets it nor deletes it.
    @Test
    void aCodeIsNotConsumedInAnotherZone() {
        UaaTokenStore storeInZoneA = storeInZone("zone-a");
        UaaTokenStore storeInZoneB = storeInZone("zone-b");
        String code = storeInZoneA.createAuthorizationCode(uaaAuthentication);

        Throwable inZoneB = catchThrowable(() -> storeInZoneB.consumeAuthorizationCode(code));
        Throwable inZoneA = catchThrowable(() -> storeInZoneA.consumeAuthorizationCode(code));

        assertSoftly(softly -> {
            softly.assertThat(inZoneB).as("consuming the code in the other zone").isInstanceOf(InvalidGrantException.class);
            softly.assertThat(inZoneA).as("consuming the code in the zone that issued it").isNull();
        });
    }

    @Test
    void aCodeIsConsumedInTheZoneThatIssuedIt() {
        UaaTokenStore storeInZoneA = storeInZone("zone-a");
        String code = storeInZoneA.createAuthorizationCode(uaaAuthentication);
        assertThat(jdbcTemplate.queryForObject("SELECT identity_zone_id FROM oauth_code WHERE code = ?", String.class, code)).isEqualTo("zone-a");

        assertThat(storeInZoneA.consumeAuthorizationCode(code)).isNotNull();

        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code WHERE code = ?", Integer.class, code)).isZero();
    }

    @Test
    void cleanUpExpiredTokensBasedOnExpiresField() {
        int count = 10;
        String lastCode = null;
        for (int i = 0; i < count; i++) {
            lastCode = store.createAuthorizationCode(clientAuthentication);
        }
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code", Integer.class)).isEqualTo(count);

        doReturn(Instant.now().plus(UaaTokenStore.LEGACY_CODE_EXPIRATION_TIME)).when(timeService).getCurrentInstant();

        final String finalLastCode = lastCode;
        assertThatThrownBy(() -> store.consumeAuthorizationCode(finalLastCode)).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidGrantException.class));
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code", Integer.class)).isZero();
    }

    @Test
    void cleanUpLegacyCodesCodesWithoutExpiresAtAfter3Days() {
        int count = 10;
        for (int i = 0; i < count; i++) {
            legacyCodeServices.createAuthorizationCode(clientAuthentication);
        }
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code", Integer.class)).isEqualTo(count);
        doReturn(Instant.now().plus(Duration.ofDays(2))).when(timeService).getCurrentInstant();
        assertThatThrownBy(() -> store.consumeAuthorizationCode("non-existent")).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidGrantException.class));
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code", Integer.class)).isEqualTo(count);
        doReturn(Instant.now().plus(Duration.ofDays(4))).when(timeService).getCurrentInstant();
        assertThatThrownBy(() -> store.consumeAuthorizationCode("non-existent")).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidGrantException.class));
        assertThat(jdbcTemplate.queryForObject("SELECT count(*) FROM oauth_code", Integer.class)).isZero();
    }

    @Test
    void expiresAtOnCode() {
        UaaTokenStore.TokenCode code = store.createTokenCodeForTesting("code", "userid", "clientid", Instant.now().minusSeconds(1), new byte[0]);
        assertThat(code.isExpired()).isTrue();
    }

    @Test
    void cleanUpUnusedOldTokensMySQLInAnotherTimezone(
            @Autowired Environment environment
    ) throws Exception {
        //only run tests for MySQL for now.
        Optional<String> dbProfile = Arrays.stream(environment.getActiveProfiles()).filter(s -> s.contains("sql")).findFirst();
        String db = dbProfile.orElse("hsqldb");

        try (Connection con = dataSource.getConnection()) {
            Connection dontClose = (Connection) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class[]{Connection.class},
                    new DontCloseConnection(con));

            SameConnectionDataSource sameConnectionDataSource = new SameConnectionDataSource(dontClose);
            JdbcTemplate template = new JdbcTemplate(sameConnectionDataSource);
            switch (db) {
                case "mysql":
                    template.update("SET @@session.time_zone='-11:00'");
                    break;
                case "postgresql":
                    template.update("SET TIME ZONE -11");
                    break;
                case "hsqldb":
                    template.update("SET TIME ZONE INTERVAL '-11:00' HOUR TO MINUTE");
                    break;
                default:
                    throw new RuntimeException("Unknown DB profile:" + db);
            }

            legacyCodeServices = new JdbcAuthorizationCodeServices(sameConnectionDataSource);
            int count = 10;
            String lastCode = null;
            for (int i = 0; i < count; i++) {
                lastCode = legacyCodeServices.createAuthorizationCode(clientAuthentication);
            }

            assertThat(template.queryForObject("SELECT count(*) FROM oauth_code", Integer.class)).isEqualTo(count);
            try {
                store.consumeAuthorizationCode(lastCode);
            } catch (Exception _) {
                // ignored
            }
            // the code of the old store is rejected and stays, the cleanup that the call runs first keeps the recent ones
            assertThat(template.queryForObject("SELECT count(*) FROM oauth_code", Integer.class)).isEqualTo(count);
        } finally {
            legacyCodeServices = new JdbcAuthorizationCodeServices(dataSource);
        }
    }

    @Test
    void cleanUpExpiredTokensDeadlockLoser() throws Exception {
        try (Connection con = dataSource.getConnection()) {
            Connection expirationLoser = (Connection) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class[]{Connection.class},
                    new ExpirationLoserConnection(con));

            SameConnectionDataSource sameConnectionDataSource = new SameConnectionDataSource(expirationLoser);

            store = new UaaTokenStore(sameConnectionDataSource, timeService, new IdentityZoneManagerImpl(), Duration.ofMillis(1));
            int count = 10;
            for (int i = 0; i < count; i++) {
                String code = store.createAuthorizationCode(clientAuthentication);
                try {
                    store.consumeAuthorizationCode(code);
                } catch (InvalidGrantException _) {
                    // ignored
                }
            }
        }
    }

    @Test
    void beOAuth2StandardCompliant() {
        // oAuth 2.0 standard suggests 160 bits of randomness
        // https://datatracker.ietf.org/doc/html/rfc6749#section-10.10
        String code = store.createAuthorizationCode(clientAuthentication);
        assertThat(code).hasSizeGreaterThanOrEqualTo(32);
    }

    @Test
    void countingTheExecutedSqlDeleteStatements() throws Exception {
        // Given, mocked data source to count how often it is used, call performExpirationClean 10 times.
        DataSource mockedDataSource = mock(DataSource.class);
        Instant before = Instant.now();
        store = new UaaTokenStore(mockedDataSource, timeService, new IdentityZoneManagerImpl());
        // When
        for (int i = 0; i < 10; i++) {
            try {
                store.performExpirationCleanIfEnoughTimeHasElapsed();
            } catch (Exception _) {
                // ignore
            }
        }
        // Then
        assertThat(Instant.now())
                .as("completes in under 5 minutes.")
                .isBefore(before.plus(Duration.ofMinutes(5)));
        // Expect us to call the DB only once within 5 minutes. Check this when using the data source object
        verify(mockedDataSource, atMost(1)).getConnection();
        // When moving time to one hour later from now
        doReturn(Instant.now().plus(Duration.ofHours(1))).when(timeService).getCurrentInstant();
        // Then
        performExpirationClean(store);
        // Expect a 2nd DB call
        verify(mockedDataSource, atMost(2)).getConnection();
    }

    private static void performExpirationClean(UaaTokenStore store) {
        try {
            store.performExpirationCleanIfEnoughTimeHasElapsed();
        } catch (Exception _) {
            // ignore
        }
    }

    public static class SameConnectionDataSource implements DataSource {
        private final Connection con;

        SameConnectionDataSource(Connection con) {
            this.con = con;
        }

        @Override
        public Connection getConnection() {
            return con;
        }

        @Override
        public Connection getConnection(String username, String password) {
            return con;
        }

        @Override
        public PrintWriter getLogWriter() {
            return null;
        }

        @Override
        public void setLogWriter(PrintWriter out) {

        }

        @Override
        public void setLoginTimeout(int seconds) {

        }

        @Override
        public int getLoginTimeout() {
            return 0;
        }

        @Override
        public Logger getParentLogger() {
            return null;
        }

        @Override
        public <T> T unwrap(Class<T> iface) {
            return null;
        }

        @Override
        public boolean isWrapperFor(Class<?> iface) {
            return false;
        }
    }

    public static class DontCloseConnection implements InvocationHandler {
        static final String CLOSE_VAL = "close";
        private final Connection con;

        DontCloseConnection(Connection con) {
            this.con = con;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            if (CLOSE_VAL.equals(method.getName())) {
                return null;
            } else {
                return method.invoke(con, args);
            }
        }
    }

    public static class ExpirationLoserConnection implements InvocationHandler {
        static final String CLOSE_VAL = "close";
        static final String PREPARE_VAL = "prepareStatement";
        private final Connection con;

        protected class ExpirationLoserPreparedStatement implements InvocationHandler {
            static final String UPDATE_VAL = "executeUpdate";
            private final PreparedStatement stmt;

            ExpirationLoserPreparedStatement(PreparedStatement stmt) {
                this.stmt = stmt;
            }

            @Override
            public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
                if (UPDATE_VAL.equals(method.getName())) {
                    throw new DeadlockLoserDataAccessException("Deadlock in update (emulated)", null);
                }
                return method.invoke(stmt, args);
            }
        }

        ExpirationLoserConnection(Connection con) {
            this.con = con;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            if (CLOSE_VAL.equals(method.getName())) {
                // This breaks things
                return null;
            } else if (PREPARE_VAL.equals(method.getName()) && args.length > 0) {
                String sql = (String) args[0];
                if (sql.startsWith("delete from oauth_code where expiresat ")) {
                    PreparedStatement stmt = (PreparedStatement) method.invoke(con, args);
                    return Proxy.newProxyInstance(getClass().getClassLoader(),
                            new Class[]{PreparedStatement.class},
                            new ExpirationLoserPreparedStatement(stmt));
                }
            }

            return method.invoke(con, args);
        }
    }

    private UaaTokenStore storeInZone(String zoneId) {
        IdentityZoneManager zoneManager = mock(IdentityZoneManager.class);
        doReturn(zoneId).when(zoneManager).getCurrentIdentityZoneId();
        return new UaaTokenStore(dataSource, timeService, zoneManager);
    }

    private void insertStoredJsonCode(String authentication) {
        insertStoredJsonCode(UaaTokenStore.USER_AUTHENTICATION_UAA_AUTHENTICATION, authentication);
    }

    private void insertStoredJsonCode(String field, Object value) {
        Map<String, Object> stored = JsonUtils.readValue(UAA_AUTHENTICATION_DATA_OLD_STYLE, new TypeReference<>() {});
        stored.remove(UaaTokenStore.USER_AUTHENTICATION_UAA_PRINCIPAL);
        stored.remove(UaaTokenStore.USER_AUTHENTICATION_AUTHORITIES);
        stored.put(field, value);
        insertStoredJsonCode(stored);
    }

    private void insertStoredJsonCode(Map<String, Object> stored) {
        jdbcTemplate.update(
                "insert into oauth_code (code, user_id, client_id, expiresat, authentication, identity_zone_id) values (?, ?, ?, ?, ?, ?)",
                new Object[]{"stored-json-code", "userid", "clientid",
                        timeService.getCurrentInstant().plus(UaaTokenStore.DEFAULT_EXPIRATION_TIME).toEpochMilli(),
                        new SqlLobValue(JsonUtils.writeValueAsBytes(stored)), "zone-a"},
                new int[]{Types.VARCHAR, Types.VARCHAR, Types.VARCHAR, Types.NUMERIC, Types.BLOB, Types.VARCHAR}
        );
    }

    // A row as the old store wrote it: no expiresat, and a Java serialized authentication.
    private void insertLegacyCode(String code, byte[] authentication) {
        jdbcTemplate.update(
                "insert into oauth_code (code, expiresat, authentication, identity_zone_id) values (?, ?, ?, ?)",
                new Object[]{code, 0L, new SqlLobValue(authentication), IdentityZone.getUaaZoneId()},
                new int[]{Types.VARCHAR, Types.NUMERIC, Types.BLOB, Types.VARCHAR}
        );
    }

    // Stands for any object in the authentication of a code of the old store: it records that it was deserialized.
    static class DeserializationMarker implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        static final AtomicBoolean DESERIALIZED = new AtomicBoolean();

        @Serial
        private void readObject(ObjectInputStream in) throws IOException, ClassNotFoundException {
            in.defaultReadObject();
            DESERIALIZED.set(true);
        }
    }

    private static TimeService givenMockedTime() {
        TimeServiceImpl timeService = mock(TimeServiceImpl.class);
        doReturn(Instant.now()).when(timeService).getCurrentInstant();
        return timeService;
    }

    private static final byte[] UAA_AUTHENTICATION_DATA_OLD_STYLE = new byte[]{123, 34, 111, 97, 117, 116, 104, 50, 82, 101, 113, 117, 101, 115, 116, 46, 114, 101, 115, 112, 111, 110, 115, 101, 84, 121, 112, 101, 115, 34, 58, 91, 93, 44, 34, 111, 97, 117, 116, 104, 50, 82, 101, 113, 117, 101, 115, 116, 46, 114, 101, 115, 111, 117, 114, 99, 101, 73, 100, 115, 34, 58, 91, 93, 44, 34, 117, 115, 101, 114, 65, 117, 116, 104, 101, 110, 116, 105, 99, 97, 116, 105, 111, 110, 46, 117, 97, 97, 80, 114, 105, 110, 99, 105, 112, 97, 108, 34, 58, 34, 123, 92, 34, 105, 100, 92, 34, 58, 92, 34, 117, 115, 101, 114, 105, 100, 92, 34, 44, 92, 34, 110, 97, 109, 101, 92, 34, 58, 92, 34, 117, 115, 101, 114, 110, 97, 109, 101, 92, 34, 44, 92, 34, 101, 109, 97, 105, 108, 92, 34, 58, 92, 34, 117, 115, 101, 114, 110, 97, 109, 101, 64, 116, 101, 115, 116, 46, 111, 114, 103, 92, 34, 44, 92, 34, 111, 114, 105, 103, 105, 110, 92, 34, 58, 92, 34, 117, 97, 97, 92, 34, 44, 92, 34, 101, 120, 116, 101, 114, 110, 97, 108, 73, 100, 92, 34, 58, 110, 117, 108, 108, 44, 92, 34, 122, 111, 110, 101, 73, 100, 92, 34, 58, 92, 34, 117, 97, 97, 92, 34, 125, 34, 44, 34, 111, 97, 117, 116, 104, 50, 82, 101, 113, 117, 101, 115, 116, 46, 114, 101, 113, 117, 101, 115, 116, 80, 97, 114, 97, 109, 101, 116, 101, 114, 115, 34, 58, 123, 34, 103, 114, 97, 110, 116, 95, 116, 121, 112, 101, 34, 58, 34, 112, 97, 115, 115, 119, 111, 114, 100, 34, 44, 34, 99, 108, 105, 101, 110, 116, 95, 105, 100, 34, 58, 34, 99, 108, 105, 101, 110, 116, 105, 100, 34, 44, 34, 115, 99, 111, 112, 101, 34, 58, 34, 111, 112, 101, 110, 105, 100, 34, 125, 44, 34, 111, 97, 117, 116, 104, 50, 82, 101, 113, 117, 101, 115, 116, 46, 114, 101, 100, 105, 114, 101, 99, 116, 85, 114, 105, 34, 58, 110, 117, 108, 108, 44, 34, 117, 115, 101, 114, 65, 117, 116, 104, 101, 110, 116, 105, 99, 97, 116, 105, 111, 110, 46, 97, 117, 116, 104, 111, 114, 105, 116, 105, 101, 115, 34, 58, 91, 34, 111, 112, 101, 110, 105, 100, 34, 93, 44, 34, 111, 97, 117, 116, 104, 50, 82, 101, 113, 117, 101, 115, 116, 46, 97, 117, 116, 104, 111, 114, 105, 116, 105, 101, 115, 34, 58, 91, 34, 111, 97, 117, 116, 104, 46, 108, 111, 103, 105, 110, 34, 93, 44, 34, 111, 97, 117, 116, 104, 50, 82, 101, 113, 117, 101, 115, 116, 46, 99, 108, 105, 101, 110, 116, 73, 100, 34, 58, 34, 99, 108, 105, 101, 110, 116, 105, 100, 34, 44, 34, 111, 97, 117, 116, 104, 50, 82, 101, 113, 117, 101, 115, 116, 46, 97, 112, 112, 114, 111, 118, 101, 100, 34, 58, 116, 114, 117, 101, 44, 34, 111, 97, 117, 116, 104, 50, 82, 101, 113, 117, 101, 115, 116, 46, 115, 99, 111, 112, 101, 34, 58, 91, 34, 111, 112, 101, 110, 105, 100, 34, 93, 125};
}
