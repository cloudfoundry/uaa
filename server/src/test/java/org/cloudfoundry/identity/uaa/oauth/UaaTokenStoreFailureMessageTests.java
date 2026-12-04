package org.cloudfoundry.identity.uaa.oauth;

import org.assertj.core.api.InstanceOfAssertFactories;
import org.cloudfoundry.identity.uaa.annotations.WithDatabaseContext;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidGrantException;
import org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils;
import org.cloudfoundry.identity.uaa.oauth.provider.OAuth2Authentication;
import org.cloudfoundry.identity.uaa.oauth.provider.TokenRequest;
import org.cloudfoundry.identity.uaa.util.TimeService;
import org.cloudfoundry.identity.uaa.util.TimeServiceImpl;
import org.cloudfoundry.identity.uaa.util.UaaStringUtils;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManagerImpl;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.SingleConnectionDataSource;

import javax.sql.DataSource;
import java.lang.reflect.InvocationHandler;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.lang.reflect.Proxy;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.time.Duration;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.mock;

// The message of a failed redemption goes to the response of the token endpoint and to its log. It says what went
// wrong and leaves the code that was sent out.
@WithDatabaseContext
class UaaTokenStoreFailureMessageTests {

    private TimeService timeService;
    private UaaTokenStore store;
    private OAuth2Authentication authentication;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @BeforeEach
    void setUp() {
        jdbcTemplate.update("delete from oauth_code");

        TimeServiceImpl mockedTime = mock(TimeServiceImpl.class);
        doReturn(Instant.now()).when(mockedTime).getCurrentInstant();
        timeService = mockedTime;
        store = new UaaTokenStore(dataSource, timeService, new IdentityZoneManagerImpl());

        UaaClientDetails client = new UaaClientDetails("clientid", null, "openid", "client_credentials,password", "oauth.login", null);
        Map<String, String> parameters = new HashMap<>();
        parameters.put(OAuth2Utils.CLIENT_ID, client.getClientId());
        TokenRequest request = new TokenRequest(parameters, client.getClientId(), UaaStringUtils.getStringsFromAuthorities(client.getAuthorities()), "client_credentials");
        authentication = new OAuth2Authentication(request.createOAuth2Request(client), null);
    }

    @Test
    void anUnknownCodeIsNotInTheMessage() {
        String code = "a-code-that-was-never-issued";

        assertThatThrownBy(() -> store.consumeAuthorizationCode(code))
                .asInstanceOf(InstanceOfAssertFactories.throwable(InvalidGrantException.class))
                .satisfies(UaaTokenStoreFailureMessageTests::isAnInvalidGrant)
                .hasMessageStartingWith("Invalid authorization code")
                .hasMessageNotContaining(code);
    }

    @Test
    void aUsedCodeIsNotInTheMessage() {
        String code = store.createAuthorizationCode(authentication);
        store.consumeAuthorizationCode(code);

        assertThatThrownBy(() -> store.consumeAuthorizationCode(code))
                .asInstanceOf(InstanceOfAssertFactories.throwable(InvalidGrantException.class))
                .satisfies(UaaTokenStoreFailureMessageTests::isAnInvalidGrant)
                .hasMessageStartingWith("Invalid authorization code")
                .hasMessageNotContaining(code);
    }

    // The store that cleaned the table last removes an expired code before it looks the code up. This one cleaned
    // before the code was created and not again since, so it finds the code and reports it as expired.
    @Test
    void anExpiredCodeIsNotInTheMessage() {
        UaaTokenStore storeThatCleanedLongAgo = new UaaTokenStore(dataSource, timeService, new IdentityZoneManagerImpl(), Duration.ofDays(1));
        storeThatCleanedLongAgo.performExpirationCleanIfEnoughTimeHasElapsed();
        String code = store.createAuthorizationCode(authentication);
        doReturn(Instant.now().plus(UaaTokenStore.DEFAULT_EXPIRATION_TIME).plusSeconds(1)).when(timeService).getCurrentInstant();

        assertThatThrownBy(() -> storeThatCleanedLongAgo.consumeAuthorizationCode(code))
                .asInstanceOf(InstanceOfAssertFactories.throwable(InvalidGrantException.class))
                .satisfies(UaaTokenStoreFailureMessageTests::isAnInvalidGrant)
                .hasMessageStartingWith("Authorization code expired")
                .hasMessageNotContaining(code);
    }

    // Two requests redeem the same code. This one finds the code, and then its delete finds no row left to delete.
    @Test
    void aCodeThatAnotherRequestRedeemedFirstIsNotInTheMessage() throws Exception {
        String code = store.createAuthorizationCode(authentication);

        try (Connection connection = dataSource.getConnection()) {
            Connection deleteFindsNoRow = (Connection) Proxy.newProxyInstance(getClass().getClassLoader(),
                    new Class[]{Connection.class}, new DeleteOfACodeFindsNoRow(connection));
            UaaTokenStore losingStore = new UaaTokenStore(new SingleConnectionDataSource(deleteFindsNoRow, true), timeService, new IdentityZoneManagerImpl());

            assertThatThrownBy(() -> losingStore.consumeAuthorizationCode(code))
                    .asInstanceOf(InstanceOfAssertFactories.throwable(InvalidGrantException.class))
                    .satisfies(UaaTokenStoreFailureMessageTests::isAnInvalidGrant)
                    .hasMessageStartingWith("Invalid authorization code")
                    .hasMessageNotContaining(code);
        }
    }

    private static void isAnInvalidGrant(InvalidGrantException exception) {
        assertThat(exception.getOAuth2ErrorCode()).as("error").isEqualTo("invalid_grant");
        assertThat(exception.getHttpErrorCode()).as("status").isEqualTo(400);
    }

    private static Object invokeOn(Object target, Method method, Object[] args) throws Throwable {
        try {
            return method.invoke(target, args);
        } catch (InvocationTargetException e) {
            throw e.getCause();
        }
    }

    private static class DeleteOfACodeFindsNoRow implements InvocationHandler {
        private final Connection connection;

        DeleteOfACodeFindsNoRow(Connection connection) {
            this.connection = connection;
        }

        @Override
        public Object invoke(Object proxy, Method method, Object[] args) throws Throwable {
            Object result = invokeOn(connection, method, args);
            if ("prepareStatement".equals(method.getName()) && ((String) args[0]).startsWith("delete from oauth_code where code")) {
                PreparedStatement statement = (PreparedStatement) result;
                return Proxy.newProxyInstance(getClass().getClassLoader(), new Class[]{PreparedStatement.class},
                        (statementProxy, statementMethod, statementArgs) ->
                                "executeUpdate".equals(statementMethod.getName()) ? Integer.valueOf(0) : invokeOn(statement, statementMethod, statementArgs));
            }
            return result;
        }
    }
}
