package org.cloudfoundry.identity.uaa.impl.config;

import org.cloudfoundry.identity.uaa.provider.LdapIdentityProviderDefinition.LdapConfigEnvironment;
import org.cloudfoundry.identity.uaa.security.BaseLdapSocketFactory;
import org.cloudfoundry.identity.uaa.security.CaCertAwareLdapSocketFactory;
import org.cloudfoundry.identity.uaa.security.LdapSocketFactory;
import org.cloudfoundry.identity.uaa.security.SkipSslLdapSocketFactory;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Named;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.env.MapPropertySource;
import org.springframework.ldap.CommunicationException;
import org.springframework.mock.env.MockEnvironment;

import javax.net.SocketFactory;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import java.io.IOException;
import java.net.SocketTimeoutException;
import java.util.Map;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.cloudfoundry.identity.uaa.provider.ldap.ProcessLdapProperties.LDAP_SOCKET_FACTORY;
import static org.junit.jupiter.api.parallel.Resources.SYSTEM_PROPERTIES;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.when;

@ResourceLock(SYSTEM_PROPERTIES)
class LdapIntegrationConfigTest {
    private static final String CONNECT_TIMEOUT = "com.sun.jndi.ldap.connect.timeout";
    private String previousTimeout;

    @BeforeEach
    void clearTimeout() {
        previousTimeout = System.clearProperty(CONNECT_TIMEOUT);
    }

    @AfterEach
    void restoreTimeout() {
        if (previousTimeout == null) {
            System.clearProperty(CONNECT_TIMEOUT);
        } else {
            System.setProperty(CONNECT_TIMEOUT, previousTimeout);
        }
    }

    @Test
    void usesThreeMinuteDefaultTimeout() {
        assertThat(new LdapIntegrationConfig().ldapProperties(new MockEnvironment()))
                .containsEntry(CONNECT_TIMEOUT, "180000");
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "-1", "invalid"})
    void rejectsAnInvalidTimeout(String timeout) {
        System.setProperty(CONNECT_TIMEOUT, timeout);

        assertThatThrownBy(() -> new LdapIntegrationConfig().ldapProperties(new MockEnvironment()))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessageContaining(CONNECT_TIMEOUT);
    }

    @ParameterizedTest(name = "{0}")
    @MethodSource("ldapsSocketFactories")
    void ldapsFactoriesUseTheHostnameAwareOverload(Supplier<SocketFactory> factorySupplier) {
        var factory = factorySupplier.get();
        assertThatThrownBy(() -> factory.createSocket()).isInstanceOf(IOException.class);
    }

    static Stream<Named<Supplier<SocketFactory>>> ldapsSocketFactories() {
        return Stream.of(
                Named.of(LdapSocketFactory.class.getSimpleName(), LdapSocketFactory::getDefault),
                Named.of(SkipSslLdapSocketFactory.class.getSimpleName(), SkipSslLdapSocketFactory::getDefault),
                Named.of(CaCertAwareLdapSocketFactory.class.getSimpleName(), CaCertAwareLdapSocketFactory::getDefault));
    }

    @Test
    void jndiFallsBackToHostnameAwareSocketAndAppliesHandshakeTimeout() throws Exception {
        var environment = new LdapConfigEnvironment(new MapPropertySource("ldap",
                Map.of("ldap.base.url", "ldaps://localhost:636")));
        System.setProperty(CONNECT_TIMEOUT, "250");
        var integrationConfig = new LdapIntegrationConfig();
        var properties = integrationConfig.ldapProperties(environment);
        assertThat(properties.get(CONNECT_TIMEOUT)).isEqualTo("250");
        properties.put(LDAP_SOCKET_FACTORY, RecordingSocketFactory.class.getName());
        var contextSource = new LdapSimpleBindConfig().defaultSpringSecurityContextSource(
                environment, properties, integrationConfig.ldapPropertyProcessor(environment));
        contextSource.afterPropertiesSet();

        var delegate = mock(SSLSocketFactory.class);
        var factory = spy(new RecordingSocketFactory(delegate));
        var socket = mock(SSLSocket.class);
        when(delegate.createSocket("localhost", 636)).thenReturn(socket);
        when(socket.getSSLParameters()).thenReturn(new SSLParameters());
        doThrow(new SocketTimeoutException()).when(socket).startHandshake();
        RecordingSocketFactory.INSTANCE.set(factory);
        try {
            assertThatThrownBy(contextSource::getReadOnlyContext)
                    .isInstanceOf(CommunicationException.class)
                    .hasRootCauseInstanceOf(SocketTimeoutException.class);
        } finally {
            RecordingSocketFactory.INSTANCE.remove();
        }

        var calls = inOrder(factory, socket);
        calls.verify(factory).createSocket();
        calls.verify(factory).createSocket("localhost", 636);
        calls.verify(socket).setSSLParameters(argThat(parameters ->
                "LDAPS".equals(parameters.getEndpointIdentificationAlgorithm())));
        calls.verify(socket).setSoTimeout(250);
        calls.verify(socket).startHandshake();
        calls.verify(socket).close();
    }

    public static class RecordingSocketFactory extends BaseLdapSocketFactory {
        private static final ThreadLocal<RecordingSocketFactory> INSTANCE = new ThreadLocal<>();

        public static SocketFactory getDefault() {
            return INSTANCE.get();
        }

        private RecordingSocketFactory(SSLSocketFactory delegate) {
            this.delegate = delegate;
        }
    }
}
