package org.cloudfoundry.identity.uaa.oauth.tls;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Configurator;
import org.cloudfoundry.identity.uaa.client.TlsClientAuthConfiguration;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.constants.ClientAuthentication;
import org.cloudfoundry.identity.uaa.extensions.MtlsEnabledZoneExtension;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidTargetException;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetailsService;
import org.cloudfoundry.identity.uaa.oauth.provider.OAuth2Authentication;
import org.cloudfoundry.identity.uaa.oauth.provider.OAuth2Request;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourceAuthorizationEvent;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourceAuthorizationEvent.Reason;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.cloudfoundry.identity.uaa.zone.MtlsResourcePolicy;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManagerImpl;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.ArgumentCaptor;
import org.springframework.context.ApplicationEvent;
import org.springframework.context.ApplicationEventPublisher;

import javax.security.auth.x500.X500Principal;
import java.security.cert.X509Certificate;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_CLIENT_CREDENTIALS;
import static org.cloudfoundry.identity.uaa.oauth.token.ClaimConstants.CLIENT_AUTH_METHOD;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

/**
 * {@link MtlsClaimsEnhancer} is where a requested audience is written into the token, and the last
 * place it can be refused. Each outcome must leave exactly one audit event: a success naming how the
 * resource was allowed (inline list or named policy), or a refusal with its reason. A refusal also
 * logs its reason at DEBUG -- never the requested resource, which is caller-supplied.
 */
@ExtendWith(MtlsEnabledZoneExtension.class)
class MtlsClaimsEnhancerResourceAuditTest {

    private static final String LOGGER_NAME = MtlsClaimsEnhancer.class.getName();
    private static final String CLIENT_ID = "workload";
    private static final String BILLING = "https://billing.apps.internal";
    private static final String UNLISTED = "https://unlisted.apps.internal/do-not-log-me";
    private static final String NOT_AUTHORIZED = "client_id=" + CLIENT_ID + " is not authorized to request the given resource";

    private final List<String> logLines = new CopyOnWriteArrayList<>();
    private AbstractAppender appender;
    private Level originalLevel;

    private ClientDetailsService clientDetailsService;
    private ApplicationEventPublisher publisher;
    private MtlsClaimsEnhancer enhancer;

    @BeforeEach
    void setUp() throws Exception {
        X509Certificate cert = mock(X509Certificate.class);
        when(cert.getEncoded()).thenReturn(new byte[]{1, 2, 3});
        when(cert.getSubjectX500Principal()).thenReturn(new X500Principal("CN=workload"));
        TlsClientAuthentication tlsClientAuthentication = spy(new TlsClientAuthentication());
        when(tlsClientAuthentication.hasCertificateFromRequest()).thenReturn(true);
        when(tlsClientAuthentication.getCertificateFromRequest(any())).thenReturn(cert);
        clientDetailsService = mock(ClientDetailsService.class);
        publisher = mock(ApplicationEventPublisher.class);
        enhancer = new MtlsClaimsEnhancer(tlsClientAuthentication, clientDetailsService, new IdentityZoneManagerImpl());
        enhancer.setApplicationEventPublisher(publisher);

        appender = new AbstractAppender("mtls-enhancer-capture", null, null, true, null) {
            @Override
            public void append(LogEvent event) {
                if (LOGGER_NAME.equals(event.getLoggerName())) {
                    logLines.add(event.getLevel() + " " + event.getMessage().getFormattedMessage());
                }
            }
        };
        appender.start();
        ((LoggerContext) LogManager.getContext(false)).getRootLogger().addAppender(appender);
        originalLevel = LogManager.getLogger(LOGGER_NAME).getLevel();
        Configurator.setLevel(LOGGER_NAME, Level.DEBUG);
    }

    @AfterEach
    void tearDown() {
        ((LoggerContext) LogManager.getContext(false)).getRootLogger().removeAppender(appender);
        appender.stop();
        Configurator.setLevel(LOGGER_NAME, originalLevel);
    }

    @Test
    void inlineGrantIsRecordedAsInline() {
        client(config -> config.setAllowedResources(List.of(BILLING)));

        Map<String, Object> claims = enhancer.enhance(new HashMap<>(), requesting(BILLING, GRANT_TYPE_CLIENT_CREDENTIALS));

        assertThat(claims).containsEntry("aud", List.of(BILLING));
        MtlsResourceAuthorizationEvent event = onlyEvent();
        assertThat(event.isGranted()).isTrue();
        assertThat(event.getReason()).isNull();
        assertThat(event.getClientId()).isEqualTo(CLIENT_ID);
        assertThat(event.getResource()).isEqualTo(BILLING);
        assertThat(event.getPolicy()).isNull();
        assertThat(event.getIdentityZoneId()).isEqualTo(IdentityZoneHolder.get().getId());
        assertThat(logLines).isEmpty();
    }

    @Test
    void policyGrantIsRecordedWithThePolicyName() {
        policies(Map.of("federation", policy(BILLING)));
        client(config -> config.setAllowedResourcesRef("federation"));

        Map<String, Object> claims = enhancer.enhance(new HashMap<>(), requesting(BILLING, GRANT_TYPE_CLIENT_CREDENTIALS));

        assertThat(claims).containsEntry("aud", List.of(BILLING));
        MtlsResourceAuthorizationEvent event = onlyEvent();
        assertThat(event.isGranted()).isTrue();
        assertThat(event.getPolicy()).isEqualTo("federation");
        assertThat(event.getResource()).isEqualTo(BILLING);
        assertThat(logLines).isEmpty();
    }

    @Test
    void resourceNotOnTheInlineList() {
        client(config -> config.setAllowedResources(List.of(BILLING)));

        assertRefused(UNLISTED, GRANT_TYPE_CLIENT_CREDENTIALS);

        assertDenial(Reason.RESOURCE_NOT_PERMITTED, UNLISTED, null);
        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=resource_not_permitted, client_id=workload");
    }

    @Test
    void resourceNotInTheReferencedPolicy() {
        policies(Map.of("federation", policy(BILLING)));
        client(config -> config.setAllowedResourcesRef("federation"));

        assertRefused(UNLISTED, GRANT_TYPE_CLIENT_CREDENTIALS);

        assertDenial(Reason.RESOURCE_NOT_PERMITTED, UNLISTED, "federation");
        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=resource_not_permitted, client_id=workload, policy=federation");
    }

    @Test
    void referencedPolicyDoesNotExist() {
        policies(Map.of("federation", policy(BILLING)));
        client(config -> config.setAllowedResourcesRef("removed"));

        assertRefused(BILLING, GRANT_TYPE_CLIENT_CREDENTIALS);

        assertDenial(Reason.ALLOWED_RESOURCES_UNRESOLVED, BILLING, "removed");
        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=allowed_resources_unresolved, client_id=workload, policy=removed");
    }

    @Test
    void noAllowListAtAll() {
        client(config -> { });

        assertRefused(BILLING, GRANT_TYPE_CLIENT_CREDENTIALS);

        assertDenial(Reason.RESOURCE_NOT_PERMITTED, BILLING, null);
        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=resource_not_permitted, client_id=workload");
    }

    @Test
    void nonWorkloadGrant() {
        client(config -> config.setAllowedResources(List.of(BILLING)));

        assertRefused(BILLING, "password");

        assertDenial(Reason.GRANT_TYPE_NOT_PERMITTED, BILLING, null);
        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=grant_type_not_permitted, client_id=workload");
    }

    @Test
    void noResourceRequestedRecordsNothing() {
        client(config -> config.setAllowedResources(List.of(BILLING)));

        Map<String, Object> claims = enhancer.enhance(new HashMap<>(), requesting(null, GRANT_TYPE_CLIENT_CREDENTIALS));

        assertThat(claims).doesNotContainKey("aud");
        verifyNoInteractions(publisher);
        assertThat(logLines).isEmpty();
    }

    @Test
    void refusalIsNotLoggedAboveDebugButIsStillAudited() {
        Configurator.setLevel(LOGGER_NAME, Level.INFO);
        client(config -> config.setAllowedResources(List.of(BILLING)));

        assertRefused(UNLISTED, GRANT_TYPE_CLIENT_CREDENTIALS);

        assertThat(logLines).isEmpty();
        assertDenial(Reason.RESOURCE_NOT_PERMITTED, UNLISTED, null);
    }

    private void assertRefused(String resource, String grantType) {
        assertThatThrownBy(() -> enhancer.enhance(new HashMap<>(), requesting(resource, grantType)))
                .isInstanceOf(InvalidTargetException.class)
                .hasMessage(NOT_AUTHORIZED);
        assertThat(logLines).allSatisfy(line -> assertThat(line).doesNotContain(resource));
    }

    private void assertDenial(Reason reason, String resource, String policy) {
        MtlsResourceAuthorizationEvent event = onlyEvent();
        assertThat(event.isGranted()).isFalse();
        assertThat(event.getReason()).isEqualTo(reason);
        assertThat(event.getClientId()).isEqualTo(CLIENT_ID);
        assertThat(event.getResource()).isEqualTo(resource);
        assertThat(event.getPolicy()).isEqualTo(policy);
        assertThat(event.getIdentityZoneId()).isEqualTo(IdentityZoneHolder.get().getId());
    }

    private MtlsResourceAuthorizationEvent onlyEvent() {
        ArgumentCaptor<ApplicationEvent> captor = ArgumentCaptor.forClass(ApplicationEvent.class);
        verify(publisher, times(1)).publishEvent(captor.capture());
        assertThat(captor.getValue()).isInstanceOf(MtlsResourceAuthorizationEvent.class);
        return (MtlsResourceAuthorizationEvent) captor.getValue();
    }

    private void client(java.util.function.Consumer<TlsClientAuthConfiguration> allowList) {
        TlsClientAuthConfiguration config = new TlsClientAuthConfiguration(
                "-----BEGIN CERTIFICATE-----\nMIIBxxx\n-----END CERTIFICATE-----\n", List.of());
        allowList.accept(config);
        UaaClientDetails client = new UaaClientDetails();
        client.setClientId(CLIENT_ID);
        client.setTlsClientAuthConfiguration(config);
        when(clientDetailsService.loadClientByClientId(CLIENT_ID)).thenReturn(client);
    }

    private static void policies(Map<String, MtlsResourcePolicy> policies) {
        IdentityZoneHolder.get().getConfig().getMtls().setResourcePolicies(new LinkedHashMap<>(policies));
    }

    private static MtlsResourcePolicy policy(String... resources) {
        MtlsResourcePolicy policy = new MtlsResourcePolicy();
        policy.setAllowedResources(List.of(resources));
        return policy;
    }

    private static OAuth2Authentication requesting(String resource, String grantType) {
        OAuth2Request request = mock(OAuth2Request.class);
        when(request.getClientId()).thenReturn(CLIENT_ID);
        when(request.getExtensions()).thenReturn(Map.of(CLIENT_AUTH_METHOD, ClientAuthentication.TLS_CLIENT_AUTH));
        when(request.getRequestParameters()).thenReturn(resource == null
                ? Map.of()
                : Map.of(TlsClientAuthConfiguration.RESOURCE_PARAMETER, resource));
        when(request.getGrantType()).thenReturn(grantType);
        OAuth2Authentication auth = mock(OAuth2Authentication.class);
        when(auth.getOAuth2Request()).thenReturn(request);
        return auth;
    }
}
