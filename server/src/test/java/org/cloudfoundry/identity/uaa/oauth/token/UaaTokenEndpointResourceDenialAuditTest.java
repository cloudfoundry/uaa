package org.cloudfoundry.identity.uaa.oauth.token;

import org.apache.logging.log4j.Level;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.core.LogEvent;
import org.apache.logging.log4j.core.LoggerContext;
import org.apache.logging.log4j.core.appender.AbstractAppender;
import org.apache.logging.log4j.core.config.Configurator;
import org.cloudfoundry.identity.uaa.client.TlsClientAuthConfiguration;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidTargetException;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourceAuthorizationEvent;
import org.cloudfoundry.identity.uaa.oauth.tls.event.MtlsResourceAuthorizationEvent.Reason;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.MtlsResourcePolicy;
import org.cloudfoundry.identity.uaa.zone.MultitenantClientServices;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.ApplicationEvent;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;

import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

/**
 * Every refusal of an RFC 8707 {@code resource} request at {@code /oauth/mtls/token} must leave an
 * audit record with a reason, and a DEBUG log line an operator can use to tell the cases apart -- the
 * client receives the same {@code invalid_target} for all of them. The log line names the reason, the
 * client and, where relevant, the policy. It must never contain the requested resource, which is
 * caller-supplied, nor any exception text.
 */
class UaaTokenEndpointResourceDenialAuditTest {

    private static final String LOGGER_NAME = UaaTokenEndpoint.class.getName();
    private static final String MTLS_PATH = "/oauth/mtls/token";
    private static final String CLIENT_ID = "workload";
    private static final String NOT_AUTHORIZED = "client_id=" + CLIENT_ID + " is not authorized to request the given resource";
    private static final String SECRET_LOOKING_RESOURCE = "https://unlisted.example.com/do-not-log-me";

    private final List<String> logLines = new CopyOnWriteArrayList<>();
    private AbstractAppender appender;
    private Level originalLevel;

    private MultitenantClientServices clientServices;
    private IdentityZoneManager zoneManager;
    private IdentityZone zone;
    private ApplicationEventPublisher publisher;
    private UaaTokenEndpoint endpoint;
    private final Authentication principal = new UsernamePasswordAuthenticationToken(CLIENT_ID, null, List.of());

    @BeforeEach
    void setUp() {
        clientServices = mock(MultitenantClientServices.class);
        zoneManager = mock(IdentityZoneManager.class);
        zone = new IdentityZone();
        zone.setId("tenant");
        when(zoneManager.getCurrentIdentityZone()).thenReturn(zone);
        when(zoneManager.getCurrentIdentityZoneId()).thenReturn("tenant");
        publisher = mock(ApplicationEventPublisher.class);
        endpoint = new UaaTokenEndpoint(null, clientServices, null, null, true, zoneManager);
        endpoint.setApplicationEventPublisher(publisher);

        appender = new AbstractAppender("mtls-resource-denial-capture", null, null, true, null) {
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
    void inlineListThatDoesNotContainTheResource() {
        clientWith(Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://listed.example.com")));

        assertRefused(SECRET_LOOKING_RESOURCE, NOT_AUTHORIZED);

        assertDenialEvent(Reason.RESOURCE_NOT_PERMITTED, SECRET_LOOKING_RESOURCE, null);
        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=resource_not_permitted, client_id=workload");
    }

    @Test
    void referencedPolicyThatDoesNotExist() {
        clientWith(Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, "missing-policy"));

        assertRefused(SECRET_LOOKING_RESOURCE, NOT_AUTHORIZED);

        assertDenialEvent(Reason.ALLOWED_RESOURCES_UNRESOLVED, SECRET_LOOKING_RESOURCE, "missing-policy");
        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=allowed_resources_unresolved, client_id=workload, policy=missing-policy");
    }

    @Test
    void referencedPolicyThatDoesNotContainTheResource() {
        zone.getConfig().getMtls().setResourcePolicies(new LinkedHashMap<>(Map.of("federation", policy("https://listed.example.com"))));
        clientWith(Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, "federation"));

        assertRefused(SECRET_LOOKING_RESOURCE, NOT_AUTHORIZED);

        assertDenialEvent(Reason.RESOURCE_NOT_PERMITTED, SECRET_LOOKING_RESOURCE, "federation");
        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=resource_not_permitted, client_id=workload, policy=federation");
    }

    @Test
    void storedPolicyThatNoLongerValidates() {
        zone.getConfig().getMtls().setResourcePolicies(new LinkedHashMap<>(Map.of("broken", policy("https://listed.example.com", "relative/path"))));
        clientWith(Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES_REF, "broken"));

        assertRefused("https://listed.example.com", NOT_AUTHORIZED);

        assertDenialEvent(Reason.ALLOWED_RESOURCES_UNRESOLVED, "https://listed.example.com", "broken");
        assertThat(logLines)
                .as("the validation failure's own text (which quotes policy contents) stays out of the log")
                .containsExactly("DEBUG mTLS resource request refused: reason=allowed_resources_unresolved, client_id=workload, policy=broken");
    }

    @Test
    void moreThanOneResource() {
        clientWith(Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://listed.example.com")));
        MockHttpServletRequest request = mtlsRequest();
        request.addParameter("resource", "https://listed.example.com", SECRET_LOOKING_RESOURCE);

        assertThatThrownBy(() -> endpoint.doDelegatePost(principal, parameters("https://listed.example.com"), request))
                .isInstanceOf(InvalidTargetException.class)
                .hasMessage("the mTLS token endpoint does not support more than one resource parameter");

        assertDenialEvent(Reason.MULTIPLE_RESOURCES, "https://listed.example.com", null);
        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=multiple_resources, client_id=workload");
    }

    @Test
    void resourceThatIsNotAnAbsoluteUri() {
        clientWith(Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://listed.example.com")));

        assertRefused("relative/do-not-log-me", "resource must be a valid absolute URI with no fragment");

        assertDenialEvent(Reason.INVALID_RESOURCE, "relative/do-not-log-me", null);
        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=invalid_resource, client_id=workload");
    }

    @Test
    void clientIdIsStrippedOfControlCharactersInTheLog() {
        String forgedId = "workload\nINFO forged line";
        Authentication forged = new UsernamePasswordAuthenticationToken(forgedId, null, List.of());
        UaaClientDetails client = new UaaClientDetails(forgedId, "", "uaa.none", "client_credentials", "uaa.resource");
        client.setAdditionalInformation(Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://listed.example.com")));
        when(clientServices.loadClientByClientId(eq(forgedId))).thenReturn(client);
        when(clientServices.loadClientByClientId(eq(forgedId), anyString())).thenReturn(client);
        MockHttpServletRequest request = mtlsRequest();
        request.addParameter("resource", SECRET_LOOKING_RESOURCE);

        assertThatThrownBy(() -> endpoint.doDelegatePost(forged, parameters(SECRET_LOOKING_RESOURCE), request))
                .isInstanceOf(InvalidTargetException.class);

        assertThat(logLines).containsExactly(
                "DEBUG mTLS resource request refused: reason=resource_not_permitted, client_id=workload_INFO forged line");
    }

    @Test
    void nothingIsLoggedBelowDebug() {
        Configurator.setLevel(LOGGER_NAME, Level.INFO);
        clientWith(Map.of(TlsClientAuthConfiguration.TLS_CLIENT_AUTH_ALLOWED_RESOURCES, List.of("https://listed.example.com")));

        assertRefused(SECRET_LOOKING_RESOURCE, NOT_AUTHORIZED);

        assertThat(logLines).isEmpty();
        assertDenialEvent(Reason.RESOURCE_NOT_PERMITTED, SECRET_LOOKING_RESOURCE, null);
    }

    private void assertRefused(String resource, String message) {
        MockHttpServletRequest request = mtlsRequest();
        request.addParameter("resource", resource);
        assertThatThrownBy(() -> endpoint.doDelegatePost(principal, parameters(resource), request))
                .isInstanceOf(InvalidTargetException.class)
                .hasMessage(message);
        assertThat(logLines).allSatisfy(line -> assertThat(line).doesNotContain(resource));
    }

    private void assertDenialEvent(Reason reason, String resource, String policy) {
        ArgumentCaptor<ApplicationEvent> captor = ArgumentCaptor.forClass(ApplicationEvent.class);
        verify(publisher, times(1)).publishEvent(captor.capture());
        assertThat(captor.getValue()).isInstanceOf(MtlsResourceAuthorizationEvent.class);
        MtlsResourceAuthorizationEvent event = (MtlsResourceAuthorizationEvent) captor.getValue();
        assertThat(event.isGranted()).isFalse();
        assertThat(event.getReason()).isEqualTo(reason);
        assertThat(event.getClientId()).isEqualTo(CLIENT_ID);
        assertThat(event.getResource()).isEqualTo(resource);
        assertThat(event.getPolicy()).isEqualTo(policy);
        assertThat(event.getIdentityZoneId()).isEqualTo("tenant");
    }

    private void clientWith(Map<String, Object> additionalInformation) {
        UaaClientDetails client = new UaaClientDetails(CLIENT_ID, "", "uaa.none", "client_credentials", "uaa.resource");
        client.setAdditionalInformation(new HashMap<>(additionalInformation));
        when(clientServices.loadClientByClientId(eq(CLIENT_ID))).thenReturn(client);
        when(clientServices.loadClientByClientId(eq(CLIENT_ID), anyString())).thenReturn(client);
    }

    private static MockHttpServletRequest mtlsRequest() {
        MockHttpServletRequest request = new MockHttpServletRequest("POST", MTLS_PATH);
        request.setServletPath(MTLS_PATH);
        request.addParameter("grant_type", "client_credentials");
        return request;
    }

    private static Map<String, String> parameters(String resource) {
        return Map.of("grant_type", "client_credentials", "resource", resource);
    }

    private static MtlsResourcePolicy policy(String... resources) {
        MtlsResourcePolicy policy = new MtlsResourcePolicy();
        policy.setAllowedResources(List.of(resources));
        return policy;
    }
}
