package org.cloudfoundry.identity.uaa.client;

import org.assertj.core.api.InstanceOfAssertFactories;
import org.cloudfoundry.identity.uaa.approval.ApprovalStore;
import org.cloudfoundry.identity.uaa.audit.event.EntityDeletedEvent;
import org.cloudfoundry.identity.uaa.audit.event.SystemDeletable;
import org.cloudfoundry.identity.uaa.client.ClientDetailsValidator.Mode;
import org.cloudfoundry.identity.uaa.error.UaaException;
import org.cloudfoundry.identity.uaa.extensions.PollutionPreventionExtension;
import org.cloudfoundry.identity.uaa.oauth.client.ClientConstants;
import org.cloudfoundry.identity.uaa.oauth.client.ClientDetailsCreation;
import org.cloudfoundry.identity.uaa.oauth.client.ClientDetailsModification;
import org.cloudfoundry.identity.uaa.oauth.client.ClientJwtActionResult;
import org.cloudfoundry.identity.uaa.oauth.client.ClientJwtChangeRequest;
import org.cloudfoundry.identity.uaa.oauth.client.ClientJwtCredential;
import org.cloudfoundry.identity.uaa.oauth.client.SecretChangeRequest;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.BadClientCredentialsException;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.cloudfoundry.identity.uaa.provider.ClientAlreadyExistsException;
import org.cloudfoundry.identity.uaa.provider.NoSuchClientException;
import org.cloudfoundry.identity.uaa.resources.ActionResult;
import org.cloudfoundry.identity.uaa.resources.QueryableResourceManager;
import org.cloudfoundry.identity.uaa.resources.ResourceMonitor;
import org.cloudfoundry.identity.uaa.resources.SearchResults;
import org.cloudfoundry.identity.uaa.security.beans.SecurityContextAccessor;
import org.cloudfoundry.identity.uaa.util.UaaStringUtils;
import org.cloudfoundry.identity.uaa.zone.ClientSecretPolicy;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.cloudfoundry.identity.uaa.zone.InvalidClientSecretException;
import org.cloudfoundry.identity.uaa.zone.MultitenantClientServices;
import org.cloudfoundry.identity.uaa.zone.ZoneAwareClientSecretPolicyValidator;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManagerImpl;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mockito;
import org.springframework.context.ApplicationEvent;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AuthenticationManager;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.authority.AuthorityUtils;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.*;
import static org.cloudfoundry.identity.uaa.oauth.client.SecretChangeRequest.ChangeMode.ADD;
import static org.cloudfoundry.identity.uaa.oauth.client.SecretChangeRequest.ChangeMode.DELETE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_AUTHORIZATION_CODE;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_JWT_BEARER;
import static org.mockito.Mockito.any;
import static org.mockito.Mockito.anyBoolean;
import static org.mockito.Mockito.anyString;
import static org.mockito.Mockito.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.mockito.Mockito.withSettings;

@ExtendWith(PollutionPreventionExtension.class)
class ClientAdminEndpointsTests {

    private ClientAdminEndpoints endpoints;

    private UaaClientDetails input;

    private final ClientDetailsModification[] inputs = new ClientDetailsModification[5];

    private UaaClientDetails detail;

    private final UaaClientDetails[] details = new UaaClientDetails[inputs.length];

    private QueryableResourceManager<ClientDetails> clientDetailsService;

    private SecurityContextAccessor mockSecurityContextAccessor;

    private MultitenantClientServices clientRegistrationService;

    private AuthenticationManager mockAuthenticationManager;

    private ClientAdminEndpointsValidator clientDetailsValidator;

    private static final Set<String> SINGLE_REDIRECT_URL = Collections.singleton("http://redirect.url");

    private final IdentityZone testZone = new IdentityZone();

    private abstract static class NoOpClientDetailsResourceManager implements QueryableResourceManager<ClientDetails> {
        @Override
        public ClientDetails create(ClientDetails resource, String zoneId) {
            Map<String, Object> additionalInformation = new HashMap<>(resource.getAdditionalInformation());
            additionalInformation.put("lastModified", 1463510591);

            UaaClientDetails altered = new UaaClientDetails(resource);
            altered.setAdditionalInformation(additionalInformation);

            return altered;
        }
    }

    @BeforeEach
    void setUp() {
        testZone.setId("testzone");
        mockSecurityContextAccessor = Mockito.mock(SecurityContextAccessor.class);

        clientDetailsService = Mockito.mock(NoOpClientDetailsResourceManager.class);
        when(clientDetailsService.create(any(ClientDetails.class), anyString())).thenCallRealMethod();
        clientRegistrationService = Mockito.mock(MultitenantClientServices.class, withSettings().extraInterfaces(SystemDeletable.class));
        mockAuthenticationManager = Mockito.mock(AuthenticationManager.class);
        ApprovalStore approvalStore = mock(ApprovalStore.class);
        clientDetailsValidator = new ClientAdminEndpointsValidator(mockSecurityContextAccessor, new IdentityZoneManagerImpl());
        clientDetailsValidator.setClientDetailsService(clientDetailsService);
        clientDetailsValidator.setClientSecretValidator(
                new ZoneAwareClientSecretPolicyValidator(new ClientSecretPolicy(0, 255, 0, 0, 0, 0, 6)));

        testZone.getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 255, 0, 0, 0, 0, 6));
        IdentityZoneHolder.set(testZone);

        endpoints = spy(new ClientAdminEndpoints(
                mockSecurityContextAccessor,
                new IdentityZoneManagerImpl(),
                clientDetailsValidator,
                mockAuthenticationManager,
                mock(ResourceMonitor.class),
                approvalStore,
                clientRegistrationService,
                clientDetailsService,
                5));

        input = new UaaClientDetails();
        input.setClientId("foo");
        input.setClientSecret("secret");
        input.setAuthorizedGrantTypes(Collections.singletonList(GRANT_TYPE_AUTHORIZATION_CODE));
        input.setRegisteredRedirectUri(SINGLE_REDIRECT_URL);

        for (int i = 0; i < inputs.length; i++) {
            inputs[i] = new ClientDetailsModification();
            inputs[i].setClientId("foo-" + i);
            inputs[i].setClientSecret("secret-" + i);
            inputs[i].setAuthorizedGrantTypes(Collections.singletonList(GRANT_TYPE_AUTHORIZATION_CODE));
            inputs[i].setRegisteredRedirectUri(new HashSet<>(Collections.singletonList("https://foo-" + i)));
            inputs[i].setAccessTokenValiditySeconds(300);
        }

        detail = new UaaClientDetails(input);
        detail.setResourceIds(Collections.singletonList("none"));
        // refresh token is added automatically by endpoint validation
        detail.setAuthorizedGrantTypes(Arrays.asList(GRANT_TYPE_AUTHORIZATION_CODE, "refresh_token"));
        detail.setScope(Collections.singletonList("uaa.none"));
        detail.setAuthorities(AuthorityUtils.commaSeparatedStringToAuthorityList("uaa.none"));

        for (int i = 0; i < details.length; i++) {
            details[i] = new UaaClientDetails(inputs[i]);
            details[i].setResourceIds(Collections.singletonList("none"));
            // refresh token is added automatically by endpoint validation
            details[i].setAuthorizedGrantTypes(Arrays.asList(GRANT_TYPE_AUTHORIZATION_CODE, "refresh_token"));
            details[i].setScope(Collections.singletonList("uaa.none"));
            details[i].setAuthorities(AuthorityUtils.commaSeparatedStringToAuthorityList("uaa.none"));
        }

        endpoints.setApplicationEventPublisher(
                new ApplicationEventPublisher() {
                    @Override
                    public void publishEvent(ApplicationEvent event) {
                        if (event instanceof EntityDeletedEvent deletedEvent) {
                            ClientDetails client = (ClientDetails) deletedEvent.getDeleted();
                            clientRegistrationService.removeClientDetails(client.getClientId());
                        }
                    }

                    @Override
                    public void publishEvent(Object event) {
                        // do nothing
                    }
                }
        );
    }

    @AfterEach
    void tearDown() {
        IdentityZoneHolder.clear();
    }

    @Test
    void validateClientsTransferAutoApproveScopeSet() {
        List<String> scopes = Arrays.asList("scope1", "scope2");
        input.setAutoApproveScopes(new HashSet<>(scopes));
        ClientDetails test = clientDetailsValidator.validate(input, Mode.CREATE);
        for (String scope : scopes) {
            assertThat(test.isAutoApprove(scope)).as("Client should have " + scope + " autoapprove.").isTrue();
        }
    }

    @Test
    void statistics() {
        assertThat(endpoints.getClientDeletes()).isZero();
        assertThat(endpoints.getClientSecretChanges()).isZero();
        assertThat(endpoints.getClientJwtChanges()).isZero();
        assertThat(endpoints.getClientUpdates()).isZero();
        assertThat(endpoints.getErrorCounts()).isEmpty();
        assertThat(endpoints.getTotalClients()).isZero();
    }

    @Test
    void createClientDetails() {
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        ClientDetails result = endpoints.createClientDetails(createClientDetailsCreation(input));
        assertThat(result.getClientSecret()).isNull();
        verify(clientDetailsService).create(detail, IdentityZoneHolder.get().getId());
        assertThat(result.getAdditionalInformation()).containsEntry("lastModified", 1463510591);
    }

    @Test
    void createClientDetailsWithSecondarySecret() {
        final var secondarySecret = "secondarySecret";
        final var clientDetailsCreation = createClientDetailsCreation(input);
        clientDetailsCreation.setSecondaryClientSecret(secondarySecret);

        ClientDetails result = endpoints.createClientDetails(clientDetailsCreation);

        assertThat(result.getClientSecret()).isNull();
        verify(clientDetailsService).create(detail, IdentityZoneHolder.get().getId());
        verify(clientRegistrationService).addClientSecret(clientDetailsCreation.getClientId(), secondarySecret,
                IdentityZoneHolder.get().getId());
    }

    @Test
    void createClientDetailsWithSecretLengthLessThanMinLength() {
        testZone.getConfig().setClientSecretPolicy(new ClientSecretPolicy(7, 255, 0, 0, 0, 0, 6));
        IdentityZoneHolder.set(testZone);
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientSecretException.class));
    }

    @Test
    void createClientDetailsWithSecretLengthGreaterThanMaxLength() {
        testZone.getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 5, 0, 0, 0, 0, 6));
        IdentityZoneHolder.set(testZone);
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientSecretException.class));
    }

    @Test
    void createClientDetailsWithSecretRequireDigit() {
        testZone.getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 5, 0, 0, 1, 0, 6));
        IdentityZoneHolder.set(testZone);
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientSecretException.class));
    }

    @Test
    void createClientDetailsWithSecretRequireUppercase() {
        testZone.getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 5, 1, 0, 0, 0, 6));
        IdentityZoneHolder.set(testZone);
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientSecretException.class));
    }

    @Test
    void createClientDetailsWithSecretRequireLowercase() {
        testZone.getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 5, 0, 1, 0, 0, 6));
        IdentityZoneHolder.set(testZone);
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientSecretException.class));
    }

    @Test
    void createClientDetailsWithSecretRequireSpecialCharacter() {
        testZone.getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 5, 0, 0, 0, 1, 6));
        IdentityZoneHolder.set(testZone);
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientSecretException.class));
    }

    @Test
    void createClientDetailsWithSecretSatisfyingComplexPolicy() {
        testZone.getConfig().setClientSecretPolicy(new ClientSecretPolicy(6, 255, 1, 1, 1, 1, 6));
        IdentityZoneHolder.set(testZone);
        String complexPolicySatisfyingSecret = "Secret1@";
        input.setClientSecret(complexPolicySatisfyingSecret);
        detail.setClientSecret(complexPolicySatisfyingSecret);
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        ClientDetails result = endpoints.createClientDetails(createClientDetailsCreation(input));
        assertThat(result.getClientSecret()).isNull();
        verify(clientDetailsService).create(detail, testZone.getId());
        assertThat(result.getAdditionalInformation()).containsEntry("lastModified", 1463510591);
    }

    @Test
    void createClientDetailsWithSecondarySecretNotMeetingSecretPolicy() {
        testZone.getConfig().setClientSecretPolicy(new ClientSecretPolicy(15, 255, 0, 0, 0, 0, 6));
        IdentityZoneHolder.set(testZone);

        final var clientDetailsCreation = createClientDetailsCreation(input);
        clientDetailsCreation.setClientSecret("compliantSecret");
        clientDetailsCreation.setSecondaryClientSecret("tooShort");

        assertThatThrownBy(() -> endpoints.createClientDetails(clientDetailsCreation))
                .isInstanceOf(InvalidClientSecretException.class);
    }

    @Test
    void get_restricted_scopes_list() {
        assertThat(endpoints.getRestrictedClientScopes()).containsExactlyElementsOf(new UaaScopes().getUaaScopes());
    }

    @Test
    void cannotCreateRestrictedClientSpScopes() {
        List<String> badScopes = new ArrayList<>();
        badScopes.add("sps.write");
        badScopes.add("sps.read");
        badScopes.add("zones.*.sps.read");
        badScopes.add("zones.*.sps.write");
        badScopes.add("zones.*.idps.write");
        input.setScope(badScopes);
        for (String scope :
                badScopes) {
            input.setScope(Collections.singletonList(scope));
            try {
                endpoints.createRestrictedClientDetails(input);
                fail("no error thrown for restricted scope " + scope);
            } catch (InvalidClientDetailsException e) {
                assertThat(e.getMessage()).contains("is a restricted scope.");
            }
        }
    }

    @Test
    void cannotCreateRestrictedClientInvalidScopes() {
        input.setClientId("admin");
        input.setScope(new UaaScopes().getUaaScopes());
        assertThatThrownBy(() -> endpoints.createRestrictedClientDetails(input)).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void cannotCreateRestrictedClientInvalidAuthorities() {
        input.setAuthorities(new UaaScopes().getUaaAuthorities());
        assertThatThrownBy(() -> endpoints.createRestrictedClientDetails(input)).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void cannotUpdateRestrictedClientInvalidScopes() {
        input.setScope(new UaaScopes().getUaaScopes());
        assertThatThrownBy(() -> endpoints.updateRestrictedClientDetails(input, input.getClientId())).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void cannotUpdateRestrictedClientInvalidAuthorities() {
        input.setAuthorities(new UaaScopes().getUaaAuthorities());
        assertThatThrownBy(() -> endpoints.updateRestrictedClientDetails(input, input.getClientId())).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void multipleCreateClientDetailsNullArray() {
        assertThatThrownBy(() -> endpoints.createClientDetailsTx(null)).asInstanceOf(InstanceOfAssertFactories.throwable(NoSuchClientException.class));
    }

    @Test
    void multipleCreateClientDetailsEmptyArray() {
        assertThatThrownBy(() -> endpoints.createClientDetailsTx(new ClientDetailsModification[0])).asInstanceOf(InstanceOfAssertFactories.throwable(NoSuchClientException.class));
    }

    @Test
    void multipleCreateClientDetailsNonExistent() {
        ClientDetailsModification detailsModification = new ClientDetailsModification();
        detailsModification.setClientId("unknown");
        assertThatThrownBy(() -> endpoints.createClientDetailsTx(new ClientDetailsModification[]{detailsModification})).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void multipleUpdateClientDetailsNullArray() {
        assertThatThrownBy(() -> endpoints.updateClientDetailsTx(null)).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void multipleUpdateClientDetailsEmptyArray() {
        assertThatThrownBy(() -> endpoints.updateClientDetailsTx(new ClientDetailsModification[0])).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void multipleCreateClientDetails() {
        ClientDetails[] results = endpoints.createClientDetailsTx(inputs);
        assertThat(results).as("We should have created " + inputs.length + " clients.").hasSameSizeAs(inputs);
        for (int i = 0; i < inputs.length; i++) {
            ClientDetails result = results[i];
            assertThat(result.getClientSecret()).isNull();
        }
    }

    @Test
    void createClientDetailsWithReservedId() {
        input.setClientId("uaa");
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void createClientDetailsWithInvalidClientId() {
        input.setClientId("foo/bar");
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
        input.setClientId("foo\\bar");
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void createMultipleClientDetailsWithReservedId() {
        inputs[inputs.length - 1].setClientId("uaa");
        assertThatThrownBy(() -> endpoints.createClientDetailsTx(inputs)).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void createClientDetailsWithNoGrantType() {
        input.setAuthorizedGrantTypes(Collections.emptySet());
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void createMultipleClientDetailsWithNoGrantType() {
        inputs[inputs.length - 1].setAuthorizedGrantTypes(Collections.emptySet());
        assertThatThrownBy(() -> endpoints.createClientDetailsTx(inputs)).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void createClientDetailsWithClientCredentials() {
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        input.setAuthorizedGrantTypes(Collections.singletonList("client_credentials"));
        detail.setAuthorizedGrantTypes(input.getAuthorizedGrantTypes());
        ClientDetails result = endpoints.createClientDetails(createClientDetailsCreation(input));
        assertThat(result.getClientSecret()).isNull();
        verify(clientDetailsService).create(detail, IdentityZoneHolder.get().getId());
    }

    @Test
    void createClientDetailsWithJwtBearer() {
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        input.setAuthorizedGrantTypes(Collections.singletonList(GRANT_TYPE_JWT_BEARER));
        input.setScope(Collections.singletonList(input.getClientId() + ".scope"));
        detail.setAuthorizedGrantTypes(input.getAuthorizedGrantTypes());
        detail.setScope(input.getScope());
        ClientDetails result = endpoints.createClientDetails(createClientDetailsCreation(input));
        assertThat(result.getClientSecret()).isNull();
        verify(clientDetailsService).create(detail, IdentityZoneHolder.get().getId());
    }

    @Test
    void createClientDetailsWithAdditionalInformation() {
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        input.setAdditionalInformation(Collections.singletonMap("foo", "bar"));
        detail.setAdditionalInformation(input.getAdditionalInformation());
        ClientDetails result = endpoints.createClientDetails(createClientDetailsCreation(input));
        assertThat(result.getClientSecret()).isNull();
        verify(clientDetailsService).create(detail, IdentityZoneHolder.get().getId());
    }

    @Test
    void resourceServerCreation() {
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(detail);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        input.setAuthorities(AuthorityUtils.commaSeparatedStringToAuthorityList("uaa.resource"));
        input.setScope(Collections.singletonList(detail.getClientId() + ".some"));
        input.setAuthorizedGrantTypes(Collections.singletonList("client_credentials"));
        endpoints.createClientDetails(createClientDetailsCreation(input));
    }

    @Test
    void createClientDetailsWithPasswordGrant() {
        input.setAuthorizedGrantTypes(Collections.singletonList("password"));
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(input))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
        verify(clientRegistrationService, never()).addClientDetails(any());
    }

    @Test
    void findClientDetails() {
        Mockito.when(clientDetailsService.query("filter", "sortBy", true, IdentityZoneHolder.get().getId())).thenReturn(
                Collections.singletonList(detail));
        SearchResults<?> result = endpoints.listClientDetails("client_id", "filter", "sortBy", "ascending", 1, 100);
        assertThat(result.getResources()).hasSize(1);
        verify(clientDetailsService).query("filter", "sortBy", true, IdentityZoneHolder.get().getId());

        result = endpoints.listClientDetails("", "filter", "sortBy", "ascending", 1, 100);
        assertThat(result.getResources()).hasSize(1);
    }

    @Test
    void findClientDetailsInvalidFilter() {
        Mockito.when(clientDetailsService.query("filter", "sortBy", true, IdentityZoneHolder.get().getId())).thenThrow(new IllegalArgumentException());
        assertThatThrownBy(() -> endpoints.listClientDetails("client_id", "filter", "sortBy", "ascending", 1, 100)).asInstanceOf(InstanceOfAssertFactories.throwable(UaaException.class));
    }

    @Test
    void findClientDetailsTestAttributeFilter() {
        when(clientDetailsService.query(anyString(), anyString(), anyBoolean(), eq(IdentityZoneHolder.get().getId()))).thenReturn(Arrays.asList(inputs));
        for (String attribute : Arrays.asList("client_id", "resource_ids", "authorized_grant_types", "redirect_uri", "access_token_validity", "refresh_token_validity", "autoapprove", "additionalinformation")) {
            SearchResults<Map<String, Object>> result = (SearchResults<Map<String, Object>>) endpoints.listClientDetails(attribute, "client_id pr", "sortBy", "ascending", 1, 100);
            validateAttributeResults(result, Collections.singletonList(attribute));
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"[", "..client_id", "client_id,[?(@ =~ /.*/)]"})
    void findClientDetails_withAttributeThatIsNotAPlainName_isBadRequest(String attributes) {
        when(clientDetailsService.query(anyString(), anyString(), anyBoolean(), eq(IdentityZoneHolder.get().getId()))).thenReturn(Arrays.asList(inputs));

        assertThatThrownBy(() -> endpoints.listClientDetails(attributes, "client_id pr", "sortBy", "ascending", 1, 100))
                .isInstanceOf(UaaException.class)
                .hasMessage("Invalid attributes: [" + attributes + "]")
                .extracting(e -> ((UaaException) e).getHttpStatus())
                .isEqualTo(400);
    }

    @Test
    void findClientDetails_withInvalidFilter_escapesFilterInMessage() {
        when(clientDetailsService.query(anyString(), anyString(), anyBoolean(), eq(IdentityZoneHolder.get().getId()))).thenThrow(new IllegalArgumentException());

        assertThatThrownBy(() -> endpoints.listClientDetails("client_id", "<b>bold</b>", "sortBy", "ascending", 1, 100))
                .isInstanceOf(UaaException.class)
                .hasMessage("Invalid filter expression: [&lt;b&gt;bold&lt;/b&gt;] [sortBy]");
    }

    @Test
    void findClientDetails_withInvalidAttributes_escapesAttributesInMessage() {
        when(clientDetailsService.query(anyString(), anyString(), anyBoolean(), eq(IdentityZoneHolder.get().getId()))).thenReturn(Arrays.asList(inputs));

        assertThatThrownBy(() -> endpoints.listClientDetails("client_id,<b>", "client_id pr", "sortBy", "ascending", 1, 100))
                .isInstanceOf(UaaException.class)
                .hasMessage("Invalid attributes: [client_id,&lt;b&gt;]");
    }

    @Test
    void handleUaaException_returnsStatusAndCountsError() {
        UaaException exception = new UaaException("Invalid attributes: [x]", HttpStatus.BAD_REQUEST.value());

        ResponseEntity<UaaException> response = endpoints.handleUaaException(exception);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(response.getBody()).isSameAs(exception);
        assertThat(endpoints.getErrorCounts()).hasSize(1)
                .hasEntrySatisfying(UaaStringUtils.getErrorName(exception), count -> assertThat(count).hasValue(1));
    }

    private void validateAttributeResults(SearchResults<Map<String, Object>> result, List<String> attributes) {
        assertThat(result.getResources()).hasSize(5);
        for (String s : attributes) {
            result.getResources().forEach(map -> assertThat(map).containsKey(s));
        }
    }

    @Test
    void updateClientDetailsWithNullCallerAndInvalidScope() {
        Mockito.when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(
                new UaaClientDetails(input));
        input.setScope(Collections.singletonList("read"));
        assertThatThrownBy(() -> endpoints.updateClientDetails(input, input.getClientId())).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
        verify(clientRegistrationService, never()).updateClientDetails(any());
    }

    @Test
    void nonExistentClient1() {
        Mockito.when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenThrow(new InvalidClientDetailsException(""));
        assertThatThrownBy(() -> endpoints.getClientDetails(input.getClientId())).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void nonExistentClient2() {
        Mockito.when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenThrow(new BadClientCredentialsException());
        assertThatThrownBy(() -> endpoints.getClientDetails(input.getClientId())).asInstanceOf(InstanceOfAssertFactories.throwable(NoSuchClientException.class));
    }

    @Test
    void getClientDetails() {
        Mockito.when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(input);
        input.setScope(Collections.singletonList(input.getClientId() + ".read"));
        input.setAdditionalInformation(Collections.singletonMap("foo", "bar"));
        ClientDetails result = endpoints.getClientDetails(input.getClientId());
        assertThat(result.getClientSecret()).isNull();
        assertThat(result.getAdditionalInformation()).containsExactlyInAnyOrderEntriesOf(input.getAdditionalInformation());
    }

    @Test
    void updateClientDetails() {
        Mockito.when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(
                new UaaClientDetails(input));
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        input.setScope(Collections.singletonList(input.getClientId() + ".read"));
        ClientDetails result = endpoints.updateClientDetails(input, input.getClientId());
        assertThat(result.getClientSecret()).isNull();
        detail.setScope(Collections.singletonList(input.getClientId() + ".read"));
        verify(clientRegistrationService).updateClientDetails(detail, "testzone");
    }

    @Test
    void updateClientDetailsWithAdditionalInformation() {
        Mockito.when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(
                new UaaClientDetails(input));
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        input.setScope(Collections.singletonList(input.getClientId() + ".read"));
        input.setAdditionalInformation(Collections.singletonMap(ClientConstants.ALLOW_PUBLIC, false));
        ClientDetails result = endpoints.updateClientDetails(input, input.getClientId());
        assertThat(result.getClientSecret()).isNull();
        detail.setScope(input.getScope());
        detail.setAdditionalInformation(Collections.emptyMap());
        verify(clientRegistrationService).updateClientDetails(detail, "testzone");
    }

    @Test
    void updateClientDetailsHandlesMultipleNullValuesInAdditionalInformation() {
        Mockito.when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(
                new UaaClientDetails(input));
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        input.setScope(Collections.singletonList(input.getClientId() + ".read"));
        Map<String, Object> additionalInformation = new HashMap<>();
        additionalInformation.put(ClientConstants.ALLOW_PUBLIC, null);
        additionalInformation.put("notEmpty", "notEmpty");
        additionalInformation.put("empty", null);
        input.setAdditionalInformation(additionalInformation);

        ClientDetails result = endpoints.updateClientDetails(input, input.getClientId());
        assertThat(result).isNotNull();
        detail.setScope(input.getScope());
        detail.setAdditionalInformation(Map.of("notEmpty", "notEmpty"));
        verify(clientRegistrationService).updateClientDetails(detail, "testzone");
    }

    @Test
    void partialUpdateClientDetails() {
        Mockito.when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(detail);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        UaaClientDetails updated = new UaaClientDetails(detail);
        input = new UaaClientDetails();
        input.setClientId("foo");
        input.setScope(Collections.singletonList("foo.write"));
        updated.setScope(input.getScope());
        updated.setClientSecret(null);
        updated.setRegisteredRedirectUri(SINGLE_REDIRECT_URL);
        ClientDetails result = endpoints.updateClientDetails(input, input.getClientId());
        assertThat(result.getClientSecret()).isNull();
        verify(clientRegistrationService).updateClientDetails(updated, "testzone");
    }

    @Test
    void changeSecret() {
        Authentication auth = mock(Authentication.class);
        when(auth.isAuthenticated()).thenReturn(true);
        when(mockAuthenticationManager.authenticate(any(Authentication.class))).thenReturn(auth);

        when(clientDetailsService.retrieve(detail.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(detail);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        SecretChangeRequest change = new SecretChangeRequest();
        change.setOldSecret(detail.getClientSecret());
        change.setSecret("newpassword");
        endpoints.changeSecret(detail.getClientId(), change);
        verify(clientRegistrationService).updateClientSecret(detail.getClientId(), "newpassword", "testzone");
    }

    @Test
    void addSecret() {
        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);

        when(clientDetailsService.retrieve(detail.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(detail);

        SecretChangeRequest change = new SecretChangeRequest();
        change.setSecret("newpassword");
        change.setChangeMode(ADD);

        endpoints.changeSecret(detail.getClientId(), change);
        verify(clientRegistrationService).addClientSecret(detail.getClientId(), "newpassword", IdentityZoneHolder.get().getId());
    }

    @Test
    void addingThirdSecretForClient() {
        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);

        detail.setClientSecret("hash1 hash2");
        when(clientDetailsService.retrieve(detail.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(detail);

        SecretChangeRequest change = new SecretChangeRequest();
        change.setSecret("newpassword");
        change.setOldSecret("hash1");
        change.setChangeMode(ADD);
        assertThatThrownBy(() -> endpoints.changeSecret(detail.getClientId(), change))
                .isInstanceOf(InvalidClientDetailsException.class)
                .hasMessage("client secret is either empty or client already has two secrets.");
    }

    @Test
    void deleteSecret() {
        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);

        detail.setClientSecret("hash1 hash2");
        when(clientDetailsService.retrieve(detail.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(detail);
        SecretChangeRequest change = new SecretChangeRequest();
        change.setChangeMode(DELETE);

        endpoints.changeSecret(detail.getClientId(), change);
        verify(clientRegistrationService).deleteClientSecret(detail.getClientId(), IdentityZoneHolder.get().getId());
    }

    @Test
    void deleteSecretWhenOnlyOneSecret() {
        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);

        detail.setClientSecret("hash1");
        String clientId = detail.getClientId();
        when(clientDetailsService.retrieve(clientId, IdentityZoneHolder.get().getId())).thenReturn(detail);
        SecretChangeRequest change = new SecretChangeRequest();
        change.setChangeMode(DELETE);

        assertThatThrownBy(() -> endpoints.changeSecret(clientId, change))
                .isInstanceOf(InvalidClientDetailsException.class)
                .hasMessage("client secret is either empty or client has only one secret.");
    }

    @Test
    void changeSecretDeniedForNonAdmin() {
        String clientId = detail.getClientId();
        when(clientDetailsService.retrieve(clientId, IdentityZoneHolder.get().getId())).thenReturn(detail);

        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(false);

        SecretChangeRequest change = new SecretChangeRequest();
        change.setSecret("newpassword");
        assertThatThrownBy(() -> endpoints.changeSecret(clientId, change))
                .isInstanceOf(InvalidClientDetailsException.class)
                .hasMessage("Bad request. Not permitted to change another client's secret");
    }

    @Test
    void addSecretDeniedForNonAdmin() {
        when(clientDetailsService.retrieve(detail.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(detail);
        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(false);

        SecretChangeRequest change = new SecretChangeRequest();
        change.setSecret("newpassword");
        change.setChangeMode(ADD);
        assertThatThrownBy(() -> endpoints.changeSecret(detail.getClientId(), change))
                .isInstanceOf(InvalidClientDetailsException.class)
                .hasMessage("Bad request. Not permitted to change another client's secret");
    }

    @Test
    void changeSecretDeniedWhenOldSecretNotProvided() {
        String clientId = detail.getClientId();
        when(clientDetailsService.retrieve(clientId, IdentityZoneHolder.get().getId())).thenReturn(detail);
        when(mockAuthenticationManager.authenticate(any(Authentication.class))).thenThrow(new BadCredentialsException(""));
        when(mockSecurityContextAccessor.getClientId()).thenReturn(clientId);
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(false);

        SecretChangeRequest change = new SecretChangeRequest();
        change.setSecret("newpassword");
        assertThatThrownBy(() -> endpoints.changeSecret(clientId, change))
                .isInstanceOf(InvalidClientDetailsException.class)
                .hasMessage("Previous secret is required and must be valid");
    }

    @Test
    void changeSecretByAdmin() {
        when(clientDetailsService.retrieve(detail.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(detail);
        when(mockSecurityContextAccessor.getClientId()).thenReturn("admin");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);

        SecretChangeRequest change = new SecretChangeRequest();
        change.setOldSecret(detail.getClientSecret());
        change.setSecret("newpassword");
        endpoints.changeSecret(detail.getClientId(), change);
        verify(clientRegistrationService).updateClientSecret(detail.getClientId(), "newpassword", "testzone");
    }

    @Test
    void changeSecretDeniedTooLong() {
        testZone.getConfig().setClientSecretPolicy(new ClientSecretPolicy(0, 5, 0, 0, 0, 0, 6));
        String complexPolicySatisfyingSecret = "Secret1@";

        when(clientDetailsService.retrieve(detail.getClientId(), testZone.getId())).thenReturn(detail);
        when(mockSecurityContextAccessor.getClientId()).thenReturn("admin");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);

        SecretChangeRequest change = new SecretChangeRequest();
        change.setOldSecret(detail.getClientSecret());
        change.setSecret(complexPolicySatisfyingSecret);
        assertThatThrownBy(() -> endpoints.changeSecret(detail.getClientId(), change)).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientSecretException.class));
    }

    @Test
    void removeClientDetailsAdminCaller() {
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);
        when(clientDetailsService.retrieve("foo", IdentityZoneHolder.get().getId())).thenReturn(detail);
        ClientDetails result = endpoints.removeClientDetails("foo");
        assertThat(result.getClientSecret()).isNull();
        ArgumentCaptor<EntityDeletedEvent> captor = ArgumentCaptor.forClass(EntityDeletedEvent.class);
        verify(endpoints).publish(captor.capture());
        verify(clientRegistrationService).removeClientDetails("foo");
        assertThat(captor.getValue()).isNotNull();
        Object deleted = captor.getValue().getDeleted();
        assertThat(deleted).isInstanceOf(ClientDetails.class);
        assertThat(((ClientDetails) deleted).getClientId()).isEqualTo("foo");
    }

    @Test
    void scopeIsRestrictedByCaller() {
        UaaClientDetails caller = new UaaClientDetails("caller", null, "none", "client_credentials,implicit",
                "uaa.none");
        when(clientDetailsService.retrieve("caller", IdentityZoneHolder.get().getId())).thenReturn(caller);
        when(mockSecurityContextAccessor.getClientId()).thenReturn("caller");
        detail.setScope(Collections.singletonList("some"));
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(detail))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void validScopeIsNotRestrictedByCaller() {
        UaaClientDetails caller = new UaaClientDetails("caller", null, "none", "client_credentials,implicit",
                "uaa.none");
        when(clientDetailsService.retrieve("caller", IdentityZoneHolder.get().getId())).thenReturn(caller);
        when(mockSecurityContextAccessor.getClientId()).thenReturn("caller");
        detail.setScope(Collections.singletonList("none"));
        endpoints.createClientDetails(createClientDetailsCreation(detail));
    }

    @Test
    void clientEndpointCannotBeConfiguredWithAnInvalidMaxCount() {
        assertThatThrownBy(() -> new ClientAdminEndpoints(null, null, null, null, null, null, null, null, 0))
                .isInstanceOf(IllegalArgumentException.class)
                .hasMessage("Invalid \"clientMaxCount\" value (got 0). Should be positive number.");
    }

    @Test
    void authorityIsRestrictedByCaller() {
        UaaClientDetails caller = new UaaClientDetails("caller", null, "none", "client_credentials,implicit",
                "uaa.none");
        when(clientDetailsService.retrieve("caller", IdentityZoneHolder.get().getId())).thenReturn(caller);
        when(mockSecurityContextAccessor.getClientId()).thenReturn("caller");
        detail.setAuthorities(AuthorityUtils.commaSeparatedStringToAuthorityList("uaa.some"));
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(detail))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void authorityAllowedByCaller() {
        UaaClientDetails caller = new UaaClientDetails("caller", null, "uaa.none", "client_credentials,implicit",
                "uaa.none");
        when(clientDetailsService.retrieve("caller", IdentityZoneHolder.get().getId())).thenReturn(caller);
        when(mockSecurityContextAccessor.getClientId()).thenReturn("caller");
        detail.setAuthorities(AuthorityUtils.commaSeparatedStringToAuthorityList("uaa.none"));
        endpoints.createClientDetails(createClientDetailsCreation(detail));
    }

    @Test
    void cannotExpandScope() {
        UaaClientDetails caller = new UaaClientDetails();
        caller.setScope(Collections.singletonList("none"));
        when(clientDetailsService.retrieve("caller", IdentityZoneHolder.get().getId())).thenReturn(caller);
        detail.setAuthorizedGrantTypes(Collections.singletonList("implicit"));
        detail.setClientSecret("hello");
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(detail))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void implicitClientWithNonEmptySecretIsRejected() {
        detail.setAuthorizedGrantTypes(Collections.singletonList("implicit"));
        detail.setClientSecret("hello");
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(detail))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void implicitAndAuthorizationCodeClientIsRejected() {
        detail.setAuthorizedGrantTypes(Arrays.asList("implicit", GRANT_TYPE_AUTHORIZATION_CODE));
        detail.setClientSecret("hello");
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(detail))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void implicitAndAuthorizationCodeClientIsRejectedWithNullPassword() {
        detail.setAuthorizedGrantTypes(Arrays.asList("implicit", GRANT_TYPE_AUTHORIZATION_CODE));
        detail.setClientSecret(null);
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(detail))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void implicitAndAuthorizationCodeClientIsRejectedForAdmin() {
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);
        detail.setAuthorizedGrantTypes(Arrays.asList("implicit", GRANT_TYPE_AUTHORIZATION_CODE));
        detail.setClientSecret("hello");
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(detail))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void nonImplicitClientWithEmptySecretIsRejected() {
        detail.setAuthorizedGrantTypes(Collections.singletonList(GRANT_TYPE_AUTHORIZATION_CODE));
        detail.setClientSecret("");
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(detail))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void updateNonImplicitClientWithEmptySecretIsOk() {
        Mockito.when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);
        detail.setAuthorizedGrantTypes(Collections.singletonList(GRANT_TYPE_AUTHORIZATION_CODE));
        detail.setClientSecret(null);
        endpoints.updateClientDetails(detail, detail.getClientId());
    }

    @Test
    void updateNonImplicitClientAndMakeItImplicit() {
        assertThat(detail.getAuthorizedGrantTypes()).doesNotContain("implicit");
        detail.setAuthorizedGrantTypes(Arrays.asList(GRANT_TYPE_AUTHORIZATION_CODE, "implicit"));
        detail.setClientSecret(null);
        assertThatThrownBy(() -> endpoints.updateClientDetails(detail, detail.getClientId())).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void invalidGrantTypeIsRejected() {
        detail.setAuthorizedGrantTypes(Collections.singletonList("not_a_grant_type"));
        assertThatThrownBy(() -> endpoints.createClientDetails(createClientDetailsCreation(detail))).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void handleNoSuchClient() {
        ResponseEntity<Void> result = endpoints.handleNoSuchClient(new NoSuchClientException("No such client: foo"));
        assertThat(result.getStatusCode()).isEqualTo(HttpStatus.NOT_FOUND);
    }

    @Test
    void handleClientAlreadyExists() {
        ResponseEntity<InvalidClientDetailsException> result = endpoints
                .handleClientAlreadyExists(new ClientAlreadyExistsException("No such client: foo"));
        assertThat(result.getStatusCode()).isEqualTo(HttpStatus.CONFLICT);
    }

    @Test
    void errorHandler() {
        ResponseEntity<InvalidClientDetailsException> result = endpoints
                .handleInvalidClientDetails(new InvalidClientDetailsException("No such client: foo"));
        assertThat(result.getStatusCode()).isEqualTo(HttpStatus.BAD_REQUEST);
        assertThat(endpoints.getErrorCounts()).hasSize(1);
    }

    @Test
    void createClientWithAutoapproveScopesList() {
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        List<String> scopes = Arrays.asList("foo.read", "foo.write");
        List<String> autoApproveScopes = Collections.singletonList("foo.read");
        input.setScope(scopes);
        detail.setScope(scopes);
        input.setAutoApproveScopes(autoApproveScopes);
        detail.setAutoApproveScopes(autoApproveScopes);
        detail.setAuthorizedGrantTypes(input.getAuthorizedGrantTypes());
        ClientDetails result = endpoints.createClientDetails(createClientDetailsCreation(input));
        assertThat(result.getClientSecret()).isNull();
        ArgumentCaptor<UaaClientDetails> clientCaptor = ArgumentCaptor.forClass(UaaClientDetails.class);
        verify(clientDetailsService).create(clientCaptor.capture(), anyString());
        UaaClientDetails created = clientCaptor.getValue();
        assertSetEquals(autoApproveScopes, created.getAutoApproveScopes());
        assertThat(created.isAutoApprove("foo.read")).isTrue();
        assertThat(created.isAutoApprove("foo.write")).isFalse();
    }

    private static void assertSetEquals(Collection<?> a, Collection<?> b) {
        assertThat(a == null && b == null || a != null && b != null && a.containsAll(b) && b.containsAll(a)).as("expected " + a + " but was " + b).isTrue();
    }

    @Test
    void createClientWithAutoapproveScopesTrue() {
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        List<String> scopes = Arrays.asList("foo.read", "foo.write");
        List<String> autoApproveScopes = Collections.singletonList("true");
        input.setScope(scopes);
        detail.setScope(scopes);
        input.setAutoApproveScopes(autoApproveScopes);
        detail.setAutoApproveScopes(autoApproveScopes);
        detail.setAuthorizedGrantTypes(input.getAuthorizedGrantTypes());
        ClientDetails result = endpoints.createClientDetails(createClientDetailsCreation(input));
        assertThat(result.getClientSecret()).isNull();
        ArgumentCaptor<UaaClientDetails> clientCaptor = ArgumentCaptor.forClass(UaaClientDetails.class);
        verify(clientDetailsService).create(clientCaptor.capture(), anyString());
        UaaClientDetails created = clientCaptor.getValue();
        assertSetEquals(autoApproveScopes, created.getAutoApproveScopes());
        assertThat(created.isAutoApprove("foo.read")).isTrue();
        assertThat(created.isAutoApprove("foo.write")).isTrue();
    }

    @Test
    void updateClientWithAutoapproveScopesList() {
        Mockito.when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(
                new UaaClientDetails(input));
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        List<String> scopes = Arrays.asList("foo.read", "foo.write");
        List<String> autoApproveScopes = Collections.singletonList("foo.read");

        input.setScope(scopes);
        detail.setScope(scopes);
        detail.setAutoApproveScopes(autoApproveScopes);

        ClientDetails result = endpoints.updateClientDetails(detail, input.getClientId());
        assertThat(result.getClientSecret()).isNull();
        ArgumentCaptor<UaaClientDetails> clientCaptor = ArgumentCaptor.forClass(UaaClientDetails.class);
        verify(clientRegistrationService).updateClientDetails(clientCaptor.capture(), anyString());
        UaaClientDetails updated = clientCaptor.getValue();
        assertSetEquals(autoApproveScopes, updated.getAutoApproveScopes());
        assertThat(updated.isAutoApprove("foo.read")).isTrue();
        assertThat(updated.isAutoApprove("foo.write")).isFalse();
    }

    @Test
    void getClientWithFederatedJwt() {
        // Given
        UaaClientDetails uaaClientDetails = new UaaClientDetails(input);
        uaaClientDetails.setAutoApproveScopes(uaaClientDetails.getScope());
        List<ClientJwtCredential> jwtCredentials = List.of(new ClientJwtCredential("subject", "issuer", null));
        ClientJwtConfiguration clientJwtConfiguration = new ClientJwtConfiguration(jwtCredentials);
        clientJwtConfiguration.setJwksUri("http://localhost:8080/uaa/token_keys");
        clientJwtConfiguration.writeValue(uaaClientDetails);
        when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(
                uaaClientDetails);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        // Then
        ClientDetails result = endpoints.getClientDetails(input.getClientId());
        // When
        assertThat(result.getClientSecret()).isNull();
        ClientDetailsModification modification = (ClientDetailsModification) result;
        assertThat(modification.getClientJwtCredentials()).hasSize(1);
        assertThat(modification.getJwkSet()).isNull();
        assertThat(modification.getJwksUri()).isEqualTo("http://localhost:8080/uaa/token_keys");
        ClientJwtCredential clientJwtCredential = modification.getClientJwtCredentials().getFirst();
        assertThat(clientJwtCredential).isNotNull();
        assertThat(clientJwtCredential.getIssuer()).isEqualTo("issuer");
        assertThat(clientJwtCredential.getSubject()).isEqualTo("subject");
        assertThat(clientJwtCredential.getAudience()).isNull();
        ClientDetailsModification modification2 = new ClientDetailsModification(uaaClientDetails);
        modification2.setAction("add");
        // Compare results and original with and without secret
        assertThat(modification).isNotEqualTo(modification2);
        assertThat(modification.hashCode()).isNotEqualTo(modification2.hashCode());
        uaaClientDetails.setClientSecret(null);
        ClientDetailsModification modification3 = new ClientDetailsModification(uaaClientDetails);
        assertThat(modification).isEqualTo(modification3).hasSameHashCodeAs(modification3);
        assertThat(modification.getAction()).isNotEqualTo(modification2.getAction());
        assertThat(modification.getAction()).isEqualTo(modification3.getAction());
    }

    @Test
    void updateClientWithAutoapproveScopesTrue() {
        Mockito.when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(
                new UaaClientDetails(input));
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        List<String> scopes = Arrays.asList("foo.read", "foo.write");
        List<String> autoApproveScopes = Collections.singletonList("true");

        input.setScope(scopes);
        detail.setScope(scopes);
        detail.setAutoApproveScopes(autoApproveScopes);

        ArgumentCaptor<UaaClientDetails> clientCaptor = ArgumentCaptor.forClass(UaaClientDetails.class);
        ClientDetails result = endpoints.updateClientDetails(detail, input.getClientId());
        assertThat(result.getClientSecret()).isNull();
        verify(clientRegistrationService).updateClientDetails(clientCaptor.capture(), anyString());
        UaaClientDetails updated = clientCaptor.getValue();
        assertSetEquals(autoApproveScopes, updated.getAutoApproveScopes());
        assertThat(updated.isAutoApprove("foo.read")).isTrue();
        assertThat(updated.isAutoApprove("foo.write")).isTrue();
    }

    @Test
    void createClientWithJsonWebKeyUri() {
        // https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata, see jwks_uri
        String jwksUri = "https://any.domain.net/openid/jwks-uri";
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        input.setClientSecret("secret");
        detail.setAuthorizedGrantTypes(input.getAuthorizedGrantTypes());
        ClientDetailsCreation createRequest = createClientDetailsCreation(input);
        createRequest.setJsonWebKeyUri(jwksUri);
        ClientDetails result = endpoints.createClientDetails(createRequest);
        assertThat(result.getClientSecret()).isNull();
        ArgumentCaptor<UaaClientDetails> clientCaptor = ArgumentCaptor.forClass(UaaClientDetails.class);
        verify(clientDetailsService).create(clientCaptor.capture(), anyString());
        UaaClientDetails created = clientCaptor.getValue();
        assertThat(ClientJwtConfiguration.parse(jwksUri)).isEqualTo(ClientJwtConfiguration.readValue(created));
    }

    @Test
    void createClientWithJsonWebKeyUriInvalid() {
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        input.setClientSecret("secret");
        detail.setAuthorizedGrantTypes(input.getAuthorizedGrantTypes());
        ClientDetailsCreation createRequest = createClientDetailsCreation(input);
        createRequest.setJsonWebKeySet("invalid");
        assertThatThrownBy(() -> endpoints.createClientDetails(createRequest)).asInstanceOf(InstanceOfAssertFactories.throwable(InvalidClientDetailsException.class));
    }

    @Test
    void addClientJwtConfigUri() {
        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);

        when(clientDetailsService.retrieve(detail.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(detail);

        ClientJwtChangeRequest change = new ClientJwtChangeRequest();
        // https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata, see jwks_uri
        String jwksUri = "https://any.domain.net/openid/jwks-uri";
        change.setJsonWebKeyUri(jwksUri);
        change.setChangeMode(ClientJwtChangeRequest.ChangeMode.ADD);

        ActionResult result = endpoints.changeClientJwt(detail.getClientId(), change);
        assertThat(result.getMessage()).isEqualTo("Client jwt configuration is added");
        verify(clientRegistrationService, times(1)).addClientJwtConfig(detail.getClientId(), jwksUri, IdentityZoneHolder.get().getId(), false);

        change.setJsonWebKeyUri(null);
        result = endpoints.changeClientJwt(detail.getClientId(), change);
        assertThat(result.getMessage()).isEqualTo("No key added");
    }

    private enum LegacyJwtCreds {
        TOP_LEVEL,
        NESTED_IN_CLIENT_JWT_CONFIG
    }

    private ClientJwtActionResult changeClientJwtOfStoredClient(UaaClientDetails stored) {
        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);
        when(clientDetailsService.retrieve(stored.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(stored);
        ClientJwtChangeRequest change = new ClientJwtChangeRequest();
        change.setJsonWebKeyUri("https://any.domain.net/openid/jwks-uri");
        change.setChangeMode(ClientJwtChangeRequest.ChangeMode.ADD);

        ActionResult result = endpoints.changeClientJwt(stored.getClientId(), change);

        assertThat(result).isInstanceOf(ClientJwtActionResult.class);
        return (ClientJwtActionResult) result;
    }

    // The response lists the jwt configuration the client has in effect, the same that a read of the client returns and
    // that client authentication uses. Federated credentials that are kept as jwt_creds in the additional information
    // (a legacy form, also nested in client_jwt_config) count too, so the caller can rely on the response.
    @ParameterizedTest
    @EnumSource(LegacyJwtCreds.class)
    void changeClientJwtResponseListsLegacyFederatedCredentialsOfTheAdditionalInformation(LegacyJwtCreds form) {
        UaaClientDetails stored = new UaaClientDetails(detail);
        List<Map<String, Object>> legacyCredentials = List.of(Map.of("iss", "https://legacy.example.com", "sub", "legacy-subject"));
        stored.setAdditionalInformation(form == LegacyJwtCreds.TOP_LEVEL ?
                Map.of(ClientJwtConfiguration.JWT_CREDS, legacyCredentials) :
                Map.of("client_jwt_config", Map.of(ClientJwtConfiguration.JWT_CREDS, legacyCredentials)));

        ClientJwtActionResult result = changeClientJwtOfStoredClient(stored);

        assertThat(result.getCredentials()).singleElement().satisfies(credential -> {
            assertThat(credential.getSubject()).isEqualTo("legacy-subject");
            assertThat(credential.getIssuer()).isEqualTo("https://legacy.example.com");
        });
    }

    // Guard: the keys and the federated credentials stored in client_jwt_config are listed as before, and a client
    // without any jwt configuration gets empty lists.
    @Test
    void changeClientJwtResponseListsTheStoredKeysAndCredentials() {
        UaaClientDetails stored = new UaaClientDetails(detail);
        stored.setClientJwtConfig("{\"jwks\":{\"keys\":[" + JWK_KEY_1 + "]},\"jwt_creds\":[{\"iss\":\"https://stored.example.com\",\"sub\":\"stored-subject\"}]}");

        ClientJwtActionResult result = changeClientJwtOfStoredClient(stored);

        assertThat(result.getKids()).containsExactly("key-1");
        assertThat(result.getCredentials()).extracting(ClientJwtCredential::getSubject).containsExactly("stored-subject");
    }

    @Test
    void changeClientJwtResponseOfAClientWithoutJwtConfigurationHasEmptyLists() {
        ClientJwtActionResult result = changeClientJwtOfStoredClient(new UaaClientDetails(detail));

        assertThat(result.getKids()).isEmpty();
        assertThat(result.getJwksUri()).isNull();
        assertThat(result.getCredentials()).isEmpty();
    }

    @Test
    void changeClientJwtResponseOfAClientWithMalformedStoredConfigurationHasEmptyLists() {
        UaaClientDetails stored = new UaaClientDetails(detail);
        stored.setClientJwtConfig("not-json");

        ClientJwtActionResult result = changeClientJwtOfStoredClient(stored);

        assertThat(result.getKids()).isEmpty();
        assertThat(result.getJwksUri()).isNull();
        assertThat(result.getCredentials()).isEmpty();
    }

    @Test
    void changeClientJwtResponseWhenClientIsDeletedDuringLookupHasEmptyLists() {
        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);
        when(clientDetailsService.retrieve(detail.getClientId(), IdentityZoneHolder.get().getId()))
                .thenReturn(detail)
                .thenThrow(new NoSuchClientException("Client was deleted"));

        ClientJwtChangeRequest change = new ClientJwtChangeRequest();
        change.setChangeMode(ClientJwtChangeRequest.ChangeMode.ADD);

        ClientJwtActionResult result = (ClientJwtActionResult) endpoints.changeClientJwt(detail.getClientId(), change);

        assertThat(result.getKids()).isEmpty();
        assertThat(result.getJwksUri()).isNull();
        assertThat(result.getCredentials()).isEmpty();
    }

    // The jwks_uri is listed without user information (user:password@), which can hold a password. The rest of the
    // address stays as stored, including the port, Unicode characters and percent escapes.
    @ParameterizedTest
    @CsvSource({
            "https://keys.example.com/token_keys, https://keys.example.com/token_keys",
            "https://keys-user:keys-password@keys.example.com:8443/token_keys?tenant=a%20b, https://keys.example.com:8443/token_keys?tenant=a%20b",
            "https://keys-user:keys-password@keys.example.com/réalm/keys?tenant=a%20b, https://keys.example.com/réalm/keys?tenant=a%20b",
            "https://keys-user:keys-password@keys.example.com/r%C3%A9alm/keys?tenant=例, https://keys.example.com/r%C3%A9alm/keys?tenant=例",
            "https://keys-user@keys.example.com/token_keys, https://keys.example.com/token_keys"
    })
    void changeClientJwtResponseListsTheJwksUriWithoutUserInformation(String storedJwksUri, String listedJwksUri) {
        UaaClientDetails stored = new UaaClientDetails(detail);
        stored.setClientJwtConfig("{\"jwks_uri\":\"" + storedJwksUri + "\"}");

        assertThat(changeClientJwtOfStoredClient(stored).getJwksUri()).isEqualTo(listedJwksUri);
    }

    @Test
    void addAndDeleteClientJwtFederated() {
        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);

        when(clientDetailsService.retrieve(detail.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(detail);

        ClientJwtChangeRequest change = new ClientJwtChangeRequest();
        change.setIssuer("https://any.domain.net");
        change.setSubject("domain-client-id");
        change.setChangeMode(ClientJwtChangeRequest.ChangeMode.ADD);

        ActionResult result = endpoints.changeClientJwt(detail.getClientId(), change);
        assertThat(result.getMessage()).isEqualTo("Federated client jwt configuration is added");
        verify(clientRegistrationService, times(1)).addClientJwtCredential(detail.getClientId(), new ClientJwtCredential("domain-client-id", "https://any.domain.net", null), IdentityZoneHolder.get().getId(), false);

        change.setJsonWebKeyUri(null);
        change.setSubject(null);
        change.setIssuer(null);
        result = endpoints.changeClientJwt(detail.getClientId(), change);
        assertThat(result.getMessage()).isEqualTo("No key added");

        change.setIssuer("https://any.domain.net");
        change.setSubject("domain-client-id");
        change.setChangeMode(ClientJwtChangeRequest.ChangeMode.DELETE);

        result = endpoints.changeClientJwt(detail.getClientId(), change);
        assertThat(result.getMessage()).isEqualTo("Federated client jwt configuration is deleted");
        verify(clientRegistrationService, times(1)).deleteClientJwtCredential(detail.getClientId(), new ClientJwtCredential("domain-client-id", "https://any.domain.net", null), IdentityZoneHolder.get().getId());

        change.setSubject(null);
        change.setIssuer(null);

        result = endpoints.changeClientJwt(detail.getClientId(), change);
        assertThat(result.getMessage()).isEqualTo("No key deleted");
    }

    @Test
    void changeDeleteClientJwtConfigUri() {
        when(mockSecurityContextAccessor.getClientId()).thenReturn("bar");
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(true);

        when(clientDetailsService.retrieve(detail.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(detail);

        ClientJwtChangeRequest change = new ClientJwtChangeRequest();
        // https://openid.net/specs/openid-connect-discovery-1_0.html#ProviderMetadata, see jwks_uri
        String jwksUri = "https://any.domain.net/openid/jwks-uri";
        change.setJsonWebKeyUri(jwksUri);
        change.setChangeMode(ClientJwtChangeRequest.ChangeMode.ADD);

        ActionResult result = endpoints.changeClientJwt(detail.getClientId(), change);
        assertThat(result.getMessage()).isEqualTo("Client jwt configuration is added");
        verify(clientRegistrationService, times(1)).addClientJwtConfig(detail.getClientId(), jwksUri, IdentityZoneHolder.get().getId(), false);

        jwksUri = "https://any.new.domain.net/openid/jwks-uri";
        change.setChangeMode(ClientJwtChangeRequest.ChangeMode.UPDATE);
        change.setJsonWebKeyUri(jwksUri);
        result = endpoints.changeClientJwt(detail.getClientId(), change);
        assertThat(result.getMessage()).isEqualTo("Client jwt configuration updated");
        verify(clientRegistrationService, times(1)).addClientJwtConfig(detail.getClientId(), jwksUri, IdentityZoneHolder.get().getId(), true);

        ClientJwtConfiguration.parse(jwksUri).writeValue(detail);
        change.setChangeMode(ClientJwtChangeRequest.ChangeMode.DELETE);
        change.setJsonWebKeyUri(jwksUri);
        result = endpoints.changeClientJwt(detail.getClientId(), change);
        assertThat(result.getMessage()).isEqualTo("Client jwt configuration is deleted");
        verify(clientRegistrationService, times(1)).deleteClientJwtConfig(detail.getClientId(), jwksUri, IdentityZoneHolder.get().getId());
    }

    @Test
    void createClientWithJsonKeyWebSet() {
        // Example JWK, a key is bound to a kid, means assumption is, a key is the same if kid is the same
        String jsonJwk = "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"key-1\",\"alg\":\"RS256\",\"n\":\"u_A1S-WoVAnHlNQ_1HJmOPBVxIdy1uSNsp5JUF5N4KtOjir9EgG9HhCFRwz48ykEukrgaK4ofyy_wRXSUJKW7Q\"}";
        String jsonJwk2 = "{\"kty\":\"RSA\",\"e\":\"\",\"kid\":\"key-1\",\"alg\":\"RS256\",\"n\":\"\"}";
        String jsonJwk3 = "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"key-2\",\"alg\":\"RS256\",\"n\":\"u_A1S-WoVAnHlNQ_1HJmOPBVxIdy1uSNsp5JUF5N4KtOjir9EgG9HhCFRwz48ykEukrgaK4ofyy_wRXSUJKW7Q\"}";
        String jsonJwkSet = "{\"keys\":[{\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"key-1\",\"alg\":\"RS256\",\"n\":\"u_A1S-WoVAnHlNQ_1HJmOPBVxIdy1uSNsp5JUF5N4KtOjir9EgG9HhCFRwz48ykEukrgaK4ofyy_wRXSUJKW7Q\"}]}";
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);

        input.setClientSecret("secret");
        detail.setAuthorizedGrantTypes(input.getAuthorizedGrantTypes());
        ClientDetailsCreation createRequest = createClientDetailsCreation(input);
        createRequest.setJsonWebKeySet(jsonJwk);
        ClientDetails result = endpoints.createClientDetails(createRequest);
        assertThat(result.getClientSecret()).isNull();
        ArgumentCaptor<UaaClientDetails> clientCaptor = ArgumentCaptor.forClass(UaaClientDetails.class);
        verify(clientDetailsService).create(clientCaptor.capture(), anyString());
        UaaClientDetails created = clientCaptor.getValue();
        assertThat(ClientJwtConfiguration.parse(jsonJwk)).isEqualTo(ClientJwtConfiguration.readValue(created));
        assertThat(ClientJwtConfiguration.parse(jsonJwk2)).isEqualTo(ClientJwtConfiguration.readValue(created));
        assertThat(ClientJwtConfiguration.parse(jsonJwkSet)).isEqualTo(ClientJwtConfiguration.readValue(created));
        assertThat(ClientJwtConfiguration.parse(jsonJwk3)).isNotEqualTo(ClientJwtConfiguration.readValue(created));
    }

    // Parses as JSON, but the key has no modulus and exponent, so the stored configuration cannot be read.
    private static final String UNREADABLE_CLIENT_JWT_CONFIG = "{\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"unreadable\"}]}}";

    private static final String CLIENT_JWT_CONFIG_WITH_ONE_KEY = "{\"jwks\":{\"keys\":[{\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"new-key\",\"alg\":\"RS256\",\"n\":\"u_A1S-WoVAnHlNQ_1HJmOPBVxIdy1uSNsp5JUF5N4KtOjir9EgG9HhCFRwz48ykEukrgaK4ofyy_wRXSUJKW7Q\"}]}}";

    private enum JwtConfigRoute {
        CLIENT_JWT_CONFIG_PROPERTY,
        JWT_CREDS_ADDITIONAL_INFORMATION
    }

    private void arrangeUpdateByCaller(UaaClientDetails existing, boolean admin, List<String> callerScopes) {
        when(clientDetailsService.retrieve(input.getClientId(), IdentityZoneHolder.get().getId())).thenReturn(existing);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        when(mockSecurityContextAccessor.isAdmin()).thenReturn(admin);
        when(mockSecurityContextAccessor.getScopes()).thenReturn(callerScopes);
        input.setScope(Collections.singletonList(input.getClientId() + ".read"));
    }

    private void putJwtConfigOnInput(JwtConfigRoute route) {
        if (route == JwtConfigRoute.CLIENT_JWT_CONFIG_PROPERTY) {
            input.setClientJwtConfig(CLIENT_JWT_CONFIG_WITH_ONE_KEY);
        } else {
            input.setAdditionalInformation(Map.of(ClientJwtConfiguration.JWT_CREDS,
                    List.of(Map.of("sub", "added-subject", "iss", "https://added-issuer.example.com"))));
        }
    }

    private ClientJwtConfiguration updatedClientJwtConfiguration() {
        ArgumentCaptor<UaaClientDetails> clientCaptor = ArgumentCaptor.forClass(UaaClientDetails.class);
        verify(clientRegistrationService).updateClientDetails(clientCaptor.capture(), anyString());
        return ClientJwtConfiguration.readValue(clientCaptor.getValue());
    }

    // Changing the keys a client authenticates with has its own endpoint, PUT /oauth/clients/{id}/clientjwt,
    // for callers with clients.trust (or admin). A caller with only clients.write must not be able to add a jwt
    // configuration through the general update, neither as the client_jwt_config property nor as jwt_creds in the
    // additional information. Either a rejection or leaving the stored configuration alone is fine; what must not
    // happen is that the update stores the new configuration.
    @ParameterizedTest
    @EnumSource(JwtConfigRoute.class)
    void updateClientDetailsByACallerWithOnlyClientsWriteDoesNotAddAClientJwtConfiguration(JwtConfigRoute route) {
        arrangeUpdateByCaller(new UaaClientDetails(input), false, List.of("clients.write"));
        putJwtConfigOnInput(route);

        try {
            endpoints.updateClientDetails(input, input.getClientId());
        } catch (InvalidClientDetailsException expectedRejection) {
            verify(clientRegistrationService, never()).updateClientDetails(any(), anyString());
            return;
        }

        ClientJwtConfiguration stored = updatedClientJwtConfiguration();
        assertThat(stored == null ? "" : JsonUtils.writeValueAsString(stored)).doesNotContain("new-key", "added-subject");
    }

    // Guard: an admin caller can still set the jwt configuration
    // through the general update.
    @ParameterizedTest
    @EnumSource(JwtConfigRoute.class)
    void updateClientDetailsByAnAdminStillAddsAClientJwtConfiguration(JwtConfigRoute route) {
        arrangeUpdateByCaller(new UaaClientDetails(input), true, List.of("clients.admin"));
        putJwtConfigOnInput(route);

        endpoints.updateClientDetails(input, input.getClientId());

        assertThat(updatedClientJwtConfiguration()).isNotNull().extracting(ClientJwtConfiguration::hasConfiguration).isEqualTo(true);
    }

    // Guard: a client that reads its details and writes them back
    // sends the stored client_jwt_config unchanged. That must keep working for a caller with only clients.write, and
    // the stored configuration must stay as it was.
    @Test
    void updateClientDetailsByACallerWithOnlyClientsWriteKeepsTheStoredClientJwtConfigurationWhenSentBackUnchanged() {
        UaaClientDetails existing = new UaaClientDetails(input);
        existing.setClientJwtConfig(CLIENT_JWT_CONFIG_WITH_ONE_KEY);
        arrangeUpdateByCaller(existing, false, List.of("clients.write"));
        input.setClientJwtConfig(CLIENT_JWT_CONFIG_WITH_ONE_KEY);

        endpoints.updateClientDetails(input, input.getClientId());

        assertThat(updatedClientJwtConfiguration()).isEqualTo(ClientJwtConfiguration.readValue(CLIENT_JWT_CONFIG_WITH_ONE_KEY));
    }

    // Guard: an update without any jwt configuration, from a caller
    // with only clients.write, leaves the stored configuration in place.
    @Test
    void updateClientDetailsByACallerWithOnlyClientsWriteKeepsTheStoredClientJwtConfigurationWhenNoneIsSent() {
        UaaClientDetails existing = new UaaClientDetails(input);
        existing.setClientJwtConfig(CLIENT_JWT_CONFIG_WITH_ONE_KEY);
        arrangeUpdateByCaller(existing, false, List.of("clients.write"));

        endpoints.updateClientDetails(input, input.getClientId());

        assertThat(updatedClientJwtConfiguration()).isEqualTo(ClientJwtConfiguration.readValue(CLIENT_JWT_CONFIG_WITH_ONE_KEY));
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void updateClientDetailsByACallerWithOnlyClientsWritePreservesRawStoredJwtConfiguration(boolean sendConfiguration) {
        String stored = "{ \"unknown\": true, \"jwks\":{\"keys\":[" + JWK_KEY_1 + "," + JWK_KEY_1_DIFFERENT_VALUE + "]}}";
        UaaClientDetails existing = new UaaClientDetails(input);
        existing.setClientJwtConfig(stored);
        arrangeUpdateByCaller(existing, false, List.of("clients.write"));
        if (sendConfiguration) {
            putJwtConfigOnInput(JwtConfigRoute.CLIENT_JWT_CONFIG_PROPERTY);
        }

        ClientDetails result = endpoints.updateClientDetails(input, input.getClientId());

        ArgumentCaptor<UaaClientDetails> clientCaptor = ArgumentCaptor.forClass(UaaClientDetails.class);
        verify(clientRegistrationService).updateClientDetails(clientCaptor.capture(), eq(testZone.getId()));
        assertThat(clientCaptor.getValue().getClientJwtConfig()).isEqualTo(stored);
        assertThat(((UaaClientDetails) result).getClientJwtConfig()).isEqualTo(stored);
    }

    // An unreadable stored configuration must neither block an unrelated update nor be replaced by ignored input.
    @ParameterizedTest
    @CsvSource({"CLIENT_JWT_CONFIG_PROPERTY,false", "CLIENT_JWT_CONFIG_PROPERTY,true",
            "JWT_CREDS_ADDITIONAL_INFORMATION,false", "JWT_CREDS_ADDITIONAL_INFORMATION,true"})
    void updateClientDetailsByACallerWithOnlyClientsWriteDoesNotStoreAClientJwtConfigurationWhenTheStoredOneCannotBeRead(JwtConfigRoute route, boolean malformedJson) {
        String stored = malformedJson ? "not json" : UNREADABLE_CLIENT_JWT_CONFIG;
        UaaClientDetails existing = new UaaClientDetails(input);
        existing.setClientJwtConfig(stored);
        arrangeUpdateByCaller(existing, false, List.of("clients.write"));
        putJwtConfigOnInput(route);

        ClientDetailsModification result = (ClientDetailsModification) endpoints.updateClientDetails(input, input.getClientId());

        ArgumentCaptor<UaaClientDetails> clientCaptor = ArgumentCaptor.forClass(UaaClientDetails.class);
        verify(clientRegistrationService).updateClientDetails(clientCaptor.capture(), eq(testZone.getId()));
        assertThat(clientCaptor.getValue().getClientJwtConfig()).isEqualTo(stored);
        assertThat(String.valueOf(clientCaptor.getValue().getAdditionalInformation())).doesNotContain("added-subject");
        assertThat(result.getClientJwtConfig()).isEqualTo(stored);
        assertThat(result.getClientSecret()).isNull();
        assertThat(result.getJwkSet()).isNull();
        assertThat(result.getJwksUri()).isNull();
        assertThat(result.getClientJwtCredentials()).isNull();
    }

    // A client_jwt_config that is not valid JSON is rejected, also for a caller whose value would be ignored.
    @Test
    void updateClientDetailsByACallerWithOnlyClientsWriteWithAMalformedClientJwtConfigurationIsRejected() {
        arrangeUpdateByCaller(new UaaClientDetails(input), false, List.of("clients.write"));
        input.setClientJwtConfig("not json");

        assertThatThrownBy(() -> endpoints.updateClientDetails(input, input.getClientId()))
                .isInstanceOf(InvalidClientDetailsException.class);

        verify(clientRegistrationService, never()).updateClientDetails(any(), anyString());
    }

    // PUT /oauth/clients/{id}/clientjwt lets a caller with clients.trust change only its own client (unless it is an
    // admin or has clients.admin). The general update follows the same rule.
    @ParameterizedTest
    @EnumSource(JwtConfigRoute.class)
    void updateClientDetailsByACallerWithClientsTrustDoesNotChangeTheJwtConfigurationOfAnotherClient(JwtConfigRoute route) {
        arrangeUpdateByCaller(new UaaClientDetails(input), false, List.of("clients.write", "clients.trust"));
        UaaClientDetails caller = new UaaClientDetails(detail);
        caller.setClientId("another-client");
        caller.setScope(input.getScope());
        when(clientDetailsService.retrieve("another-client", IdentityZoneHolder.get().getId())).thenReturn(caller);
        when(mockSecurityContextAccessor.getClientId()).thenReturn("another-client");
        putJwtConfigOnInput(route);

        endpoints.updateClientDetails(input, input.getClientId());

        ClientJwtConfiguration stored = updatedClientJwtConfiguration();
        assertThat(stored == null ? "" : JsonUtils.writeValueAsString(stored)).doesNotContain("new-key", "added-subject");
    }

    // Guard: a caller with clients.trust still changes the jwt configuration of its own client.
    @ParameterizedTest
    @EnumSource(JwtConfigRoute.class)
    void updateClientDetailsByACallerWithClientsTrustChangesItsOwnJwtConfiguration(JwtConfigRoute route) {
        arrangeUpdateByCaller(new UaaClientDetails(input), false, List.of("clients.write", "clients.trust"));
        when(mockSecurityContextAccessor.getClientId()).thenReturn(input.getClientId());
        putJwtConfigOnInput(route);

        endpoints.updateClientDetails(input, input.getClientId());

        assertThat(updatedClientJwtConfiguration()).isNotNull().extracting(ClientJwtConfiguration::hasConfiguration).isEqualTo(true);
    }

    // On create, the documented jwks_uri and jwks fields go through ClientJwtConfiguration.parse, which
    // rejects for example a jwks_uri with http on a host other than localhost. The raw client_jwt_config property must
    // be held to the same rules.
    @Test
    void createClientDetailsWithARawClientJwtConfigurationIsValidatedLikeTheJwksUriField() {
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        ClientDetailsCreation createRequest = createClientDetailsCreation(input);
        createRequest.setClientJwtConfig("{\"jwks_uri\":\"http://any.domain.net/openid/jwks-uri\"}");

        assertThatThrownBy(() -> endpoints.createClientDetails(createRequest))
                .isInstanceOf(InvalidClientDetailsException.class);
    }

    private static final String JWK_KEY_1 = "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"key-1\",\"alg\":\"RS256\",\"n\":\"u_A1S-WoVAnHlNQ_1HJmOPBVxIdy1uSNsp5JUF5N4KtOjir9EgG9HhCFRwz48ykEukrgaK4ofyy_wRXSUJKW7Q\"}";
    private static final String JWK_KEY_1_DIFFERENT_VALUE = "{\"kty\":\"RSA\",\"e\":\"AQAB\",\"kid\":\"key-1\",\"alg\":\"RS256\",\"n\":\"new\"}";

    private static String rawConfigWithRepeatedKid(boolean differentKeys) {
        return "{\"jwks\":{\"keys\":[" + JWK_KEY_1 + "," + (differentKeys ? JWK_KEY_1_DIFFERENT_VALUE : JWK_KEY_1) + "]}}";
    }

    // A raw client_jwt_config that repeats a kid is rejected on create like the jwks field.
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void createClientDetailsWithARawClientJwtConfigurationThatRepeatsAKidIsRejected(boolean differentKeys) {
        when(clientDetailsService.retrieve(anyString(), anyString())).thenReturn(input);
        when(mockSecurityContextAccessor.getClientId()).thenReturn(detail.getClientId());
        when(mockSecurityContextAccessor.isClient()).thenReturn(true);
        ClientDetailsCreation createRequest = createClientDetailsCreation(input);
        createRequest.setClientJwtConfig(rawConfigWithRepeatedKid(differentKeys));

        assertThatThrownBy(() -> endpoints.createClientDetails(createRequest))
                .isInstanceOf(InvalidClientDetailsException.class);
    }

    // The same on an update by a caller who may change the jwt configuration: rejected, nothing stored.
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void updateClientDetailsByAnAdminWithARawClientJwtConfigurationThatRepeatsAKidIsRejected(boolean differentKeys) {
        arrangeUpdateByCaller(new UaaClientDetails(input), true, List.of("clients.admin"));
        input.setClientJwtConfig(rawConfigWithRepeatedKid(differentKeys));

        assertThatThrownBy(() -> endpoints.updateClientDetails(input, input.getClientId()))
                .isInstanceOf(InvalidClientDetailsException.class);

        verify(clientRegistrationService, never()).updateClientDetails(any(), anyString());
    }

    // Guard: for a caller whose value is ignored, a value that repeats a kid is ignored like any other: the update
    // succeeds and the stored configuration stays.
    @Test
    void updateClientDetailsByACallerWithOnlyClientsWriteIgnoresARawClientJwtConfigurationThatRepeatsAKid() {
        UaaClientDetails existing = new UaaClientDetails(input);
        existing.setClientJwtConfig(CLIENT_JWT_CONFIG_WITH_ONE_KEY);
        arrangeUpdateByCaller(existing, false, List.of("clients.write"));
        input.setClientJwtConfig(rawConfigWithRepeatedKid(true));

        endpoints.updateClientDetails(input, input.getClientId());

        assertThat(updatedClientJwtConfiguration()).isEqualTo(ClientJwtConfiguration.readValue(CLIENT_JWT_CONFIG_WITH_ONE_KEY));
    }

    // The same when the stored value cannot be read: the check compares with the stored value as it is.
    @Test
    void updateClientDetailsByAnAdminWithARawClientJwtConfigurationThatRepeatsAKidIsRejectedWhenTheStoredOneCannotBeRead() {
        UaaClientDetails existing = new UaaClientDetails(input);
        existing.setClientJwtConfig(UNREADABLE_CLIENT_JWT_CONFIG);
        arrangeUpdateByCaller(existing, true, List.of("clients.admin"));
        input.setClientJwtConfig(rawConfigWithRepeatedKid(true));

        assertThatThrownBy(() -> endpoints.updateClientDetails(input, input.getClientId()))
                .isInstanceOf(InvalidClientDetailsException.class);

        verify(clientRegistrationService, never()).updateClientDetails(any(), anyString());
    }

    // The same for the update action of POST /oauth/clients/tx/modify.
    @Test
    void modifyClientDetailsTxUpdateWithARawClientJwtConfigurationThatRepeatsAKidIsRejected() {
        arrangeUpdateByCaller(new UaaClientDetails(input), true, List.of("clients.admin"));
        ClientDetailsModification update = new ClientDetailsModification(input);
        update.setAction(ClientDetailsModification.UPDATE);
        update.setClientJwtConfig(rawConfigWithRepeatedKid(true));

        assertThatThrownBy(() -> endpoints.modifyClientDetailsTx(new ClientDetailsModification[]{update}))
                .isInstanceOf(InvalidClientDetailsException.class);

        verify(clientRegistrationService, never()).updateClientDetails(any(), anyString());
    }

    // Guard: a stored client_jwt_config from before the rule can repeat a kid. Sent back unchanged by an admin, the
    // update keeps working.
    @Test
    void updateClientDetailsByAnAdminAcceptsAStoredClientJwtConfigurationThatRepeatsAKidWhenSentBackUnchanged() {
        UaaClientDetails existing = new UaaClientDetails(input);
        existing.setClientJwtConfig(rawConfigWithRepeatedKid(true));
        arrangeUpdateByCaller(existing, true, List.of("clients.admin"));
        input.setClientJwtConfig(rawConfigWithRepeatedKid(true));

        endpoints.updateClientDetails(input, input.getClientId());

        verify(clientRegistrationService).updateClientDetails(any(), anyString());
    }

    private ClientDetailsCreation createClientDetailsCreation(UaaClientDetails baseClientDetails) {
        final var clientDetails = new ClientDetailsCreation();
        clientDetails.setClientId(baseClientDetails.getClientId());
        clientDetails.setClientSecret(baseClientDetails.getClientSecret());
        clientDetails.setScope(baseClientDetails.getScope());
        clientDetails.setResourceIds(baseClientDetails.getResourceIds());
        clientDetails.setAuthorizedGrantTypes(baseClientDetails.getAuthorizedGrantTypes());
        clientDetails.setRegisteredRedirectUri(baseClientDetails.getRegisteredRedirectUri());
        clientDetails.setAutoApproveScopes(baseClientDetails.getAutoApproveScopes() != null ?
                baseClientDetails.getAutoApproveScopes() : Collections.emptyList());
        clientDetails.setAuthorities(baseClientDetails.getAuthorities());
        clientDetails.setAdditionalInformation(baseClientDetails.getAdditionalInformation());
        return clientDetails;
    }
}
