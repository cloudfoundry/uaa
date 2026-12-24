package org.cloudfoundry.identity.uaa.zone;

import org.cloudfoundry.identity.uaa.audit.event.EntityDeletedEvent;
import org.cloudfoundry.identity.uaa.error.UaaException;
import org.cloudfoundry.identity.uaa.extensions.PollutionPreventionExtension;
import org.cloudfoundry.identity.uaa.provider.JdbcIdentityProviderProvisioning;
import org.cloudfoundry.identity.uaa.saml.SamlKey;
import org.cloudfoundry.identity.uaa.scim.ScimGroup;
import org.cloudfoundry.identity.uaa.scim.ScimGroupProvisioning;
import org.cloudfoundry.identity.uaa.util.AlphanumericRandomValueStringGenerator;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.TestingAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.validation.BindingResult;

import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.same;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup;

@ExtendWith(PollutionPreventionExtension.class)
@ExtendWith(MockitoExtension.class)
class IdentityZoneEndpointsTests {

    private IdentityZone identityZone;

    @Mock
    private IdentityZoneProvisioning mockIdentityZoneProvisioning;

    @Mock
    private ScimGroupProvisioning mockScimGroupProvisioning;

    @Mock
    private IdentityZoneValidator mockIdentityZoneValidator;

    @Mock
    private JdbcIdentityProviderProvisioning mockIdentityProviderProvisioning;

    @Mock
    private ApplicationEventPublisher mockApplicationEventPublisher;

    @InjectMocks
    private IdentityZoneEndpoints endpoints;

    @BeforeEach
    void setUp() {
        endpoints.setApplicationEventPublisher(mockApplicationEventPublisher);
    }

    @AfterEach
    void tearDown() {
        IdentityZoneHolder.clear();
        SecurityContextHolder.clearContext();
    }

    @Test
    void retrievesFullListWithoutPaginationParameters() throws Exception {
        standaloneSetup(endpoints).build()
                .perform(get("/identity-zones"))
                .andExpect(status().isOk());

        verify(mockIdentityZoneProvisioning).retrieveAll();
    }

    @ParameterizedTest
    @ValueSource(strings = {"count=", "startIndex=", "startIndex=&count="})
    void retrievesDefaultPageForEmptyPaginationParameters(String query) throws Exception {
        standaloneSetup(endpoints).build()
                .perform(get("/identity-zones?" + query))
                .andExpect(status().isOk());

        verify(mockIdentityZoneProvisioning).retrievePage(0, 100);
        verify(mockIdentityZoneProvisioning, never()).retrieveAll();
    }

    @Test
    void retrievesRequestedPageAndRedactsKeys() {
        IdentityZone zone = createZone();
        when(mockIdentityZoneProvisioning.retrievePage(4, 2)).thenReturn(List.of(zone));

        var response = endpoints.getIdentityZones("5", "2");

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(response.getBody()).containsExactly(zone);
        assertThat(zone.getConfig().getSamlConfig().getPrivateKey()).isNull();
        assertThat(zone.getConfig().getSamlConfig().getPrivateKeyPassword()).isNull();
        verify(mockIdentityZoneProvisioning, never()).retrieveAll();
    }

    @ParameterizedTest
    @ValueSource(strings = {"startIndex=0", "count=0", "count=501", "count=invalid", "startIndex=2147483648"})
    void rejectsInvalidPagination(String query) throws Exception {
        standaloneSetup(endpoints).build()
                .perform(get("/identity-zones?" + query))
                .andExpect(status().isBadRequest());

        verify(mockIdentityZoneProvisioning, never()).retrieveAll();
    }

    @Test
    void pagesOnlyWithinTheCurrentTenant() {
        IdentityZone zone = createZone();
        IdentityZoneHolder.set(zone);
        SecurityContextHolder.getContext().setAuthentication(new TestingAuthenticationToken("reader", null, "zones." + zone.getId() + ".read"));
        when(mockIdentityZoneProvisioning.retrieveIgnoreActiveFlag(zone.getId())).thenReturn(zone);

        assertThat(endpoints.getIdentityZones("1", "10").getBody()).containsExactly(zone);
        assertThat(zone.getConfig().getSamlConfig()).isNull();
        assertThat(zone.getConfig().getTokenPolicy()).isNull();
        assertThat(endpoints.getIdentityZones("2", "10").getBody()).isEmpty();
        verify(mockIdentityZoneProvisioning, never()).retrieveAll();
        verify(mockIdentityZoneProvisioning, never()).retrievePage(Mockito.anyInt(), Mockito.anyInt());
    }

    @Test
    void create_zone() throws Exception {
        when(mockIdentityZoneProvisioning.create(any())).then(invocation -> invocation.getArgument(0));
        when(mockIdentityZoneValidator.validate(any(), any())).then(invocation -> invocation.getArgument(0));

        identityZone = createZone();
        endpoints.createIdentityZone(identityZone, mock(BindingResult.class));
        verify(mockIdentityZoneProvisioning, times(1)).create(same(identityZone));
    }

    @Test
    void groups_are_created() {
        identityZone = createZone();
        endpoints.createUserGroups(identityZone);
        ArgumentCaptor<ScimGroup> captor = ArgumentCaptor.forClass(ScimGroup.class);
        List<String> defaultGroups = identityZone.getConfig().getUserConfig().getDefaultGroups();
        verify(mockScimGroupProvisioning, times(defaultGroups.size())).createOrGet(captor.capture(), eq(identityZone.getId()));
        assertThat(captor.getAllValues()).hasSameSizeAs(defaultGroups);
        assertThat(defaultGroups).containsExactlyInAnyOrder(captor.getAllValues().stream().map(
                ScimGroup::getDisplayName
        ).toArray(String[]::new));
    }

    @Test
    void group_creation_called_on_create() throws Exception {
        when(mockIdentityZoneProvisioning.create(any())).then(invocation -> invocation.getArgument(0));
        when(mockIdentityZoneValidator.validate(any(), any())).then(invocation -> invocation.getArgument(0));

        IdentityZoneEndpoints spy = Mockito.spy(endpoints);
        identityZone = createZone();
        spy.createIdentityZone(identityZone, mock(BindingResult.class));
        verify(spy, times(1)).createUserGroups(same(identityZone));
    }

    @Test
    void group_creation_called_on_update() throws Exception {
        when(mockIdentityZoneValidator.validate(any(), any())).then(invocation -> invocation.getArgument(0));

        IdentityZoneEndpoints spy = Mockito.spy(endpoints);
        identityZone = createZone();
        when(mockIdentityZoneProvisioning.retrieveIgnoreActiveFlag(identityZone.getId())).thenReturn(identityZone);
        when(mockIdentityZoneProvisioning.update(same(identityZone))).thenReturn(identityZone);
        spy.updateIdentityZone(identityZone, identityZone.getId());
        verify(spy, times(1)).createUserGroups(same(identityZone));
    }

    @Test
    void remove_keys_from_map() {
        identityZone = createZone();

        endpoints.removeKeys(identityZone);

        assertThat(identityZone.getConfig().getSamlConfig().getPrivateKey()).isNull();
        assertThat(identityZone.getConfig().getSamlConfig().getPrivateKeyPassword()).isNull();
        identityZone.getConfig().getSamlConfig().getKeys().forEach((_, value) -> {
            assertThat(value.getKey()).isNull();
            assertThat(value.getPassphrase()).isNull();
        });
    }

    @Test
    void restore_keys() {
        remove_keys_from_map();
        IdentityZone original = createZone();
        endpoints.restoreSecretProperties(original, identityZone);


        assertThat(identityZone.getConfig().getSamlConfig().getPrivateKey()).isNotNull();
        assertThat(identityZone.getConfig().getSamlConfig().getPrivateKeyPassword()).isNotNull();
        identityZone.getConfig().getSamlConfig().getKeys().forEach((_, value) -> {
            assertThat(value.getKey()).isNotNull();
            assertThat(value.getPassphrase()).isNotNull();
        });

    }

    @Test
    void extend_zone_allowed_groups_on_update() throws Exception {
        when(mockIdentityZoneValidator.validate(any(), any())).then(invocation -> invocation.getArgument(0));

        IdentityZoneEndpoints spy = Mockito.spy(endpoints);
        identityZone = createZone();
        identityZone.getConfig().getUserConfig().setAllowedGroups(List.of("sps.write", "sps.read", "idps.write", "idps.read"));
        when(mockIdentityZoneProvisioning.retrieveIgnoreActiveFlag(identityZone.getId())).thenReturn(identityZone);
        when(mockIdentityZoneProvisioning.update(same(identityZone))).thenReturn(identityZone);
        List<ScimGroup> existingScimGroups = Stream.of("sps.write", "sps.read")
                .map(e -> new ScimGroup(e, e, identityZone.getId()))
                .toList();
        when(mockScimGroupProvisioning.retrieveAll(identityZone.getId())).thenReturn(existingScimGroups);
        spy.updateIdentityZone(identityZone, identityZone.getId());
        verify(spy, times(1)).createUserGroups(same(identityZone));
    }

    @Test
    void reduce_zone_allowed_groups_on_update_should_fail() throws Exception {
        when(mockIdentityZoneValidator.validate(any(), any())).then(invocation -> invocation.getArgument(0));

        identityZone = createZone();
        identityZone.getConfig().getUserConfig().setAllowedGroups(List.of("clients.admin", "clients.write", "clients.read", "clients.secret"));
        String id = identityZone.getId();
        when(mockIdentityZoneProvisioning.retrieveIgnoreActiveFlag(id)).thenReturn(identityZone);
        List<ScimGroup> existingScimGroups = Stream.of("sps.write", "sps.read", "idps.write", "idps.read",
                        "clients.admin", "clients.write", "clients.read", "clients.secret", "scim.write", "scim.read", "scim.create", "scim.userids",
                        "scim.zones", "groups.update", "password.write", "oauth.login", "uaa.admin")
                .map(e -> new ScimGroup(e, e, id))
                .toList();
        when(mockScimGroupProvisioning.retrieveAll(id)).thenReturn(existingScimGroups);
        assertThatThrownBy(() -> endpoints.updateIdentityZone(identityZone, id))
                .isInstanceOf(UaaException.class)
                .hasMessage("The identity zone user configuration contains not-allowed groups.");
    }

    @Test
    void deleteIdentityZone_ShouldReject_IfIdpWithAliasExists() {
        final IdentityZone idz = new IdentityZone();
        final String idzId = new AlphanumericRandomValueStringGenerator(5).generate();
        idz.setName(idzId);
        idz.setId(idzId);
        idz.setSubdomain(idzId);
        when(mockIdentityZoneProvisioning.retrieveIgnoreActiveFlag(idzId)).thenReturn(idz);

        // arrange IdP with alias exists in zone
        when(mockIdentityProviderProvisioning.idpWithAliasExistsInZone(idzId)).thenReturn(true);

        final ResponseEntity<IdentityZone> response = endpoints.deleteIdentityZone(idzId);
        assertThat(response).isNotNull();
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.UNPROCESSABLE_ENTITY);
    }

    @Test
    void deleteIdentityZone_ShouldEmitEntityDeletedEvent_WhenNoAliasIdpExists() {
        final IdentityZone idz = new IdentityZone();
        final String idzId = new AlphanumericRandomValueStringGenerator(5).generate();
        idz.setName(idzId);
        idz.setId(idzId);
        idz.setSubdomain(idzId);
        when(mockIdentityZoneProvisioning.retrieveIgnoreActiveFlag(idzId)).thenReturn(idz);

        // arrange no IdP with alias exists in zone
        when(mockIdentityProviderProvisioning.idpWithAliasExistsInZone(idzId)).thenReturn(false);

        final ResponseEntity<IdentityZone> response = endpoints.deleteIdentityZone(idzId);
        assertThat(response).isNotNull();
        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);

        final ArgumentCaptor<EntityDeletedEvent<IdentityZone>> eventArgument = ArgumentCaptor.forClass(EntityDeletedEvent.class);
        verify(mockApplicationEventPublisher).publishEvent(eventArgument.capture());
        final var capturedEvent = eventArgument.getValue();
        assertThat(capturedEvent.getDeleted()).isEqualTo(idz);
    }

    private static IdentityZone createZone() {
        IdentityZone zone = MultitenancyFixture.identityZone("id", "subdomain");
        IdentityZoneConfiguration config = zone.getConfig();
        assertThat(config).isNotNull();
        zone.getConfig().getSamlConfig().setPrivateKey("private");
        zone.getConfig().getSamlConfig().setPrivateKeyPassword("passphrase");
        zone.getConfig().getSamlConfig().setCertificate("certificate");
        zone.getConfig().getSamlConfig().addAndActivateKey("active", new SamlKey("private1", "passphrase1", "certificate1"));

        assertThat(zone.getConfig().getSamlConfig().getPrivateKey()).isNotNull();
        assertThat(zone.getConfig().getSamlConfig().getPrivateKeyPassword()).isNotNull();
        zone.getConfig().getSamlConfig().getKeys().forEach((_, value) -> {
            assertThat(value.getKey()).isNotNull();
            assertThat(value.getPassphrase()).isNotNull();
        });
        return zone;
    }
}
