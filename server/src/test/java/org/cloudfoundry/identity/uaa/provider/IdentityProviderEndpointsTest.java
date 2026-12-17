package org.cloudfoundry.identity.uaa.provider;

import org.apache.commons.lang3.tuple.Pair;
import org.cloudfoundry.identity.uaa.alias.EntityAliasFailedException;
import org.cloudfoundry.identity.uaa.audit.event.EntityDeletedEvent;
import org.cloudfoundry.identity.uaa.constants.ClientAuthentication;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.extensions.PollutionPreventionExtension;
import org.cloudfoundry.identity.uaa.provider.saml.SamlIdentityProviderConfigurator;
import org.cloudfoundry.identity.uaa.scim.ScimGroupExternalMembershipManager;
import org.cloudfoundry.identity.uaa.scim.ScimGroupProvisioning;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.mockito.ArgumentCaptor;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.transaction.PlatformTransactionManager;

import java.net.MalformedURLException;
import java.net.URL;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Consumer;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.LDAP;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.OAUTH20;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.OIDC10;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.SAML;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.UAA;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.UNKNOWN;
import static org.cloudfoundry.identity.uaa.provider.ExternalIdentityProviderDefinition.USER_NAME_ATTRIBUTE_NAME;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyBoolean;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.ArgumentMatchers.isNull;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;
import static org.springframework.test.web.servlet.setup.MockMvcBuilders.standaloneSetup;
import static org.mockito.Mockito.when;
import static org.springframework.http.HttpStatus.UNPROCESSABLE_ENTITY;

@ExtendWith(PollutionPreventionExtension.class)
@ExtendWith(MockitoExtension.class)
class IdentityProviderEndpointsTest {

    @Mock
    private IdentityProviderProvisioning mockIdentityProviderProvisioning;

    @Mock
    private IdentityProviderConfigValidationDelegator mockIdentityProviderConfigValidationDelegator;

    @Mock
    private IdentityZoneManager mockIdentityZoneManager;

    @Mock
    private PlatformTransactionManager mockPlatformTransactionManager;

    @Mock
    private IdentityProviderAliasHandler mockIdpAliasHandler;

    @Mock
    SamlIdentityProviderConfigurator samlConfigurator;

    private IdentityProviderEndpoints identityProviderEndpoints;

    @BeforeEach
    void setup() {
        identityProviderEndpoints = new IdentityProviderEndpoints(
                mockIdentityProviderProvisioning,
                mock(ScimGroupExternalMembershipManager.class),
                mock(ScimGroupProvisioning.class),
                samlConfigurator,
                mockIdentityProviderConfigValidationDelegator,
                mockIdentityZoneManager,
                mockPlatformTransactionManager,
                mockIdpAliasHandler,
                false
        );

        lenient().when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(IdentityZone.getUaaZoneId());

        lenient().when(mockIdpAliasHandler.aliasPropertiesAreValid(any(), any()))
                .thenReturn(true);
        lenient().when(mockIdpAliasHandler.ensureConsistencyOfAliasEntity(any(), any()))
                .then(invocationOnMock -> invocationOnMock.getArgument(0));
    }

    IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> getExternalOAuthProvider() {
        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> identityProvider = new IdentityProvider<>();
        identityProvider.setName("my oidc provider");
        identityProvider.setIdentityZoneId(OriginKeys.UAA);
        OIDCIdentityProviderDefinition config = new OIDCIdentityProviderDefinition();
        config.addAttributeMapping(USER_NAME_ATTRIBUTE_NAME, "user_name");
        config.addAttributeMapping("user.attribute." + "the_client_id", "cid");
        config.setStoreCustomAttributes(true);

        String urlBase = "http://localhost:8080/";
        try {
            config.setAuthUrl(new URL(urlBase + "/oauth/authorize"));
            config.setTokenUrl(new URL(urlBase + "/oauth/token"));
            config.setTokenKeyUrl(new URL(urlBase + "/token_key"));
            config.setIssuer(urlBase + "/oauth/token");
            config.setUserInfoUrl(new URL(urlBase + "/userinfo"));
        } catch (MalformedURLException e) {
            throw new RuntimeException(e);
        }

        config.setShowLinkText(true);
        config.setLinkText("My OIDC Provider");
        config.setSkipSslValidation(true);
        config.setRelyingPartyId("identity");
        config.setRelyingPartySecret("identitysecret");
        List<String> requestedScopes = new ArrayList<>();
        requestedScopes.add("openid");
        requestedScopes.add("cloud_controller.read");
        config.setScopes(requestedScopes);
        identityProvider.setConfig(config);
        identityProvider.setOriginKey("puppy");
        identityProvider.setIdentityZoneId(IdentityZone.getUaaZoneId());
        return identityProvider;
    }

    IdentityProvider<LdapIdentityProviderDefinition> getLdapDefinition() {
        String ldapProfile = "ldap-search-and-bind.xml";
        //String ldapProfile = "ldap-search-and-compare.xml";
        String ldapGroup = "ldap-groups-null.xml";
        LdapIdentityProviderDefinition definition = new LdapIdentityProviderDefinition();
        definition.setLdapProfileFile("ldap/" + ldapProfile);
        definition.setLdapGroupFile("ldap/" + ldapGroup);
        definition.setMaxGroupSearchDepth(10);
        definition.setBaseUrl("ldap://localhost");
        definition.setBindUserDn("cn=admin,ou=Users,dc=test,dc=com");
        definition.setBindPassword("adminsecret");
        definition.setSkipSSLVerification(true);
        definition.setTlsConfiguration("none");
        definition.setMailAttributeName("mail");
        definition.setReferral("ignore");

        IdentityProvider<LdapIdentityProviderDefinition> ldapProvider = new IdentityProvider<>();
        ldapProvider.setOriginKey(LDAP);
        ldapProvider.setConfig(definition);
        ldapProvider.setType(LDAP);
        ldapProvider.setId("id");
        return ldapProvider;
    }

    @Test
    void retrieve_oauth_provider_by_id_redacts_password() {
        retrieve_oauth_provider_by_id("", OriginKeys.OAUTH20);
        retrieve_oauth_provider_by_id("", OriginKeys.OIDC10);
    }

    IdentityProvider<LdapIdentityProviderDefinition> retrieve_oauth_provider_by_id(String id, String type) {
        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> provider = getExternalOAuthProvider();
        provider.setType(type);
        when(mockIdentityProviderProvisioning.retrieve(anyString(), anyString())).thenReturn(provider);
        ResponseEntity<IdentityProvider> oauth = identityProviderEndpoints.retrieveIdentityProvider(id, true);
        assertThat(oauth).isNotNull();
        assertThat(oauth.getStatusCode().value()).isEqualTo(200);
        assertThat(oauth.getBody()).isNotNull();
        assertThat(oauth.getBody().getConfig()).isNotNull();
        assertThat(oauth.getBody().getConfig()).isInstanceOf(AbstractExternalOAuthIdentityProviderDefinition.class);
        assertThat(((AbstractExternalOAuthIdentityProviderDefinition) oauth.getBody().getConfig()).getRelyingPartySecret()).isNull();
        return oauth.getBody();
    }

    @Test
    void retrieve_ldap_provider_by_id_redacts_password() {
        retrieve_ldap_provider_by_id("");
    }

    IdentityProvider<LdapIdentityProviderDefinition> retrieve_ldap_provider_by_id(String id) {
        when(mockIdentityProviderProvisioning.retrieve(anyString(), anyString())).thenReturn(getLdapDefinition());
        ResponseEntity<IdentityProvider> ldap = identityProviderEndpoints.retrieveIdentityProvider(id, true);
        assertThat(ldap).isNotNull();
        assertThat(ldap.getStatusCode().value()).isEqualTo(200);
        assertThat(ldap.getBody()).isNotNull();
        assertThat(ldap.getBody().getConfig()).isNotNull();
        assertThat(ldap.getBody().getConfig()).isInstanceOf(LdapIdentityProviderDefinition.class);
        assertThat(((LdapIdentityProviderDefinition) ldap.getBody().getConfig()).getBindPassword()).isNull();
        return ldap.getBody();
    }

    @Test
    void remove_bind_password() {
        remove_sensitive_data(this::getLdapDefinition,
                LDAP,
                spy -> verify((LdapIdentityProviderDefinition) spy, times(1)).setBindPassword(isNull()));
    }

    @Test
    void remove_client_secret() {
        for (String type : Arrays.asList(OIDC10, OAUTH20)) {
            remove_sensitive_data(this::getExternalOAuthProvider,
                    type,
                    spy -> verify((AbstractExternalOAuthIdentityProviderDefinition) spy, times(1)).setRelyingPartySecret(isNull()));
        }
    }

    void remove_sensitive_data(Supplier<IdentityProvider> getProvider, String type, Consumer<AbstractIdentityProviderDefinition> validator) {
        IdentityProvider provider = getProvider.get();
        AbstractIdentityProviderDefinition spy = Mockito.spy(provider.getConfig());
        provider.setConfig(spy);
        provider.setType(type);
        identityProviderEndpoints.redactSensitiveData(provider);
        validator.accept(spy);

    }

    @Test
    void remove_client_secret_wrong_origin() {
        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> provider = getExternalOAuthProvider();
        AbstractExternalOAuthIdentityProviderDefinition spy = Mockito.spy(provider.getConfig());
        provider.setConfig(spy);
        provider.setType(UNKNOWN);
        identityProviderEndpoints.redactSensitiveData(provider);
        verify(spy, never()).setRelyingPartySecret(isNull());
    }

    @Test
    void remove_bind_password_non_ldap() {
        IdentityProvider<LdapIdentityProviderDefinition> provider = getLdapDefinition();
        LdapIdentityProviderDefinition spy = Mockito.spy((LdapIdentityProviderDefinition) provider.getConfig());
        provider.setConfig(spy);
        provider.setType(OriginKeys.UNKNOWN);
        identityProviderEndpoints.redactSensitiveData(provider);
        verify(spy, never()).setBindPassword(isNull());
    }

    @Test
    void patch_bind_password() {
        IdentityProvider<LdapIdentityProviderDefinition> provider = getLdapDefinition();
        LdapIdentityProviderDefinition def = provider.getConfig();
        def.setBindPassword(null);
        LdapIdentityProviderDefinition spy = Mockito.spy(def);
        provider.setConfig(spy);
        reset(mockIdentityProviderProvisioning);
        String zoneId = IdentityZone.getUaaZoneId();
        when(mockIdentityProviderProvisioning.retrieve(provider.getId(), zoneId)).thenReturn(getLdapDefinition());
        identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
        verify(spy, times(1)).setBindPassword(getLdapDefinition().getConfig().getBindPassword());
    }

    @Test
    void patch_client_secret() {
        for (String type : Arrays.asList(OIDC10, OAUTH20)) {
            IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> provider = getExternalOAuthProvider();
            AbstractExternalOAuthIdentityProviderDefinition def = provider.getConfig();
            def.setRelyingPartySecret(null);
            AbstractExternalOAuthIdentityProviderDefinition spy = Mockito.spy(def);
            provider.setConfig(spy);
            provider.setType(type);
            reset(mockIdentityProviderProvisioning);
            String zoneId = IdentityZone.getUaaZoneId();
            when(mockIdentityProviderProvisioning.retrieve(provider.getId(), zoneId)).thenReturn(getExternalOAuthProvider());
            identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
            verify(spy, times(1)).setRelyingPartySecret(getExternalOAuthProvider().getConfig().getRelyingPartySecret());
        }
    }

    @Test
    void patch_bind_password_non_ldap() {
        IdentityProvider<LdapIdentityProviderDefinition> provider = getLdapDefinition();
        LdapIdentityProviderDefinition spy = Mockito.spy(provider.getConfig());
        provider.setConfig(spy);
        provider.setType(OriginKeys.UNKNOWN);
        identityProviderEndpoints.redactSensitiveData(provider);
        verify(spy, never()).setBindPassword(any());
    }

    @Test
    void patch_ca_certificates_ldap() {
        IdentityProvider<LdapIdentityProviderDefinition> provider = getLdapDefinition();
        LdapIdentityProviderDefinition def = provider.getConfig();
        def.setCaCertificates(null);
        LdapIdentityProviderDefinition spy = Mockito.spy(def);
        provider.setConfig(spy);
        reset(mockIdentityProviderProvisioning);
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider<LdapIdentityProviderDefinition> existing = getLdapDefinition();
        existing.getConfig().setCaCertificates(List.of("existing-ldap-cert"));
        when(mockIdentityProviderProvisioning.retrieve(provider.getId(), zoneId)).thenReturn(existing);
        identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
        verify(spy, times(1)).setCaCertificates(List.of("existing-ldap-cert"));
    }

    @Test
    void patch_ca_certificates_ldap_no_current_no_passed() {
        IdentityProvider<LdapIdentityProviderDefinition> provider = getLdapDefinition();
        LdapIdentityProviderDefinition def = provider.getConfig();
        def.setCaCertificates(null);
        LdapIdentityProviderDefinition spy = Mockito.spy(def);
        provider.setConfig(spy);
        reset(mockIdentityProviderProvisioning);
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider<LdapIdentityProviderDefinition> existing = getLdapDefinition();
        existing.getConfig().setCaCertificates(null);
        when(mockIdentityProviderProvisioning.retrieve(provider.getId(), zoneId)).thenReturn(existing);
        identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
        assertThat(spy.getCaCertificates()).isNull();
    }

    @Test
    void patch_ca_certificates_ldap_not_overwritten_when_provided() {
        IdentityProvider<LdapIdentityProviderDefinition> provider = getLdapDefinition();
        LdapIdentityProviderDefinition def = provider.getConfig();
        def.setCaCertificates(List.of("new-ldap-cert"));
        LdapIdentityProviderDefinition spy = Mockito.spy(def);
        provider.setConfig(spy);
        identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
        verify(mockIdentityProviderProvisioning, never()).retrieve(any(), any());
        verify(spy, never()).setCaCertificates(any());
        assertThat(spy.getCaCertificates()).isEqualTo(List.of("new-ldap-cert"));
    }

    @ParameterizedTest
    @ValueSource(strings = {OIDC10, OAUTH20})
    void patch_ca_certificates_oauth(String type) {
        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> provider = getExternalOAuthProvider();
        AbstractExternalOAuthIdentityProviderDefinition def = provider.getConfig();
        def.setCaCertificates(null);
        AbstractExternalOAuthIdentityProviderDefinition spy = Mockito.spy(def);
        provider.setConfig(spy);
        provider.setType(type);
        reset(mockIdentityProviderProvisioning);
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> existing = getExternalOAuthProvider();
        existing.getConfig().setCaCertificates(List.of("existing-oauth-cert"));
        when(mockIdentityProviderProvisioning.retrieve(provider.getId(), zoneId)).thenReturn(existing);
        identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
        verify(spy, times(1)).setCaCertificates(List.of("existing-oauth-cert"));
    }

    @ParameterizedTest
    @ValueSource(strings = {OIDC10, OAUTH20})
    void patch_ca_certificates_oauth_no_current_no_passed(String type) {
        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> provider = getExternalOAuthProvider();
        AbstractExternalOAuthIdentityProviderDefinition def = provider.getConfig();
        def.setCaCertificates(null);
        AbstractExternalOAuthIdentityProviderDefinition spy = Mockito.spy(def);
        provider.setConfig(spy);
        provider.setType(type);
        reset(mockIdentityProviderProvisioning);
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> existing = getExternalOAuthProvider();
        existing.getConfig().setCaCertificates(null);
        when(mockIdentityProviderProvisioning.retrieve(provider.getId(), zoneId)).thenReturn(existing);
        identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
        assertThat(spy.getCaCertificates()).isNull();
    }

    @ParameterizedTest
    @ValueSource(strings = {OIDC10, OAUTH20})
    void patch_ca_certificates_oauth_not_overwritten_when_provided(String type) {
        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> provider = getExternalOAuthProvider();
        AbstractExternalOAuthIdentityProviderDefinition def = provider.getConfig();
        def.setCaCertificates(List.of("new-oauth-cert"));
        AbstractExternalOAuthIdentityProviderDefinition spy = Mockito.spy(def);
        provider.setConfig(spy);
        provider.setType(type);
        reset(mockIdentityProviderProvisioning);
        identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
        verify(mockIdentityProviderProvisioning, never()).retrieve(any(), any());
        verify(spy, never()).setCaCertificates(any());
        assertThat(spy.getCaCertificates()).isEqualTo(List.of("new-oauth-cert"));
    }

    @Test
    void patch_ca_certificates_saml() {
        IdentityProvider<SamlIdentityProviderDefinition> provider = new IdentityProvider<>();
        String zoneId = IdentityZone.getUaaZoneId();
        provider.setId("id");
        provider.setType(SAML);
        provider.setIdentityZoneId(zoneId);
        provider.setOriginKey("originKey");
        SamlIdentityProviderDefinition spy = Mockito.spy(new SamlIdentityProviderDefinition());
        provider.setConfig(spy);

        IdentityProvider<SamlIdentityProviderDefinition> existing = new IdentityProvider<>();
        SamlIdentityProviderDefinition existingDefinition = new SamlIdentityProviderDefinition();
        existingDefinition.setCaCertificates(List.of("existing-saml-cert"));
        existing.setConfig(existingDefinition);

        when(mockIdentityProviderProvisioning.retrieve(provider.getId(), zoneId)).thenReturn(existing);
        identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
        verify(spy, times(1)).setCaCertificates(List.of("existing-saml-cert"));
    }

    @Test
    void patch_ca_certificates_saml_no_current_no_passed() {
        IdentityProvider<SamlIdentityProviderDefinition> provider = new IdentityProvider<>();
        String zoneId = IdentityZone.getUaaZoneId();
        provider.setId("id");
        provider.setType(SAML);
        provider.setIdentityZoneId(zoneId);
        provider.setOriginKey("originKey");
        SamlIdentityProviderDefinition spy = Mockito.spy(new SamlIdentityProviderDefinition());
        provider.setConfig(spy);

        IdentityProvider<SamlIdentityProviderDefinition> existing = new IdentityProvider<>();
        existing.setConfig(new SamlIdentityProviderDefinition());

        when(mockIdentityProviderProvisioning.retrieve(provider.getId(), zoneId)).thenReturn(existing);
        identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
        assertThat(spy.getCaCertificates()).isNull();
    }

    @Test
    void patch_ca_certificates_saml_not_overwritten_when_provided() {
        IdentityProvider<SamlIdentityProviderDefinition> provider = new IdentityProvider<>();
        provider.setId("id");
        provider.setType(SAML);
        provider.setIdentityZoneId(IdentityZone.getUaaZoneId());
        provider.setOriginKey("originKey");
        SamlIdentityProviderDefinition def = new SamlIdentityProviderDefinition();
        def.setCaCertificates(List.of("new-saml-cert"));
        SamlIdentityProviderDefinition spy = Mockito.spy(def);
        provider.setConfig(spy);

        identityProviderEndpoints.patchSensitiveData(provider.getId(), provider);
        verify(mockIdentityProviderProvisioning, never()).retrieve(any(), any());
        verify(spy, never()).setCaCertificates(any());
        assertThat(spy.getCaCertificates()).isEqualTo(List.of("new-saml-cert"));
    }

    @Test
    void retrieve_all_providers_redacts_data() {
        when(mockIdentityProviderProvisioning.retrieveAll(anyBoolean(), anyString()))
                .thenReturn(Arrays.asList(getLdapDefinition(), getExternalOAuthProvider()));
        ResponseEntity<List<IdentityProvider>> ldapList = identityProviderEndpoints.retrieveIdentityProviders("false", true, "");
        assertThat(ldapList).isNotNull();
        assertThat(ldapList.getBody()).isNotNull();
        assertThat(ldapList.getBody()).hasSize(2);
        IdentityProvider<LdapIdentityProviderDefinition> ldap = ldapList.getBody().getFirst();
        assertThat(ldap).isNotNull();
        assertThat(ldap.getConfig()).isNotNull();
        assertThat(ldap.getConfig()).isInstanceOf(LdapIdentityProviderDefinition.class);
        assertThat(ldap.getConfig().getBindPassword()).isNull();

        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> oauth = ldapList.getBody().get(1);
        assertThat(oauth).isNotNull();
        assertThat(oauth.getConfig()).isNotNull();
        assertThat(oauth.getConfig()).isInstanceOf(AbstractExternalOAuthIdentityProviderDefinition.class);
        assertThat(oauth.getConfig().getRelyingPartySecret()).isNull();
    }

    @Test
    void retrieve_by_origin_providers_redacts_data() {
        when(mockIdentityProviderProvisioning.retrieveByOrigin(anyString(), anyString()))
                .thenReturn(getExternalOAuthProvider());
        ResponseEntity<List<IdentityProvider>> puppyList = identityProviderEndpoints.retrieveIdentityProviders("false", true, "puppy");
        assertThat(puppyList).isNotNull();
        assertThat(puppyList.getBody()).isNotNull();
        assertThat(puppyList.getBody()).hasSize(1);
        IdentityProvider<OIDCIdentityProviderDefinition> oidc = puppyList.getBody().getFirst();
        assertThat(oidc).isNotNull();
        assertThat(oidc.getConfig()).isNotNull();
        assertThat(oidc.getConfig()).isInstanceOf(AbstractExternalOAuthIdentityProviderDefinition.class);
        assertThat(oidc.getConfig().getRelyingPartySecret()).isNull();
        assertThat(oidc.getConfig().getAuthMethod()).isEqualTo(ClientAuthentication.CLIENT_SECRET_BASIC);
    }

    @Test
    void retrievesFullListWithoutPaginationParameters() throws Exception {
        standaloneSetup(identityProviderEndpoints).build()
                .perform(get("/identity-providers"))
                .andExpect(status().isOk());

        verify(mockIdentityProviderProvisioning).retrieveAll(false, IdentityZone.getUaaZoneId());
    }

    @ParameterizedTest
    @ValueSource(strings = {"count=", "startIndex=", "startIndex=&count="})
    void retrievesDefaultPageForEmptyPaginationParameters(String query) throws Exception {
        standaloneSetup(identityProviderEndpoints).build()
                .perform(get("/identity-providers?" + query))
                .andExpect(status().isOk());

        verify(mockIdentityProviderProvisioning).retrievePage(false, IdentityZone.getUaaZoneId(), 0, 100);
    }

    @Test
    void retrievesRequestedProviderPageWithDefaults() throws Exception {
        standaloneSetup(identityProviderEndpoints).build()
                .perform(get("/identity-providers").param("active_only", "true")
                        .param("startIndex", "8").param("count", ""))
                .andExpect(status().isOk());

        verify(mockIdentityProviderProvisioning).retrievePage(true, IdentityZone.getUaaZoneId(), 7, 100);
    }

    @ParameterizedTest
    @ValueSource(strings = {"startIndex=0&count=10", "count=501", "originKey=uaa&count=", "count=invalid"})
    void rejectsInvalidProviderPagination(String query) throws Exception {
        standaloneSetup(identityProviderEndpoints).build()
                .perform(get("/identity-providers?" + query))
                .andExpect(status().isBadRequest());
    }

    @Test
    void update_ldap_provider_patches_password() {
        IdentityProvider<LdapIdentityProviderDefinition> provider = retrieve_ldap_provider_by_id("id");
        provider.getConfig().setBindPassword(null);
        LdapIdentityProviderDefinition spy = Mockito.spy(provider.getConfig());
        provider.setConfig(spy);
        reset(mockIdentityProviderProvisioning);
        String zoneId = IdentityZone.getUaaZoneId();
        when(mockIdentityProviderProvisioning.retrieve(provider.getId(), zoneId)).thenReturn(getLdapDefinition());
        when(mockIdentityProviderProvisioning.update(any(), eq(zoneId))).thenReturn(getLdapDefinition());
        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.updateIdentityProvider(provider.getId(), provider, true);
        verify(spy, times(1)).setBindPassword(getLdapDefinition().getConfig().getBindPassword());
        ArgumentCaptor<IdentityProvider> captor = ArgumentCaptor.forClass(IdentityProvider.class);
        verify(mockIdentityProviderProvisioning, times(1)).update(captor.capture(), eq(zoneId));
        assertThat(captor.getValue()).isNotNull();
        assertThat(captor.getAllValues()).hasSize(1);
        assertThat(((LdapIdentityProviderDefinition) captor.getValue().getConfig()).getBindPassword()).isEqualTo(getLdapDefinition().getConfig().getBindPassword());
        assertThat(response).isNotNull();
        assertThat(response.getStatusCode().value()).isEqualTo(200);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().getConfig()).isNotNull();
        assertThat(response.getBody().getConfig()).isInstanceOf(LdapIdentityProviderDefinition.class);
        assertThat(((LdapIdentityProviderDefinition) response.getBody().getConfig()).getBindPassword()).isNull();
    }

    @Test
    void update_ldap_provider_takes_new_password() {
        IdentityProvider<LdapIdentityProviderDefinition> provider = retrieve_ldap_provider_by_id("id");
        LdapIdentityProviderDefinition spy = Mockito.spy(provider.getConfig());
        provider.setConfig(spy);
        spy.setBindPassword("newpassword");
        String zoneId = IdentityZone.getUaaZoneId();
        reset(mockIdentityProviderProvisioning);
        when(mockIdentityProviderProvisioning.retrieve(provider.getId(), zoneId)).thenReturn(getLdapDefinition());
        when(mockIdentityProviderProvisioning.update(any(), eq(zoneId))).thenReturn(getLdapDefinition());
        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.updateIdentityProvider(provider.getId(), provider, true);
        verify(spy, times(1)).setBindPassword("newpassword");
        ArgumentCaptor<IdentityProvider> captor = ArgumentCaptor.forClass(IdentityProvider.class);
        verify(mockIdentityProviderProvisioning, times(1)).update(captor.capture(), eq(zoneId));
        assertThat(captor.getValue()).isNotNull();
        assertThat(captor.getAllValues()).hasSize(1);
        assertThat(((LdapIdentityProviderDefinition) captor.getValue().getConfig()).getBindPassword()).isEqualTo("newpassword");

        assertThat(response).isNotNull();
        assertThat(response.getStatusCode().value()).isEqualTo(200);
        assertThat(response.getBody()).isNotNull();
        assertThat(response.getBody().getConfig()).isNotNull();
        assertThat(response.getBody().getConfig()).isInstanceOf(LdapIdentityProviderDefinition.class);
        assertThat(((LdapIdentityProviderDefinition) response.getBody().getConfig()).getBindPassword()).isNull();
    }

    @Test
    void update_saml_provider_validator_failed() {
        IdentityProvider provider = new IdentityProvider<>();
        String zoneId = IdentityZone.getUaaZoneId();
        provider.setId("id");
        provider.setType(SAML);
        provider.setIdentityZoneId(zoneId);
        provider.setOriginKey("originKey");
        SamlIdentityProviderDefinition samlConfig = new SamlIdentityProviderDefinition();
        provider.setConfig(samlConfig);
        doThrow(new IllegalArgumentException("error")).when(mockIdentityProviderConfigValidationDelegator).validate(any());
        when(mockIdentityProviderProvisioning.retrieve(any(), eq(zoneId))).thenReturn(provider);
        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.updateIdentityProvider(provider.getId(), provider, true);
        assertThat(response).isNotNull();
        assertThat(response.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
        verify(mockPlatformTransactionManager, never()).getTransaction(any());
        verify(mockIdpAliasHandler, never()).ensureConsistencyOfAliasEntity(any(), any());
    }

    @Test
    void update_saml_provider_alias_failed() {
        IdentityProvider provider = new IdentityProvider<>();
        String zoneId = IdentityZone.getUaaZoneId();
        provider.setId("id");
        provider.setType(SAML);
        provider.setIdentityZoneId(zoneId);
        provider.setOriginKey("originKey");
        SamlIdentityProviderDefinition samlConfig = new SamlIdentityProviderDefinition();
        provider.setConfig(samlConfig);
        when(mockIdentityProviderProvisioning.retrieve(any(), eq(zoneId))).thenReturn(provider);
        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.updateIdentityProvider(provider.getId(), provider, true);
        assertThat(response).isNotNull();
        assertThat(response.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
        verify(mockPlatformTransactionManager).getTransaction(any());
        verify(mockIdpAliasHandler, times(1)).ensureConsistencyOfAliasEntity(any(), any());
    }

    @Test
    void create_saml_provider_validator_failed() {
        IdentityProvider<SamlIdentityProviderDefinition> provider = new IdentityProvider<>();
        String zoneId = IdentityZone.getUaaZoneId();
        provider.setId("id");
        provider.setType(SAML);
        provider.setIdentityZoneId(zoneId);
        provider.setOriginKey("originKey");
        SamlIdentityProviderDefinition samlConfig = new SamlIdentityProviderDefinition();
        provider.setConfig(samlConfig);
        doThrow(new IllegalArgumentException("error")).when(mockIdentityProviderConfigValidationDelegator).validate(any());
        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.createIdentityProvider(provider, true);
        assertThat(response).isNotNull();
        assertThat(response.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
        verify(mockIdpAliasHandler, never()).aliasPropertiesAreValid(provider, null);
    }

    @Test
    void create_saml_provider_alias_failed() {
        IdentityProvider<SamlIdentityProviderDefinition> provider = new IdentityProvider<>();
        String zoneId = IdentityZone.getUaaZoneId();
        provider.setId("id");
        provider.setType(SAML);
        provider.setIdentityZoneId(zoneId);
        provider.setOriginKey("originKey");
        SamlIdentityProviderDefinition samlConfig = new SamlIdentityProviderDefinition();
        provider.setConfig(samlConfig);
        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.createIdentityProvider(provider, true);
        assertThat(response).isNotNull();
        assertThat(response.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
        verify(mockPlatformTransactionManager).getTransaction(any());
        verify(mockIdpAliasHandler, times(1)).ensureConsistencyOfAliasEntity(any(), any());
    }

    @Test
    void create_ldap_provider_removes_password() {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider<LdapIdentityProviderDefinition> ldapDefinition = getLdapDefinition();
        assertThat(ldapDefinition.getConfig().getBindPassword()).isNotNull();
        when(mockIdentityProviderProvisioning.create(any(), eq(zoneId))).thenReturn(ldapDefinition);
        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.createIdentityProvider(ldapDefinition, true);
        IdentityProvider created = response.getBody();
        assertThat(created).isNotNull();
        assertThat(created.getType()).isEqualTo(LDAP);
        assertThat(created.getConfig()).isNotNull();
        assertThat(created.getConfig()).isInstanceOf(LdapIdentityProviderDefinition.class);
        assertThat(((LdapIdentityProviderDefinition) created.getConfig()).getBindPassword()).isNull();
    }

    @Nested
    class Alias {
        @BeforeEach
        void setUp() {
            arrangeAliasEntitiesEnabled(true);
        }

        @AfterEach
        void tearDown() {
            arrangeAliasEntitiesEnabled(false);
        }

        private final String customZoneId = UUID.randomUUID().toString();

        private void arrangeCurrentIdentityZone(final String zoneId) {
            when(mockIdentityZoneManager.getCurrentIdentityZoneId()).thenReturn(zoneId);
        }

        private void arrangeAliasEntitiesEnabled(final boolean enabled) {
            ReflectionTestUtils.setField(identityProviderEndpoints, "aliasEntitiesEnabled", enabled);
        }

        @Nested
        class Create {
            @Test
            void shouldReturnOriginalIdpWithAliasId_WhenAliasPropertiesAreValid() {
                arrangeCurrentIdentityZone(UAA);

                final IdentityProvider<?> requestBody = getExternalOAuthProvider();
                requestBody.setId(null);
                requestBody.setIdentityZoneId(UAA);
                requestBody.setAliasId(null);
                requestBody.setAliasZid(customZoneId);

                // arrange validation returns true for request body
                when(mockIdpAliasHandler.aliasPropertiesAreValid(requestBody, null)).thenReturn(true);

                // idpProvisioning.create should return request body with new ID
                final IdentityProvider<?> createdOriginalIdp = shallowCloneIdp(requestBody);
                final String originalIdpId = UUID.randomUUID().toString();
                createdOriginalIdp.setId(originalIdpId);
                when(mockIdentityProviderProvisioning.create(requestBody, UAA)).thenReturn(createdOriginalIdp);

                // aliasHandler.ensureConsistency should add alias ID to original IdP
                final IdentityProvider originalIdpWithAliasId = shallowCloneIdp(createdOriginalIdp);
                final String aliasIdpId = UUID.randomUUID().toString();
                originalIdpWithAliasId.setAliasId(aliasIdpId);
                when(mockIdpAliasHandler.ensureConsistencyOfAliasEntity(createdOriginalIdp, null))
                        .thenReturn(originalIdpWithAliasId);

                final ResponseEntity<IdentityProvider> response = identityProviderEndpoints.createIdentityProvider(
                        requestBody,
                        true
                );

                assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
                assertThat(response.getBody()).isEqualTo(originalIdpWithAliasId);
            }

            @Test
            void shouldRespondWith422_WhenAliasPropertiesAreNotValid() {
                arrangeCurrentIdentityZone(UAA);

                final IdentityProvider<?> requestBody = getExternalOAuthProvider();
                requestBody.setId(null);
                requestBody.setIdentityZoneId(UAA);
                requestBody.setAliasId(null);
                requestBody.setAliasZid(customZoneId);

                // validation should fail for request body
                when(mockIdpAliasHandler.aliasPropertiesAreValid(requestBody, null)).thenReturn(false);

                final ResponseEntity<IdentityProvider> response = identityProviderEndpoints.createIdentityProvider(
                        requestBody,
                        true
                );

                assertThat(response.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
            }

            @ParameterizedTest
            @MethodSource
            void shouldRespondWithErrorCode_WhenExceptionIsThrownDuringAliasCreation(
                    final Exception thrownException,
                    final HttpStatus expectedStatusCode
            ) {
                arrangeCurrentIdentityZone(UAA);

                final IdentityProvider<?> requestBody = getExternalOAuthProvider();
                requestBody.setId(null);
                requestBody.setIdentityZoneId(UAA);
                requestBody.setAliasId(null);
                requestBody.setAliasZid(customZoneId);

                // arrange validation returns true for request body
                when(mockIdpAliasHandler.aliasPropertiesAreValid(requestBody, null)).thenReturn(true);

                // idpProvisioning.create should return request body with new ID
                final IdentityProvider<?> createdOriginalIdp = shallowCloneIdp(requestBody);
                final String originalIdpId = UUID.randomUUID().toString();
                createdOriginalIdp.setId(originalIdpId);
                when(mockIdentityProviderProvisioning.create(requestBody, UAA)).thenReturn(createdOriginalIdp);

                // aliasHandler.ensureConsistency should throw EntityAliasFailedException
                when(mockIdpAliasHandler.ensureConsistencyOfAliasEntity(createdOriginalIdp, null))
                        .thenThrow(thrownException);

                final ResponseEntity<IdentityProvider> response = identityProviderEndpoints.createIdentityProvider(
                        requestBody,
                        true
                );

                assertThat(response.getStatusCode()).isEqualTo(expectedStatusCode);
            }

            private static Stream<Arguments> shouldRespondWithErrorCode_WhenExceptionIsThrownDuringAliasCreation() {
                return Stream.of(
                        Arguments.of(new EntityAliasFailedException("Error", HttpStatus.BAD_REQUEST.value(), null), HttpStatus.BAD_REQUEST),
                        Arguments.of(new IllegalStateException(), HttpStatus.INTERNAL_SERVER_ERROR),
                        Arguments.of(new IdpAlreadyExistsException("IdP with this origin key already exists."), HttpStatus.CONFLICT)
                );
            }
        }

        @Nested
        class Update {
            @Test
            void shouldReturnOriginalIdpWithAliasId_WhenAliasPropertiesAreValid() {
                arrangeCurrentIdentityZone(UAA);

                final String originalIdpId = UUID.randomUUID().toString();
                final IdentityProvider<?> existingIdp = getExternalOAuthProvider();
                existingIdp.setId(originalIdpId);
                existingIdp.setIdentityZoneId(UAA);
                existingIdp.setAliasId(null);
                existingIdp.setAliasZid(null);
                when(mockIdentityProviderProvisioning.retrieve(originalIdpId, UAA)).thenReturn(existingIdp);

                final IdentityProvider<?> requestBody = shallowCloneIdp(existingIdp);
                requestBody.setAliasZid(customZoneId);

                // arrange validation returns true
                when(mockIdpAliasHandler.aliasPropertiesAreValid(requestBody, existingIdp))
                        .thenReturn(true);

                // idpProvisioning.update should return updated IdP
                final IdentityProvider<?> updatedOriginalIdp = shallowCloneIdp(requestBody);
                when(mockIdentityProviderProvisioning.update(requestBody, UAA)).thenReturn(updatedOriginalIdp);

                // aliasHandler.ensureConsistency should add alias ID to original IdP
                final IdentityProvider originalIdpWithAliasId = shallowCloneIdp(updatedOriginalIdp);
                final String aliasIdpId = UUID.randomUUID().toString();
                originalIdpWithAliasId.setAliasId(aliasIdpId);
                when(mockIdpAliasHandler.ensureConsistencyOfAliasEntity(
                        updatedOriginalIdp,
                        existingIdp
                )).thenReturn(originalIdpWithAliasId);

                final ResponseEntity<IdentityProvider> response = identityProviderEndpoints.updateIdentityProvider(
                        originalIdpId,
                        requestBody,
                        true
                );

                assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
                assertThat(response.getBody()).isEqualTo(originalIdpWithAliasId);
            }

            @Test
            void shouldRespondWith422_WhenAliasPropertiesAreNotValid() {
                arrangeCurrentIdentityZone(UAA);

                final String originalIdpId = UUID.randomUUID().toString();
                final IdentityProvider<?> existingIdp = getExternalOAuthProvider();
                existingIdp.setId(originalIdpId);
                existingIdp.setIdentityZoneId(UAA);
                existingIdp.setAliasId(null);
                existingIdp.setAliasZid(null);
                when(mockIdentityProviderProvisioning.retrieve(originalIdpId, UAA)).thenReturn(existingIdp);

                final IdentityProvider<?> requestBody = shallowCloneIdp(existingIdp);
                requestBody.setAliasZid(customZoneId);

                // validation should fail for request body
                when(mockIdpAliasHandler.aliasPropertiesAreValid(requestBody, existingIdp))
                        .thenReturn(false);

                final ResponseEntity<IdentityProvider> response = identityProviderEndpoints.updateIdentityProvider(
                        originalIdpId,
                        requestBody,
                        true
                );

                assertThat(response.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
            }

            @ParameterizedTest
            @MethodSource
            void shouldRespondWithErrorCode_WhenExceptionIsThrownDuringAliasCreation(
                    final Exception thrownException,
                    final HttpStatus expectedException
            ) {
                arrangeCurrentIdentityZone(UAA);

                final String originalIdpId = UUID.randomUUID().toString();
                final IdentityProvider<?> existingIdp = getExternalOAuthProvider();
                existingIdp.setId(originalIdpId);
                existingIdp.setIdentityZoneId(UAA);
                existingIdp.setAliasId(null);
                existingIdp.setAliasZid(null);
                when(mockIdentityProviderProvisioning.retrieve(originalIdpId, UAA)).thenReturn(existingIdp);

                final IdentityProvider<?> requestBody = shallowCloneIdp(existingIdp);
                requestBody.setAliasZid(customZoneId);

                // arrange validation returns true
                when(mockIdpAliasHandler.aliasPropertiesAreValid(requestBody, existingIdp))
                        .thenReturn(true);

                // idpProvisioning.update should return updated IdP
                final IdentityProvider<?> updatedOriginalIdp = shallowCloneIdp(requestBody);
                when(mockIdentityProviderProvisioning.update(requestBody, UAA)).thenReturn(updatedOriginalIdp);

                // aliasHandler.ensureConsistency should add alias ID to original IdP
                final IdentityProvider originalIdpWithAliasId = shallowCloneIdp(updatedOriginalIdp);
                final String aliasIdpId = UUID.randomUUID().toString();
                originalIdpWithAliasId.setAliasId(aliasIdpId);
                when(mockIdpAliasHandler.ensureConsistencyOfAliasEntity(
                        updatedOriginalIdp,
                        existingIdp
                )).thenThrow(thrownException);

                final ResponseEntity<IdentityProvider> response = identityProviderEndpoints.updateIdentityProvider(
                        originalIdpId,
                        requestBody,
                        true
                );

                assertThat(response.getStatusCode()).isEqualTo(expectedException);
            }

            private static Stream<Arguments> shouldRespondWithErrorCode_WhenExceptionIsThrownDuringAliasCreation() {
                return Stream.of(
                        Arguments.of(new EntityAliasFailedException("Error", HttpStatus.BAD_REQUEST.value(), null), HttpStatus.BAD_REQUEST),
                        Arguments.of(new IllegalStateException(), HttpStatus.INTERNAL_SERVER_ERROR),
                        Arguments.of(new IdpAlreadyExistsException("IdP with this origin key already exists."), HttpStatus.CONFLICT)
                );
            }
        }

        @Nested
        class Delete {
            @Test
            void deleteIdpWithAlias() {
                final Pair<IdentityProvider<?>, IdentityProvider<?>> idpAndAlias = arrangeIdpWithAliasExists(UAA, customZoneId);
                final IdentityProvider<?> idp = idpAndAlias.getLeft();
                final IdentityProvider<?> aliasIdp = idpAndAlias.getRight();

                final ApplicationEventPublisher mockEventPublisher = mock(ApplicationEventPublisher.class);
                identityProviderEndpoints.setApplicationEventPublisher(mockEventPublisher);
                doNothing().when(mockEventPublisher).publishEvent(any());

                identityProviderEndpoints.deleteIdentityProvider(idp.getId(), true);
                final ArgumentCaptor<EntityDeletedEvent<?>> entityDeletedEventCaptor = ArgumentCaptor.forClass(EntityDeletedEvent.class);
                verify(mockEventPublisher, times(2)).publishEvent(entityDeletedEventCaptor.capture());

                final EntityDeletedEvent<?> firstEvent = entityDeletedEventCaptor.getAllValues().getFirst();
                assertThat(firstEvent).isNotNull();
                assertThat(firstEvent.getIdentityZoneId()).isEqualTo(UAA);
                assertThat(((IdentityProvider<?>) firstEvent.getSource()).getId()).isEqualTo(idp.getId());

                final EntityDeletedEvent<?> secondEvent = entityDeletedEventCaptor.getAllValues().get(1);
                assertThat(secondEvent).isNotNull();
                assertThat(secondEvent.getIdentityZoneId()).isEqualTo(UAA);
                assertThat(((IdentityProvider<?>) secondEvent.getSource()).getId()).isEqualTo(aliasIdp.getId());
            }

            @Test
            void deleteIdpWithAliasDanglingReference() {
                final String idpId = UUID.randomUUID().toString();
                final String aliasIdpId = UUID.randomUUID().toString();

                final IdentityProvider<?> idp = new IdentityProvider<>();
                idp.setType(OIDC10);
                idp.setId(idpId);
                idp.setIdentityZoneId(UAA);
                idp.setAliasId(aliasIdpId);
                idp.setAliasZid(customZoneId);
                when(mockIdentityProviderProvisioning.retrieve(idpId, UAA)).thenReturn(idp);

                // alias IdP is not present -> dangling reference

                final ApplicationEventPublisher mockEventPublisher = mock(ApplicationEventPublisher.class);
                identityProviderEndpoints.setApplicationEventPublisher(mockEventPublisher);
                doNothing().when(mockEventPublisher).publishEvent(any());

                identityProviderEndpoints.deleteIdentityProvider(idpId, true);
                final ArgumentCaptor<EntityDeletedEvent<?>> entityDeletedEventCaptor = ArgumentCaptor.forClass(EntityDeletedEvent.class);

                // should only be called for the original IdP
                verify(mockEventPublisher, times(1)).publishEvent(entityDeletedEventCaptor.capture());

                final EntityDeletedEvent<?> firstEvent = entityDeletedEventCaptor.getAllValues().getFirst();
                assertThat(firstEvent).isNotNull();
                assertThat(firstEvent.getIdentityZoneId()).isEqualTo(UAA);
                assertThat(((IdentityProvider<?>) firstEvent.getSource()).getId()).isEqualTo(idpId);
            }

            @Test
            void deleteIdpWithAliasAliasFeatureDisabled() {
                arrangeAliasEntitiesEnabled(false);

                // ensure event publisher is present
                final ApplicationEventPublisher mockEventPublisher = mock(ApplicationEventPublisher.class);
                identityProviderEndpoints.setApplicationEventPublisher(mockEventPublisher);

                // arrange IdP with alias exists
                final Pair<IdentityProvider<?>, IdentityProvider<?>> idpAndAlias = arrangeIdpWithAliasExists(UAA, customZoneId);
                final IdentityProvider<?> idp = idpAndAlias.getLeft();

                final ResponseEntity<IdentityProvider> response = identityProviderEndpoints.deleteIdentityProvider(
                        idp.getId(),
                        true
                );

                // deletion should be rejected
                assertThat(response.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
            }

            private Pair<IdentityProvider<?>, IdentityProvider<?>> arrangeIdpWithAliasExists(final String zone1Id, final String zone2Id) {
                assertThat(zone1Id).isNotBlank();
                assertThat(zone2Id).isNotBlank().isNotEqualTo(zone1Id);

                final String idpId = UUID.randomUUID().toString();
                final String aliasIdpId = UUID.randomUUID().toString();

                // arrange original IdP exists in zone 1
                final IdentityProvider<?> idp = new IdentityProvider<>();
                idp.setType(OIDC10);
                idp.setId(idpId);
                idp.setIdentityZoneId(zone1Id);
                idp.setAliasId(aliasIdpId);
                idp.setAliasZid(zone2Id);
                when(mockIdentityProviderProvisioning.retrieve(idpId, zone1Id)).thenReturn(idp);

                // arrange alias IdP exists in zone 2
                final IdentityProvider<?> aliasIdp = new IdentityProvider<>();
                aliasIdp.setType(OIDC10);
                aliasIdp.setId(aliasIdpId);
                aliasIdp.setIdentityZoneId(zone2Id);
                aliasIdp.setAliasId(idpId);
                aliasIdp.setAliasZid(zone1Id);
                lenient().when(mockIdpAliasHandler.retrieveAliasEntity(idp)).thenReturn(Optional.of(aliasIdp));

                return Pair.of(idp, aliasIdp);
            }
        }

        private static <T extends AbstractIdentityProviderDefinition> IdentityProvider<T> shallowCloneIdp(
                final IdentityProvider<T> idp
        ) {
            final IdentityProvider<T> cloneIdp = new IdentityProvider<>();
            cloneIdp.setId(idp.getId());
            cloneIdp.setName(idp.getName());
            cloneIdp.setOriginKey(idp.getOriginKey());
            cloneIdp.setConfig(idp.getConfig());
            cloneIdp.setType(idp.getType());
            cloneIdp.setCreated(idp.getCreated());
            cloneIdp.setLastModified(idp.getLastModified());
            cloneIdp.setIdentityZoneId(idp.getIdentityZoneId());
            cloneIdp.setAliasId(idp.getAliasId());
            cloneIdp.setAliasZid(idp.getAliasZid());
            cloneIdp.setActive(idp.isActive());
            return assertThat(cloneIdp).isEqualTo(idp).actual();
        }
    }

    @Test
    void create_oauth_provider_removes_password() {
        String zoneId = IdentityZone.getUaaZoneId();
        for (String type : Arrays.asList(OIDC10, OAUTH20)) {
            IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> externalOAuthDefinition = getExternalOAuthProvider();
            assertThat(externalOAuthDefinition.getConfig().getRelyingPartySecret()).isNotNull();
            externalOAuthDefinition.setType(type);
            when(mockIdentityProviderProvisioning.create(any(), eq(zoneId))).thenReturn(externalOAuthDefinition);
            ResponseEntity<IdentityProvider> response = identityProviderEndpoints.createIdentityProvider(externalOAuthDefinition, true);
            IdentityProvider created = response.getBody();
            assertThat(created).isNotNull();
            assertThat(created.getType()).isEqualTo(type);
            assertThat(created.getConfig())
                    .isInstanceOf(AbstractExternalOAuthIdentityProviderDefinition.class);
            assertThat(((AbstractExternalOAuthIdentityProviderDefinition) created.getConfig()).getRelyingPartySecret()).isNull();
            assertThat(((AbstractExternalOAuthIdentityProviderDefinition) created.getConfig()).getAuthMethod()).isEqualTo(ClientAuthentication.CLIENT_SECRET_BASIC);
        }
    }

    @Test
    void create_oauth_provider_set_auth_method_none() {
        String zoneId = IdentityZone.getUaaZoneId();
        for (String type : Arrays.asList(OIDC10, OAUTH20)) {
            IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> externalOAuthDefinition = getExternalOAuthProvider();
            assertThat(externalOAuthDefinition.getConfig().getRelyingPartySecret()).isNotNull();
            externalOAuthDefinition.setType(type);
            when(mockIdentityProviderProvisioning.create(any(), eq(zoneId))).thenReturn(externalOAuthDefinition);
            ResponseEntity<IdentityProvider> response = identityProviderEndpoints.createIdentityProvider(externalOAuthDefinition, true);
            IdentityProvider created = response.getBody();
            assertThat(created).isNotNull();
            assertThat(created.getType()).isEqualTo(type);
            assertThat(created.getConfig())
                    .isInstanceOf(AbstractExternalOAuthIdentityProviderDefinition.class);
            assertThat(((AbstractExternalOAuthIdentityProviderDefinition) created.getConfig()).getRelyingPartySecret()).isNull();
            assertThat(((AbstractExternalOAuthIdentityProviderDefinition) created.getConfig()).getAuthMethod()).isEqualTo(ClientAuthentication.CLIENT_SECRET_BASIC);
            externalOAuthDefinition.getConfig().setRelyingPartySecret(null);
            externalOAuthDefinition.getConfig().setAuthMethod("none");
            AbstractExternalOAuthIdentityProviderDefinition spy = Mockito.spy(externalOAuthDefinition.getConfig());
            when(mockIdentityProviderProvisioning.retrieve(eq(externalOAuthDefinition.getId()), eq(zoneId))).thenReturn(getExternalOAuthProvider());
            response = identityProviderEndpoints.updateIdentityProvider(created.getId(), externalOAuthDefinition, true);
            IdentityProvider upated = response.getBody();
            assertThat(upated).isNotNull();
            assertThat(upated.getType()).isEqualTo(type);
            assertThat(upated.getConfig()).isNotNull();
            verify(spy, never()).setRelyingPartySecret(eq(getExternalOAuthProvider().getConfig().getRelyingPartySecret()));
            assertThat(((AbstractExternalOAuthIdentityProviderDefinition) upated.getConfig()).getAuthMethod()).isEqualTo(ClientAuthentication.NONE);
        }
    }

    @Test
    void patchIdentityProviderStatusInvalidPayload() {
        IdentityProviderStatus identityProviderStatus = new IdentityProviderStatus();
        ResponseEntity responseEntity = identityProviderEndpoints.updateIdentityProviderStatus("123", identityProviderStatus);
        assertThat(responseEntity.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
    }

    @Test
    void patchIdentityProviderStatusInvalidIDP() {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProviderStatus identityProviderStatus = new IdentityProviderStatus();
        identityProviderStatus.setRequirePasswordChange(true);
        IdentityProvider notUAAIDP = new IdentityProvider<>();
        notUAAIDP.setType("NOT_UAA");
        notUAAIDP.setConfig(new SamlIdentityProviderDefinition());
        when(mockIdentityProviderProvisioning.retrieve(anyString(), eq(zoneId))).thenReturn(notUAAIDP);
        ResponseEntity responseEntity = identityProviderEndpoints.updateIdentityProviderStatus("123", identityProviderStatus);
        assertThat(responseEntity.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
    }

    @Test
    void patchIdentityProviderStatusWithNoIDPDefinition() {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProviderStatus identityProviderStatus = new IdentityProviderStatus();
        identityProviderStatus.setRequirePasswordChange(true);
        IdentityProvider invalidIDP = new IdentityProvider<>();
        invalidIDP.setConfig(null);
        invalidIDP.setType(OriginKeys.UAA);
        when(mockIdentityProviderProvisioning.retrieve(anyString(), eq(zoneId))).thenReturn(invalidIDP);
        ResponseEntity<IdentityProviderStatus> responseEntity = identityProviderEndpoints.updateIdentityProviderStatus("123", identityProviderStatus);
        assertThat(responseEntity.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
    }

    @Test
    void patchIdentityProviderStatusWithNoPasswordPolicy() {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProviderStatus identityProviderStatus = new IdentityProviderStatus();
        identityProviderStatus.setRequirePasswordChange(true);
        IdentityProvider invalidIDP = new IdentityProvider<>();
        invalidIDP.setType(OriginKeys.UAA);
        invalidIDP.setConfig(new UaaIdentityProviderDefinition(null, null));
        when(mockIdentityProviderProvisioning.retrieve(anyString(), eq(zoneId))).thenReturn(invalidIDP);
        ResponseEntity<IdentityProviderStatus> responseEntity = identityProviderEndpoints.updateIdentityProviderStatus("123", identityProviderStatus);
        assertThat(responseEntity.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
    }

    @Test
    void patchIdentityProviderStatus() {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProviderStatus identityProviderStatus = new IdentityProviderStatus();
        identityProviderStatus.setRequirePasswordChange(true);
        IdentityProvider validIDP = new IdentityProvider<>();
        validIDP.setType(OriginKeys.UAA);
        validIDP.setConfig(new UaaIdentityProviderDefinition(new PasswordPolicy(), null));
        when(mockIdentityProviderProvisioning.retrieve(anyString(), eq(zoneId))).thenReturn(validIDP);
        ResponseEntity responseEntity = identityProviderEndpoints.updateIdentityProviderStatus("123", identityProviderStatus);
        assertThat(responseEntity.getStatusCode()).isEqualTo(HttpStatus.OK);
    }

    @Test
    void deleteIdentityProviderExisting() {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider validIDP = new IdentityProvider<>();
        validIDP.setType(OriginKeys.UAA);
        validIDP.setConfig(new UaaIdentityProviderDefinition(
                new PasswordPolicy(), null));
        String identityProviderIdentifier = UUID.randomUUID().toString();
        when(mockIdentityProviderProvisioning.retrieve(
                identityProviderIdentifier, zoneId)).thenReturn(validIDP);
        identityProviderEndpoints.setApplicationEventPublisher(
                mock(ApplicationEventPublisher.class));

        // Verify that delete succeeds
        ResponseEntity<IdentityProvider> deleteResponse =
                identityProviderEndpoints.deleteIdentityProvider(
                        identityProviderIdentifier, false);
        assertThat(deleteResponse.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(deleteResponse.getBody()).isEqualTo(validIDP);
    }

    @Test
    void deleteIdentityProviderNotExisting() {
        String zoneId = IdentityZone.getUaaZoneId();
        String identityProviderIdentifier = UUID.randomUUID().toString();
        when(mockIdentityProviderProvisioning.retrieve(
                identityProviderIdentifier, zoneId)).thenReturn(null);

        ResponseEntity<IdentityProvider> deleteResponse =
                identityProviderEndpoints.deleteIdentityProvider(
                        identityProviderIdentifier, false);
        assertThat(deleteResponse.getStatusCode()).isEqualTo(UNPROCESSABLE_ENTITY);
    }

    @Test
    void deleteIdentityProviderResponseNotContainingRelyingPartySecret() {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider validIDP = new IdentityProvider<>();
        validIDP.setType(OIDC10);
        OIDCIdentityProviderDefinition identityProviderDefinition =
                new OIDCIdentityProviderDefinition();
        identityProviderDefinition.setRelyingPartySecret("myRelyingPartySecret");
        validIDP.setConfig(identityProviderDefinition);
        String identityProviderIdentifier = UUID.randomUUID().toString();
        when(mockIdentityProviderProvisioning.retrieve(
                identityProviderIdentifier, zoneId)).thenReturn(validIDP);
        identityProviderEndpoints.setApplicationEventPublisher(
                mock(ApplicationEventPublisher.class));

        // Verify that the response's config does not contain relyingPartySecret
        ResponseEntity<IdentityProvider> deleteResponse =
                identityProviderEndpoints.deleteIdentityProvider(
                        identityProviderIdentifier, false);
        assertThat(deleteResponse.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(((AbstractExternalOAuthIdentityProviderDefinition) deleteResponse
                .getBody().getConfig()).getRelyingPartySecret()).isNull();
    }

    @Test
    void deleteIdentityProviderResponseNotContainingBindPassword() {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider identityProvider = getLdapDefinition();
        when(mockIdentityProviderProvisioning.retrieve(
                identityProvider.getId(), zoneId)).thenReturn(identityProvider);
        identityProviderEndpoints.setApplicationEventPublisher(
                mock(ApplicationEventPublisher.class));

        // Verify that the response's config does not contain bindPassword
        ResponseEntity<IdentityProvider> deleteResponse =
                identityProviderEndpoints.deleteIdentityProvider(
                        identityProvider.getId(), false);
        assertThat(deleteResponse.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(((LdapIdentityProviderDefinition) deleteResponse
                .getBody().getConfig()).getBindPassword()).isNull();
    }

    @Test
    void set_auth_client_secret() {
        for (String type : Arrays.asList(OIDC10, OAUTH20)) {
            IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> provider = getExternalOAuthProvider();
            AbstractExternalOAuthIdentityProviderDefinition def = provider.getConfig();
            AbstractExternalOAuthIdentityProviderDefinition spy = Mockito.spy(def);
            provider.setConfig(spy);
            provider.setType(type);
            // standard secret usage
            when(spy.getRelyingPartySecret()).thenReturn("secret");
            identityProviderEndpoints.setAuthMethod(provider);
            assertThat(provider.getConfig().getAuthMethod()).isEqualTo(ClientAuthentication.CLIENT_SECRET_BASIC);
            // use secrets in body
            when(spy.isClientAuthInBody()).thenReturn(true);
            identityProviderEndpoints.setAuthMethod(provider);
            assertThat(provider.getConfig().getAuthMethod()).isEqualTo(ClientAuthentication.CLIENT_SECRET_POST);
            // no secret usage but treat it as public client
            when(spy.getRelyingPartySecret()).thenReturn(null);
            identityProviderEndpoints.setAuthMethod(provider);
            assertThat(provider.getConfig().getAuthMethod()).isEqualTo(ClientAuthentication.NONE);
            // private_key_jwt in OIDC case
            if (OIDC10.equals(type)) {
                OIDCIdentityProviderDefinition oidcSpy = (OIDCIdentityProviderDefinition) spy;
                when(oidcSpy.getJwtClientAuthentication()).thenReturn(Boolean.TRUE);
                identityProviderEndpoints.setAuthMethod(provider);
                assertThat(provider.getConfig().getAuthMethod()).isEqualTo(ClientAuthentication.PRIVATE_KEY_JWT);
            }
        }
    }

    private enum UpdateFailure {
        CONFIG_VALIDATION(UNPROCESSABLE_ENTITY),
        ALIAS_PROPERTIES_INVALID(UNPROCESSABLE_ENTITY),
        IDP_ALREADY_EXISTS(HttpStatus.CONFLICT),
        ALIAS_CREATION_FAILED(HttpStatus.BAD_REQUEST),
        UNEXPECTED_ERROR(HttpStatus.INTERNAL_SERVER_ERROR);

        private final HttpStatus expectedStatus;

        UpdateFailure(HttpStatus expectedStatus) {
            this.expectedStatus = expectedStatus;
        }
    }

    private static Stream<Arguments> updateFailuresForTypesWithAStoredSecret() {
        return Stream.of(LDAP, OIDC10)
                .flatMap(type -> Stream.of(UpdateFailure.values()).map(failure -> Arguments.of(type, failure)));
    }

    // An update that leaves out the stored secret gets the stored secret copied into the request body
    // (bind password of an LDAP provider, relying party secret of an OIDC provider) before the validation runs. When
    // the update then fails (validation error, alias error, existing origin, other error), the response still has the
    // request body, and it must not contain the stored secret.
    @ParameterizedTest
    @MethodSource("updateFailuresForTypesWithAStoredSecret")
    void update_that_fails_does_not_return_the_stored_secret(String type, UpdateFailure failure) {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider existing = LDAP.equals(type) ? getLdapDefinition() : getExternalOAuthProvider();
        existing.setType(type);
        existing.setId("id");
        existing.setIdentityZoneId(zoneId);
        IdentityProvider body = LDAP.equals(type) ? getLdapDefinition() : getExternalOAuthProvider();
        body.setType(type);
        body.setId("id");
        if (LDAP.equals(type)) {
            ((LdapIdentityProviderDefinition) body.getConfig()).setBindPassword(null);
        } else {
            ((AbstractExternalOAuthIdentityProviderDefinition) body.getConfig()).setRelyingPartySecret(null);
        }
        when(mockIdentityProviderProvisioning.retrieve("id", zoneId)).thenReturn(existing);
        arrangeUpdateFailure(failure, zoneId);

        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.updateIdentityProvider("id", body, true);

        assertThat(response.getStatusCode()).isEqualTo(failure.expectedStatus);
        assertThat(response.getBody()).isNotNull();
        if (LDAP.equals(type)) {
            assertThat(((LdapIdentityProviderDefinition) response.getBody().getConfig()).getBindPassword()).isNull();
        } else {
            assertThat(((AbstractExternalOAuthIdentityProviderDefinition) response.getBody().getConfig()).getRelyingPartySecret()).isNull();
        }
    }

    private void arrangeUpdateFailure(UpdateFailure failure, String zoneId) {
        switch (failure) {
            case CONFIG_VALIDATION -> doThrow(new IllegalArgumentException("invalid"))
                    .when(mockIdentityProviderConfigValidationDelegator).validate(any());
            case ALIAS_PROPERTIES_INVALID -> when(mockIdpAliasHandler.aliasPropertiesAreValid(any(), any())).thenReturn(false);
            case IDP_ALREADY_EXISTS -> when(mockIdentityProviderProvisioning.update(any(), eq(zoneId)))
                    .thenThrow(new IdpAlreadyExistsException("IdP with this origin key already exists."));
            case ALIAS_CREATION_FAILED -> {
                when(mockIdentityProviderProvisioning.update(any(), eq(zoneId))).thenAnswer(invocation -> invocation.getArgument(0));
                when(mockIdpAliasHandler.ensureConsistencyOfAliasEntity(any(), any()))
                        .thenThrow(new EntityAliasFailedException("Error", HttpStatus.BAD_REQUEST.value(), null));
            }
            case UNEXPECTED_ERROR -> when(mockIdentityProviderProvisioning.update(any(), eq(zoneId)))
                    .thenThrow(new IllegalStateException());
        }
    }

    // A create that fails returns the request body too. The caller already has what it sent, so the response does not
    // echo its secrets either: bind password, relying party secret and the inline private key of jwtClientAuthentication.
    @ParameterizedTest
    @MethodSource("updateFailuresForTypesWithAStoredSecret")
    void create_that_fails_does_not_return_the_secret(String type, UpdateFailure failure) {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider body = LDAP.equals(type) ? getLdapDefinition() : getExternalOAuthProvider();
        body.setType(type);
        if (LDAP.equals(type)) {
            ((LdapIdentityProviderDefinition) body.getConfig()).setBindPassword("create-secret");
        } else {
            ((OIDCIdentityProviderDefinition) body.getConfig()).setRelyingPartySecret("create-secret");
            ((OIDCIdentityProviderDefinition) body.getConfig()).setJwtClientAuthentication(jwtClientAuthenticationWithInlineKey());
        }
        arrangeCreateFailure(failure, zoneId);

        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.createIdentityProvider(body, true);

        assertThat(response.getStatusCode()).isEqualTo(failure.expectedStatus);
        assertThat(JsonUtils.writeValueAsString(response.getBody())).doesNotContain("create-secret", INLINE_PRIVATE_KEY);
    }

    private void arrangeCreateFailure(UpdateFailure failure, String zoneId) {
        switch (failure) {
            case CONFIG_VALIDATION -> doThrow(new IllegalArgumentException("invalid"))
                    .when(mockIdentityProviderConfigValidationDelegator).validate(any());
            case ALIAS_PROPERTIES_INVALID -> when(mockIdpAliasHandler.aliasPropertiesAreValid(any(), any())).thenReturn(false);
            case IDP_ALREADY_EXISTS -> when(mockIdentityProviderProvisioning.create(any(), eq(zoneId)))
                    .thenThrow(new IdpAlreadyExistsException("IdP with this origin key already exists."));
            case ALIAS_CREATION_FAILED -> {
                when(mockIdentityProviderProvisioning.create(any(), eq(zoneId))).thenAnswer(invocation -> invocation.getArgument(0));
                when(mockIdpAliasHandler.ensureConsistencyOfAliasEntity(any(), any()))
                        .thenThrow(new EntityAliasFailedException("Error", HttpStatus.BAD_REQUEST.value(), null));
            }
            case UNEXPECTED_ERROR -> when(mockIdentityProviderProvisioning.create(any(), eq(zoneId)))
                    .thenThrow(new IllegalStateException());
        }
    }

    private static final String INLINE_PRIVATE_KEY = "-----BEGIN PRIVATE KEY-----inline-test-key-----END PRIVATE KEY-----";

    private IdentityProvider<OIDCIdentityProviderDefinition> getOidcProviderWithJwtClientAuthentication(Object jwtClientAuthentication) {
        IdentityProvider<AbstractExternalOAuthIdentityProviderDefinition> provider = getExternalOAuthProvider();
        provider.setType(OIDC10);
        provider.setId("id");
        OIDCIdentityProviderDefinition config = (OIDCIdentityProviderDefinition) provider.getConfig();
        config.setRelyingPartySecret(null);
        config.setJwtClientAuthentication(jwtClientAuthentication);
        return (IdentityProvider) provider;
    }

    private static Map<String, String> jwtClientAuthenticationWithInlineKey() {
        Map<String, String> jwtClientAuthentication = new HashMap<>();
        jwtClientAuthentication.put("kid", "client-key-1");
        jwtClientAuthentication.put("alg", "RS256");
        jwtClientAuthentication.put("cert", "-----BEGIN CERTIFICATE-----public-----END CERTIFICATE-----");
        jwtClientAuthentication.put("key", INLINE_PRIVATE_KEY);
        return jwtClientAuthentication;
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> jwtClientAuthenticationOf(IdentityProvider<?> provider) {
        return (Map<String, Object>) ((OIDCIdentityProviderDefinition) provider.getConfig()).getJwtClientAuthentication();
    }

    // An OIDC provider can keep the private key for private_key_jwt inline in jwtClientAuthentication.
    // Like the relying party secret, that key must not be returned by a read; the public entries (kid, alg, cert)
    // stay.
    @Test
    void retrieve_oidc_provider_by_id_redacts_the_private_key_of_jwt_client_authentication() {
        when(mockIdentityProviderProvisioning.retrieve(anyString(), anyString()))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey()));

        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.retrieveIdentityProvider("id", true);

        assertThat(jwtClientAuthenticationOf(response.getBody()).get("key")).isNull();
        assertThat(jwtClientAuthenticationOf(response.getBody()))
                .containsEntry("kid", "client-key-1")
                .containsEntry("alg", "RS256")
                .containsKey("cert");
    }

    // Same as above for the list read (rawConfig on and off).
    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void retrieve_all_providers_redacts_the_private_key_of_jwt_client_authentication(boolean rawConfig) {
        when(mockIdentityProviderProvisioning.retrieveAll(anyBoolean(), anyString()))
                .thenReturn(List.of(getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey())));

        ResponseEntity<List<IdentityProvider>> response = identityProviderEndpoints.retrieveIdentityProviders("false", rawConfig, "");

        assertThat(jwtClientAuthenticationOf(response.getBody().getFirst()).get("key")).isNull();
    }

    // The response of a create must not return the inline private key either.
    @Test
    void create_oidc_provider_response_redacts_the_private_key_of_jwt_client_authentication() {
        String zoneId = IdentityZone.getUaaZoneId();
        IdentityProvider<OIDCIdentityProviderDefinition> stored = getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey());
        when(mockIdentityProviderProvisioning.create(any(), eq(zoneId))).thenReturn(stored);

        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.createIdentityProvider(
                getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey()), true);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.CREATED);
        assertThat(jwtClientAuthenticationOf(response.getBody()).get("key")).isNull();
    }

    // The response of an update must not return the inline private key either.
    @Test
    void update_oidc_provider_response_redacts_the_private_key_of_jwt_client_authentication() {
        String zoneId = IdentityZone.getUaaZoneId();
        when(mockIdentityProviderProvisioning.retrieve("id", zoneId))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey()));
        when(mockIdentityProviderProvisioning.update(any(), eq(zoneId)))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey()));

        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.updateIdentityProvider(
                "id", getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey()), true);

        assertThat(response.getStatusCode()).isEqualTo(HttpStatus.OK);
        assertThat(jwtClientAuthenticationOf(response.getBody()).get("key")).isNull();
    }

    // Once a read no longer returns the private key, a client that reads the provider and writes it back
    // sends jwtClientAuthentication without the key. Like the relying party secret, the stored key is then kept, so
    // the update does not remove it.
    @Test
    void update_oidc_provider_without_the_private_key_keeps_the_stored_private_key() {
        String zoneId = IdentityZone.getUaaZoneId();
        when(mockIdentityProviderProvisioning.retrieve("id", zoneId))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey()));
        when(mockIdentityProviderProvisioning.update(any(), eq(zoneId)))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey()));
        Map<String, String> sentBack = jwtClientAuthenticationWithInlineKey();
        sentBack.remove("key");

        identityProviderEndpoints.updateIdentityProvider("id", getOidcProviderWithJwtClientAuthentication(sentBack), true);

        ArgumentCaptor<IdentityProvider> captor = ArgumentCaptor.forClass(IdentityProvider.class);
        verify(mockIdentityProviderProvisioning).update(captor.capture(), eq(zoneId));
        assertThat(jwtClientAuthenticationOf(captor.getValue())).containsEntry("key", INLINE_PRIVATE_KEY);
    }

    // Guard: an update that sends a new private key stores that one.
    @Test
    void update_oidc_provider_with_a_new_private_key_stores_the_new_private_key() {
        String zoneId = IdentityZone.getUaaZoneId();
        when(mockIdentityProviderProvisioning.retrieve("id", zoneId))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey()));
        when(mockIdentityProviderProvisioning.update(any(), eq(zoneId)))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(jwtClientAuthenticationWithInlineKey()));
        Map<String, String> withNewKey = jwtClientAuthenticationWithInlineKey();
        withNewKey.put("key", "-----BEGIN PRIVATE KEY-----new-----END PRIVATE KEY-----");

        identityProviderEndpoints.updateIdentityProvider("id", getOidcProviderWithJwtClientAuthentication(withNewKey), true);

        ArgumentCaptor<IdentityProvider> captor = ArgumentCaptor.forClass(IdentityProvider.class);
        verify(mockIdentityProviderProvisioning).update(captor.capture(), eq(zoneId));
        assertThat(jwtClientAuthenticationOf(captor.getValue())).containsEntry("key", "-----BEGIN PRIVATE KEY-----new-----END PRIVATE KEY-----");
    }

    // Guard: only key material is removed. A key that is a ${...}
    // reference to uaa.yml is configuration, not a secret, and stays visible; a plain true (default key) stays true.
    @Test
    void retrieve_oidc_provider_by_id_keeps_a_key_reference_and_a_plain_true_in_jwt_client_authentication() {
        Map<String, String> withReference = new HashMap<>();
        withReference.put("key", "${jwt.client.key}");
        when(mockIdentityProviderProvisioning.retrieve(anyString(), anyString()))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(withReference));
        ResponseEntity<IdentityProvider> referenceResponse = identityProviderEndpoints.retrieveIdentityProvider("id", true);
        assertThat(jwtClientAuthenticationOf(referenceResponse.getBody())).containsEntry("key", "${jwt.client.key}");

        when(mockIdentityProviderProvisioning.retrieve(anyString(), anyString()))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(true));
        ResponseEntity<IdentityProvider> trueResponse = identityProviderEndpoints.retrieveIdentityProvider("id", true);
        assertThat(((OIDCIdentityProviderDefinition) trueResponse.getBody().getConfig()).getJwtClientAuthentication()).isEqualTo(true);
    }

    // A reference can carry a default value, ${name:default}. The default is used as the key when the lookup does not
    // happen (for example in a custom zone), so it can be key material and is removed like an inline key.
    @Test
    void retrieve_oidc_provider_by_id_redacts_a_key_reference_with_a_default_value() {
        Map<String, String> withDefault = jwtClientAuthenticationWithInlineKey();
        withDefault.put("key", "${jwt.client.key:c2VjcmV0LWtleQ==}");
        when(mockIdentityProviderProvisioning.retrieve(anyString(), anyString()))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(withDefault));

        ResponseEntity<IdentityProvider> response = identityProviderEndpoints.retrieveIdentityProvider("id", true);

        assertThat(jwtClientAuthenticationOf(response.getBody()).get("key")).isNull();
    }

    // A read returns a plain ${...} reference, so an update that leaves it out removes it on purpose (for example to
    // use the token policy key of the kid). Only a key that reads do not return is kept.
    @Test
    void update_oidc_provider_that_leaves_out_a_key_reference_does_not_keep_the_reference() {
        String zoneId = IdentityZone.getUaaZoneId();
        Map<String, String> storedWithReference = jwtClientAuthenticationWithInlineKey();
        storedWithReference.put("key", "${jwt.client.key}");
        when(mockIdentityProviderProvisioning.retrieve("id", zoneId))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(storedWithReference));
        when(mockIdentityProviderProvisioning.update(any(), eq(zoneId)))
                .thenReturn(getOidcProviderWithJwtClientAuthentication(storedWithReference));
        Map<String, String> sent = jwtClientAuthenticationWithInlineKey();
        sent.remove("key");

        identityProviderEndpoints.updateIdentityProvider("id", getOidcProviderWithJwtClientAuthentication(sent), true);

        ArgumentCaptor<IdentityProvider> captor = ArgumentCaptor.forClass(IdentityProvider.class);
        verify(mockIdentityProviderProvisioning).update(captor.capture(), eq(zoneId));
        assertThat(jwtClientAuthenticationOf(captor.getValue())).doesNotContainKey("key");
    }
}
