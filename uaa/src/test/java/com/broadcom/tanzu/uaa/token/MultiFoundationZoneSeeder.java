package com.broadcom.tanzu.uaa.token;

import com.google.common.collect.Lists;
import org.cloudfoundry.identity.uaa.audit.event.EntityDeletedEvent;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthentication;
import org.cloudfoundry.identity.uaa.authentication.UaaPrincipal;
import org.cloudfoundry.identity.uaa.client.JdbcQueryableClientDetailsService;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.oauth.common.util.RandomValueStringGenerator;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.JdbcIdentityProviderProvisioning;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.UaaIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.scim.ScimGroup;
import org.cloudfoundry.identity.uaa.scim.ScimGroupExternalMembershipManager;
import org.cloudfoundry.identity.uaa.scim.ScimGroupMember;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.scim.ScimUserProvisioning;
import org.cloudfoundry.identity.uaa.scim.exception.MemberAlreadyExistsException;
import org.cloudfoundry.identity.uaa.scim.jdbc.JdbcScimGroupMembershipManager;
import org.cloudfoundry.identity.uaa.scim.jdbc.JdbcScimGroupProvisioning;
import org.cloudfoundry.identity.uaa.scim.jdbc.JdbcScimUserProvisioning;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.cloudfoundry.identity.uaa.zone.MultitenancyFixture;
import org.springframework.context.ApplicationContext;
import org.springframework.http.HttpHeaders;
import org.springframework.test.web.servlet.MockMvc;

import java.net.MalformedURLException;
import java.net.URI;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.function.Function;

import static org.cloudfoundry.identity.uaa.constants.OriginKeys.UAA;
import static org.cloudfoundry.identity.uaa.zone.IdentityZoneSwitchingFilter.HEADER;

public class MultiFoundationZoneSeeder {

    record ExternalGroupMapping (
            String scopeName,
            String externalGroupName,
            String origin
    ){}

    public static final String SECRET = "secret";

    private static final String IMPLICIT_PASSWORD_REFRESH_TOKEN_CLIENT_ID = "implict_password_refresh_token";
    private static final String ADMIN_CLIENT_CREDENTIALS_CLIENT_ID = "admin_client_credentials";

    private final ApplicationContext applicationContext;
    private final JdbcIdentityProviderProvisioning jdbcIdentityProviderProvisioning;

    public JdbcQueryableClientDetailsService getJdbcClientDetailsService() {
        return jdbcClientDetailsService;
    }

    public JdbcIdentityProviderProvisioning getJdbcIdentityProviderProvisioning() {
        return jdbcIdentityProviderProvisioning;
    }

    public ScimUserProvisioning getJdbcScimUserProvisioning() {
        return jdbcScimUserProvisioning;
    }

    public JdbcScimGroupProvisioning getJdbcScimGroupProvisioning() {
        return jdbcScimGroupProvisioning;
    }

    public JdbcScimGroupMembershipManager getJdbcScimGroupMembershipManager() {
        return jdbcScimGroupMembershipManager;
    }

    public ScimGroupExternalMembershipManager getScimGroupExternalMembershipManager() {
        return scimGroupExternalMembershipManager;
    }

    private final JdbcQueryableClientDetailsService jdbcClientDetailsService;
    private final RandomValueStringGenerator generator = new RandomValueStringGenerator();
    private final ScimUserProvisioning jdbcScimUserProvisioning;
    private final JdbcScimGroupProvisioning jdbcScimGroupProvisioning;
    private final JdbcScimGroupMembershipManager jdbcScimGroupMembershipManager;
    private final ScimGroupExternalMembershipManager scimGroupExternalMembershipManager;

    private boolean alreadySeeded = false;

    private final List<ClientDetails> clientDetailsToCreate = new ArrayList<>();
    private final HashMap<ScimUser, List<String>> usersInGroupsToCreate = new HashMap<>();
    private List<IdentityProvider<OIDCIdentityProviderDefinition>> oidcProvidersToCreate = new ArrayList<>();
    private IdentityProvider<UaaIdentityProviderDefinition> uaaProviderToCreate;

    private MockMvcUtils.IdentityZoneCreationResult identityZone = null;
    private List<IdentityProvider<OIDCIdentityProviderDefinition>> oidcIdentityProviders = new ArrayList<>();
    private IdentityProvider<UaaIdentityProviderDefinition> uaaIdentityProvider = null;
    private final Map<String, ClientDetails> clientDetails = new HashMap<>();
    private final Map<String, ScimUser> users = new HashMap<>();
    private final Map<String, List<ExternalGroupMapping>> externalGroupMappings = new HashMap<>();

    MultiFoundationZoneSeeder(ApplicationContext applicationContext) {
        this.applicationContext = applicationContext;
        jdbcIdentityProviderProvisioning = applicationContext.getBean(JdbcIdentityProviderProvisioning.class);
        jdbcClientDetailsService = applicationContext.getBean(JdbcQueryableClientDetailsService.class);
        jdbcScimUserProvisioning = applicationContext.getBean(JdbcScimUserProvisioning.class);
        jdbcScimGroupProvisioning = applicationContext.getBean(JdbcScimGroupProvisioning.class);
        jdbcScimGroupMembershipManager = applicationContext.getBean(JdbcScimGroupMembershipManager.class);
        scimGroupExternalMembershipManager = applicationContext.getBean(ScimGroupExternalMembershipManager.class);
    }

    private String domain = "";
    private String zoneId = "";

    public MultiFoundationZoneSeeder withDomain(String domain) {
        this.domain = domain;
        this.zoneId = domain;
        return this;
    }

    public MultiFoundationZoneSeeder withUaaIdentityProvider(
            Function<IdentityProvider<UaaIdentityProviderDefinition>,IdentityProvider<UaaIdentityProviderDefinition>> modifier
    ) {
        IdentityProvider<UaaIdentityProviderDefinition> identityProviderToCreate = new IdentityProvider<>();
        identityProviderToCreate.setName("internal-uaa");
        UaaIdentityProviderDefinition uaaIdentityProviderDefinitionToCreate = new UaaIdentityProviderDefinition();
        identityProviderToCreate.setConfig(uaaIdentityProviderDefinitionToCreate);
        identityProviderToCreate.setType(UAA);
        identityProviderToCreate.setOriginKey(UAA);
        identityProviderToCreate = modifier.apply(identityProviderToCreate);
        uaaProviderToCreate = identityProviderToCreate;
        return this;
    }

    public MultiFoundationZoneSeeder withOidcIdentityProvider(
            Function<IdentityProvider<OIDCIdentityProviderDefinition>,IdentityProvider<OIDCIdentityProviderDefinition>> modifier
    ) throws MalformedURLException {
        OIDCIdentityProviderDefinition definition = new OIDCIdentityProviderDefinition();
        definition.setAuthUrl(URI.create("http://oidc.example.com/auth").toURL());
        definition.setTokenUrl(URI.create("http://oidc.example.com/token").toURL());
        definition.setRelyingPartySecret(SECRET);
        definition.setLinkText("my oidc provider");
        definition.setResponseType("id_token");
        definition.addAttributeMapping("user_name", "user_name");
        IdentityProvider<OIDCIdentityProviderDefinition> provider = MultitenancyFixture.identityProvider(domain, zoneId);
        provider.setType(OriginKeys.OIDC10);
        provider.setConfig(definition);
        provider = modifier.apply(provider);
        oidcProvidersToCreate.add(provider);
        return this;
    }

    public MultiFoundationZoneSeeder withClient(Function<UaaClientDetails, UaaClientDetails> modifier) {
        UaaClientDetails client = new UaaClientDetails(
                "client-" + domain,
                "",
                "openid",
                "password,refresh_token",
                null
        );
        client.setClientSecret(SECRET);
        client = modifier.apply(client);
        clientDetailsToCreate.add(client);
        return this;
    }

    public MultiFoundationZoneSeeder withUserWhoBelongsToGroups(Function<ScimUser, ScimUser> modifier, List<String> belongsToGroupNames) {
        String userName = "user-" + domain;
        ScimUser user = new ScimUser(null, userName, "first" + domain, "last" + domain);
        user.setPassword(SECRET);
        user.setPrimaryEmail(userName + "@" + domain + ".org");
        user = modifier.apply(user);
        usersInGroupsToCreate.put(user, belongsToGroupNames);
        return this;
    }

    public MultiFoundationZoneSeeder mapExternalGroup(String scopeName, String externalGroupName, String origin) {
        List<ExternalGroupMapping> externalGroups = externalGroupMappings.get(scopeName);
        if (externalGroups == null) {
            externalGroups = new ArrayList<>();
            externalGroupMappings.put(scopeName, externalGroups);
        }
        externalGroups.add(new ExternalGroupMapping(scopeName, externalGroupName, origin));
        return this;
    }

    public String getDomain() {
        return domain;
    }

    void destroy() {
        UaaPrincipal justEnoughPrincipal = new UaaPrincipal(
                "id", "name", "", OriginKeys.ORIGIN, "external id", identityZone.getIdentityZone().getId()
        );
        UaaAuthentication justEnoughAuthentication = new UaaAuthentication(
                justEnoughPrincipal, Lists.newArrayList(), null
        );
        applicationContext.publishEvent(new EntityDeletedEvent<>(identityZone.getIdentityZone(), justEnoughAuthentication, IdentityZoneHolder.getUaaZone().getId()));
    }

    public MultiFoundationZoneSeeder seed(MockMvc mockMvc) throws Exception {
        // Make the zone
        if (this.identityZone == null) {
            this.identityZone = MockMvcUtils.createOtherIdentityZoneAndReturnResult(
                    this.domain,
                    mockMvc,
                    this.applicationContext,
                    null,
                    false,
                    null
            );
        }

        // Make the external IDPs
        for (IdentityProvider<OIDCIdentityProviderDefinition> identityProvider : oidcProvidersToCreate) {
            identityProvider.setIdentityZoneId(zoneId);
            IdentityProvider<OIDCIdentityProviderDefinition> idpCreated = MockMvcUtils.createIdentityProvider(
                    mockMvc,
                    this.identityZone,
                    identityProvider.getOriginKey(),
                    identityProvider.getConfig()
            );
            this.oidcIdentityProviders.add(idpCreated);
        }
        oidcProvidersToCreate.clear();

        if (uaaProviderToCreate != null) {
            uaaProviderToCreate.setIdentityZoneId(zoneId);
            String idpId = jdbcIdentityProviderProvisioning.retrieveByOrigin(UAA, zoneId).getId();
            uaaProviderToCreate.setId(idpId);
            this.uaaIdentityProvider = jdbcIdentityProviderProvisioning.update(uaaProviderToCreate, zoneId);
        }
        uaaProviderToCreate = null;

        // Make the clients
        for (ClientDetails clientDetails : clientDetailsToCreate) {
            String clientSecret = clientDetails.getClientSecret();
            UaaClientDetails createdClient = (UaaClientDetails) jdbcClientDetailsService.create(clientDetails, zoneId);
            createdClient.setClientSecret(clientSecret);
            this.clientDetails.put(clientDetails.getClientId(), createdClient);
        }
        clientDetailsToCreate.clear();

        // Make the users
        for (Map.Entry<ScimUser, List<String>> entry : usersInGroupsToCreate.entrySet()) {
            String password = entry.getKey().getPassword();
            ScimUser createdUser = provisionScimUser(entry.getKey());
            createdUser.setPassword(password);
            for (String groupName : entry.getValue()) {
                provisionGroupMembership(createdUser, groupName);
            }
            ScimUser refreshedUser = jdbcScimUserProvisioning.retrieve(createdUser.getId(), getIdentityZoneId());
            refreshedUser.setPassword(password);
            users.put(refreshedUser.getId(), refreshedUser);
        }
        usersInGroupsToCreate.clear();

        // Map external Groups
        for (Map.Entry<String, List<ExternalGroupMapping>> groupMapping : this.externalGroupMappings.entrySet()) {
            ScimGroup group = new ScimGroup(groupMapping.getKey(), groupMapping.getKey(), getIdentityZoneId());
            group = jdbcScimGroupProvisioning.createOrGet(group, getIdentityZoneId());
            for (ExternalGroupMapping externalGroupMapping : groupMapping.getValue()) {
                scimGroupExternalMembershipManager.mapExternalGroup(
                        group.getId(),
                        externalGroupMapping.externalGroupName(),
                        externalGroupMapping.origin(),
                        getIdentityZoneId()
                );
            }
        }
        this.externalGroupMappings.clear();

        return this;
    }

    public ScimUser getUserByPrefix(String prefix) {
        return users.entrySet().stream()
                .filter(entry -> entry.getValue().getUserName().startsWith(prefix))
                .findFirst().get().getValue();
    }

    public ScimUser getUserByEmail(String email) {
        return users.entrySet().stream()
                .filter(entry -> entry.getValue().getPrimaryEmail().equals(email))
                .findFirst().get().getValue();
    }

    public ScimUser getUserByUsername(String username) {
        return users.entrySet().stream()
                .filter(entry -> entry.getValue().getUserName().equals(username))
                .findFirst().get().getValue();
    }

    public ClientDetails getClientById(String clientId) {
        return clientDetails.entrySet().stream()
                .filter(entry -> entry.getKey().equals(clientId))
                .findFirst()
                .get().getValue();
    }


    public String getIdentityZoneId() {
        return identityZone.getIdentityZone().getId();
    }

    public String getIdentityZoneSubdomain() {
        return identityZone.getIdentityZone().getSubdomain();
    }

    public HttpHeaders getZoneSubdomainRequestHeader() {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.add("Host", getIdentityZoneSubdomain() + ".localhost");
        return httpHeaders;
    }

    public HttpHeaders getZoneIdRequestHeader() {
        HttpHeaders httpHeaders = new HttpHeaders();
        httpHeaders.add(HEADER, getIdentityZoneId());
        return httpHeaders;
    }

    public MockMvcUtils.IdentityZoneCreationResult getIdentityZone() {
        return identityZone;
    }

    public List<IdentityProvider<OIDCIdentityProviderDefinition>> getOidcIdentityProviders() {
        return oidcIdentityProviders;
    }

    public IdentityProvider<OIDCIdentityProviderDefinition> getOidcIdentityProvider(String originKey) {
        return getOidcIdentityProviders()
                .stream()
                .filter(p -> p.getOriginKey().equals(originKey))
                .findFirst().orElse(null);
    }

    public ClientDetails getClientWithImplicitPasswordRefreshTokenGrants() {
        return clientDetails.get(IMPLICIT_PASSWORD_REFRESH_TOKEN_CLIENT_ID);
    }

    public ClientDetails getAdminClientWithClientCredentialsGrant() {
        return clientDetails.get(ADMIN_CLIENT_CREDENTIALS_CLIENT_ID);
    }

    private void provisionGroupMembership(ScimUser scimUser, String groupName) {
        ScimGroup group = new ScimGroup(groupName, groupName, getIdentityZoneId());
        group = jdbcScimGroupProvisioning.createOrGet(group, getIdentityZoneId());

        String originalZoneId = IdentityZoneHolder.get().getId();
        IdentityZoneHolder.get().setId(getIdentityZoneId()); // jdbcScimGroupMembershipManager#addMember needs this to be set :(

        try {
            jdbcScimGroupMembershipManager.addMember(
                    group.getId(), new ScimGroupMember(scimUser.getId()), getIdentityZoneId()
            );
        } catch (MemberAlreadyExistsException ignore) {
        }

        IdentityZoneHolder.get().setId(originalZoneId);
    }

    private ScimUser provisionScimUser(ScimUser scimUser) {
        String password = scimUser.getPassword();
        ScimUser createdUser = jdbcScimUserProvisioning.createUser(scimUser, password, getIdentityZoneId());
        createdUser.setPassword(password);
        users.put(createdUser.getId(), createdUser);
        return createdUser;
    }
}
