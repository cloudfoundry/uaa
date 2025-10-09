package com.broadcom.tanzu.uaa.token;

import org.cloudfoundry.identity.uaa.oauth.KeyInfoService;
import org.cloudfoundry.identity.uaa.oauth.TokenEndpointBuilder;
import org.cloudfoundry.identity.uaa.provider.oauth.ExternalOAuthProviderConfigurator;
import org.cloudfoundry.identity.uaa.provider.oauth.OidcMetadataFetcher;
import org.cloudfoundry.identity.uaa.scim.ScimGroupExternalMembershipManager;
import org.cloudfoundry.identity.uaa.user.UaaUserDatabase;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.context.annotation.Configuration;
import org.springframework.web.client.RestTemplate;

@Configuration
@ImportAutoConfiguration(TokenExchangeAutoConfiguration.class)
class TestTokenExchangeAutoConfiguration {

    @MockBean(name = "oidcMetadataFetcher")
    private OidcMetadataFetcher oidcMetadataFetcher;

    @MockBean(name = "userDatabase")
    private UaaUserDatabase userDatabase;

    @MockBean(name = "externalGroupMembershipManager")
    private ScimGroupExternalMembershipManager externalMembershipManager;

    @MockBean(name = "externalOAuthProviderConfigurator")
    private ExternalOAuthProviderConfigurator externalOAuthProviderConfigurator;

    @MockBean(name = "trustingRestTemplate")
    private RestTemplate trustingRestTemplate;

    @MockBean(name = "nonTrustingRestTemplate")
    private RestTemplate nonTrustingRestTemplate;

    @MockBean(name = "tokenEndpointBuilder")
    TokenEndpointBuilder tokenEndpointBuilder;

    @MockBean(name = "keyInfoService")
    KeyInfoService keyInfoService;

}
