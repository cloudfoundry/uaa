package com.broadcom.tanzu.uaa.token;

import org.cloudfoundry.identity.uaa.oauth.KeyInfoService;
import org.cloudfoundry.identity.uaa.oauth.TokenEndpointBuilder;
import org.cloudfoundry.identity.uaa.provider.IdentityProviderProvisioning;
import org.cloudfoundry.identity.uaa.provider.oauth.OidcMetadataFetcher;
import org.cloudfoundry.identity.uaa.scim.ScimGroupExternalMembershipManager;
import org.cloudfoundry.identity.uaa.user.UaaUserDatabase;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Primary;
import org.springframework.web.client.RestTemplate;

@AutoConfiguration
public class TokenExchangeAutoConfiguration {

    public static Logger logger = LoggerFactory.getLogger(TokenExchangeAutoConfiguration.class);

    @Bean("tokenExchangeAuthenticationManager")
    @Primary
    public TokenExchangeAuthenticationManager tokenExchangeAuthenticationManager(
            @Qualifier("externalOAuthProviderConfigurator") IdentityProviderProvisioning providerProvisioning,
            @Qualifier("trustingRestTemplate") RestTemplate trustingRestTemplate,
            @Qualifier("nonTrustingRestTemplate") RestTemplate nonTrustingRestTemplate,
            @Qualifier("tokenEndpointBuilder") TokenEndpointBuilder tokenEndpointBuilder,
            @Qualifier("keyInfoService") KeyInfoService keyInfoService,
            @Qualifier("oidcMetadataFetcher") OidcMetadataFetcher oidcMetadataFetcher,
            @Qualifier("userDatabase") UaaUserDatabase userDatabase,
            @Qualifier("externalGroupMembershipManager") ScimGroupExternalMembershipManager externalMembershipManager

    ) {
        TokenExchangeAuthenticationManager bean = new TokenExchangeAuthenticationManager(
                providerProvisioning,
                trustingRestTemplate,
                nonTrustingRestTemplate,
                tokenEndpointBuilder,
                keyInfoService,
                oidcMetadataFetcher
        );
        bean.setUserDatabase(userDatabase);
        bean.setExternalMembershipManager(externalMembershipManager);
        logger.info("Autoconfig override: tokenExchangeAuthenticationManager bean is being created as class: " + bean.getClass().getName());
        return bean;
    }

}
