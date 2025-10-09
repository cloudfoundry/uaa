package org.cloudfoundry.identity.uaa;

import com.broadcom.tanzu.uaa.login.InfoProviderEndpointSecurityConfiguration;
import com.broadcom.tanzu.uaa.token.TokenExchangeAutoConfiguration;
import org.cloudfoundry.identity.uaa.oauth.provider.CompositeTokenGranter;
import org.cloudfoundry.identity.uaa.oauth.provider.OAuth2RequestFactory;
import org.cloudfoundry.identity.uaa.oauth.provider.token.AuthorizationServerTokenServices;
import org.cloudfoundry.identity.uaa.oauth.token.TokenExchangeGranter;
import org.cloudfoundry.identity.uaa.provider.oauth.ExternalOAuthAuthenticationManager;
import org.cloudfoundry.identity.uaa.provider.oauth.TokenExchangeWrapperForExternalOauth;
import org.cloudfoundry.identity.uaa.zone.MultitenantClientServices;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.authentication.AuthenticationManager;

@Configuration
@ImportAutoConfiguration({TokenExchangeAutoConfiguration.class, InfoProviderEndpointSecurityConfiguration.class})
public class TokenExchangeConfiguration {


    @Bean("tokenExchangeAuthenticationManager")
    @ConditionalOnMissingBean(name = {"tokenExchangeAuthenticationManager"})
    @SuppressWarnings("unchecked")
    AuthenticationManager tokenExchangeAuthenticationManager(
            @Qualifier("externalOAuthAuthenticationManager") final ExternalOAuthAuthenticationManager authenticationManager
    ) {
        return new TokenExchangeWrapperForExternalOauth(authenticationManager);
    }

    @Bean("tokenExchangeGranterBean")
    @ConditionalOnMissingBean(name = "tokenExchangeGranterBean")
    public TokenExchangeGranter tokenExchangeGranter(
            @Qualifier("oauth2TokenGranter") CompositeTokenGranter compositeTokenGranter,
            @Qualifier("tokenServices") AuthorizationServerTokenServices tokenServices,
            @Qualifier("jdbcClientDetailsService") MultitenantClientServices clientDetailsService,
            @Qualifier("authorizationRequestManager") OAuth2RequestFactory requestFactory) {
        TokenExchangeGranter tokenExchangeGranter = new TokenExchangeGranter(tokenServices, clientDetailsService, requestFactory);
        compositeTokenGranter.addTokenGranter(tokenExchangeGranter);
        return tokenExchangeGranter;
    }

}
