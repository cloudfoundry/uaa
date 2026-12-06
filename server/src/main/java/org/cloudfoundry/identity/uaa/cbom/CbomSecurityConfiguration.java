package org.cloudfoundry.identity.uaa.cbom;

import org.cloudfoundry.identity.uaa.oauth.provider.authentication.OAuth2AuthenticationProcessingFilter;
import org.cloudfoundry.identity.uaa.oauth.provider.error.OAuth2AccessDeniedHandler;
import org.cloudfoundry.identity.uaa.oauth.provider.error.OAuth2AuthenticationEntryPoint;
import org.cloudfoundry.identity.uaa.web.FilterChainOrder;
import org.cloudfoundry.identity.uaa.web.UaaFilterChain;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AnonymousConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.www.BasicAuthenticationFilter;

import static org.cloudfoundry.identity.uaa.web.AuthorizationManagersUtils.anyOf;

/**
 * {@code /cbom} needs a bearer token with {@code uaa.admin} that was issued in the zone of the request.
 * This check alone is not enough: it runs before an {@code X-Identity-Zone-Id} zone switch, so {@link CbomEndpoint}
 * also refuses every zone but the default one. A zone-admin view would add {@code zones.{zone.id}.admin} here and
 * filter the CBOM on {@link CbomGenerator#ZONE_ID}.
 */
@Configuration
@EnableWebSecurity
class CbomSecurityConfiguration {

    @Bean
    @Order(FilterChainOrder.RESOURCE)
    UaaFilterChain cbomSecurity(
            HttpSecurity http,
            @Qualifier("oauthAuthenticationEntryPoint") OAuth2AuthenticationEntryPoint authenticationEntryPoint,
            @Qualifier("oauthAccessDeniedHandler") OAuth2AccessDeniedHandler accessDeniedHandler,
            @Qualifier("oauthWithoutResourceAuthenticationFilter")
            FilterRegistrationBean<OAuth2AuthenticationProcessingFilter> oauthWithoutResourceAuthenticationFilter
    ) throws Exception {
        SecurityFilterChain chain = http
                .securityMatcher(CbomEndpoint.PATH, CbomEndpoint.PATH + "/**")
                .authorizeHttpRequests(auth -> {
                    auth.requestMatchers(HttpMethod.GET, CbomEndpoint.PATH).access(anyOf(true).hasScopeWithZoneId("uaa.admin"));
                    auth.anyRequest().denyAll();
                })
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(oauthWithoutResourceAuthenticationFilter.getFilter(), BasicAuthenticationFilter.class)
                .anonymous(AnonymousConfigurer::disable)
                .exceptionHandling(exception -> exception
                        .authenticationEntryPoint(authenticationEntryPoint)
                        .accessDeniedHandler(accessDeniedHandler))
                .securityContext(sc -> sc.requireExplicitSave(false))
                .build();
        return new UaaFilterChain(chain, "cbomSecurity");
    }
}
