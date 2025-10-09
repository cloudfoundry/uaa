package com.broadcom.tanzu.uaa.login;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.config.annotation.web.configurers.AnonymousConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.web.servlet.config.annotation.EnableWebMvc;

import static org.springframework.security.config.Customizer.withDefaults;

@EnableWebSecurity
@EnableWebMvc
@Configuration
public class InfoProviderEndpointSecurityConfiguration {
    private final String[] infoProviderUrls = {
        "/tanzu/v1/providers"
    };

    @Bean
    @Order(1)
    SecurityFilterChain infoProviderSecurity(HttpSecurity http) throws Exception {
        return http
                .headers(headers -> headers.frameOptions(withDefaults()))
                .securityMatcher(infoProviderUrls)
                .authorizeHttpRequests(requests -> requests.anyRequest().permitAll())
                .anonymous(AnonymousConfigurer::disable)
                .csrf(csrf -> csrf.ignoringRequestMatchers(infoProviderUrls))
                .sessionManagement(session -> session
                        .sessionCreationPolicy(SessionCreationPolicy.STATELESS)
                )
                .securityContext(sc -> sc.requireExplicitSave(false))
                .build();
    }
}
