package com.broadcom.tanzu.uaa.token;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(classes = TestTokenExchangeAutoConfiguration.class)
class TokenExchangeAutoConfigurationTest {

    @Autowired
    private TokenExchangeAuthenticationManager tokenExchangeAuthenticationManager;

    @Test
    void wiresTanzuTokenExchangeAuthenticationManager() {
        assertThat(tokenExchangeAuthenticationManager).isNotNull();
    }
}