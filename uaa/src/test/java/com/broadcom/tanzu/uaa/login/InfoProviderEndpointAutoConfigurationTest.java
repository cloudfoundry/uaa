package com.broadcom.tanzu.uaa.login;

import org.cloudfoundry.identity.uaa.provider.IdentityProviderProvisioning;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(classes = TestInfoProviderEndpointAutoConfiguration.class)
public class InfoProviderEndpointAutoConfigurationTest {

    @Autowired
    @Qualifier("tanzuInfoProviderController")
    private InfoProviderEndpoint infoProviderEndpoint;

    @MockBean(name = "identityProviderProvisioning")
    IdentityProviderProvisioning identityProviderProvisioning;

    @Test
    void infoProviderEndpointAutoConfigurationTest() {
        assertThat(infoProviderEndpoint).isNotNull();
    }
}
