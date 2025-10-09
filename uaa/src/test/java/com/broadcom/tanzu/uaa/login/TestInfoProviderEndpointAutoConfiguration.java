package com.broadcom.tanzu.uaa.login;

import org.springframework.boot.autoconfigure.ImportAutoConfiguration;
import org.springframework.context.annotation.Configuration;

@Configuration
@ImportAutoConfiguration(InfoProviderEndpointAutoConfiguration.class)
class TestInfoProviderEndpointAutoConfiguration {
}
