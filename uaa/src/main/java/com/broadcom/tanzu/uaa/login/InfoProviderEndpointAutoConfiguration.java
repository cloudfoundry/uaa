package com.broadcom.tanzu.uaa.login;

import org.springframework.context.annotation.Import;

@Import({InfoProviderEndpoint.class, InfoProviderEndpointSecurityConfiguration.class})
public class InfoProviderEndpointAutoConfiguration {
}
