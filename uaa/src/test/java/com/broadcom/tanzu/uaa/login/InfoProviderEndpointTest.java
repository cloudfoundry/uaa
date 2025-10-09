package com.broadcom.tanzu.uaa.login;

import org.cloudfoundry.identity.uaa.provider.AbstractIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.IdentityProviderProvisioning;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.autoconfigure.web.servlet.AutoConfigureMockMvc;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.mock.mockito.MockBean;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;

import java.util.Collections;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.LDAP;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.OAUTH20;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.OIDC10;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.UAA;
import static org.hamcrest.Matchers.hasSize;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.result.MockMvcResultHandlers.print;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@SpringBootTest(
        classes = InfoProviderEndpointAutoConfiguration.class,
        webEnvironment = SpringBootTest.WebEnvironment.MOCK
)
@AutoConfigureMockMvc
class InfoProviderEndpointTest {

    @Autowired
    MockMvc mockMvc;

    @MockBean(name = "identityProviderProvisioning")
    private IdentityProviderProvisioning identityProviderProvisioning;

    @Test
    void testNullProviders() throws Exception {
        assertThat(mockMvc).isNotNull();
        when(
                identityProviderProvisioning.retrieveAll(
                        eq(true), eq(IdentityZoneHolder.getUaaZone().getId())
                )
        )
                .thenReturn(
                        null
                );

        mockMvc.perform(
                        get("/tanzu/v1/providers")
                                .accept(MediaType.APPLICATION_JSON)
                )
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.providers").exists())
                .andExpect(jsonPath("$.providers").isArray())
                .andExpect(jsonPath("$.providers", hasSize(0)));
    }

    @Test
    void testNoProviders() throws Exception {
        assertThat(mockMvc).isNotNull();
        when(
                identityProviderProvisioning.retrieveAll(
                        eq(true), eq(IdentityZoneHolder.getUaaZone().getId())
                )
        )
                .thenReturn(
                        Collections.emptyList()
                );

        mockMvc.perform(
                        get("/tanzu/v1/providers")
                                .accept(MediaType.APPLICATION_JSON)
                )
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.providers").exists())
                .andExpect(jsonPath("$.providers").isArray())
                .andExpect(jsonPath("$.providers", hasSize(0)));
    }

    @Test
    void testSingleLdapProvider() throws Exception {
        assertThat(mockMvc).isNotNull();
        when(
                identityProviderProvisioning.retrieveAll(
                        eq(true), eq(IdentityZoneHolder.getUaaZone().getId())
                )
        )
                .thenReturn(
                        List.of(
                                getProvider(LDAP, LDAP, LDAP)
                        )
                );

        mockMvc.perform(
                        get("/tanzu/v1/providers")
                                .accept(MediaType.APPLICATION_JSON)
                )
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.providers").exists())
                .andExpect(jsonPath("$.providers", hasSize(1)))
                .andExpect(jsonPath("$.providers[0].name").value(LDAP))
                .andExpect(jsonPath("$.providers[0].type").value(LDAP))
                .andExpect(jsonPath("$.providers[0].origin").value(LDAP));
    }

    @Test
    void testMixedProviders() throws Exception {
        assertThat(mockMvc).isNotNull();
        when(
                identityProviderProvisioning.retrieveAll(
                        eq(true), eq(IdentityZoneHolder.getUaaZone().getId())
                )
        )
                .thenReturn(
                        List.of(
                                getProvider(LDAP, LDAP, LDAP),
                                getProvider(UAA, UAA, UAA),
                                getProvider("Example OIDC Provider", OIDC10, "example-oidc"),
                                getProvider("Example OAuth Provider", OAUTH20, "example-oauth")
                        )
                );

        mockMvc.perform(
                        get("/tanzu/v1/providers")
                                .accept(MediaType.APPLICATION_JSON)
                )
                .andDo(print())
                .andExpect(status().isOk())
                .andExpect(content().contentType(MediaType.APPLICATION_JSON))
                .andExpect(jsonPath("$.providers").exists())
                .andExpect(jsonPath("$.providers", hasSize(4)))
                .andExpect(jsonPath("$.providers[0].name").value(LDAP))
                .andExpect(jsonPath("$.providers[0].type").value(LDAP))
                .andExpect(jsonPath("$.providers[0].origin").value(LDAP))

                .andExpect(jsonPath("$.providers[1].name").value(UAA))
                .andExpect(jsonPath("$.providers[1].type").value(UAA))
                .andExpect(jsonPath("$.providers[1].origin").value(UAA))

                .andExpect(jsonPath("$.providers[2].name").value("Example OIDC Provider"))
                .andExpect(jsonPath("$.providers[2].type").value(OIDC10))
                .andExpect(jsonPath("$.providers[2].origin").value("example-oidc"))

                .andExpect(jsonPath("$.providers[3].name").value("Example OAuth Provider"))
                .andExpect(jsonPath("$.providers[3].type").value(OAUTH20))
                .andExpect(jsonPath("$.providers[3].origin").value("example-oauth"))
        ;
    }


    private IdentityProvider<? extends AbstractIdentityProviderDefinition> getProvider(
            String name, String type, String origin
    ) {
        IdentityProvider<? extends AbstractIdentityProviderDefinition> provider = new IdentityProvider<>();
        provider.setType(type);
        provider.setName(name);
        provider.setOriginKey(origin);
        return provider;
    }
}