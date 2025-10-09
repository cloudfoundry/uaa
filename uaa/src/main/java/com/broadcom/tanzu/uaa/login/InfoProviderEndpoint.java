package com.broadcom.tanzu.uaa.login;

import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.IdentityProviderProvisioning;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Collections;
import java.util.List;
import java.util.Optional;

import static org.springframework.http.MediaType.APPLICATION_JSON_VALUE;

@RestController("tanzuInfoProviderController")
public class InfoProviderEndpoint {

    private final IdentityProviderProvisioning identityProviderProvisioning;

    public InfoProviderEndpoint(
            @Qualifier("identityProviderProvisioning") IdentityProviderProvisioning identityProviderProvisioning

    ) {
        this.identityProviderProvisioning = identityProviderProvisioning;
    }

    @RequestMapping(
            value = {"/tanzu/v1/providers"},
            headers = "Accept=" + APPLICATION_JSON_VALUE,
            produces = APPLICATION_JSON_VALUE
    )
    public ResponseEntity<ProviderMetadataResponse> jsonProviders() {
        List<ProviderMetadata> infoIdentityProviders = new java.util.ArrayList<>();
        List<IdentityProvider> identityProviders =
                identityProviderProvisioning.retrieveAll(true, IdentityZoneHolder.get().getId());
        Optional.ofNullable(identityProviders).orElse(Collections.emptyList())
                .forEach(provider -> infoIdentityProviders.add(
                        new ProviderMetadata(
                                provider.getName(),
                                provider.getType(),
                                provider.getOriginKey()
                        )
                ));
        return ResponseEntity.ok(new ProviderMetadataResponse(infoIdentityProviders));
    }

    public record ProviderMetadata(
            String name,
            String type,
            String origin
    ){}

    public record ProviderMetadataResponse(
            List<ProviderMetadata> providers
    ){}
}
