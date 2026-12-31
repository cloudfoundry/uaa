package org.cloudfoundry.identity.uaa.oauth.client;

import com.fasterxml.jackson.annotation.JsonInclude;
import com.fasterxml.jackson.annotation.JsonProperty;

/** Public, read-only information about one active client secret. */
@JsonInclude(JsonInclude.Include.ALWAYS)
public record ClientSecretMetadata(String id, @JsonProperty("activated_at") Long activatedAt) {
}
