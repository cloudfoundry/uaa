package org.cloudfoundry.identity.uaa.oauth.provider.code;

import org.assertj.core.api.InstanceOfAssertFactories;
import org.cloudfoundry.identity.uaa.client.UaaClientDetails;
import org.cloudfoundry.identity.uaa.oauth.common.exceptions.InvalidGrantException;
import org.cloudfoundry.identity.uaa.oauth.provider.TokenRequest;
import org.junit.jupiter.api.Test;

import java.util.HashMap;
import java.util.Map;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;

class AuthorizationCodeTokenGranterTest {

    // The message goes to the response of the token endpoint and to its log, so it leaves the code out.
    @Test
    void aCodeThatTheServiceDoesNotKnowIsNotInTheMessage() {
        String code = "a-code-that-the-service-does-not-know";
        AuthorizationCodeServices serviceThatDoesNotKnowTheCode = mock(AuthorizationCodeServices.class);
        UaaClientDetails client = new UaaClientDetails("clientid", null, "uaa.user", "authorization_code", null);
        TokenRequest tokenRequest = new TokenRequest(new HashMap<>(Map.of("code", code)), "clientid", Set.of("uaa.user"), "authorization_code");

        assertThatThrownBy(() -> AuthorizationCodeTokenGranter.getOAuth2Authentication(client, tokenRequest, serviceThatDoesNotKnowTheCode, null))
                .asInstanceOf(InstanceOfAssertFactories.throwable(InvalidGrantException.class))
                .satisfies(exception -> assertThat(exception.getHttpErrorCode()).isEqualTo(400))
                .hasMessageStartingWith("Invalid authorization code")
                .hasMessageNotContaining(code);
    }
}
