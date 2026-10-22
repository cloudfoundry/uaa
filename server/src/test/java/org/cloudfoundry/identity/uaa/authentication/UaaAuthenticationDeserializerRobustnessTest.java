package org.cloudfoundry.identity.uaa.authentication;

import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.user.UaaAuthority;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.util.JsonUtils.JsonUtilException;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import com.fasterxml.jackson.core.JsonProcessingException;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UaaAuthenticationDeserializerRobustnessTest {

    private static final Duration LIMIT = Duration.ofSeconds(5);

    @ParameterizedTest
    @ValueSource(strings = {"[]", "123", "true"})
    void nonObjectInputIsRejected(String body) {
        assertTimeoutPreemptively(LIMIT, () -> {
            assertThatThrownBy(() -> JsonUtils.readValue(body, UaaAuthentication.class))
                    .isInstanceOf(JsonUtilException.class)
                    .hasCauseInstanceOf(JsonProcessingException.class);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"\"x\":{\"a\":{}}", "\"x\":[1,{\"b\":2}]"})
    void unknownNestedPropertyIsSkippedAndOtherFieldsAreRead(String unknownProperty) {
        assertTimeoutPreemptively(LIMIT, () -> {
            UaaPrincipal principal = new UaaPrincipal("user-id", "username", "user@example.com", OriginKeys.UAA, "", IdentityZoneHolder.get().getId());
            UaaAuthentication original = new UaaAuthentication(principal, UaaAuthority.USER_AUTHORITIES,
                    new UaaAuthenticationDetails(false, "clientId", OriginKeys.ORIGIN, "sessionId"));
            original.setIdpIdToken("idtoken");
            String json = JsonUtils.writeValueAsString(original);
            String withUnknownFirst = "{" + unknownProperty + "," + json.substring(1);
            String withUnknownLast = json.substring(0, json.length() - 1) + "," + unknownProperty + "}";

            for (String body : new String[]{withUnknownFirst, withUnknownLast}) {
                UaaAuthentication actual = JsonUtils.readValue(body, UaaAuthentication.class);
                assertThat(actual.getPrincipal()).isEqualTo(original.getPrincipal());
                assertThat(actual.getIdpIdToken()).isEqualTo("idtoken");
            }
        });
    }
}
