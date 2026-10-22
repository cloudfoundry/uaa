package org.cloudfoundry.identity.uaa.scim.impl;

import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.json.JsonMapper;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ScimUserJsonDeserializerTests {

    private static final Duration LIMIT = Duration.ofSeconds(5);

    private final JsonMapper mapper = JsonMapper.builder().build();

    @Test
    void validObjectIsDeserialized() throws Exception {
        assertTimeoutPreemptively(LIMIT, () -> {
            ScimUser user = mapper.readValue("{\"userName\":\"marissa\",\"active\":true}", ScimUser.class);
            assertThat(user.getUserName()).isEqualTo("marissa");
            assertThat(user.isActive()).isTrue();
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "[{\"userName\":\"a\"}]", "123", "\"text\""})
    void nonObjectBodyIsRejected(String body) {
        assertTimeoutPreemptively(LIMIT, () -> {
            assertThatThrownBy(() -> mapper.readValue(body, ScimUser.class)).isInstanceOf(JsonProcessingException.class);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"userName\":\"a\",\"approvals\":[123]}",
            "{\"userName\":\"a\",\"approvals\":[[]]}"
    })
    void nonObjectApprovalElementIsRejected(String body) {
        assertTimeoutPreemptively(LIMIT, () -> {
            assertThatThrownBy(() -> mapper.readValue(body, ScimUser.class)).isInstanceOf(JsonProcessingException.class);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"passwordLastModified\":[1]}",
            "{\"lastLogonTime\":{\"a\":1}}",
            "{\"previousLogonTime\":[1],\"userName\":\"x\"}"
    })
    void nonScalarTimestampIsRejected(String body) {
        assertTimeoutPreemptively(LIMIT, () -> {
            assertThatThrownBy(() -> mapper.readValue(body, ScimUser.class)).isInstanceOf(JsonProcessingException.class);
        });
    }
}
