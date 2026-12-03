package org.cloudfoundry.identity.uaa.scim.impl;

import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// Report a deserializer that does not return as a test failure after 5 seconds.
@Timeout(value = 5, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ScimUserJsonDeserializerTests {

    private final JsonMapper mapper = JsonMapper.builder().build();

    @Test
    void validObjectIsDeserialized() throws Exception {
        ScimUser user = mapper.readValue("{\"userName\":\"marissa\",\"active\":true}", ScimUser.class);
        assertThat(user.getUserName()).isEqualTo("marissa");
        assertThat(user.isActive()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "[{\"userName\":\"a\"}]", "123", "\"text\""})
    void nonObjectBodyIsRejected(String body) {
        assertThatThrownBy(() -> mapper.readValue(body, ScimUser.class)).isInstanceOf(JacksonException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"userName\":\"a\",\"approvals\":[123]}",
            "{\"userName\":\"a\",\"approvals\":[[]]}"
    })
    void nonObjectApprovalElementIsRejected(String body) {
        assertThatThrownBy(() -> mapper.readValue(body, ScimUser.class)).isInstanceOf(JacksonException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"passwordLastModified\":[1]}",
            "{\"lastLogonTime\":{\"a\":1}}",
            "{\"previousLogonTime\":[1],\"userName\":\"x\"}"
    })
    void nonScalarTimestampIsRejected(String body) {
        assertThatThrownBy(() -> mapper.readValue(body, ScimUser.class)).isInstanceOf(JacksonException.class);
    }
}
