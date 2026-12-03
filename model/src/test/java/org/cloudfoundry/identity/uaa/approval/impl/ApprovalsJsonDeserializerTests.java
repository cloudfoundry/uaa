package org.cloudfoundry.identity.uaa.approval.impl;

import org.cloudfoundry.identity.uaa.approval.Approval;
import org.cloudfoundry.identity.uaa.approval.Approval.ApprovalStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.util.TokenBuffer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// A deserializer that loops forever is reported as a failure after 5 seconds instead of hanging the build.
@Timeout(value = 5, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ApprovalsJsonDeserializerTests {

    private final JsonMapper mapper = JsonMapper.builder().build();

    @Test
    void validArrayIsDeserialized() throws Exception {
        Approval[] approvals = mapper.readValue(
                "[{\"clientId\":\"app\",\"scope\":\"openid\",\"status\":\"APPROVED\"}]", Approval[].class);
        assertThat(approvals).hasSize(1);
        assertThat(approvals[0].getClientId()).isEqualTo("app");
        assertThat(approvals[0].getScope()).isEqualTo("openid");
        assertThat(approvals[0].getStatus()).isEqualTo(ApprovalStatus.APPROVED);
    }

    @Test
    void unknownNestedPropertyIsIgnored() throws Exception {
        Approval[] approvals = mapper.readValue(
                "[{\"x\":{\"a\":{}},\"scope\":\"openid\"},{\"scope\":\"profile\"}]", Approval[].class);
        assertThat(approvals).hasSize(2);
        assertThat(approvals[0].getScope()).isEqualTo("openid");
        assertThat(approvals[1].getScope()).isEqualTo("profile");
    }

    @ParameterizedTest
    @ValueSource(strings = {"[123]", "[true]", "[[]]", "[{\"scope\":\"a\"},123]"})
    void nonObjectArrayElementIsRejected(String body) {
        assertThatThrownBy(() -> mapper.readValue(body, Approval[].class)).isInstanceOf(JacksonException.class);
    }

    @Test
    void endOfInputInsideObjectIsRejected() {
        // a real stream makes the parser itself throw at end of input; a token buffer returns null instead
        assertThatThrownBy(() -> {
            try (TokenBuffer buffer = TokenBuffer.forGeneration()) {
                buffer.writeStartObject();
                buffer.writeName("x");
                buffer.writeString("y");
                JsonParser parser = buffer.asParser();
                parser.nextToken();
                new ApprovalsJsonDeserializer().deserialize(parser, null);
            }
        }).isInstanceOf(JacksonException.class).hasMessageContaining("Unexpected end of input");
    }
}
