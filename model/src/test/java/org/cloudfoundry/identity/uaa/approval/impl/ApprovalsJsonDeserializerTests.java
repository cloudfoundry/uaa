package org.cloudfoundry.identity.uaa.approval.impl;

import org.cloudfoundry.identity.uaa.approval.Approval;
import org.cloudfoundry.identity.uaa.approval.Approval.ApprovalStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.ObjectCodec;
import com.fasterxml.jackson.databind.json.JsonMapper;
import com.fasterxml.jackson.databind.util.TokenBuffer;

import java.time.Duration;

import static org.junit.jupiter.api.Assertions.assertTimeoutPreemptively;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class ApprovalsJsonDeserializerTests {

    private static final Duration LIMIT = Duration.ofSeconds(5);

    private final JsonMapper mapper = JsonMapper.builder().build();

    @Test
    void validArrayIsDeserialized() throws Exception {
        assertTimeoutPreemptively(LIMIT, () -> {
            Approval[] approvals = mapper.readValue(
                    "[{\"clientId\":\"app\",\"scope\":\"openid\",\"status\":\"APPROVED\"}]", Approval[].class);
            assertThat(approvals).hasSize(1);
            assertThat(approvals[0].getClientId()).isEqualTo("app");
            assertThat(approvals[0].getScope()).isEqualTo("openid");
            assertThat(approvals[0].getStatus()).isEqualTo(ApprovalStatus.APPROVED);
        });
    }

    @Test
    void unknownNestedPropertyIsIgnored() throws Exception {
        assertTimeoutPreemptively(LIMIT, () -> {
            Approval[] approvals = mapper.readValue(
                    "[{\"x\":{\"a\":{}},\"scope\":\"openid\"},{\"scope\":\"profile\"}]", Approval[].class);
            assertThat(approvals).hasSize(2);
            assertThat(approvals[0].getScope()).isEqualTo("openid");
            assertThat(approvals[1].getScope()).isEqualTo("profile");
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {"[123]", "[true]", "[[]]", "[{\"scope\":\"a\"},123]"})
    void nonObjectArrayElementIsRejected(String body) {
        assertTimeoutPreemptively(LIMIT, () -> {
            assertThatThrownBy(() -> mapper.readValue(body, Approval[].class)).isInstanceOf(JsonProcessingException.class);
        });
    }

    @Test
    void endOfInputInsideObjectIsRejected() {
        assertTimeoutPreemptively(LIMIT, () -> {
            // a real stream makes the parser itself throw at end of input; a token buffer returns null instead
            assertThatThrownBy(() -> {
                try (TokenBuffer buffer = new TokenBuffer((ObjectCodec) null, false)) {
                    buffer.writeStartObject();
                    buffer.writeFieldName("x");
                    buffer.writeString("y");
                    JsonParser parser = buffer.asParser();
                    parser.nextToken();
                    new ApprovalsJsonDeserializer().deserialize(parser, null);
                }
            }).isInstanceOf(JsonProcessingException.class).hasMessageContaining("Unexpected end of input");
        });
    }
}
