package org.cloudfoundry.identity.uaa.approval.impl;

import org.cloudfoundry.identity.uaa.approval.Approval;
import org.cloudfoundry.identity.uaa.approval.Approval.ApprovalStatus;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.util.TokenBuffer;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// Report a deserializer that does not return as a test failure after 5 seconds.
@Timeout(value = 5, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ApprovalsJsonDeserializerTests {

    private final JsonMapper mapper = JsonMapper.builder().build();

    @ParameterizedTest
    @EnumSource(value = JsonToken.class, names = {"START_OBJECT", "PROPERTY_NAME"})
    void readsFirstPropertyAtSupportedParserPositions(JsonToken startToken) {
        try (JsonParser parser = mapper.createParser("{\"scope\":\"openid\",\"clientId\":\"app\"}")) {
            parser.nextToken();
            if (startToken == JsonToken.PROPERTY_NAME) {
                parser.nextToken();
            }
            Approval approval = mapper.readValue(parser, Approval.class);
            assertThat(approval.getScope()).isEqualTo("openid");
            assertThat(approval.getClientId()).isEqualTo("app");
        }
    }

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
    @ValueSource(strings = {"[123]", "[true]", "[[]]", "[{\"scope\":\"a\"},123]",
            "[null]", "[{\"scope\":\"a\"},null]", "[null,{\"scope\":\"a\"}]"})
    void nonObjectArrayElementIsRejected(String body) {
        assertThatThrownBy(() -> mapper.readValue(body, Approval[].class)).isInstanceOf(JacksonException.class);
    }

    @Test
    void emptyApprovalArrayIsAccepted() {
        assertThat(mapper.readValue("[]", Approval[].class)).isEmpty();
    }

    @Test
    void nullableApprovalFieldsKeepTheirDefaults() {
        Approval approval = mapper.readValue("""
                {"userId":null,"clientId":null,"scope":null,"expiresAt":null,"status":"APPROVED"}
                """, Approval.class);
        assertThat(approval.getUserId()).isEmpty();
        assertThat(approval.getClientId()).isEmpty();
        assertThat(approval.getScope()).isEmpty();
        assertThat(approval.getExpiresAt()).isNotNull();
        assertThat(approval.getStatus()).isEqualTo(ApprovalStatus.APPROVED);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void endOfInputInsideObjectIsRejected(boolean includeValue) {
        // a real stream makes the parser itself throw at end of input; a token buffer returns null instead
        assertThatThrownBy(() -> {
            try (TokenBuffer buffer = TokenBuffer.forGeneration()) {
                buffer.writeStartObject();
                buffer.writeName("x");
                if (includeValue) {
                    buffer.writeString("openid");
                }
                try (JsonParser parser = buffer.asParser()) {
                    parser.nextToken();
                    new ApprovalsJsonDeserializer().deserialize(parser, null);
                }
            }
        }).isInstanceOf(JacksonException.class).hasMessageContaining("Unexpected end of input");
    }
}
