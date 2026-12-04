package org.cloudfoundry.identity.uaa.scim.impl;

import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.exc.MismatchedInputException;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.util.TokenBuffer;

import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// Report a deserializer that does not return as a test failure after 5 seconds.
@Timeout(value = 5, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class ScimUserJsonDeserializerTests {

    private final JsonMapper mapper = JsonMapper.builder().build();

    @ParameterizedTest
    @EnumSource(value = JsonToken.class, names = {"START_OBJECT", "PROPERTY_NAME"})
    void readsFirstPropertyAtSupportedParserPositions(JsonToken startToken) {
        try (JsonParser parser = mapper.createParser("{\"userName\":\"marissa\",\"active\":false}")) {
            parser.nextToken();
            if (startToken == JsonToken.PROPERTY_NAME) {
                parser.nextToken();
            }
            ScimUser user = mapper.readValue(parser, ScimUser.class);
            assertThat(user.getUserName()).isEqualTo("marissa");
            assertThat(user.isActive()).isFalse();
        }
    }

    @Test
    void validObjectIsDeserialized() throws Exception {
        ScimUser user = mapper.readValue("{\"userName\":\"marissa\",\"active\":true}", ScimUser.class);
        assertThat(user.getUserName()).isEqualTo("marissa");
        assertThat(user.isActive()).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "[{\"userName\":\"a\"}]", "123", "\"text\"", "null"})
    void nonObjectBodyIsRejected(String body) {
        assertThatThrownBy(() -> mapper.readValue(body, ScimUser.class)).isInstanceOf(JacksonException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"string", "bytes", "tree"})
    void rootNullIsRejectedAcrossJacksonEntryPoints(String input) {
        assertThatThrownBy(() -> {
            switch (input) {
                case "string" -> JsonUtils.readValue("null", ScimUser.class);
                case "bytes" -> JsonUtils.readValue("null".getBytes(StandardCharsets.UTF_8), ScimUser.class);
                case "tree" -> JsonUtils.convertValue(JsonUtils.readTree("null"), ScimUser.class);
                default -> throw new IllegalArgumentException(input);
            }
        }).isInstanceOf(JsonUtils.JsonUtilException.class).hasCauseInstanceOf(MismatchedInputException.class);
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
    @ValueSource(strings = {"{\"active\":null}", "{\"verified\":null}", "{\"emails\":null}",
            "{\"groups\":null}", "{\"approvals\":null}", "{\"emails\":[null]}",
            "{\"groups\":[null]}", "{\"approvals\":[null]}"})
    void invalidNullValuesAreRejectedAsJacksonInputErrors(String body) {
        assertThatThrownBy(() -> mapper.readValue(body, ScimUser.class)).isInstanceOf(JacksonException.class);
    }

    @Test
    void emptyCollectionsAndFalseFlagsAreAccepted() {
        ScimUser user = mapper.readValue("""
                {"emails":[],"groups":[],"approvals":[],"active":false,"verified":false}
                """, ScimUser.class);
        assertThat(user.getEmails()).isEmpty();
        assertThat(user.getGroups()).isEmpty();
        assertThat(user.getApprovals()).isEmpty();
        assertThat(user.isActive()).isFalse();
        assertThat(user.isVerified()).isFalse();
    }

    @Test
    void supportedNullFieldsRemainAccepted() {
        ScimUser user = mapper.readValue("""
                {"name":null,"phoneNumbers":null,"passwordLastModified":null,
                 "lastLogonTime":null,"previousLogonTime":null}
                """, ScimUser.class);
        assertThat(user.getName()).isNull();
        assertThat(user.getPhoneNumbers()).isEmpty();
        assertThat(user.getPasswordLastModified()).isNull();
        assertThat(user.getLastLogonTime()).isNull();
        assertThat(user.getPreviousLogonTime()).isNull();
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

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void endOfInputInsideObjectIsRejected(boolean includeValue) {
        assertThatThrownBy(() -> {
            try (TokenBuffer buffer = TokenBuffer.forGeneration()) {
                buffer.writeStartObject();
                buffer.writeName("lastLogonTime");
                if (includeValue) {
                    buffer.writeNumber(123L);
                }
                try (JsonParser parser = buffer.asParser()) {
                    parser.nextToken();
                    new ScimUserJsonDeserializer().deserialize(parser, null);
                }
            }
        }).isInstanceOf(JacksonException.class).hasMessageContaining("Unexpected end of input");
    }
}
