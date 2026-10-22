package org.cloudfoundry.identity.uaa.oauth.common;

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

class OAuth2AccessTokenJackson2DeserializerRobustnessTests {

    private static final Duration LIMIT = Duration.ofSeconds(5);

    private final JsonMapper mapper = JsonMapper.builder().build();

    @ParameterizedTest
    @ValueSource(strings = {"[]", "123", "true"})
    void nonObjectInputIsRejected(String body) {
        assertTimeoutPreemptively(LIMIT, () -> {
            assertThatThrownBy(() -> mapper.readValue(body, OAuth2AccessToken.class)).isInstanceOf(JsonProcessingException.class);
        });
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"access_token\":{\"a\":1}}",
            "{\"id_token\":{}}",
            "{\"token_type\":[]}",
            "{\"expires_in\":[1]}",
            "{\"scope\":[[1]]}",
            "{\"scope\":[{}]}"
    })
    void containerValueOfScalarFieldIsRejected(String body) {
        assertTimeoutPreemptively(LIMIT, () -> {
            assertThatThrownBy(() -> mapper.readValue(body, OAuth2AccessToken.class)).isInstanceOf(JsonProcessingException.class);
        });
    }

    @Test
    void unknownNestedPropertyIsKeptAsAdditionalInformation() throws Exception {
        assertTimeoutPreemptively(LIMIT, () -> {
            OAuth2AccessToken token = mapper.readValue(
                    "{\"x\":{\"a\":{\"b\":[1]}},\"access_token\":\"t\",\"token_type\":\"bearer\"}", OAuth2AccessToken.class);
            assertThat(token.getValue()).isEqualTo("t");
            assertThat(token.getTokenType()).isEqualTo("bearer");
            assertThat(token.getAdditionalInformation()).containsKey("x");
        });
    }

    @Test
    void endOfInputInsideScopeArrayIsRejected() {
        assertTimeoutPreemptively(LIMIT, () -> {
            // a real stream makes the parser itself throw at end of input; a token buffer returns null instead
            assertThatThrownBy(() -> {
                try (TokenBuffer buffer = new TokenBuffer((ObjectCodec) null, false)) {
                    buffer.writeStartObject();
                    buffer.writeFieldName("scope");
                    buffer.writeStartArray();
                    buffer.writeString("a");
                    JsonParser parser = buffer.asParser();
                    parser.nextToken();
                    new OAuth2AccessTokenJackson2Deserializer().deserialize(parser, null);
                }
            }).isInstanceOf(JsonProcessingException.class).hasMessageContaining("Unexpected end of input");
        });
    }
}
