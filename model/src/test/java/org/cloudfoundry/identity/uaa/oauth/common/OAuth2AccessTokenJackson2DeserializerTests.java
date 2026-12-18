package org.cloudfoundry.identity.uaa.oauth.common;

import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.json.JsonMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.exc.MismatchedInputException;
import tools.jackson.databind.util.TokenBuffer;

import java.util.Date;
import java.util.HashSet;
import java.util.List;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

/**
 * Moved test class of from spring-security-oauth2 into UAA
 * Scope: Test class
 */
// Report a deserializer that does not return as a test failure after 5 seconds.
@Timeout(value = 5, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class OAuth2AccessTokenJackson2DeserializerTests extends BaseOAuth2AccessTokenJacksonTest {

    protected ObjectMapper mapper;

    @BeforeEach
    void createObjectMapper() {
        mapper = new JsonMapper();
    }

    @ParameterizedTest
    @EnumSource(value = JsonToken.class, names = {"START_OBJECT", "PROPERTY_NAME"})
    void readsFirstPropertyAtSupportedParserPositions(JsonToken startToken) {
        try (JsonParser parser = mapper.createParser("{\"access_token\":\"t\",\"scope\":\"read write\"}")) {
            parser.nextToken();
            if (startToken == JsonToken.PROPERTY_NAME) {
                parser.nextToken();
            }
            OAuth2AccessToken token = mapper.readValue(parser, OAuth2AccessToken.class);
            assertThat(token.getValue()).isEqualTo("t");
            assertThat(token.getScope()).containsExactlyInAnyOrder("read", "write");
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"10", "\"10\""})
    void numericAndLegacyStringExpiresInSetExpiration(String expiresIn) {
        long before = System.currentTimeMillis();
        OAuth2AccessToken token = mapper.readValue(
                "{\"access_token\":\"t\",\"expires_in\":" + expiresIn + "}", OAuth2AccessToken.class);
        long after = System.currentTimeMillis();
        assertThat(token.getExpiration()).isNotNull();
        assertThat(token.getExpiration().getTime()).isBetween(before + 10_000, after + 10_000);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "\"invalid\"", "\"\"", "\"1.5\"", "true", "false", "null", "1.5",
            "9223372036854775808", "\"9223372036854775808\"",
            "9223372036854775807", "9223372036854775", "-9223372036854775808"
    })
    void invalidExpiresInIsRejectedAsJacksonInputError(String expiresIn) {
        assertThatThrownBy(() -> mapper.readValue(
                "{\"access_token\":\"t\",\"expires_in\":" + expiresIn + "}", OAuth2AccessToken.class))
                .isInstanceOf(JacksonException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"0", "\"0\""})
    void zeroExpiresInKeepsLegacyNonExpiringBehavior(String expiresIn) {
        OAuth2AccessToken token = mapper.readValue(
                "{\"access_token\":\"t\",\"expires_in\":" + expiresIn + "}", OAuth2AccessToken.class);
        assertThat(token.getExpiration()).isNull();
        assertThat(token.isExpired()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"-10", "\"-10\""})
    void negativeExpiresInKeepsLegacyExpiredBehavior(String expiresIn) {
        OAuth2AccessToken token = mapper.readValue(
                "{\"access_token\":\"t\",\"expires_in\":" + expiresIn + "}", OAuth2AccessToken.class);
        assertThat(token.getExpiration()).isNotNull();
        assertThat(token.isExpired()).isTrue();
    }

    @Test
    void readValueNoRefresh() throws Exception {
        accessToken.setRefreshToken(null);
        accessToken.setScope(null);
        OAuth2AccessToken actual = mapper.readValue(ACCESS_TOKEN_NOREFRESH, OAuth2AccessToken.class);
        assertTokenEquals(accessToken, actual);
    }

    @Test
    void readValueWithRefresh() throws Exception {
        accessToken.setScope(null);
        OAuth2AccessToken actual = mapper.readValue(ACCESS_TOKEN_NOSCOPE, OAuth2AccessToken.class);
        assertTokenEquals(accessToken, actual);
    }

    @Test
    void readValueWithSingleScopes() throws Exception {
        accessToken.getScope().remove(accessToken.getScope().iterator().next());
        OAuth2AccessToken actual = mapper.readValue(ACCESS_TOKEN_SINGLESCOPE, OAuth2AccessToken.class);
        assertTokenEquals(accessToken, actual);
    }

    @Test
    void readValueWithEmptyStringScope() throws Exception {
        accessToken.setScope(new HashSet<>());
        OAuth2AccessToken actual = mapper.readValue(ACCESS_TOKEN_EMPTYSCOPE, OAuth2AccessToken.class);
        assertTokenEquals(accessToken, actual);
    }

    @Test
    void readValueWithBrokenExpiresIn() throws Exception {
        accessToken.setScope(new HashSet<>());
        OAuth2AccessToken actual = mapper.readValue(ACCESS_TOKEN_BROKENEXPIRES, OAuth2AccessToken.class);
        assertTokenEquals(accessToken, actual);
    }

    @Test
    void readValueWithMultiScopes() throws Exception {
        OAuth2AccessToken actual = mapper.readValue(ACCESS_TOKEN_MULTISCOPE, OAuth2AccessToken.class);
        assertTokenEquals(accessToken, actual);
    }

    @Test
    void readValueWithArrayScopes() throws Exception {
        OAuth2AccessToken actual = mapper.readValue(ACCESS_TOKEN_ARRAYSCOPE, OAuth2AccessToken.class);
        assertTokenEquals(accessToken, actual);
    }

    @Test
    void readValueWithMac() throws Exception {
        accessToken.setTokenType("mac");
        String encodedToken = ACCESS_TOKEN_MULTISCOPE.replace("bearer", accessToken.getTokenType());
        OAuth2AccessToken actual = mapper.readValue(encodedToken, OAuth2AccessToken.class);
        assertTokenEquals(accessToken, actual);
    }

    @Test
    void readValueWithAdditionalInformation() throws Exception {
        OAuth2AccessToken actual = mapper.readValue(ACCESS_TOKEN_ADDITIONAL_INFO, OAuth2AccessToken.class);
        accessToken.setAdditionalInformation(additionalInformation);
        accessToken.setRefreshToken(null);
        accessToken.setScope(null);
        accessToken.setExpiration(null);
        assertTokenEquals(accessToken, actual);
    }

    @Test
    void readValueWithZeroExpiresAsNotExpired() throws Exception {
        OAuth2AccessToken actual = mapper.readValue(ACCESS_TOKEN_ZERO_EXPIRES, OAuth2AccessToken.class);
        assertThat(actual.isExpired()).as("Token with expires_in:0 must be treated as not expired.").isFalse();
    }

    private static void assertTokenEquals(OAuth2AccessToken expected, OAuth2AccessToken actual) {
        assertThat(actual.getTokenType()).isEqualTo(expected.getTokenType());
        assertThat(actual.getValue()).isEqualTo(expected.getValue());

        OAuth2RefreshToken expectedRefreshToken = expected.getRefreshToken();
        if (expectedRefreshToken == null) {
            assertThat(actual.getRefreshToken()).isNull();
        } else {
            assertThat(actual.getRefreshToken().getValue()).isEqualTo(expectedRefreshToken.getValue());
        }
        if (expected.getScope() == null) {
            assertThat(actual.getScope()).isNull();
        } else {
            assertThat(actual.getScope()).hasSameElementsAs(expected.getScope());
        }
        Date expectedExpiration = expected.getExpiration();
        if (expectedExpiration == null) {
            assertThat(actual.getExpiration()).isNull();
        }
        assertThat(actual.getAdditionalInformation()).containsExactlyInAnyOrderEntriesOf(expected.getAdditionalInformation());
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "123", "true"})
    void nonObjectInputIsRejected(String body) {
        assertThatThrownBy(() -> mapper.readValue(body, OAuth2AccessToken.class)).isInstanceOf(JacksonException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"access_token\":{\"a\":1}}",
            "{\"id_token\":{}}",
            "{\"token_type\":[]}",
            "{\"expires_in\":[1]}"
    })
    void containerValueOfScalarFieldIsRejected(String body) {
        assertThatThrownBy(() -> mapper.readValue(body, OAuth2AccessToken.class)).isInstanceOf(JacksonException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"scope\":[null]}",
            "{\"scope\":[123]}",
            "{\"scope\":[1.5]}",
            "{\"scope\":[true]}",
            "{\"scope\":[false]}",
            "{\"scope\":[[1]]}",
            "{\"scope\":[{}]}",
            "{\"scope\":[\"read\",null,\"write\"]}"
    })
    void nonStringScopeArrayEntryIsRejected(String body) {
        assertThatThrownBy(() -> mapper.readValue(body, OAuth2AccessToken.class))
                .isInstanceOf(MismatchedInputException.class);
    }

    @Test
    void emptyScopeArrayIsAccepted() {
        OAuth2AccessToken token = mapper.readValue("{\"scope\":[],\"access_token\":\"t\"}", OAuth2AccessToken.class);
        assertThat(token.getScope()).isEmpty();
        assertThat(token.getValue()).isEqualTo("t");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"scope\":[\"123\",\"true\"],\"access_token\":\"t\"}",
            "{\"scope\":\"123 true\",\"access_token\":\"t\"}"
    })
    void stringScopeNamesResemblingNumbersAndBooleansAreAccepted(String body) {
        OAuth2AccessToken token = mapper.readValue(body, OAuth2AccessToken.class);
        assertThat(token.getScope()).containsExactlyInAnyOrder("123", "true");
        assertThat(token.getValue()).isEqualTo("t");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "{\"scope\":{}}",
            "{\"scope\":{\"name\":\"read\"}}",
            "{\"scope\":123}",
            "{\"scope\":1.5}",
            "{\"scope\":true}",
            "{\"scope\":false}",
            "{\"scope\":null}"
    })
    void invalidScopeTypeIsRejectedWithoutTrailingTokenValidation(String body) {
        ObjectMapper withoutTrailingTokenValidation = JsonMapper.builder()
                .disable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
                .build();
        assertThatThrownBy(() -> withoutTrailingTokenValidation.readValue(body, OAuth2AccessToken.class))
                .isInstanceOf(MismatchedInputException.class);
    }

    @Test
    void unknownNestedPropertyIsKeptAsAdditionalInformation() throws Exception {
        OAuth2AccessToken token = mapper.readValue(
                "{\"x\":{\"a\":{\"b\":[1]}},\"access_token\":\"t\",\"token_type\":\"bearer\"}", OAuth2AccessToken.class);
        assertThat(token.getValue()).isEqualTo("t");
        assertThat(token.getTokenType()).isEqualTo("bearer");
        assertThat(token.getAdditionalInformation()).containsExactlyEntriesOf(Map.of("x", Map.of("a", Map.of("b", List.of(1)))));
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void endOfInputInsideObjectIsRejected(boolean includeValue) {
        assertThatThrownBy(() -> {
            try (TokenBuffer buffer = TokenBuffer.forGeneration()) {
                buffer.writeStartObject();
                buffer.writeName("access_token");
                if (includeValue) {
                    buffer.writeString("t");
                }
                try (JsonParser parser = buffer.asParser()) {
                    parser.nextToken();
                    new OAuth2AccessTokenJackson2Deserializer().deserialize(parser, null);
                }
            }
        }).isInstanceOf(JacksonException.class).hasMessageContaining("Unexpected end of input");
    }

    @Test
    void endOfInputInsideScopeArrayIsRejected() {
        // a real stream makes the parser itself throw at end of input; a token buffer returns null instead
        assertThatThrownBy(() -> {
            try (TokenBuffer buffer = TokenBuffer.forGeneration()) {
                buffer.writeStartObject();
                buffer.writeName("scope");
                buffer.writeStartArray();
                buffer.writeString("a");
                JsonParser parser = buffer.asParser();
                parser.nextToken();
                new OAuth2AccessTokenJackson2Deserializer().deserialize(parser, null);
            }
        }).isInstanceOf(JacksonException.class).hasMessageContaining("Unexpected end of input");
    }
}
