package org.cloudfoundry.identity.uaa.oauth.token;

import org.cloudfoundry.identity.uaa.oauth.common.DefaultOAuth2AccessToken;
import org.cloudfoundry.identity.uaa.oauth.common.OAuth2AccessToken;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.exc.MismatchedInputException;

import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class TokenJsonCompatibilityTests {

    @ParameterizedTest
    @MethodSource("tokenReaders")
    void rootNullResponseIsRejected(Class<? extends OAuth2AccessToken> tokenType, Input input) {
        assertThatThrownBy(() -> {
            if (input == Input.BUFFERED) {
                // A JSON null node exercises Jackson rather than JsonUtils' Java-null shortcut.
                JsonUtils.convertValue(JsonUtils.readTree("null"), tokenType);
            } else {
                readToken("null", tokenType, input);
            }
        }).isInstanceOf(JsonUtils.JsonUtilException.class)
                .hasCauseInstanceOf(MismatchedInputException.class);
    }

    @ParameterizedTest
    @MethodSource("tokenReaders")
    void jsonNullDoesNotBecomeATokenString(Class<? extends OAuth2AccessToken> tokenType, Input input) {
        String json = """
                {"access_token":null,"token_type":null,"id_token":null,"refresh_token":null,"scope":"read"}
                """;
        OAuth2AccessToken token = readToken(json, tokenType, input);

        assertThat(token.getValue()).isNull();
        assertThat(token.getTokenType()).isNull();
        assertThat(token.getRefreshToken()).isNull();
        assertThat(token).isInstanceOfSatisfying(CompositeToken.class,
                composite -> assertThat(composite.getIdTokenValue()).isNull());
        assertThat(token.getScope()).containsExactly("read");
        assertThat(JsonUtils.readValueAsMap(JsonUtils.writeValueAsString(token)))
                .containsEntry("access_token", null)
                .containsEntry("token_type", null)
                .doesNotContainKeys("id_token", "refresh_token");
    }

    @ParameterizedTest
    @MethodSource("tokenReaders")
    void literalNullStringsRemainTokenValues(Class<? extends OAuth2AccessToken> tokenType, Input input) {
        String json = """
                {"access_token":"null","token_type":"null","id_token":"null","refresh_token":"null"}
                """;
        OAuth2AccessToken token = readToken(json, tokenType, input);

        assertThat(token.getValue()).isEqualTo("null");
        assertThat(token.getTokenType()).isEqualTo("null");
        assertThat(token.getRefreshToken().getValue()).isEqualTo("null");
        assertThat(token).isInstanceOfSatisfying(CompositeToken.class,
                composite -> assertThat(composite.getIdTokenValue()).isEqualTo("null"));
    }

    @ParameterizedTest
    @MethodSource("tokenReaders")
    void legacyWireFormatRetainsCompositeTokenFields(Class<? extends OAuth2AccessToken> tokenType, Input input) {
        String json = """
                {"access_token":"access-value","token_type":"bearer","refresh_token":"refresh-value",
                 "id_token":"id-value","expires_in":"60","scope":["openid","read"],
                 "cnf":{"x5t#S256":"thumbprint"},"custom":[{"id_token":"nested-value"}]}
                """;
        long before = System.currentTimeMillis();
        OAuth2AccessToken token = readToken(json, tokenType, input);
        long after = System.currentTimeMillis();

        assertThat(token.getValue()).isEqualTo("access-value");
        assertThat(token.getTokenType()).isEqualTo("bearer");
        assertThat(token.getRefreshToken().getValue()).isEqualTo("refresh-value");
        assertThat(token).isInstanceOfSatisfying(CompositeToken.class,
                composite -> assertThat(composite.getIdTokenValue()).isEqualTo("id-value"));
        assertThat(token.getScope()).containsExactlyInAnyOrder("openid", "read");
        assertThat(token.getExpiration()).isNotNull();
        assertThat(token.getExpiration().getTime()).isBetween(before + 60_000, after + 60_000);
        assertThat(token.getAdditionalInformation()).containsExactlyInAnyOrderEntriesOf(Map.of(
                "cnf", Map.of("x5t#S256", "thumbprint"),
                "custom", List.of(Map.of("id_token", "nested-value"))));

        // Exercise the CompositeToken serializer selected at runtime as well as the requested reader type.
        Map<String, Object> serialized = JsonUtils.readValueAsMap(JsonUtils.writeValueAsString(token));
        assertThat(serialized)
                .containsEntry("id_token", "id-value")
                .containsEntry("refresh_token", "refresh-value")
                .containsEntry("scope", "openid read")
                .containsAllEntriesOf(token.getAdditionalInformation());
    }

    @ParameterizedTest
    @ValueSource(strings = {"{\"scope\":[null]}", "{\"scope\":{}}", "{\"expires_in\":\"invalid\"}",
            "{\"id_token\":{}}", "{\"refresh_token\":[]}"})
    void compositeTokenUsesTheSameInputValidation(String json) {
        assertThatThrownBy(() -> JsonUtils.readValue(json, CompositeToken.class))
                .isInstanceOf(JsonUtils.JsonUtilException.class)
                .hasCauseInstanceOf(JacksonException.class);
    }

    private static Stream<Arguments> tokenReaders() {
        return Stream.of(OAuth2AccessToken.class, DefaultOAuth2AccessToken.class, CompositeToken.class)
                .flatMap(type -> Arrays.stream(Input.values()).map(input -> Arguments.of(type, input)));
    }

    private static OAuth2AccessToken readToken(String json, Class<? extends OAuth2AccessToken> type, Input input) {
        return switch (input) {
            case STRING -> JsonUtils.readValue(json, type);
            case BYTES -> JsonUtils.readValue(json.getBytes(StandardCharsets.UTF_8), type);
            case BUFFERED -> JsonUtils.convertValue(JsonUtils.readValueAsMap(json), type);
        };
    }

    enum Input {
        STRING, BYTES, BUFFERED
    }
}
