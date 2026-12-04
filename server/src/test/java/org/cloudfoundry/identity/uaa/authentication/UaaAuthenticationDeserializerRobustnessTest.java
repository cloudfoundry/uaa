package org.cloudfoundry.identity.uaa.authentication;

import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.user.UaaAuthority;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.cloudfoundry.identity.uaa.util.JsonUtils.JsonUtilException;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.EnumSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.core.GrantedAuthority;
import tools.jackson.core.JacksonException;
import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.exc.MismatchedInputException;
import tools.jackson.databind.util.TokenBuffer;

import java.nio.charset.StandardCharsets;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

// Report a deserializer that does not return as a test failure after 5 seconds.
@Timeout(value = 5, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
class UaaAuthenticationDeserializerRobustnessTest {

    private static final String PRINCIPAL_JSON = """
            {"id":"user-id","name":"username","email":"user@example.com",
             "origin":"uaa","externalId":null,"zoneId":"test-zone"}
            """;

    @ParameterizedTest
    @EnumSource(value = JsonToken.class, names = {"START_OBJECT", "PROPERTY_NAME"})
    void readsFirstPropertyAtSupportedParserPositions(JsonToken startToken) {
        JsonMapper mapper = JsonMapper.builder().build();
        String body = """
                {"principal":%s,
                 "authorities":["uaa.user"],"authenticated":true}
                """.formatted(PRINCIPAL_JSON);
        try (JsonParser parser = mapper.createParser(body)) {
            parser.nextToken();
            if (startToken == JsonToken.PROPERTY_NAME) {
                parser.nextToken();
            }
            UaaAuthentication authentication = mapper.readValue(parser, UaaAuthentication.class);
            assertThat(authentication.getPrincipal().getId()).isEqualTo("user-id");
            assertThat(authentication.getPrincipal().getZoneId()).isEqualTo("test-zone");
            assertThat(authentication.getAuthorities()).extracting(GrantedAuthority::getAuthority).containsExactly("uaa.user");
            assertThat(authentication.isAuthenticated()).isTrue();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"[]", "123", "true"})
    void nonObjectInputIsRejected(String body) {
        assertThatThrownBy(() -> JsonUtils.readValue(body, UaaAuthentication.class))
                .isInstanceOf(JsonUtilException.class)
                .hasCauseInstanceOf(JacksonException.class);
    }

    @ParameterizedTest
    @ValueSource(strings = {"string", "bytes", "tree"})
    void rootNullIsRejectedAcrossJacksonEntryPoints(String input) {
        assertThatThrownBy(() -> {
            switch (input) {
                case "string" -> JsonUtils.readValue("null", UaaAuthentication.class);
                case "bytes" -> JsonUtils.readValue("null".getBytes(StandardCharsets.UTF_8), UaaAuthentication.class);
                case "tree" -> JsonUtils.convertValue(JsonUtils.readTree("null"), UaaAuthentication.class);
                default -> throw new IllegalArgumentException(input);
            }
        }).isInstanceOf(JsonUtilException.class).hasCauseInstanceOf(MismatchedInputException.class);
    }

    @ParameterizedTest
    @CsvSource({"null, false", "'\"null\"', false", "null, true", "'\"null\"', true"})
    void legacyNullFieldsKeepDefaults(String nullValue, boolean buffered) {
        String body = """
                {"principal":%s,"details":%s,"authorities":%s,"externalGroups":%s,
                 "expiresAt":%s,"authenticatedTime":%s,"authenticated":%s,"userAttributes":%s,
                 "authenticationMethods":%s,"authContextClassRef":%s,"previousLoginSuccessTime":%s,"idpIdToken":%s}
                """.formatted(PRINCIPAL_JSON, nullValue, nullValue, nullValue, nullValue, nullValue,
                nullValue, nullValue, nullValue, nullValue, nullValue, nullValue);
        UaaAuthentication authentication = buffered
                ? JsonUtils.convertValue(JsonUtils.readValueAsMap(body), UaaAuthentication.class)
                : JsonUtils.readValue(body, UaaAuthentication.class);

        assertThat(authentication.getPrincipal().getZoneId()).isEqualTo("test-zone");
        assertThat(authentication.getAuthorities()).isEmpty();
        assertThat(authentication.getExternalGroups()).isEmpty();
        assertThat(authentication.getUserAttributesAsMap()).isEmpty();
        assertThat(authentication.getAuthenticationMethods()).isEmpty();
        assertThat(authentication.getAuthContextClassRef()).isNull();
        assertThat(authentication.getDetails()).isNull();
        assertThat(authentication.getIdpIdToken()).isNull();
        assertThat(authentication.getAuthenticatedTime()).isEqualTo(-1);
        assertThat(authentication.getExpiresAt()).isEqualTo(-1);
        assertThat(authentication.getLastLoginSuccessTime()).isEqualTo(-1);
        assertThat(authentication.isAuthenticated()).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {"{}", "{\"principal\":null}", "{\"principal\":\"null\"}",
            "{\"x\":{\"principal\":{\"id\":\"nested-user\"}},\"authenticated\":true}"})
    void missingPrincipalIsRejected(String body) {
        assertThatThrownBy(() -> JsonUtils.readValue(body, UaaAuthentication.class))
                .isInstanceOf(JsonUtilException.class)
                .hasCauseInstanceOf(JacksonException.class)
                .hasMessageContaining("Missing " + UaaPrincipal.class.getName());
    }

    @ParameterizedTest
    @ValueSource(strings = {"\"authenticated\":{}", "\"expiresAt\":[]",
            "\"details\":[]", "\"authorities\":{}", "\"userAttributes\":[]"})
    void malformedKnownFieldsAreRejected(String property) {
        String body = "{\"principal\":" + PRINCIPAL_JSON + "," + property + "}";
        assertThatThrownBy(() -> JsonUtils.readValue(body, UaaAuthentication.class))
                .isInstanceOf(JsonUtilException.class)
                .hasCauseInstanceOf(JacksonException.class);
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void endOfInputInsideObjectIsRejected(boolean includeValue) {
        assertThatThrownBy(() -> {
            try (TokenBuffer buffer = TokenBuffer.forGeneration()) {
                buffer.writeStartObject();
                buffer.writeName("authenticated");
                if (includeValue) {
                    buffer.writeBoolean(true);
                }
                try (JsonParser parser = buffer.asParser()) {
                    parser.nextToken();
                    new UaaAuthenticationDeserializer().deserialize(parser, null);
                }
            }
        }).isInstanceOf(JacksonException.class).hasMessageContaining("Unexpected end of input");
    }

    @ParameterizedTest(name = "[{index}] placement={0}, property={1}")
    @CsvSource(delimiter = '|', textBlock = """
            first | "x":{"a":{}}
            last  | "x":{"a":{}}
            first | "x":[1,{"b":2}]
            last  | "x":[1,{"b":2}]
            first | "x":{"authenticated":true,"authorities":["uaa.admin"],"idpIdToken":"replacement"}
            last  | "x":{"authenticated":true,"authorities":["uaa.admin"],"idpIdToken":"replacement"}
            first | "x":[{"authenticated":true,"authorities":["uaa.admin"],"idpIdToken":"replacement"}]
            last  | "x":[{"authenticated":true,"authorities":["uaa.admin"],"idpIdToken":"replacement"}]
            """)
    void unknownNestedPropertyIsSkippedAndOtherFieldsAreRead(String placement, String unknownProperty) {
        UaaPrincipal principal = new UaaPrincipal("user-id", "username", "user@example.com", OriginKeys.UAA, "", IdentityZoneHolder.get().getId());
        UaaAuthentication original = new UaaAuthentication(principal, UaaAuthority.USER_AUTHORITIES,
                new UaaAuthenticationDetails(false, "clientId", OriginKeys.ORIGIN, "sessionId"));
        original.setAuthenticated(false);
        original.setExternalGroups(Set.of("external-group"));
        original.setAuthenticationMethods(Set.of("pwd"));
        original.setAuthContextClassRef(Set.of("test:uri"));
        original.setLastLoginSuccessTime(1485305759366L);
        original.setIdpIdToken("idtoken");
        String json = JsonUtils.writeValueAsString(original);
        String body = "first".equals(placement)
                ? "{" + unknownProperty + "," + json.substring(1)
                : json.substring(0, json.length() - 1) + "," + unknownProperty + "}";

        UaaAuthentication actual = JsonUtils.readValue(body, UaaAuthentication.class);
        assertThat(actual)
                .returns(original.getPrincipal(), UaaAuthentication::getPrincipal)
                .returns(original.getDetails(), UaaAuthentication::getDetails)
                .returns(original.isAuthenticated(), UaaAuthentication::isAuthenticated)
                .returns(original.getAuthenticatedTime(), UaaAuthentication::getAuthenticatedTime)
                .returns(original.getExpiresAt(), UaaAuthentication::getExpiresAt)
                .returns(original.getExternalGroups(), UaaAuthentication::getExternalGroups)
                .returns(original.getAuthenticationMethods(), UaaAuthentication::getAuthenticationMethods)
                .returns(original.getAuthContextClassRef(), UaaAuthentication::getAuthContextClassRef)
                .returns(original.getLastLoginSuccessTime(), UaaAuthentication::getLastLoginSuccessTime)
                .returns("idtoken", UaaAuthentication::getIdpIdToken);
        assertThat(actual.getAuthorities()).extracting(GrantedAuthority::getAuthority).containsExactly("uaa.user");
    }
}
