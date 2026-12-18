package org.cloudfoundry.identity.uaa.oauth.common;

import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.exc.MismatchedInputException;
import tools.jackson.databind.deser.std.StdDeserializer;
import tools.jackson.databind.util.AccessPattern;
import org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils;
import org.cloudfoundry.identity.uaa.oauth.token.CompositeToken;

import java.util.Date;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;

/**
 * Moved class implementation of from spring-security-oauth2 into UAA
 *
 * The class was taken over from the legacy project with minor refactorings
 * based on sonar.
 *
 * When present, scope must be a space-delimited JSON string or an array of strings.
 * Other JSON types, including explicit null, are rejected.
 * The expires_in field accepts integer seconds and legacy integer strings;
 * invalid values and values that overflow the expiration timestamp are rejected.
 * JSON null in string token fields is treated as absent, not as the string "null".
 * A root JSON null is rejected because a token response must be an object.
 *
 * Scope: OAuth2 client
 */
public class OAuth2AccessTokenJackson2Deserializer extends StdDeserializer<OAuth2AccessToken> {

    public OAuth2AccessTokenJackson2Deserializer(Class<?> vc) {
        super(vc);
    }

    public OAuth2AccessTokenJackson2Deserializer() {
        super(OAuth2AccessToken.class);
    }

    @Override
    public OAuth2AccessToken getNullValue(DeserializationContext ctxt) {
        return ctxt.reportInputMismatch(handledType(), "Expected a JSON object for an access token, not null");
    }

    @Override
    public AccessPattern getNullAccessPattern() {
        return AccessPattern.DYNAMIC;
    }

    @Override
    public OAuth2AccessToken deserialize(JsonParser jp, DeserializationContext ctxt) {
        if (jp.currentToken() != JsonToken.START_OBJECT && jp.currentToken() != JsonToken.PROPERTY_NAME) {
            throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Expected a JSON object for an access token");
        }
        String idTokenValue = null;
        String tokenValue = null;
        String tokenType = null;
        String refreshToken = null;
        Long expiresIn = null;
        Set<String> scope = null;
        Map<String, Object> additionalInformation = new LinkedHashMap<>();

        for (JsonToken token = jp.currentToken() == JsonToken.START_OBJECT ? jp.nextToken() : jp.currentToken();
                token != JsonToken.END_OBJECT; token = jp.nextToken()) {
            if (token == null) {
                throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Unexpected end of input in access token");
            }
            String name = jp.currentName();
            JsonToken valueToken = jp.nextToken();
            if (valueToken == null) {
                throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Unexpected end of input in access token");
            }
            if (valueToken.isStructStart() && isScalarField(name)) {
                throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Expected a scalar value for " + name);
            }
            if (OAuth2AccessToken.SCOPE.equals(name)
                    && valueToken != JsonToken.VALUE_STRING && valueToken != JsonToken.START_ARRAY) {
                throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Expected a string or array for scope");
            }
            if (OAuth2AccessToken.ACCESS_TOKEN.equals(name)) {
                tokenValue = parseStringField(jp, name);
            } else if (CompositeToken.ID_TOKEN.equals(name)) {
                idTokenValue = parseStringField(jp, name);
            } else if (OAuth2AccessToken.TOKEN_TYPE.equals(name)) {
                tokenType = parseStringField(jp, name);
            } else if (OAuth2AccessToken.REFRESH_TOKEN.equals(name)) {
                refreshToken = parseStringField(jp, name);
            } else if (OAuth2AccessToken.EXPIRES_IN.equals(name)) {
                expiresIn = parseExpiresIn(jp);
            } else if (OAuth2AccessToken.SCOPE.equals(name)) {
                scope = parseScope(jp);
            } else {
                additionalInformation.put(name, jp.readValueAs(Object.class));
            }
        }

        CompositeToken accessToken = new CompositeToken(tokenValue);
        accessToken.setIdTokenValue(idTokenValue);
        accessToken.setTokenType(tokenType);
        if (expiresIn != null && expiresIn != 0) {
            try {
                accessToken.setExpiration(new Date(Math.addExact(System.currentTimeMillis(), Math.multiplyExact(expiresIn, 1000))));
            } catch (ArithmeticException _) {
                throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "expires_in overflows the expiration timestamp");
            }
        }
        if (refreshToken != null) {
            accessToken.setRefreshToken(new DefaultOAuth2RefreshToken(refreshToken));
        }
        accessToken.setScope(scope);
        accessToken.setAdditionalInformation(additionalInformation);

        return accessToken;
    }

    private static String parseStringField(JsonParser jp, String name) {
        if (jp.currentToken() == JsonToken.VALUE_NULL) {
            return null;
        }
        if (jp.currentToken() != JsonToken.VALUE_STRING) {
            throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Expected a string value for " + name);
        }
        return jp.getString();
    }

    private static long parseExpiresIn(JsonParser jp) {
        if (jp.currentToken() == JsonToken.VALUE_NUMBER_INT) {
            return jp.getLongValue();
        }
        if (jp.currentToken() == JsonToken.VALUE_STRING) {
            try {
                return Long.parseLong(jp.getString());
            } catch (NumberFormatException _) {
                throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Expected integer seconds for expires_in");
            }
        }
        throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Expected integer seconds for expires_in");
    }

    private static boolean isScalarField(String name) {
        return OAuth2AccessToken.ACCESS_TOKEN.equals(name)
                || CompositeToken.ID_TOKEN.equals(name)
                || OAuth2AccessToken.TOKEN_TYPE.equals(name)
                || OAuth2AccessToken.REFRESH_TOKEN.equals(name)
                || OAuth2AccessToken.EXPIRES_IN.equals(name);
    }

    private Set<String> parseScope(JsonParser jp) {
        Set<String> scope;
        if (jp.currentToken() == JsonToken.START_ARRAY) {
            scope = new TreeSet<>();
            JsonToken token;
            while ((token = jp.nextToken()) != JsonToken.END_ARRAY) {
                if (token == null) {
                    throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Unexpected end of input in scope");
                }
                if (token != JsonToken.VALUE_STRING) {
                    throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Expected string entries in scope");
                }
                scope.add(jp.getValueAsString());
            }
        } else {
            String text = jp.getString();
            scope = OAuth2Utils.parseParameterList(text);
        }
        return scope;
    }
}
