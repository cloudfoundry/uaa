package org.cloudfoundry.identity.uaa.oauth.common;

import com.fasterxml.jackson.core.JsonParseException;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.exc.MismatchedInputException;
import com.fasterxml.jackson.databind.deser.std.StdDeserializer;
import org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils;
import org.cloudfoundry.identity.uaa.oauth.token.CompositeToken;

import java.io.IOException;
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
	public OAuth2AccessToken deserialize(JsonParser jp, DeserializationContext ctxt) throws IOException {
		if (jp.getCurrentToken() != JsonToken.START_OBJECT && jp.getCurrentToken() != JsonToken.FIELD_NAME) {
			throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Expected a JSON object for an access token");
		}

		String idTokenValue = null;
		String tokenValue = null;
		String tokenType = null;
		String refreshToken = null;
		Long expiresIn = null;
		Set<String> scope = null;
		Map<String, Object> additionalInformation = new LinkedHashMap<>();

		JsonToken token;
		while ((token = jp.nextToken()) != JsonToken.END_OBJECT) {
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
			if (OAuth2AccessToken.ACCESS_TOKEN.equals(name)) {
				tokenValue = jp.getText();
			} else if (CompositeToken.ID_TOKEN.equals(name)) {
				idTokenValue = jp.getText();
			} else if (OAuth2AccessToken.TOKEN_TYPE.equals(name)) {
				tokenType = jp.getText();
			} else if (OAuth2AccessToken.REFRESH_TOKEN.equals(name)) {
				refreshToken = jp.getText();
			} else if (OAuth2AccessToken.EXPIRES_IN.equals(name)) {
				try {
					expiresIn = jp.getLongValue();
				} catch (JsonParseException e) {
					expiresIn = Long.valueOf(jp.getText());
				}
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
			accessToken.setExpiration(new Date(System.currentTimeMillis() + (expiresIn * 1000)));
		}
		if (refreshToken != null) {
			accessToken.setRefreshToken(new DefaultOAuth2RefreshToken(refreshToken));
		}
		accessToken.setScope(scope);
		accessToken.setAdditionalInformation(additionalInformation);

		return accessToken;
	}

	private static boolean isScalarField(String name) {
		return OAuth2AccessToken.ACCESS_TOKEN.equals(name)
				|| CompositeToken.ID_TOKEN.equals(name)
				|| OAuth2AccessToken.TOKEN_TYPE.equals(name)
				|| OAuth2AccessToken.REFRESH_TOKEN.equals(name)
				|| OAuth2AccessToken.EXPIRES_IN.equals(name);
	}

	private Set<String> parseScope(JsonParser jp) throws IOException {
		Set<String> scope;
		if (jp.getCurrentToken() == JsonToken.START_ARRAY) {
			scope = new TreeSet<>();
			JsonToken token;
			while ((token = jp.nextToken()) != JsonToken.END_ARRAY) {
				if (token == null) {
					throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Unexpected end of input in scope");
				}
				if (token.isStructStart()) {
					throw MismatchedInputException.from(jp, OAuth2AccessToken.class, "Expected scalar entries in scope");
				}
				scope.add(jp.getValueAsString());
			}
		} else {
			String text = jp.getText();
			scope = OAuth2Utils.parseParameterList(text);
		}
		return scope;
	}
}