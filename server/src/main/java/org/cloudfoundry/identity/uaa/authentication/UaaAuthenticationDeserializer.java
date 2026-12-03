/*
 * *****************************************************************************
 *      Cloud Foundry
 *      Copyright (c) [2009-2015] Pivotal Software, Inc. All Rights Reserved.
 *      This product is licensed to you under the Apache License, Version 2.0 (the "License").
 *      You may not use this product except in compliance with the License.
 *
 *      This product includes a number of subcomponents with
 *      separate copyright notices and license terms. Your use of these
 *      subcomponents is subject to the terms and conditions of the
 *      subcomponent's license, as noted in the LICENSE file.
 * *****************************************************************************
 */
package org.cloudfoundry.identity.uaa.authentication;

import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.DeserializationContext;
import org.springframework.security.core.GrantedAuthority;
import tools.jackson.databind.DatabindException;
import tools.jackson.databind.exc.MismatchedInputException;
import tools.jackson.databind.ValueDeserializer;
import tools.jackson.databind.util.AccessPattern;

import java.util.List;
import java.util.Map;
import java.util.Set;

import static java.util.Collections.emptyList;
import static java.util.Collections.emptyMap;
import static java.util.Collections.emptySet;

public class UaaAuthenticationDeserializer extends ValueDeserializer<UaaAuthentication> implements UaaAuthenticationJsonBase {
    @Override
    public UaaAuthentication getNullValue(DeserializationContext ctxt) {
        return ctxt.reportInputMismatch(UaaAuthentication.class, "Expected a JSON object for an authentication, not null");
    }

    @Override
    public AccessPattern getNullAccessPattern() {
        return AccessPattern.DYNAMIC;
    }

    @Override
    public UaaAuthentication deserialize(JsonParser jp, DeserializationContext ctxt) {
        if (jp.currentToken() != JsonToken.START_OBJECT && jp.currentToken() != JsonToken.PROPERTY_NAME) {
            throw MismatchedInputException.from(jp, UaaAuthentication.class, "Expected a JSON object for an authentication");
        }
        UaaAuthenticationDetails details = null;
        UaaPrincipal princpal = null;
        List<? extends GrantedAuthority> authorities = emptyList();
        Set<String> externalGroups = emptySet();
        Set<String> authenticationMethods = emptySet();
        Set<String> authNContextClassRef = null;
        long expiresAt = -1;
        long authenticatedTime = -1;
        boolean authenticated = false;
        long previousLoginSuccessTime = -1;
        String idpIdToken = null;
        Map<String, List<String>> userAttributes = emptyMap();
        for (JsonToken token = jp.currentToken() == JsonToken.START_OBJECT ? jp.nextToken() : jp.currentToken();
                token != JsonToken.END_OBJECT; token = jp.nextToken()) {
            if (token == null) {
                throw MismatchedInputException.from(jp, UaaAuthentication.class, "Unexpected end of input in authentication");
            }
            if (token == JsonToken.PROPERTY_NAME) {
                String fieldName = jp.currentName();
                JsonToken valueToken = jp.nextToken();
                if (valueToken == null) {
                    throw MismatchedInputException.from(jp, UaaAuthentication.class, "Unexpected end of input in authentication");
                }
                if (valueToken == JsonToken.VALUE_NULL
                        || (valueToken == JsonToken.VALUE_STRING && NULL_STRING.equals(jp.getString()))) {
                    // Preserve defaults for both JSON null and the legacy string "null".
                } else if (DETAILS.equals(fieldName)) {
                    details = jp.readValueAs(UaaAuthenticationDetails.class);
                } else if (PRINCIPAL.equals(fieldName)) {
                    princpal = jp.readValueAs(UaaPrincipal.class);
                } else if (AUTHORITIES.equals(fieldName)) {
                    authorities = deserializeAuthorites(jp.readValueAs(new TypeReference<List<String>>(){
                    }));
                } else if (EXTERNAL_GROUPS.equals(fieldName)) {
                    externalGroups = jp.readValueAs(new TypeReference<Set<String>>(){
                    });
                } else if (EXPIRES_AT.equals(fieldName)) {
                    expiresAt = jp.getLongValue();
                } else if (AUTH_TIME.equals(fieldName)) {
                    authenticatedTime = jp.getLongValue();
                } else if (AUTHENTICATED.equals(fieldName)) {
                    authenticated = jp.getBooleanValue();
                } else if (USER_ATTRIBUTES.equals(fieldName)) {
                    userAttributes = jp.readValueAs(new TypeReference<Map<String, List<String>>>() {
                    });
                } else if (AUTHENTICATION_METHODS.equals(fieldName)) {
                    authenticationMethods = jp.readValueAs(new TypeReference<Set<String>>() {
                    });
                } else if (AUTHN_CONTEXT_CLASS_REF.equals(fieldName)) {
                    authNContextClassRef = jp.readValueAs(new TypeReference<Set<String>>() {
                    });
                } else if (PREVIOIUS_LOGIN_SUCCESS_TIME.equals(fieldName)) {
                    previousLoginSuccessTime = jp.getLongValue();
                } else if (IDP_ID_TOKEN.equals(fieldName)) {
                    idpIdToken = jp.readValueAs(new TypeReference<String>() {
                    });
                } else {
                    // unknown property: ignore it, including any nested object or array value
                    jp.skipChildren();
                }
            }
        }
        if (princpal == null) {
            throw DatabindException.from(jp, "Missing " + UaaPrincipal.class.getName());
        }
        UaaAuthentication uaaAuthentication = new UaaAuthentication(princpal,
                null,
                authorities,
                externalGroups,
                userAttributes,
                details,
                authenticated,
                authenticatedTime,
                expiresAt);
        uaaAuthentication.setAuthenticationMethods(authenticationMethods);
        uaaAuthentication.setAuthContextClassRef(authNContextClassRef);
        uaaAuthentication.setLastLoginSuccessTime(previousLoginSuccessTime);
        uaaAuthentication.setIdpIdToken(idpIdToken);
        return uaaAuthentication;
    }
}
