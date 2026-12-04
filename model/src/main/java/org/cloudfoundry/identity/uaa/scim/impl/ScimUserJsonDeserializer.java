/*
 * *****************************************************************************
 *     Cloud Foundry
 *     Copyright (c) [2009-2016] Pivotal Software, Inc. All Rights Reserved.
 *
 *     This product is licensed to you under the Apache License, Version 2.0 (the "License").
 *     You may not use this product except in compliance with the License.
 *
 *     This product includes a number of subcomponents with
 *     separate copyright notices and license terms. Your use of these
 *     subcomponents is subject to the terms and conditions of the
 *     subcomponent's license, as noted in the LICENSE file.
 *******************************************************************************/
package org.cloudfoundry.identity.uaa.scim.impl;

import tools.jackson.core.JsonParser;
import tools.jackson.core.JsonToken;
import tools.jackson.databind.DeserializationContext;
import tools.jackson.databind.exc.MismatchedInputException;
import tools.jackson.databind.exc.UnrecognizedPropertyException;
import org.cloudfoundry.identity.uaa.approval.Approval;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.impl.JsonDateDeserializer;
import org.cloudfoundry.identity.uaa.scim.ScimMeta;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import tools.jackson.databind.ValueDeserializer;
import tools.jackson.databind.util.AccessPattern;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;

public class ScimUserJsonDeserializer extends ValueDeserializer<ScimUser> {
    @Override
    public ScimUser getNullValue(DeserializationContext ctxt) {
        return ctxt.reportInputMismatch(ScimUser.class, "Expected a JSON object for a SCIM user, not null");
    }

    @Override
    public AccessPattern getNullAccessPattern() {
        return AccessPattern.DYNAMIC;
    }

    @Override
    public ScimUser deserialize(JsonParser jp, DeserializationContext ctxt) {
        if (jp.currentToken() != JsonToken.START_OBJECT && jp.currentToken() != JsonToken.PROPERTY_NAME) {
            throw MismatchedInputException.from(jp, ScimUser.class, "Expected a JSON object for a SCIM user");
        }
        ScimUser user = new ScimUser();
        user.markActiveAndVerifiedUnspecified();
        for (JsonToken token = jp.currentToken() == JsonToken.START_OBJECT ? jp.nextToken() : jp.currentToken();
                token != JsonToken.END_OBJECT; token = jp.nextToken()) {
            if (token == null) {
                throw MismatchedInputException.from(jp, ScimUser.class, "Unexpected end of input in SCIM user");
            }
            if (token == JsonToken.PROPERTY_NAME) {
                String fieldName = jp.currentName();
                if (jp.nextToken() == null) {
                    throw MismatchedInputException.from(jp, ScimUser.class, "Unexpected end of input in SCIM user");
                }

                if ("id".equalsIgnoreCase(fieldName)) {
                    user.setId(jp.readValueAs(String.class));
                } else if ("userName".equalsIgnoreCase(fieldName)) {
                    user.setUserName(jp.readValueAs(String.class));
                } else if ("externalId".equalsIgnoreCase(fieldName)) {
                    user.setExternalId(jp.readValueAs(String.class));
                } else if ("meta".equalsIgnoreCase(fieldName)) {
                    user.setMeta(jp.readValueAs(ScimMeta.class));
                } else if ("schemas".equalsIgnoreCase(fieldName)) {
                    user.setSchemas(jp.readValueAs(String[].class));
                } else if ("userType".equalsIgnoreCase(fieldName)) {
                    user.setUserType(jp.readValueAs(String.class));
                } else if ("title".equalsIgnoreCase(fieldName)) {
                    user.setTitle(jp.readValueAs(String.class));
                } else if ("timezone".equalsIgnoreCase(fieldName)) {
                    user.setTimezone(jp.readValueAs(String.class));
                } else if ("profileUrl".equalsIgnoreCase(fieldName)) {
                    user.setProfileUrl(jp.readValueAs(String.class));
                } else if ("preferredLanguage".equalsIgnoreCase(fieldName)) {
                    user.setPreferredLanguage(jp.readValueAs(String.class));
                } else if ("phoneNumbers".equalsIgnoreCase(fieldName)) {
                    ScimUser.PhoneNumber[] phoneNumbers = jp.readValueAs(ScimUser.PhoneNumber[].class);
                    if (phoneNumbers != null) {
                        user.setPhoneNumbers(Arrays.asList(phoneNumbers));
                    } else {
                        user.setPhoneNumbers(new ArrayList<>());
                    }
                } else if ("password".equalsIgnoreCase(fieldName)) {
                    user.setPassword(jp.readValueAs(String.class));
                } else if ("nickname".equalsIgnoreCase(fieldName)) {
                    user.setNickName(jp.readValueAs(String.class));
                } else if ("name".equalsIgnoreCase(fieldName)) {
                    user.setName(jp.readValueAs(ScimUser.Name.class));
                } else if ("locale".equalsIgnoreCase(fieldName)) {
                    user.setLocale(jp.readValueAs(String.class));
                } else if ("emails".equalsIgnoreCase(fieldName)) {
                    user.setEmails(readNonNullList(jp, ScimUser.Email[].class));
                } else if ("groups".equalsIgnoreCase(fieldName)) {
                    user.setGroups(readNonNullList(jp, ScimUser.Group[].class));
                } else if ("displayName".equalsIgnoreCase(fieldName)) {
                    user.setDisplayName(jp.readValueAs(String.class));
                } else if ("active".equalsIgnoreCase(fieldName)) {
                    user.setActive(readNonNullValue(jp, Boolean.class));
                } else if ("verified".equalsIgnoreCase(fieldName)) {
                    user.setVerified(readNonNullValue(jp, Boolean.class));
                } else if (OriginKeys.ORIGIN.equalsIgnoreCase(fieldName)) {
                    user.setOrigin(jp.readValueAs(String.class));
                } else if ("zoneId".equalsIgnoreCase(fieldName)) {
                    user.setZoneId(jp.readValueAs(String.class));
                } else if ("aliasId".equalsIgnoreCase(fieldName)) {
                    user.setAliasId(jp.readValueAs(String.class));
                } else if ("aliasZid".equalsIgnoreCase(fieldName)) {
                    user.setAliasZid(jp.readValueAs(String.class));
                } else if ("salt".equalsIgnoreCase(fieldName)) {
                    user.setSalt(jp.readValueAs(String.class));
                } else if ("passwordLastModified".equalsIgnoreCase(fieldName)) {
                    requireScalar(jp, "passwordLastModified");
                    if (jp.getValueAsString() != null) {
                        user.setPasswordLastModified(JsonDateDeserializer.getDate(jp.getValueAsString(), jp));
                    }
                } else if ("approvals".equalsIgnoreCase(fieldName)) {
                    user.setApprovals(new HashSet<>(readNonNullList(jp, Approval[].class)));
                } else if ("lastLogonTime".equalsIgnoreCase(fieldName)) {
                    requireScalar(jp, "lastLogonTime");
                    if (jp.getValueAsString() != null) {
                        user.setLastLogonTime(jp.getValueAsLong());
                    }
                } else if ("previousLogonTime".equalsIgnoreCase(fieldName)) {
                    requireScalar(jp, "previousLogonTime");
                    if (jp.getValueAsString() != null) {
                        user.setPreviousLogonTime(jp.getValueAsLong());
                    }
                } else {
                    throw UnrecognizedPropertyException.from(jp,
                            ScimUser.class, fieldName, Collections.emptySet());
                }
            }
        }
        return user;
    }

    private static <T> T readNonNullValue(JsonParser jp, Class<T> valueType) {
        String fieldName = jp.currentName();
        T value = jp.readValueAs(valueType);
        if (value == null) {
            throw MismatchedInputException.from(jp, ScimUser.class, "Expected a non-null value for " + fieldName);
        }
        return value;
    }

    private static <T> List<T> readNonNullList(JsonParser jp, Class<T[]> arrayType) {
        String fieldName = jp.currentName();
        T[] values = readNonNullValue(jp, arrayType);
        for (T value : values) {
            if (value == null) {
                throw MismatchedInputException.from(jp, ScimUser.class, "Expected non-null entries in " + fieldName);
            }
        }
        return Arrays.asList(values);
    }

    private static void requireScalar(JsonParser jp, String fieldName) {
        if (jp.currentToken() == JsonToken.START_OBJECT || jp.currentToken() == JsonToken.START_ARRAY) {
            throw MismatchedInputException.from(jp, ScimUser.class, "Expected a scalar value for " + fieldName);
        }
    }
}
