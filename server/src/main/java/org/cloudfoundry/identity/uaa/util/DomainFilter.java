/*
 * *****************************************************************************
 *     Cloud Foundry
 *     Copyright (c) [2009-2015] Pivotal Software, Inc. All Rights Reserved.
 *
 *     This product is licensed to you under the Apache License, Version 2.0 (the "License").
 *     You may not use this product except in compliance with the License.
 *
 *     This product includes a number of subcomponents with
 *     separate copyright notices and license terms. Your use of these
 *     subcomponents is subject to the terms and conditions of the
 *     subcomponent's license, as noted in the LICENSE file.
 *******************************************************************************/
package org.cloudfoundry.identity.uaa.util;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.cloudfoundry.identity.uaa.oauth.client.ClientConstants;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.springframework.util.StringUtils;

import java.util.Arrays;
import java.util.List;
import java.util.stream.Collectors;

import static java.util.Collections.EMPTY_LIST;
import static org.cloudfoundry.identity.uaa.constants.OriginKeys.UAA;

public class DomainFilter {

    private static Logger logger = LoggerFactory.getLogger(DomainFilter.class);

    public static List<IdentityProvider> filter(List<IdentityProvider> activeProviders, ClientDetails client, String email) {
        return filter(activeProviders, client, email, true);
    }

    public static List<IdentityProvider> filter(List<IdentityProvider> activeProviders, ClientDetails client, String email, boolean useUaaFallback) {
        if (!StringUtils.hasText(email)) {
            return EMPTY_LIST;
        }

        if (activeProviders!=null && activeProviders.size()>0) {
            //filter client providers
            List<String> clientFilter = getProvidersForClient(client);
            if (clientFilter!=null) {
                activeProviders =
                    activeProviders.stream().filter(
                        p -> clientFilter.contains(p.getOriginKey())
                    ).collect(Collectors.toList());
            }
            //filter for email domain
            if (email!=null && email.contains("@")) {
                final String domain = email.substring(email.indexOf('@') + 1);
                List<IdentityProvider> explicitlyMatched =
                    activeProviders.stream().filter(
                        p -> doesEmailDomainMatchProvider(p, domain, true)
                    ).collect(Collectors.toList());
                if (explicitlyMatched.size()>0 || !useUaaFallback) {
                    return explicitlyMatched;
                }

                activeProviders =
                    activeProviders.stream().filter(
                        p -> doesEmailDomainMatchProvider(p, domain, false)
                    ).collect(Collectors.toList());
            }
        }
        return activeProviders != null ? activeProviders : EMPTY_LIST;
    }

    public static List<IdentityProvider> getIdpsForEmailDomain(List<IdentityProvider> activeProviders, String email) {
        if (!StringUtils.hasText(email) || !email.contains("@")) {
            return EMPTY_LIST;
        }
        final String domain = email.substring(email.indexOf('@') + 1);
        return activeProviders.stream().filter(provider -> doesEmailDomainMatchProvider(provider, domain, true)).collect(Collectors.toList());
    }

    protected static List<String> getProvidersForClient(ClientDetails client) {
        if (client==null) {
            return null;
        } else {
            return (List<String>) client.getAdditionalInformation().get(ClientConstants.ALLOWED_PROVIDERS);
        }
    }

    protected static List<String> getEmailDomain(IdentityProvider provider) {
        if (provider.getConfig()!=null) {
            return provider.getConfig().getEmailDomain();
        }
        return null;
    }


    protected static boolean doesEmailDomainMatchProvider(IdentityProvider provider, String domain, boolean explicit) {
        if (domain.length() > 255) {
            return false;
        }
        List<String> domainList = getEmailDomain(provider);
        List<String> wildcardList;
        wildcardList = domainList;
        if (!explicit) {
            if (UAA.equals(provider.getOriginKey())) {
                wildcardList = domainList == null ? Arrays.asList("*.*", "*.*.*", "*.*.*.*") : domainList;
            }
        }

        if (wildcardList == null) {
            return false;
        } else {
            return wildcardList.stream().anyMatch(pattern -> matchesEmailDomain(pattern, domain));
        }
    }

    // Each star matches one or more code points other than a dot or backslash. Use dynamic
    // programming to preserve the wildcard language without regex backtracking.
    private static boolean matchesEmailDomain(String pattern, String domain) {
        // Every literal and wildcard must consume at least one code point.
        if (pattern.codePointCount(0, pattern.length()) > domain.codePointCount(0, domain.length())) {
            return false;
        }
        int[] tokens = pattern.codePoints().toArray();
        boolean[] matches = new boolean[tokens.length + 1];
        matches[0] = true;
        for (int offset = 0; offset < domain.length();) {
            int character = domain.codePointAt(offset);
            offset += Character.charCount(character);
            boolean diagonal = matches[0];
            matches[0] = false;
            for (int i = 1; i <= tokens.length; i++) {
                boolean previous = matches[i];
                if (tokens[i - 1] == '*') {
                    matches[i] = character != '.' && character != '\\' && (diagonal || previous);
                } else {
                    matches[i] = diagonal && tokens[i - 1] == character;
                }
                diagonal = previous;
            }
        }
        return matches[tokens.length];
    }

}
