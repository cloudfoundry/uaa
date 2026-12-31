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
package org.cloudfoundry.identity.uaa.login;

import org.cloudfoundry.identity.uaa.oauth.provider.ClientDetails;
import org.cloudfoundry.identity.uaa.provider.ClientRegistrationException;
import org.cloudfoundry.identity.uaa.zone.MultitenantClientServices;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.server.ResponseStatusException;
import org.springframework.web.util.UriComponents;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.Locale;
import java.util.Map;
import java.util.Set;

import static org.springframework.util.StringUtils.hasText;

/**
 * The session pages are loaded in a hidden iframe of a browser application, which sends them messages. A page reports
 * the state of the user only to a sender whose origin equals messageOrigin, a parameter that the framing page chooses
 * itself. They are therefore served only for the origin of a redirect URI that is registered for the client.
 */
@Controller
public class SessionController {

    private static final Map<String, Integer> DEFAULT_PORTS = Map.of("http", 80, "https", 443);

    private final MultitenantClientServices clientDetailsService;

    public SessionController(final @Qualifier("jdbcClientDetailsService") MultitenantClientServices clientDetailsService) {
        this.clientDetailsService = clientDetailsService;
    }

    @RequestMapping("/session")
    public String session(Model model, @RequestParam String clientId, @RequestParam String messageOrigin) {
        // We need to maintain this version of the session page to continue compatibility with the
        // original version of uaa-singular.
        return page("session", model, clientId, messageOrigin);
    }

    @RequestMapping("/session_management")
    public String sessionManagement(Model model, @RequestParam String clientId, @RequestParam String messageOrigin) {
        return page("session_management", model, clientId, messageOrigin);
    }

    private String page(String view, Model model, String clientId, String messageOrigin) {
        if (!isOriginOfARegisteredRedirectUri(clientId, messageOrigin)) {
            // the same answer for an unknown client and for an origin that is not registered
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST);
        }
        model.addAttribute("clientId", clientId);
        model.addAttribute("messageOrigin", messageOrigin);
        return view;
    }

    private boolean isOriginOfARegisteredRedirectUri(String clientId, String messageOrigin) {
        String origin = originOf(messageOrigin, true);
        if (origin == null) {
            return false;
        }
        ClientDetails client;
        try {
            client = clientDetailsService.loadClientByClientId(clientId);
        } catch (ClientRegistrationException _) {
            return false;
        }
        Set<String> redirectUris = client.getRegisteredRedirectUri();
        return redirectUris != null && redirectUris.stream().anyMatch(uri -> origin.equals(originOf(uri, false)));
    }

    /**
     * The origin of a URL as scheme://host[:port], in lower case and without the default port of the scheme. Null when
     * the URL has no scheme or no host, has a wildcard in the host, or is not valid. With bareOrigin the URL must be
     * nothing but an origin: no user info, path, query or fragment.
     */
    private static String originOf(String url, boolean bareOrigin) {
        try {
            UriComponents uri = UriComponentsBuilder.fromUriString(url).build();
            if (!hasText(uri.getScheme()) || !hasText(uri.getHost()) || uri.getHost().contains("*")) {
                return null;
            }
            if (bareOrigin && (uri.getUserInfo() != null || hasText(uri.getPath()) || uri.getQuery() != null || uri.getFragment() != null)) {
                return null;
            }
            String scheme = uri.getScheme().toLowerCase(Locale.ROOT);
            int port = uri.getPort();
            boolean defaultPort = port == -1 || Integer.valueOf(port).equals(DEFAULT_PORTS.get(scheme));
            return scheme + "://" + uri.getHost().toLowerCase(Locale.ROOT) + (defaultPort ? "" : ":" + port);
        } catch (IllegalArgumentException _) {
            return null;
        }
    }
}
