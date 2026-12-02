package org.cloudfoundry.identity.uaa.mock.token;

import jakarta.servlet.http.HttpSession;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthentication;
import org.cloudfoundry.identity.uaa.authentication.UaaAuthenticationDetails;
import org.cloudfoundry.identity.uaa.authentication.UaaPrincipal;
import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.extensions.EnabledIfZonePathsEnabled;
import org.cloudfoundry.identity.uaa.mock.util.MockMvcUtils;
import org.cloudfoundry.identity.uaa.mock.util.ZoneResolutionMode;
import org.cloudfoundry.identity.uaa.oauth.common.util.OAuth2Utils;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.user.UaaAuthority;
import org.cloudfoundry.identity.uaa.util.SessionUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.IdentityZoneHolder;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.EnumSource;
import org.springframework.http.HttpMethod;
import org.springframework.http.MediaType;
import org.springframework.mock.web.MockHttpSession;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.test.web.servlet.MvcResult;
import org.springframework.test.web.servlet.request.MockHttpServletRequestBuilder;
import org.springframework.web.util.UriComponentsBuilder;

import java.util.Collections;
import java.util.HashSet;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.SoftAssertions.assertSoftly;
import static org.cloudfoundry.identity.uaa.oauth.token.TokenConstants.GRANT_TYPE_AUTHORIZATION_CODE;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

// A code of the authorization code grant is redeemed at the token endpoint of the zone that issued it, and only there.
// The zone is resolved by the subdomain of the host, or by the path /z/{subdomain}.
@EnabledIfZonePathsEnabled
class AuthorizationCodeZoneMockMvcTests extends AbstractTokenMockMvcTests {

    // Another zone has a client with the same id, and its operator knows the secret of that client.
    @ParameterizedTest
    @EnumSource(ZoneResolutionMode.class)
    void aCodeIssuedInTheDefaultZoneIsNotRedeemedInAnotherZone(ZoneResolutionMode mode) throws Exception {
        String clientId = "authcode" + generator.generate();
        setUpClients(clientId, "uaa.user", "uaa.user", GRANT_TYPE_AUTHORIZATION_CODE, true, TEST_REDIRECT_URI,
                Collections.singletonList(OriginKeys.UAA));
        String code = issueCode(mode, "", IdentityZone.getUaa(), clientId);

        String subdomain = "codezone" + generator.generate().toLowerCase();
        setUpZoneWithClient(subdomain, clientId);

        MvcResult inOtherZone = mockMvc.perform(redeemCode(mode, subdomain, clientId, code)).andReturn();
        MvcResult inDefaultZone = mockMvc.perform(redeemCode(mode, "", clientId, code)).andReturn();
        String bodyInOtherZone = inOtherZone.getResponse().getContentAsString();

        assertSoftly(softly -> {
            softly.assertThat(inOtherZone.getResponse().getStatus()).as("status in the other zone").isEqualTo(400);
            softly.assertThat(bodyInOtherZone).as("body in the other zone").contains("\"error\":\"invalid_grant\"");
            softly.assertThat(inDefaultZone.getResponse().getStatus()).as("status in the zone that issued the code")
                    .isEqualTo(200);
        });
    }

    @ParameterizedTest
    @EnumSource(ZoneResolutionMode.class)
    void aCodeIsRedeemedOnceInTheZoneThatIssuedIt(ZoneResolutionMode mode) throws Exception {
        String clientId = "authcode" + generator.generate();
        String subdomain = "codezone" + generator.generate().toLowerCase();
        IdentityZone zone = setUpZoneWithClient(subdomain, clientId);
        String code = issueCode(mode, subdomain, zone, clientId);

        MvcResult first = mockMvc.perform(redeemCode(mode, subdomain, clientId, code)).andReturn();
        MvcResult second = mockMvc.perform(redeemCode(mode, subdomain, clientId, code)).andReturn();
        String bodyOfFirst = first.getResponse().getContentAsString();

        assertSoftly(softly -> {
            softly.assertThat(first.getResponse().getStatus()).as("first redemption").isEqualTo(200);
            softly.assertThat(bodyOfFirst).as("body of the first redemption").contains("\"access_token\"");
            softly.assertThat(second.getResponse().getStatus()).as("second redemption").isEqualTo(400);
        });
    }

    private IdentityZone setUpZoneWithClient(String subdomain, String clientId) {
        IdentityZone zone = setupIdentityZone(subdomain);
        IdentityZoneHolder.set(zone);
        try {
            setupIdentityProvider(OriginKeys.UAA);
            setUpClients(clientId, "uaa.user", "uaa.user", GRANT_TYPE_AUTHORIZATION_CODE, true, TEST_REDIRECT_URI,
                    Collections.singletonList(OriginKeys.UAA));
        } finally {
            IdentityZoneHolder.clear();
        }
        return zone;
    }

    // Signs a new user of the zone in and asks the authorize endpoint of the zone for a code.
    private String issueCode(ZoneResolutionMode mode, String subdomain, IdentityZone zone, String clientId) throws Exception {
        MockHttpSession session;
        IdentityZoneHolder.set(zone);
        try {
            ScimUser user = setUpUser(jdbcScimUserProvisioning, jdbcScimGroupMembershipManager, jdbcScimGroupProvisioning,
                    "authcodeuser" + generator.generate(), "uaa.user", OriginKeys.UAA, zone.getId());
            session = authenticatedSession(user, mode, subdomain);
        } finally {
            IdentityZoneHolder.clear();
        }

        String location = mockMvc.perform(mode.createRequestBuilder(subdomain, HttpMethod.GET, "/oauth/authorize")
                        .session(session)
                        .param(OAuth2Utils.RESPONSE_TYPE, "code")
                        .param(OAuth2Utils.STATE, generator.generate())
                        .param(OAuth2Utils.CLIENT_ID, clientId))
                .andExpect(status().isFound())
                .andReturn().getResponse().getHeader("Location");
        String code = UriComponentsBuilder.fromUriString(location).build().getQueryParams().getFirst("code");
        assertThat(code).isNotBlank();
        return code;
    }

    private MockHttpServletRequestBuilder redeemCode(ZoneResolutionMode mode, String subdomain, String clientId, String code) {
        return mode.createRequestBuilder(subdomain, HttpMethod.POST, "/oauth/token")
                .contentType(MediaType.APPLICATION_FORM_URLENCODED)
                .accept(MediaType.APPLICATION_JSON)
                .param(OAuth2Utils.GRANT_TYPE, GRANT_TYPE_AUTHORIZATION_CODE)
                .param(OAuth2Utils.CLIENT_ID, clientId)
                .param("client_secret", SECRET)
                .param("code", code);
    }

    private MockHttpSession authenticatedSession(ScimUser user, ZoneResolutionMode mode, String subdomain) {
        MockHttpSession session = new MockHttpSession();
        UaaPrincipal principal = new UaaPrincipal(user.getId(), user.getUserName(), user.getPrimaryEmail(), OriginKeys.UAA,
                "", IdentityZoneHolder.get().getId());
        UaaAuthentication authentication = new UaaAuthentication(principal, UaaAuthority.USER_AUTHORITIES,
                new UaaAuthenticationDetails(false, "clientId", OriginKeys.ORIGIN, "sessionId"));
        authentication.setAuthenticationMethods(new HashSet<>(List.of("pwd")));
        HttpSession zoneSession = MockMvcUtils.getZoneSession(session, mode, subdomain);
        SessionUtils.setPasswordChangeRequired(zoneSession, false);
        zoneSession.setAttribute(HttpSessionSecurityContextRepository.SPRING_SECURITY_CONTEXT_KEY,
                new MockMvcUtils.MockSecurityContext(authentication));
        return session;
    }
}
