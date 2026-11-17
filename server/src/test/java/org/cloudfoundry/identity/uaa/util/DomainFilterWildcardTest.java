package org.cloudfoundry.identity.uaa.util;

import org.cloudfoundry.identity.uaa.constants.OriginKeys;
import org.cloudfoundry.identity.uaa.provider.IdentityProvider;
import org.cloudfoundry.identity.uaa.provider.LdapIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.UaaIdentityProviderDefinition;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;

import java.util.Arrays;
import java.util.Collections;
import java.util.List;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;

class DomainFilterWildcardTest {
    private LdapIdentityProviderDefinition definition;
    private IdentityProvider provider;

    @BeforeEach
    void setUp() {
        definition = new LdapIdentityProviderDefinition();
        provider = new IdentityProvider().setActive(true).setType(OriginKeys.LDAP)
                .setOriginKey(OriginKeys.LDAP).setConfig(definition);
    }

    @ParameterizedTest(name = "pattern [{0}], domain [{1}]")
    @MethodSource("emailDomainWildcardCases")
    void emailDomainMatchingPreservesWildcardRegexSemantics(String pattern, String domain) {
        definition.setEmailDomain(Collections.singletonList(pattern));
        boolean expected = UaaStringUtils.constructWildcards(Collections.singletonList(pattern)).iterator().next().matcher(domain).matches();
        assertThat(DomainFilter.doesEmailDomainMatchProvider(provider, domain, true)).isEqualTo(expected);
    }

    static Stream<Arguments> emailDomainWildcardCases() {
        List<String> patterns = Arrays.asList("", "*", "**", "a*b", "*.org", "a**b", "a.b", "a\\b", "😀*", "[x]*");
        List<String> domains = Arrays.asList("", "a", "ab", "axb", "axxb", "a.b", "a\\b", "x.org", ".org", "😀x", "[x]y");
        return patterns.stream().flatMap(pattern -> domains.stream().map(domain -> Arguments.of(pattern, domain)));
    }

    @Test
    @Timeout(2)
    void pathologicalEmailDomainWildcardDoesNotBacktrack() {
        definition.setEmailDomain(Collections.singletonList("*a*a*a*a*a"));
        assertThat(DomainFilter.filter(Collections.singletonList(provider), null, "user@" + "xa".repeat(5), false))
                .containsExactly(provider);
        assertThat(DomainFilter.filter(Collections.singletonList(provider), null, "user@" + "a".repeat(200) + "b", false)).isEmpty();
    }

    @Test
    void rejectsEmailDomainsLongerThan255Characters() {
        definition.setEmailDomain(Collections.singletonList("*"));
        assertThat(DomainFilter.doesEmailDomainMatchProvider(provider, "a".repeat(255), true)).isTrue();
        assertThat(DomainFilter.doesEmailDomainMatchProvider(provider, "a".repeat(256), true)).isFalse();
    }

    @Test
    void overlongDomainsDoNotMatchAnyProvider() {
        definition.setEmailDomain(Collections.singletonList("*"));
        LdapIdentityProviderDefinition otherDefinition = new LdapIdentityProviderDefinition();
        otherDefinition.setEmailDomain(Collections.singletonList("*a*a*a*a*a"));
        IdentityProvider other = new IdentityProvider().setActive(true).setType(OriginKeys.LDAP)
                .setOriginKey("other").setConfig(otherDefinition);
        assertThat(DomainFilter.filter(Arrays.asList(provider, other), null, "user@" + "a".repeat(256), false)).isEmpty();
    }

    @Test
    void patternLongerThanDomainCannotMatch() {
        definition.setEmailDomain(Collections.singletonList("*".repeat(10000)));
        assertThat(DomainFilter.doesEmailDomainMatchProvider(provider, "example.com", true)).isFalse();
    }
    @Test
    void supplementaryCharactersCountAsTwoUtf16Units() {
        definition.setEmailDomain(Collections.singletonList("*"));
        String domain = "😀".repeat(127) + "a";
        assertThat(DomainFilter.doesEmailDomainMatchProvider(provider, domain, true)).isTrue();
        assertThat(DomainFilter.doesEmailDomainMatchProvider(provider, domain + "b", true)).isFalse();
    }

    @Test
    void overlongDomainDoesNotUseUaaFallback() {
        IdentityProvider uaa = new IdentityProvider().setActive(true).setType(OriginKeys.UAA)
                .setOriginKey(OriginKeys.UAA).setConfig(new UaaIdentityProviderDefinition(null, null));
        assertThat(DomainFilter.filter(Collections.singletonList(uaa), null,
                "user@" + "a".repeat(256), true)).isEmpty();
    }

}
