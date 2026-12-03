package org.cloudfoundry.identity.uaa.util;

import org.cloudfoundry.identity.uaa.test.ModelTestUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.Timeout;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.NullAndEmptySource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.security.core.GrantedAuthority;

import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Properties;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class UaaStringUtilsTest {

    private Map<String, Object> map;
    private Properties properties;

    @BeforeEach
    void setUp() {
        map = new HashMap<>();
        map.put("test.password", "password");
        map.put("test.signing-key", "signing-key");
        map.put("test.secret", "secret");
        map.put("password", "password");
        map.put("signing-key", "signing-key");
        map.put("secret", "secret");
        map.put("serviceproviderkey", "key");

        properties = new Properties();
        for (String key : map.keySet()) {
            properties.put(key, map.get(key));
        }

        Map<String, Object> submap = new HashMap<>(map);
        map.put("submap", submap);
    }

    @Test
    void nonNull() {
        assertThat(UaaStringUtils.nonNull()).isNull();
        assertThat(UaaStringUtils.nonNull((String) null)).isNull();
        assertThat(UaaStringUtils.nonNull(null, null)).isNull();
        assertThat(UaaStringUtils.nonNull("7")).isEqualTo("7");
        assertThat(UaaStringUtils.nonNull(null, "6")).isEqualTo("6");
        assertThat(UaaStringUtils.nonNull(null, null, "5")).isEqualTo("5");
        assertThat(UaaStringUtils.nonNull(null, null, "1", "2")).isEqualTo("1");
        assertThat(UaaStringUtils.nonNull(null, null, null, "2")).isEqualTo("2");
    }

    @Test
    void replace_zone_variables() {
        replaceZoneVariables(IdentityZone.getUaa());
        IdentityZone zone = ModelTestUtils.identityZone("otherId", "otherDomain");
        replaceZoneVariables(zone);
    }

    @Test
    void camelToUnderscore() {
        assertThat(UaaStringUtils.camelToUnderscore("testCamelCase")).isEqualTo("test_camel_case");
        assertThat(UaaStringUtils.camelToUnderscore("testcamelcase")).isEqualTo("testcamelcase");
        assertThat(UaaStringUtils.camelToUnderscore("test_camel_case")).isEqualTo("test_camel_case");
        assertThat(UaaStringUtils.camelToUnderscore("test_Camel_Case")).isEqualTo("test_camel_case");
    }

    @Test
    void getErrorName() {
        assertThat(UaaStringUtils.getErrorName(new IllegalArgumentException())).isEqualTo("illegal_argument");
        assertThat(UaaStringUtils.getErrorName(new NullPointerException())).isEqualTo("null_pointer");
    }

    @Test
    void hidePasswords() {
        Map<String, ?> result = UaaStringUtils.hidePasswords(map);
        checkPasswords(result);

        map.put("fail", "reason");
        result = UaaStringUtils.hidePasswords(map);
        assertThat(map).containsEntry("fail", "reason");
        result.remove("fail");
        checkPasswords(result);

        Properties presult = UaaStringUtils.hidePasswords(properties);
        checkPasswords(new HashMap(presult));

        properties.put("fail", "reason");
        presult = UaaStringUtils.hidePasswords(properties);
        assertThat(presult).containsEntry("fail", "reason");
        presult.remove("fail");
        checkPasswords(new HashMap(presult));
    }

    @Test
    void escapeRegExCharacters() {
        assertThat(matches(UaaStringUtils.escapeRegExCharacters(".*"), ".*")).isTrue();
        assertThat(matches(UaaStringUtils.escapeRegExCharacters(".*"), ".some other string")).isFalse();
        assertThat(matches(UaaStringUtils.escapeRegExCharacters("x"), "x")).isTrue();
        assertThat(matches(UaaStringUtils.escapeRegExCharacters("x*x"), "x*x")).isTrue();
        assertThat(UaaStringUtils.escapeRegExCharacters("\\")).isEqualTo("\\\\");
        assertThat(UaaStringUtils.escapeRegExCharacters("[")).isEqualTo("\\[");
    }

    @Test
    void constructSimpleWildcardPattern() {
        assertThat(UaaStringUtils.constructSimpleWildcardPattern("space.*.developer")).isEqualTo("space\\.[^\\\\.]+\\.developer");
        assertThat(UaaStringUtils.constructSimpleWildcardPattern("space.developer")).isEqualTo("space\\.developer");
    }

    @Test
    void containsWildcard() {
        assertThat(UaaStringUtils.containsWildcard("space.*.developer")).isTrue();
        assertThat(UaaStringUtils.containsWildcard("*.developer")).isTrue();
        assertThat(UaaStringUtils.containsWildcard("space.*")).isTrue();
        assertThat(UaaStringUtils.containsWildcard("space.developer")).isFalse();
        assertThat(UaaStringUtils.containsWildcard("space.*.*.developer")).isTrue();
        assertThat(UaaStringUtils.containsWildcard("*")).isTrue();
        assertThat(UaaStringUtils.containsWildcard(null)).isFalse();
    }

    @Test
    void constructWildcards() {
        assertThat(UaaStringUtils.constructWildcards(List.of())).isEmpty();
        assertThat(UaaStringUtils.constructWildcards(List.of("any"))).doesNotContain(Pattern.compile("any"));
    }

    @Test
    void constructSimpleWildcardPattern_matches() {
        String s1 = "space.*.developer";
        String p1 = UaaStringUtils.constructSimpleWildcardPattern(s1);
        String[] matching = new String[]{
                "space.1.developer",
                "space.13242323423423423.developer",
        };
        String[] notmatching = new String[]{
                "space.1",
                "space.1.",
                ".1.developer",
                "1.developer",
                "space.1.developers",
                "spaces.1.developer",
                "space.1.developer.test",
                "test.space.1.developer",
                "space.13242323423423423..developer",
                "space...13242323423423423...developer",
        };
        for (String m : matching) {
            String msg = "Testing [" + m + "] against [" + s1 + "]";
            assertThat(matches(p1, m)).as(msg).isTrue();
        }
        for (String n : notmatching) {
            String msg = "Testing [" + n + "] against [" + s1 + "]";
            assertThat(matches(p1, n)).as(msg).isFalse();
        }
    }

    @Test
    void constructSimpleWildcardPattern_includeRegExInWildcardPattern() {
        String s1 = "space.*.deve.*loper";
        String p1 = UaaStringUtils.constructSimpleWildcardPattern(s1);
        String[] notmatching = new String[]{
                "space.1.developer",
                "space.13242323423423423.developer",
                "space.1",
                "space.1.",
                ".1.developer",
                "1.developer",
                "space.1.developers",
                "spaces.1.developer",
                "space.1.developer.test",
                "test.space.1.developer",
                "space.13242323423423423..developer",
                "space...13242323423423423...developer",
        };
        for (String n : notmatching) {
            String msg = "Testing [" + n + "] against [" + s1 + "]";
            assertThat(matches(p1, n)).as(msg).isFalse();
        }
    }

    @Test
    void constructSimpleWildcardPattern_beginningWildcardPattern() {
        String s1 = "*.*.developer";
        String p1 = UaaStringUtils.constructSimpleWildcardPattern(s1);
        String[] matching = new String[]{
                "space.1.developer",
                "space.13242323423423423.developer",
        };
        String[] notmatching = new String[]{
                "space.1",
                "space.1.",
                ".1.developer",
                "1.developer",
                "space.1.developers",
                "space.1.developer.test",
                "test.space.1.developer",
                "space.13242323423423423..developer",
                "space...13242323423423423...developer",
        };
        for (String m : matching) {
            String msg = "Testing [" + m + "] against [" + s1 + "]";
            assertThat(matches(p1, m)).as(msg).isTrue();
        }
        for (String n : notmatching) {
            String msg = "Testing [" + n + "] against [" + s1 + "]";
            assertThat(matches(p1, n)).as(msg).isFalse();
        }
    }

    @Test
    void constructSimpleWildcardPattern_allWildcardPattern() {
        String s1 = "*.*.*";
        String p1 = UaaStringUtils.constructSimpleWildcardPattern(s1);
        String[] matching = new String[]{
                "space.1.developer",
                "space.13242323423423423.developer",
        };
        String[] notmatching = new String[]{
                "space.1",
                "space.1.",
                ".1.developer",
                "1.developer",
                "space.1.developers.",
                "space.1.developer.test",
                "test.space.1.developer",
                "space.13242323423423423..developer",
                "space...13242323423423423...developer",
        };
        for (String m : matching) {
            String msg = "Testing [" + m + "] against [" + s1 + "]";
            assertThat(matches(p1, m)).as(msg).isTrue();
        }
        for (String n : notmatching) {
            String msg = "Testing [" + n + "] against [" + s1 + "]";
            assertThat(matches(p1, n)).as(msg).isFalse();
        }
    }

    @ParameterizedTest(name = "[{index}] \"{0}\" matches \"{1}\"")
    @CsvSource(delimiter = '|', value = {
            // the GitLab CI sub claim, wildcard on the branch component
            "project_path:g/r:ref_type:branch:ref:* | project_path:g/r:ref_type:branch:ref:main",
            // '**' crosses '/', so a branch that contains one still matches
            "project_path:g/r:ref_type:branch:ref:** | project_path:g/r:ref_type:branch:ref:feature/nested",
            "project_path:g/r:ref_type:branch:ref:** | project_path:g/r:ref_type:branch:ref:release/1.0",
            // a '.' in the branch name must not break the match
            "project_path:g/r:ref_type:branch:ref:* | project_path:g/r:ref_type:branch:ref:release-1.0",
            // the GitHub Actions sub claim
            "repo:octo-org/octo-repo:ref:refs/heads/* | repo:octo-org/octo-repo:ref:refs/heads/demo-branch",
            "repo:octo-org/octo-repo:environment:*   | repo:octo-org/octo-repo:environment:Production",
            // several wildcards in one pattern, the repo bound to a single path component
            "project_path:mygroup/*:ref_type:branch:ref:** | project_path:mygroup/anyrepo:ref_type:branch:ref:main",
            // a wildcard may match an empty segment
            "a:b:* | a:b:",
            "ref:** | ref:",
            // overlapping wildcards and literals require considering more than one match position
            "ref:*ab | ref:aab",
            "ref:*a*b | ref:aaab",
            "ref:**/* | ref:a/b/c",
            "ref:*/** | ref:a/b/c",
            "ref:**a*b | ref:x/aab",
            "ref:*****b | ref:a/b",
            // Unicode literals and wildcard matches use whole code points
            "ref:🌻*🌻 | ref:🌻branch🌻",
            "ref:* | ref:🌻",
            // regex metacharacters remain literal
            "a[b]+(c).\\d:* | a[b]+(c).\\d:x",
    })
    void matchesComponentWildcard_matches(String pattern, String subject) {
        assertThat(UaaStringUtils.matchesComponentWildcard(pattern, subject))
                .as("[%s] should match [%s]", subject, pattern)
                .isTrue();
    }

    @ParameterizedTest(name = "[{index}] \"{0}\" does not match \"{1}\"")
    @CsvSource(delimiter = '|', value = {
            // a wildcard must stay inside its own segment and not swallow further components
            "project_path:g/r:ref_type:branch:ref:* | project_path:g/r:ref_type:branch:ref:main:evil",
            "a:b:*                                  | a:b:x:y",
            // a wildcard earlier in the claim must not authorise a different group
            "project_path:mygroup/*:ref_type:branch:ref:** | project_path:evilgroup/r:ref_type:branch:ref:main",
            // a single '*' must not span '/', so it cannot swallow both org and repository
            "repo:*:ref:refs/heads/main | repo:evilorg/evilrepo:ref:refs/heads/main",
            // nor may it reach into a nested subgroup
            "project_path:mygroup/*:ref_type:branch:ref:** | project_path:mygroup/sub/evil:ref_type:branch:ref:main",
            // a literal prefix must not admit a longer group of which it is a prefix
            "project_path:mygroup*:ref:* | project_path:mygroupEVIL/r:ref:main",
            // '**' still may not cross the ':' claim separator
            "project_path:g/r:ref_type:branch:ref:** | project_path:g/r:ref_type:branch:ref:main:evil",
            // '.' is a literal, not a regex wildcard
            "a.b:* | aXb:c",
            // the pattern is anchored at both ends, so no prefix or suffix may be added
            "a:b:*    | zzza:b:main",
            "a:b:main | a:b:mainX",
            // regex metacharacters in the pattern are literals
            "a+:* | aaa:x",
            "a[b]c:* | abc:x",
            // a later single wildcard must not cross '/' even after an earlier double wildcard
            "ref:**a*b | ref:a/x/b",
            "ref:*/* | ref:a/b/c",
            "ref:*****b | ref:a:b",
    })
    void matchesComponentWildcard_doesNotMatch(String pattern, String subject) {
        assertThat(UaaStringUtils.matchesComponentWildcard(pattern, subject))
                .as("[%s] should not match [%s]", subject, pattern)
                .isFalse();
    }

    @Test
    void matchesComponentWildcard_alternationIsALiteral() {
        String pattern = "a(b|c):*";
        assertThat(UaaStringUtils.matchesComponentWildcard(pattern, "ab:x")).isFalse();
        assertThat(UaaStringUtils.matchesComponentWildcard(pattern, "ac:x")).isFalse();
        assertThat(UaaStringUtils.matchesComponentWildcard(pattern, "a(b|c):x")).isTrue();
    }

    @ParameterizedTest
    @CsvSource({"'', '', true", "*, '', true", "**, '', true", "a, '', false", "'', a, false"})
    void matchesComponentWildcard_emptyInputs(String pattern, String subject, boolean expected) {
        assertThat(UaaStringUtils.matchesComponentWildcard(pattern, subject)).isEqualTo(expected);
    }

    @ParameterizedTest
    @ValueSource(strings = {"ref:*a*a*a*a*b", "ref:**a**a*b", "ref:*****b"})
    @Timeout(value = 5, threadMode = Timeout.ThreadMode.SEPARATE_THREAD)
    void matchesComponentWildcard_rejectsLongNearMatchInBoundedTime(String pattern) {
        String subject = "ref:" + "a".repeat(100_000) + "c";

        assertThat(UaaStringUtils.matchesComponentWildcard(pattern, subject)).isFalse();
    }

    @Test
    void convertISO8859_1_to_UTF_8() {
        String s = new String(new char[]{'a', '\u0000'});
        String a = UaaStringUtils.convertISO8859_1_to_UTF_8(s);
        assertThat(a).isEqualTo(s);
        assertThat(a.toCharArray()[1]).isEqualTo('\u0000');
        assertThat(UaaStringUtils.convertISO8859_1_to_UTF_8(null)).isNull();
    }

    @Test
    void retainAllMatches() {
        assertThat(UaaStringUtils.retainAllMatches(
                Arrays.asList("saml.group.1",
                        "saml.group.2",
                        "saml.group1.3"),
                Collections.singletonList("saml.group.1")
        )).contains("saml.group.1");

        assertThat(UaaStringUtils.retainAllMatches(
                Arrays.asList("saml.group.1",
                        "saml.group.2",
                        "saml.group1.3"),
                Collections.singletonList("saml.group.*")
        )).contains("saml.group.1", "saml.group.2");

        assertThat(UaaStringUtils.retainAllMatches(
                Arrays.asList("saml.group.1",
                        "saml.group.2",
                        "saml.group1.3",
                        "saml.group1.3.1"),
                Collections.singletonList("saml.group*.*")
        )).contains("saml.group.1", "saml.group.2", "saml.group1.3", "saml.group1.3.1");

        assertThat(UaaStringUtils.retainAllMatches(
                Arrays.asList("saml-group-1",
                        "saml-group-2",
                        "saml-group1-3"),
                Collections.singletonList("saml-group-*")
        )).contains("saml-group-1", "saml-group-2");

        assertThat(UaaStringUtils.retainAllMatches(
                Arrays.asList("saml-group-1",
                        "saml-group-2",
                        "saml-group1-3"),
                Collections.singletonList("saml-*-*")
        )).contains("saml-group-1", "saml-group-2", "saml-group1-3");

        assertThat(UaaStringUtils.retainAllMatches(
                Arrays.asList("saml-group-1",
                        "saml-group-2",
                        "saml-group1-3"),
                Collections.singletonList("saml-*")
        )).contains("saml-group-1", "saml-group-2", "saml-group1-3");

        assertThat(UaaStringUtils.retainAllMatches(
                Arrays.asList("saml.group.1",
                        "saml.group.2",
                        "saml.group1.3"),
                Collections.singletonList("saml.grou*.*")
        )).contains("saml.group.1", "saml.group.2", "saml.group1.3");

        assertThat(UaaStringUtils.retainAllMatches(
                Arrays.asList("saml.group.1",
                        "saml.group.2",
                        "saml.group1.3"),
                Collections.singletonList("saml.*.1")
        )).contains("saml.group.1");

        assertThat(UaaStringUtils.retainAllMatches(
                Arrays.asList("saml.group.1",
                        "saml.group.2",
                        "saml.group1.3"),
                Collections.singletonList("*.group.*")
        )).contains("saml.group.1", "saml.group.2");

        assertThat(UaaStringUtils.retainAllMatches(
                Arrays.asList("saml.group.1",
                        "saml.group.2",
                        "saml.group1.3"),
                Collections.singletonList("saml.group*1*")
        )).contains("saml.group.1", "saml.group1.3");
    }

    @Test
    void toJsonString() {
        assertThat(UaaStringUtils.toJsonString("Y1sPgF\"Yj4xYZ\"")).isEqualTo("Y1sPgF\\\"Yj4xYZ\\\"");
        assertThat(UaaStringUtils.toJsonString(null)).isNull();
        assertThat(UaaStringUtils.toJsonString("")).isEmpty();
    }

    @Test
    void getAuthoritiesFromStrings() {
        List<? extends GrantedAuthority> authorities = UaaStringUtils.getAuthoritiesFromStrings(null);
        assertThat(authorities).isEqualTo(Collections.emptyList());
        assertThat(UaaStringUtils.getStringsFromAuthorities(null)).isEmpty();
        authorities = UaaStringUtils.getAuthoritiesFromStrings(Collections.singletonList("uaa.user"));
        assertThat(UaaStringUtils.getStringsFromAuthorities(authorities)).hasSameElementsAs(Set.of("uaa.user"));
    }

    @ParameterizedTest
    @NullAndEmptySource
    void getCleanedUserControlString_returnsNullForNullOrEmptyInput(String input) {
        assertThat(UaaStringUtils.getCleanedUserControlString(input)).isNull();
        assertThat(UaaStringUtils.getCleanedUserControlString(input, "")).isNull();
    }

    @ParameterizedTest
    @ValueSource(chars = {
            '\0', '\b', '\t', '\n', '\u000B', '\f', '\r', '\u001B', '\u007F', '\u0085', '\u009B', '\u2028', '\u2029', '\u202E'
    })
    void getCleanedUserControlString_replacesControlCharactersAndSeparators(char character) {
        String input = "before" + character + "after";

        assertThat(UaaStringUtils.getCleanedUserControlString(input)).isEqualTo("before_after");
        assertThat(UaaStringUtils.getCleanedUserControlString(input, "-")).isEqualTo("before-after");
        assertThat(UaaStringUtils.getCleanedUserControlString(input, "")).isEqualTo("beforeafter");
    }

    @ParameterizedTest
    @ValueSource(strings = {"text with spaces", "/Users/Jörg", "/Users/用户", "/Users/😀", "/Users/%E2%80%A8"})
    void getCleanedUserControlString_preservesPrintableCharacters(String input) {
        assertThat(UaaStringUtils.getCleanedUserControlString(input)).isEqualTo(input);
        assertThat(UaaStringUtils.getCleanedUserControlString(input, "")).isEqualTo(input);
    }

    @Test
    void getHostIfArgIsURL() {
        assertThat(UaaStringUtils.getHostIfArgIsURL("string")).isEqualTo("string");
        assertThat(UaaStringUtils.getHostIfArgIsURL("http://host/path")).isEqualTo("host");
    }

    @Test
    void containsIgnoreCase() {
        assertThat(UaaStringUtils.containsIgnoreCase(Arrays.asList("one", "two"), "one")).isTrue();
        assertThat(UaaStringUtils.containsIgnoreCase(Arrays.asList("one", "two"), "any")).isFalse();
    }

    @ParameterizedTest
    @NullAndEmptySource
    void isNullOrEmpty_ShouldReturnTrue(final String input) {
        assertThat(UaaStringUtils.isNullOrEmpty(input)).isTrue();
    }

    @ParameterizedTest
    @NullAndEmptySource
    void isNotEmpty_ShouldReturnFalse(final String input) {
        assertThat(UaaStringUtils.isNotEmpty(input)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {" ", "  ", "\t", "\n", "abc"})
    void isNullOrEmpty_ShouldReturnFalse(final String input) {
        assertThat(UaaStringUtils.isNullOrEmpty(input)).isFalse();
    }

    @Test
    void getMapFromProperties() {
        Properties props = new Properties();
        props.put("pre.key", "value");
        Map<String, Object> objectMap = UaaStringUtils.getMapFromProperties(props, "pre.");
        assertThat(objectMap).containsEntry("key", "value")
                .doesNotContainKey("pre.key");
    }

    @Test
    void getSafeParameterValue() {
        assertThat(UaaStringUtils.getSafeParameterValue(new String[]{"test"})).isEqualTo("test");
        assertThat(UaaStringUtils.getSafeParameterValue(new String[]{"  "})).isEmpty();
        assertThat(UaaStringUtils.getSafeParameterValue(new String[]{})).isEmpty();
        assertThat(UaaStringUtils.getSafeParameterValue(null)).isEmpty();
    }

    @Test
    void getArrayDefaultValue() {
        assertThat(UaaStringUtils.getValuesOrDefaultValue(Set.of("1", "2"), "1").stream().sorted().toList()).containsExactlyElementsOf(Stream.of("1", "2").sorted().toList());
        assertThat(UaaStringUtils.getValuesOrDefaultValue(Set.of(), "1")).containsExactlyElementsOf(List.of("1"));
        assertThat(UaaStringUtils.getValuesOrDefaultValue(null, "1")).containsExactlyElementsOf(List.of("1"));
    }

    @Test
    void validateInput() {
        assertThat(UaaStringUtils.getValidatedString("foo")).isEqualTo("foo");
    }

    @ParameterizedTest
    @ValueSource(strings = {"\0", "", "\t", "\n", "\r"})
    void alertOnInvlidInput(String input) {
        assertThatThrownBy(() -> UaaStringUtils.getValidatedString(input))
                .isInstanceOf(IllegalArgumentException.class);
    }

    private static void replaceZoneVariables(IdentityZone zone) {
        String s = "https://{zone.subdomain}.domain.com/z/{zone.id}?id={zone.id}&domain={zone.subdomain}";
        String expect = "https://%s.domain.com/z/%s?id=%s&domain=%s".formatted(zone.getSubdomain(), zone.getId(), zone.getId(), zone.getSubdomain());
        assertThat(UaaStringUtils.replaceZoneVariables(s, zone)).isEqualTo(expect);
    }

    private static void checkPasswords(Map<String, ?> map) {
        for (String key : map.keySet()) {
            Object value = map.get(key);
            if (value instanceof String) {
                assertThat(value).isEqualTo("#");
            } else if (value instanceof Map map1) {
                checkPasswords(map1);
            }
        }
    }

    private static boolean matches(String pattern, String value) {
        Pattern p = Pattern.compile(pattern);
        Matcher m = p.matcher(value);
        return m.matches();
    }
}
