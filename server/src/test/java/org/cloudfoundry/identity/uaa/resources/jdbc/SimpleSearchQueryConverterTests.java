package org.cloudfoundry.identity.uaa.resources.jdbc;

import org.cloudfoundry.identity.uaa.resources.JoinAttributeNameMapper;
import org.cloudfoundry.identity.uaa.test.ModelTestUtils;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.util.MultiValueMap;

import java.util.Arrays;
import java.util.List;
import java.util.Map;

import static org.cloudfoundry.identity.uaa.util.AssertThrowsWithMessage.assertThrowsWithMessageThat;
import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.*;

class SimpleSearchQueryConverterTests {

    private SimpleSearchQueryConverter converter;

    @BeforeEach
    void setup() {
        converter = new SimpleSearchQueryConverter();
    }

    @Test
    void testQuery() {
        String query = ModelTestUtils.getResourceAsString(this.getClass(), "testQuery.scimFilter");

        String message =
                assertThrows(IllegalArgumentException.class, () -> converter.convert(query, null, false, "foo"))
                        .getMessage();

        // the SCIM 2 parser rejects this malformed filter at parse time
        assertThat(message, containsString("Invalid SCIM Filter"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "origin ne \"origin-value\"",
            "not (origin eq \"origin-value\")"
    })
    void negationOperatorsAreNotSupported(final String query) {
        assertThrows(IllegalArgumentException.class, () -> converter.convert(query, null, false, "foo"));
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "origin eq \"origin-value\" and externalGroup eq \"group-value\"",
            "externalGroup eq \"group-value\" and origin eq \"origin-value\""
    })
    void simpleValueExtract(final String query) {
        MultiValueMap<String, Object> result = converter.getFilterValues(query, Arrays.asList("origin", "externalGroup".toLowerCase()));
        assertNotNull(result);
        assertEquals(2, result.size());

        assertNotNull(result.get("origin"));
        assertEquals(1, result.get("origin").size());
        assertEquals("origin-value", result.get("origin").get(0));

        assertNotNull(result.get("externalGroup"));
        assertEquals(1, result.get("externalGroup").size());
        assertEquals("group-value", result.get("externalGroup").get(0));
    }

    @Test
    void invalidFilterAttribute() {
        String query = "origin eq \"origin-value\" and externalGroup eq \"group-value\"";

        assertThrowsWithMessageThat(IllegalArgumentException.class,
                () -> converter.getFilterValues(query, Arrays.asList("origin", "externalGroup")),
                is("Invalid filter attributes:externalGroup"));
    }

    @Test
    void invalidConditionalOr() {
        String query = "origin eq \"origin-value\" or externalGroup eq \"group-value\"";
        List<String> validAttributes = Arrays.asList("origin", "externalGroup".toLowerCase());
        assertThrowsWithMessageThat(IllegalArgumentException.class,
                () -> converter.getFilterValues(query, validAttributes),
                is("[or] operator is not supported."));
    }

    @Test
    void invalidConditionalPr() {
        String query = "origin eq \"origin-value\" and externalGroup pr";
        List<String> validAttributes = Arrays.asList("origin", "externalGroup".toLowerCase());
        assertThrowsWithMessageThat(IllegalArgumentException.class,
                () -> converter.getFilterValues(query, validAttributes),
                is("[pr] operator is not supported."));
    }

    @ParameterizedTest
    @ValueSource(strings = {"co", "sw", "ge", "gt", "lt", "le"})
    void invalidOperator(final String operator) {
        String query = "origin eq \"origin-value\" and externalGroup " + operator + " \"group-value\"";
        List<String> validAttributes = Arrays.asList("origin", "externalGroup".toLowerCase());
        assertThrowsWithMessageThat(IllegalArgumentException.class,
                () -> converter.getFilterValues(query, validAttributes),
                is("[" + operator + "] operator is not supported."));
    }

    @Test
    void testJoinName() {
        assertEquals("", converter.getJoinName());
        converter.setAttributeNameMapper(new JoinAttributeNameMapper("myTable"));
        assertEquals("myTable", converter.getJoinName());
    }

    @Test
    void testJoinFilterAttributes() {
        String query = "origin eq \"origin-value\" and id eq \"group-value\"";
        List<String> validAttributes = Arrays.asList("origin", "id".toLowerCase());
        JoinAttributeNameMapper joinAttributeNameMapper = new JoinAttributeNameMapper("prefix");
        converter.setAttributeNameMapper(joinAttributeNameMapper);
        Map filterValues = converter.getFilterValues(query, validAttributes);
        assertNotNull(filterValues);
        assertEquals("[origin-value]", filterValues.get("origin").toString());
        assertEquals("[group-value]", filterValues.get("id").toString());
        assertEquals("prefix.origin", converter.map("origin"));
        assertEquals("prefix.id", converter.map("id"));
        assertEquals("prefix", converter.getJoinName());
        assertEquals("origin", joinAttributeNameMapper.mapFromInternal("prefix.origin"));
    }
}
