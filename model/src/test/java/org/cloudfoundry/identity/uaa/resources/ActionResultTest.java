package org.cloudfoundry.identity.uaa.resources;

import org.junit.jupiter.api.Test;
import tools.jackson.databind.DeserializationFeature;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;

import static org.assertj.core.api.Assertions.assertThat;

class ActionResultTest {

    // A response can carry more than status and message: a change of the jwt configuration of a client adds kids,
    // jwks_uri and jwt_creds. A reader with a mapper that fails on unknown properties still reads status and message.
    @Test
    void isReadFromAResponseWithMoreFieldsByAMapperThatFailsOnUnknownProperties() {
        ObjectMapper strictMapper = JsonMapper.builder().enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES).build();

        ActionResult result = strictMapper.readValue(
                "{\"status\":\"ok\",\"message\":\"done\",\"kids\":[\"key-1\"],\"jwks_uri\":\"https://keys.example.com\"}",
                ActionResult.class);

        assertThat(result).isEqualTo(new ActionResult("ok", "done"));
    }
}
