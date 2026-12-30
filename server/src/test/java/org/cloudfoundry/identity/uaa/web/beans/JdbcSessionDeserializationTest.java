package org.cloudfoundry.identity.uaa.web.beans;

import org.cloudfoundry.identity.uaa.UaaProperties;
import org.cloudfoundry.identity.uaa.annotations.WithDatabaseContext;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.ApplicationContext;
import org.springframework.context.annotation.AnnotationConfigApplicationContext;
import org.springframework.core.env.MapPropertySource;
import org.springframework.core.serializer.support.SerializingConverter;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.datasource.DataSourceTransactionManager;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.context.SecurityContextImpl;
import org.springframework.session.Session;
import org.springframework.session.SessionRepository;

import javax.sql.DataSource;
import java.io.IOException;
import java.io.ObjectInputStream;
import java.io.Serial;
import java.io.Serializable;
import java.nio.charset.StandardCharsets;
import java.util.Collections;
import java.util.Map;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

@WithDatabaseContext
class JdbcSessionDeserializationTest {

    private static final String SPRING_SECURITY_CONTEXT = "SPRING_SECURITY_CONTEXT";
    private static final String OTHER_ATTRIBUTE = "other";

    @Autowired
    private ApplicationContext applicationContext;

    @Autowired
    private DataSource dataSource;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    private AnnotationConfigApplicationContext sessionContext;
    private SessionRepository<Session> repository;
    private String sessionId;

    @BeforeEach
    @SuppressWarnings("unchecked")
    void setUp() {
        sessionContext = new AnnotationConfigApplicationContext();
        sessionContext.setParent(applicationContext);
        sessionContext.getEnvironment().getPropertySources()
                .addFirst(new MapPropertySource("session", Map.of("servlet.session-store", "database")));
        sessionContext.registerBean("sessionTransactionManager", DataSourceTransactionManager.class,
                () -> new DataSourceTransactionManager(dataSource));
        sessionContext.registerBean(UaaProperties.Servlet.class, () -> new UaaProperties.Servlet(
                new UaaProperties.SessionCookie(true, -1), 1800, Collections.emptyList()));
        sessionContext.register(UaaJdbcSessionConfig.class);
        sessionContext.refresh();
        repository = sessionContext.getBean(SessionRepository.class);

        Session session = repository.createSession();
        session.setAttribute(SPRING_SECURITY_CONTEXT,
                new SecurityContextImpl(new UsernamePasswordAuthenticationToken("user", "password")));
        session.setAttribute(OTHER_ATTRIBUTE, "value");
        repository.save(session);
        sessionId = session.getId();
    }

    @AfterEach
    void tearDown() {
        repository.deleteById(sessionId);
        sessionContext.close();
    }

    @ParameterizedTest
    @ValueSource(booleans = {true, false})
    void attributeThatCannotBeDeserializedIsAbsentUntilSetAgain(boolean classExists) {
        replaceSecurityContextBytes(incompatibleSecurityContext(classExists));

        Session session = repository.findById(sessionId);

        assertThat(session.<Object>getAttribute(SPRING_SECURITY_CONTEXT)).isNull();
        assertThat(session.<String>getAttribute(OTHER_ATTRIBUTE)).isEqualTo("value");

        SecurityContextImpl newContext =
                new SecurityContextImpl(new UsernamePasswordAuthenticationToken("again", "password"));
        session.setAttribute(SPRING_SECURITY_CONTEXT, newContext);
        repository.save(session);

        assertThat(repository.findById(sessionId).<SecurityContextImpl>getAttribute(SPRING_SECURITY_CONTEXT))
                .isEqualTo(newContext);
    }

    @Test
    void otherDeserializationFailuresArePropagated() {
        replaceSecurityContextBytes(serialize(new FailsOnRead()));

        Session session = repository.findById(sessionId);

        assertThatThrownBy(() -> session.getAttribute(SPRING_SECURITY_CONTEXT))
                .hasRootCauseInstanceOf(IllegalStateException.class);
    }

    private void replaceSecurityContextBytes(byte[] bytes) {
        assertThat(jdbcTemplate.update("UPDATE SPRING_SESSION_ATTRIBUTES SET ATTRIBUTE_BYTES = ? WHERE ATTRIBUTE_NAME = ?",
                bytes, SPRING_SECURITY_CONTEXT)).isPositive();
    }

    private static byte[] incompatibleSecurityContext(boolean classExists) {
        byte[] bytes = serialize(new SecurityContextImpl());
        String className = SecurityContextImpl.class.getName();
        int start = new String(bytes, StandardCharsets.ISO_8859_1).indexOf(className);
        int changed = classExists ? start + className.length() : start + className.length() - 1;
        bytes[changed] ^= 1;
        return bytes;
    }

    private static byte[] serialize(Object value) {
        return new SerializingConverter().convert(value);
    }

    private static final class FailsOnRead implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        @Serial
        private void readObject(ObjectInputStream stream) throws IOException, ClassNotFoundException {
            throw new IllegalStateException("unrelated");
        }
    }
}
