package org.cloudfoundry.identity.uaa.oauth.beans;

import org.cloudfoundry.identity.uaa.db.DatabaseUrlModifier;
import org.cloudfoundry.identity.uaa.user.JdbcUaaUserDatabase;
import org.cloudfoundry.identity.uaa.util.TimeService;
import org.cloudfoundry.identity.uaa.util.beans.DbUtils;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;

import java.sql.SQLException;

@Configuration
public class OauthEndpointBeanConfiguration {

    @Autowired
    @Qualifier("timeService")
    TimeService timeService;

    @Autowired
    IdentityZoneManager identityZoneManager;

    @Autowired
    JdbcTemplate jdbcTemplate;

    @Autowired
    @Qualifier("useCaseInsensitiveQueries")
    boolean caseInsensitive;

    @Autowired
    DatabaseUrlModifier databaseUrlModifier;

    @Autowired
    DbUtils dbUtils;

    @Bean("userDatabase")
    JdbcUaaUserDatabase userDatabase() throws SQLException {
        return new JdbcUaaUserDatabase(
                jdbcTemplate,
                timeService,
                caseInsensitive,
                identityZoneManager,
                databaseUrlModifier,
                dbUtils
        );
    }
}
