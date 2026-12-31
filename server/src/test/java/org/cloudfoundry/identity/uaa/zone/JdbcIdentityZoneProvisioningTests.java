package org.cloudfoundry.identity.uaa.zone;

import org.assertj.core.api.InstanceOfAssertFactories;
import org.cloudfoundry.identity.uaa.annotations.WithDatabaseContext;
import org.cloudfoundry.identity.uaa.audit.event.EntityDeletedEvent;
import org.cloudfoundry.identity.uaa.oauth.common.util.RandomValueStringGenerator;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;

import java.util.List;
import java.util.Locale;

import static org.assertj.core.api.Assertions.*;

@WithDatabaseContext
class JdbcIdentityZoneProvisioningTests {

    private JdbcIdentityZoneProvisioning jdbcIdentityZoneProvisioning;
    private RandomValueStringGenerator randomValueStringGenerator;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @BeforeEach
    void setUp() {
        jdbcIdentityZoneProvisioning = new JdbcIdentityZoneProvisioning(jdbcTemplate);
        randomValueStringGenerator = new RandomValueStringGenerator(8);
        jdbcTemplate.execute("delete from identity_zone where id != 'uaa'");
    }

    @Test
    void delete_zone() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());
        identityZone.setConfig(new IdentityZoneConfiguration(new TokenPolicy(3600, 7200)));

        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);
        assertThat(jdbcTemplate.queryForObject("select count(*) from identity_zone where id = ?", Integer.class, new Object[]{createdIdZone.getId()})).isOne();
        jdbcIdentityZoneProvisioning.onApplicationEvent(new EntityDeletedEvent<>(identityZone, null, IdentityZoneHolder.getCurrentZoneId()));
        assertThat(jdbcTemplate.queryForObject("select count(*) from identity_zone where id = ?", Integer.class, new Object[]{createdIdZone.getId()})).isZero();
    }

    @Test
    void cannot_delete_uaa_zone() {
        assertThat(jdbcTemplate.queryForObject("select count(*) from identity_zone where id = ?", Integer.class, new Object[]{IdentityZone.getUaaZoneId()})).isOne();
        jdbcIdentityZoneProvisioning.onApplicationEvent(new EntityDeletedEvent<>(IdentityZone.getUaa(), null, IdentityZoneHolder.getCurrentZoneId()));
        assertThat(jdbcTemplate.queryForObject("select count(*) from identity_zone where id = ?", Integer.class, new Object[]{IdentityZone.getUaaZoneId()})).isOne();
    }

    @Test
    void createIdentityZone() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());
        identityZone.setConfig(new IdentityZoneConfiguration(new TokenPolicy(3600, 7200)));

        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);

        assertThat(createdIdZone.getId()).isEqualTo(identityZone.getId());
        assertThat(createdIdZone.getSubdomain()).isEqualTo(identityZone.getSubdomain());
        assertThat(createdIdZone.getName()).isEqualTo(identityZone.getName());
        assertThat(createdIdZone.getDescription()).isEqualTo(identityZone.getDescription());
        assertThat(createdIdZone.getConfig().getTokenPolicy().getAccessTokenValidity()).isEqualTo(3600);
        assertThat(createdIdZone.getConfig().getTokenPolicy().getRefreshTokenValidity()).isEqualTo(7200);
        assertThat(createdIdZone.isActive()).isTrue();
    }

    @Test
    void createIdentityZoneSubdomainBecomesLowerCase() {
        String subdomain = randomValueStringGenerator.generate().toUpperCase();
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), subdomain);
        identityZone.setId(randomValueStringGenerator.generate());

        identityZone.setSubdomain(subdomain);
        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);

        assertThat(createdIdZone.getId()).isEqualTo(identityZone.getId());
        assertThat(createdIdZone.getSubdomain()).isEqualTo(subdomain.toLowerCase());
        assertThat(createdIdZone.getName()).isEqualTo(identityZone.getName());
        assertThat(createdIdZone.getDescription()).isEqualTo(identityZone.getDescription());
    }

    @Test
    void null_subdomain() {
        assertThatThrownBy(() -> jdbcIdentityZoneProvisioning.retrieveBySubdomain(null)).asInstanceOf(InstanceOfAssertFactories.throwable(EmptyResultDataAccessException.class));
    }

    @ParameterizedTest
    @ValueSource(strings = {"tr-TR", "az-AZ"})
    @ResourceLock(Resources.LOCALE)
    void createUpdateAndRetrieveSubdomain_withNonEnglishLocale_usesAsciiLowercase(String languageTag) {
        Locale originalLocale = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag(languageTag));
            IdentityZone zone = MultitenancyFixture.identityZone("locale-zone", "i-zone");
            zone.setSubdomain("I-ZONE");

            IdentityZone created = jdbcIdentityZoneProvisioning.create(zone);
            assertThat(created.getSubdomain()).isEqualTo("i-zone");
            assertThat(jdbcIdentityZoneProvisioning.retrieveBySubdomain("I-ZONE").getId())
                    .isEqualTo(zone.getId());
            assertThat(jdbcIdentityZoneProvisioning.retrieveBySubdomain("i-zone").getId())
                    .isEqualTo(zone.getId());

            created.setSubdomain("UPDATED-I-ZONE");
            IdentityZone updated = jdbcIdentityZoneProvisioning.update(created);
            assertThat(updated.getSubdomain()).isEqualTo("updated-i-zone");
            assertThat(jdbcIdentityZoneProvisioning.retrieveBySubdomain("UPDATED-I-ZONE").getId())
                    .isEqualTo(zone.getId());
            assertThat(jdbcIdentityZoneProvisioning.retrieveBySubdomain("updated-i-zone").getId())
                    .isEqualTo(zone.getId());
        } finally {
            Locale.setDefault(originalLocale);
        }
    }

    @Test
    @ResourceLock(Resources.LOCALE)
    void retrieveLegacySubdomain_withTurkishLocale_findsExplicitNonAsciiName() {
        IdentityZone zone = MultitenancyFixture.identityZone("legacy-locale-zone", "legacy");
        jdbcIdentityZoneProvisioning.create(zone);
        // Simulate a subdomain persisted by the pre-validation code under a Turkish locale.
        jdbcTemplate.update("update identity_zone set subdomain = ? where id = ?", "ı-zone", zone.getId());

        Locale originalLocale = Locale.getDefault();
        try {
            Locale.setDefault(Locale.forLanguageTag("tr-TR"));

            assertThat(jdbcIdentityZoneProvisioning.retrieveBySubdomain("ı-zone").getId()).isEqualTo(zone.getId());
        } finally {
            Locale.setDefault(originalLocale);
        }
    }

    @Test
    void updateIdentityZone() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());

        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);

        assertThat(createdIdZone.getId()).isEqualTo(identityZone.getId());
        assertThat(createdIdZone.getSubdomain()).isEqualTo(identityZone.getSubdomain());
        assertThat(createdIdZone.getName()).isEqualTo(identityZone.getName());
        assertThat(createdIdZone.getDescription()).isEqualTo(identityZone.getDescription());

        String newDomain = new RandomValueStringGenerator().generate();
        createdIdZone.setSubdomain(newDomain);
        createdIdZone.setDescription("new desc");
        createdIdZone.setName("new name");
        IdentityZone updatedIdZone = jdbcIdentityZoneProvisioning.update(createdIdZone);

        assertThat(updatedIdZone.getId()).isEqualTo(createdIdZone.getId());
        assertThat(updatedIdZone.getSubdomain()).isEqualTo(createdIdZone.getSubdomain().toLowerCase());
        assertThat(updatedIdZone.getName()).isEqualTo(createdIdZone.getName());
        assertThat(updatedIdZone.getDescription()).isEqualTo(createdIdZone.getDescription());
        assertThat(updatedIdZone.isActive()).isEqualTo(createdIdZone.isActive());
    }

    @Test
    void updateIdentityZoneSubDomainIsLowerCase() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());

        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);

        assertThat(createdIdZone.getId()).isEqualTo(identityZone.getId());
        assertThat(createdIdZone.getSubdomain()).isEqualTo(identityZone.getSubdomain());
        assertThat(createdIdZone.getName()).isEqualTo(identityZone.getName());
        assertThat(createdIdZone.getDescription()).isEqualTo(identityZone.getDescription());

        String newDomain = new RandomValueStringGenerator().generate();
        createdIdZone.setSubdomain(newDomain.toUpperCase());
        createdIdZone.setDescription("new desc");
        createdIdZone.setName("new name");
        IdentityZone updatedIdZone = jdbcIdentityZoneProvisioning.update(createdIdZone);

        assertThat(updatedIdZone.getId()).isEqualTo(createdIdZone.getId());
        assertThat(updatedIdZone.getSubdomain()).isEqualTo(createdIdZone.getSubdomain().toLowerCase());
        assertThat(updatedIdZone.getName()).isEqualTo(createdIdZone.getName());
        assertThat(updatedIdZone.getDescription()).isEqualTo(createdIdZone.getDescription());
    }

    @Test
    void createIdentityZoneInactive() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());
        identityZone.setActive(false);

        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);

        assertThat(createdIdZone.isActive()).isFalse();
    }

    @Test
    void updateIdentityZoneSetInactive() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());

        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);

        assertThat(createdIdZone.isActive()).isTrue();

        createdIdZone.setActive(false);
        IdentityZone updatedIdZone = jdbcIdentityZoneProvisioning.update(createdIdZone);

        assertThat(updatedIdZone.isActive()).isFalse();
    }

    @Test
    void deleteInactiveIdentityZone() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());
        identityZone.setActive(false);
        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);

        int deletedZones = jdbcIdentityZoneProvisioning.deleteByIdentityZone(createdIdZone.getId());

        assertThat(deletedZones).isOne();
    }

    @Test
    void updateNonExistentIdentityZone() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());
        assertThatThrownBy(() -> jdbcIdentityZoneProvisioning.update(identityZone)).asInstanceOf(InstanceOfAssertFactories.throwable(ZoneDoesNotExistsException.class));
    }

    @Test
    void createDuplicateIdentityZone() {
        IdentityZone identityZone = MultitenancyFixture.identityZone("there-can-be-only-one", "there-can-be-only-one");
        identityZone.setId(randomValueStringGenerator.generate());
        jdbcIdentityZoneProvisioning.create(identityZone);
        assertThatThrownBy(() -> jdbcIdentityZoneProvisioning.create(identityZone)).isInstanceOf(ZoneAlreadyExistsException.class);
    }

    @Test
    void createDuplicateIdentityZoneSubdomain() {
        IdentityZone identityZone = MultitenancyFixture.identityZone("there-can-be-only-one", "there-can-be-only-one");
        identityZone.setId(randomValueStringGenerator.generate());
        jdbcIdentityZoneProvisioning.create(identityZone);
        assertThatThrownBy(() -> {
            identityZone.setId(new RandomValueStringGenerator().generate());
            jdbcIdentityZoneProvisioning.create(identityZone);
        }).isInstanceOf(ZoneAlreadyExistsException.class);
    }

    @Test
    void getIdentityZone() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());
        jdbcIdentityZoneProvisioning.create(identityZone);

        IdentityZone retrievedIdZone = jdbcIdentityZoneProvisioning.retrieve(identityZone.getId());

        assertThat(retrievedIdZone.getId()).isEqualTo(identityZone.getId());
        assertThat(retrievedIdZone.getSubdomain()).isEqualTo(identityZone.getSubdomain());
        assertThat(retrievedIdZone.getName()).isEqualTo(identityZone.getName());
        assertThat(retrievedIdZone.getDescription()).isEqualTo(identityZone.getDescription());
        assertThat(retrievedIdZone.getConfig().getTokenPolicy().getAccessTokenValidity()).isEqualTo(identityZone.getConfig().getTokenPolicy().getAccessTokenValidity());
        assertThat(retrievedIdZone.getConfig().getTokenPolicy().getRefreshTokenValidity()).isEqualTo(identityZone.getConfig().getTokenPolicy().getRefreshTokenValidity());
        assertThat(retrievedIdZone.isActive()).isTrue();
    }

    @Test
    void getAllIdentityZones() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());
        jdbcIdentityZoneProvisioning.create(identityZone);

        List<IdentityZone> identityZones = jdbcIdentityZoneProvisioning.retrieveAll();

        assertThat(identityZones)
                .hasSize(2)
                .contains(identityZone);
    }

    @Test
    void retrievesStablePagesIncludingInactiveZones() {
        IdentityZone second = MultitenancyFixture.identityZone("page-b", "page-b");
        second.setActive(false);
        jdbcIdentityZoneProvisioning.create(second);
        jdbcIdentityZoneProvisioning.create(MultitenancyFixture.identityZone("page-a", "page-a"));

        assertThat(jdbcIdentityZoneProvisioning.retrievePage(0, 2))
                .extracting(IdentityZone::getId).containsExactly("page-a", "page-b");
        assertThat(jdbcIdentityZoneProvisioning.retrievePage(2, 2))
                .extracting(IdentityZone::getId).containsExactly(IdentityZone.getUaaZoneId());
        assertThat(jdbcIdentityZoneProvisioning.retrievePage(3, 2)).isEmpty();
    }

    @Test
    void getIdentityZoneBySubdomain() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());
        jdbcIdentityZoneProvisioning.create(identityZone);

        IdentityZone retrievedIdZone = jdbcIdentityZoneProvisioning.retrieveBySubdomain(identityZone.getSubdomain());

        assertThat(retrievedIdZone.getId()).isEqualTo(identityZone.getId());
        assertThat(retrievedIdZone.getSubdomain()).isEqualTo(identityZone.getSubdomain());
        assertThat(retrievedIdZone.getName()).isEqualTo(identityZone.getName());
        assertThat(retrievedIdZone.getDescription()).isEqualTo(identityZone.getDescription());
        assertThat(retrievedIdZone.getConfig().getTokenPolicy().getAccessTokenValidity()).isEqualTo(identityZone.getConfig().getTokenPolicy().getAccessTokenValidity());
        assertThat(retrievedIdZone.getConfig().getTokenPolicy().getRefreshTokenValidity()).isEqualTo(identityZone.getConfig().getTokenPolicy().getRefreshTokenValidity());
        assertThat(retrievedIdZone.isActive()).isTrue();
    }

    @Test
    void getInactiveIdentityZoneFails() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());
        identityZone.setActive(false);

        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);

        try {
            jdbcIdentityZoneProvisioning.retrieve(createdIdZone.getId());
            fail("Able to retrieve inactive zone.");
        } catch (ZoneDoesNotExistsException e) {
            assertThat(e.getMessage()).contains(createdIdZone.getId());
        }
    }

    @Test
    void getInactiveIdentityZoneIgnoringActiveFlag() {
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setId(randomValueStringGenerator.generate());
        identityZone.setActive(false);

        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);

        IdentityZone retrievedIdZone = jdbcIdentityZoneProvisioning.retrieveIgnoreActiveFlag(createdIdZone.getId());

        assertThat(retrievedIdZone.getId()).isEqualTo(identityZone.getId());
        assertThat(retrievedIdZone.getSubdomain()).isEqualTo(identityZone.getSubdomain());
        assertThat(retrievedIdZone.getName()).isEqualTo(identityZone.getName());
        assertThat(retrievedIdZone.getDescription()).isEqualTo(identityZone.getDescription());
        assertThat(retrievedIdZone.getConfig().getTokenPolicy().getAccessTokenValidity()).isEqualTo(identityZone.getConfig().getTokenPolicy().getAccessTokenValidity());
        assertThat(retrievedIdZone.getConfig().getTokenPolicy().getRefreshTokenValidity()).isEqualTo(identityZone.getConfig().getTokenPolicy().getRefreshTokenValidity());
        assertThat(retrievedIdZone.isActive()).isFalse();
    }

    @Test
    void identityZoneRetrieveZoneIdNull() {
        assertThatThrownBy(() -> jdbcIdentityZoneProvisioning.retrieve(null)).asInstanceOf(InstanceOfAssertFactories.throwable(ZoneDoesNotExistsException.class));
        assertThatThrownBy(() -> jdbcIdentityZoneProvisioning.retrieveIgnoreActiveFlag(null)).asInstanceOf(InstanceOfAssertFactories.throwable(ZoneDoesNotExistsException.class));
    }

    @Test
    void identityZoneUpdateSubDomainSame() {
        String subDomain = randomValueStringGenerator.generate();
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), subDomain);
        identityZone.setConfig(null);
        IdentityZone identityZone2 = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());

        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);
        IdentityZone createdIdZone2 = jdbcIdentityZoneProvisioning.create(identityZone2);

        assertThat(createdIdZone2.getSubdomain()).isNotEqualTo(createdIdZone.getSubdomain());
        createdIdZone2.setConfig(null);
        createdIdZone2.setSubdomain(subDomain);
        assertThatThrownBy(() -> jdbcIdentityZoneProvisioning.update(createdIdZone2)).asInstanceOf(InstanceOfAssertFactories.throwable(ZoneAlreadyExistsException.class));
    }

    @Test
    void createIdentityZoneInvalidZoneConfigResetConfigIntialValues() {
        String zoneId = randomValueStringGenerator.generate();
        IdentityZone identityZone = MultitenancyFixture.identityZone(randomValueStringGenerator.generate(), randomValueStringGenerator.generate());
        identityZone.setConfig(new IdentityZoneConfiguration(new TokenPolicy(3600, 7200)));
        IdentityZone createdIdZone = jdbcIdentityZoneProvisioning.create(identityZone);
        assertThat(createdIdZone).isNotNull();
        assertThat(createdIdZone.getConfig()).isNotNull();
        assertThat(createdIdZone.getConfig().getTokenPolicy().getAccessTokenValidity()).isEqualTo(3600);
        // corrupt the config entry
        jdbcTemplate.update("update identity_zone set config=? where id=?", "invalid", identityZone.getId());
        // retrieve zone again
        createdIdZone = jdbcIdentityZoneProvisioning.retrieve(identityZone.getId());
        assertThat(createdIdZone).isNotNull();
        assertThat(createdIdZone.getConfig()).isNotNull();
        assertThat(createdIdZone.getConfig().getTokenPolicy().getAccessTokenValidity()).isEqualTo(-1);
    }
}
