package org.cloudfoundry.identity.uaa.scim.jdbc;

import org.cloudfoundry.identity.uaa.annotations.WithDatabaseContext;
import org.cloudfoundry.identity.uaa.resources.JoinAttributeNameMapper;
import org.cloudfoundry.identity.uaa.resources.jdbc.JdbcPagingListFactory;
import org.cloudfoundry.identity.uaa.resources.jdbc.LimitSqlAdapter;
import org.cloudfoundry.identity.uaa.resources.jdbc.SimpleSearchQueryConverter;
import org.cloudfoundry.identity.uaa.scim.ScimUser;
import org.cloudfoundry.identity.uaa.scim.exception.InvalidScimResourceException;
import org.cloudfoundry.identity.uaa.scim.exception.ScimResourceAlreadyExistsException;
import org.cloudfoundry.identity.uaa.util.TimeServiceImpl;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.cloudfoundry.identity.uaa.zone.JdbcIdentityZoneProvisioning;
import org.cloudfoundry.identity.uaa.zone.MultitenancyFixture;
import org.cloudfoundry.identity.uaa.zone.beans.IdentityZoneManager;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.InOrder;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.jdbc.core.namedparam.NamedParameterJdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.IllegalTransactionStateException;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;
import java.util.concurrent.BrokenBarrierException;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.inOrder;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

@WithDatabaseContext
class JdbcScimUserProvisioningUserLimitTests {

    private static final int MAX_USERS = 3;
    private static final int CONCURRENT_CREATES = 5;

    @Autowired
    private JdbcTemplate jdbcTemplate;

    @Autowired
    private NamedParameterJdbcTemplate namedJdbcTemplate;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private LimitSqlAdapter limitSqlAdapter;

    @Autowired
    private PlatformTransactionManager transactionManager;

    @Autowired
    private TransactionTemplate transactionTemplate;

    private JdbcIdentityZoneProvisioning zoneProvisioning;
    private IdentityZone zone;
    private JdbcScimUserProvisioning userProvisioning;
    private ExecutorService executor;

    @BeforeEach
    void setUp() {
        zoneProvisioning = new JdbcIdentityZoneProvisioning(jdbcTemplate);
        String zoneId = "user-limit-" + UUID.randomUUID().toString().substring(0, 8);
        zone = MultitenancyFixture.identityZone(zoneId, zoneId);
        zone.getConfig().getUserConfig().setMaxUsers(MAX_USERS);
        zoneProvisioning.create(zone);
        userProvisioning = newProvisioning(null);
        executor = Executors.newFixedThreadPool(CONCURRENT_CREATES);
    }

    @AfterEach
    void tearDown() {
        executor.shutdownNow();
        jdbcTemplate.update("delete from users where identity_zone_id = ?", zone.getId());
        jdbcTemplate.update("delete from identity_zone where id = ?", zone.getId());
    }

    @Test
    void concurrentCreates_whenOneSlotIsLeft_createExactlyOneUser() throws InterruptedException {
        createUsers(MAX_USERS - 1);
        JdbcScimUserProvisioning racingProvisioning = newProvisioning(new CyclicBarrier(CONCURRENT_CREATES));

        List<Future<ScimUser>> results = createConcurrently(racingProvisioning);

        assertThat(results).filteredOn(this::succeeded).hasSize(1);
        assertThat(results).filteredOn(result -> !succeeded(result)).hasSize(CONCURRENT_CREATES - 1)
                .allSatisfy(result -> assertThat(result).failsWithin(0, TimeUnit.SECONDS)
                        .withThrowableOfType(ExecutionException.class)
                        .havingCause()
                        .isInstanceOf(InvalidScimResourceException.class)
                        .withMessageContaining("The maximum allowed numbers of users: " + MAX_USERS));
        assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isEqualTo(MAX_USERS);
    }

    @Test
    void concurrentCreates_whenZoneHasNoUserLimit_allSucceed() throws InterruptedException {
        zone.getConfig().getUserConfig().setMaxUsers(-1);
        zoneProvisioning.update(zone);

        List<Future<ScimUser>> results = createConcurrently(userProvisioning);

        assertThat(results).allMatch(this::succeeded);
        assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isEqualTo(CONCURRENT_CREATES);
    }

    @Test
    void create_whenZoneHasUserLimit_createsUsersUpToLimitThenRejects() {
        createUsers(MAX_USERS);

        assertThatThrownBy(() -> userProvisioning.create(newUser(), zone.getId()))
                .isInstanceOf(InvalidScimResourceException.class)
                .hasMessageContaining("The maximum allowed numbers of users: " + MAX_USERS);
        assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isEqualTo(MAX_USERS);
    }

    @Test
    void create_whenZoneHasUserLimitAndUsernameExists_rejectsDuplicate() {
        ScimUser user = newUser();
        userProvisioning.create(user, zone.getId());

        assertThatThrownBy(() -> userProvisioning.create(user, zone.getId()))
                .isInstanceOf(ScimResourceAlreadyExistsException.class)
                .hasMessageContaining("Username already in use");
        assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isOne();
    }

    @Test
    void create_whenZoneHasUserLimitAndCallerTransactionRollsBack_leavesNoUser() {
        callerTransaction(TransactionDefinition.ISOLATION_READ_COMMITTED).executeWithoutResult(status -> {
            userProvisioning.create(newUser(), zone.getId());
            assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isOne();
            status.setRollbackOnly();
        });

        assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isZero();
    }

    @Test
    void create_whenZoneHasUserLimitAndCallerTransactionIsNotReadCommitted_rejectsBeforeInsert() {
        TransactionTemplate repeatableRead = callerTransaction(TransactionDefinition.ISOLATION_REPEATABLE_READ);

        assertThatThrownBy(() -> repeatableRead.executeWithoutResult(_ -> userProvisioning.create(newUser(), zone.getId())))
                .isInstanceOf(IllegalTransactionStateException.class)
                .hasMessageContaining("READ_COMMITTED");
        assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isZero();
    }

    @Test
    void concurrentCreates_inReadCommittedCallerTransactions_whenOneSlotIsLeft_createExactlyOneUser() throws InterruptedException {
        createUsers(MAX_USERS - 1);
        JdbcScimUserProvisioning racingProvisioning = newProvisioning(new CyclicBarrier(CONCURRENT_CREATES));
        TransactionTemplate readCommitted = callerTransaction(TransactionDefinition.ISOLATION_READ_COMMITTED);

        // each caller reads before the create, as the alias flow does before creating the alias user
        List<Future<ScimUser>> results = createConcurrently(() -> readCommitted.execute(_ -> {
            zoneProvisioning.retrieve(zone.getId());
            return racingProvisioning.create(newUser(), zone.getId());
        }));

        assertThat(results).filteredOn(this::succeeded).hasSize(1);
        assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isEqualTo(MAX_USERS);
    }

    @Test
    void create_whenZoneHasNoUserLimit_takesNoZoneLock() {
        zone.getConfig().getUserConfig().setMaxUsers(-1);
        zoneProvisioning.update(zone);
        JdbcTemplate spiedJdbcTemplate = spy(jdbcTemplate);
        JdbcScimUserProvisioning provisioning = newProvisioning(new NamedParameterJdbcTemplate(spiedJdbcTemplate), null);

        provisioning.create(newUser(), zone.getId());

        verify(spiedJdbcTemplate, never()).queryForList(eq(JdbcScimUserProvisioning.LOCK_ZONE_FOR_USER_LIMIT), eq(String.class), eq(zone.getId()));
        assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isOne();
    }

    @Test
    void create_whenZoneHasUserLimit_takesZoneLock() {
        JdbcTemplate spiedJdbcTemplate = spy(jdbcTemplate);
        JdbcScimUserProvisioning provisioning = newProvisioning(new NamedParameterJdbcTemplate(spiedJdbcTemplate), null);

        provisioning.create(newUser(), zone.getId());

        verify(spiedJdbcTemplate).queryForList(eq(JdbcScimUserProvisioning.LOCK_ZONE_FOR_USER_LIMIT), eq(String.class), eq(zone.getId()));
        assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isOne();
    }

    @Test
    void create_withAliasInAnotherLimitedZone_locksZonesInSameOrderFromEitherSide() {
        String otherZoneId = "alias-limit-" + UUID.randomUUID().toString().substring(0, 8);
        IdentityZone otherZone = MultitenancyFixture.identityZone(otherZoneId, otherZoneId);
        otherZone.getConfig().getUserConfig().setMaxUsers(MAX_USERS);
        zoneProvisioning.create(otherZone);
        try {
            JdbcTemplate spiedJdbcTemplate = spy(jdbcTemplate);
            JdbcScimUserProvisioning provisioning = newProvisioning(new NamedParameterJdbcTemplate(spiedJdbcTemplate), null);
            ScimUser first = newUser();
            first.setAliasZid(otherZoneId);
            provisioning.create(first, zone.getId());

            ScimUser second = newUser();
            second.setAliasZid(zone.getId());
            provisioning.create(second, otherZoneId);

            String lowerZoneId = zone.getId().compareTo(otherZoneId) < 0 ? zone.getId() : otherZoneId;
            String higherZoneId = zone.getId().compareTo(otherZoneId) < 0 ? otherZoneId : zone.getId();
            InOrder locks = inOrder(spiedJdbcTemplate);
            for (int i = 0; i < 2; i++) {
                locks.verify(spiedJdbcTemplate).queryForList(JdbcScimUserProvisioning.LOCK_ZONE_FOR_USER_LIMIT, String.class, lowerZoneId);
                locks.verify(spiedJdbcTemplate).queryForList(JdbcScimUserProvisioning.LOCK_ZONE_FOR_USER_LIMIT, String.class, higherZoneId);
            }
        } finally {
            jdbcTemplate.update("delete from users where identity_zone_id = ?", otherZoneId);
            jdbcTemplate.update("delete from identity_zone where id = ?", otherZoneId);
        }
    }

    @Test
    void create_whenZoneHasUserLimitAndZoneIsNotStored_rejectsBeforeInsert() {
        String unstoredZoneId = "unstored-" + UUID.randomUUID().toString().substring(0, 8);
        IdentityZone unstoredZone = MultitenancyFixture.identityZone(unstoredZoneId, unstoredZoneId);
        unstoredZone.getConfig().getUserConfig().setMaxUsers(MAX_USERS);
        JdbcScimUserProvisioning provisioning = newProvisioning(namedJdbcTemplate, unstoredZone, null);

        assertThatThrownBy(() -> provisioning.create(newUser(), unstoredZoneId))
                .isInstanceOf(InvalidScimResourceException.class)
                .hasMessage("Invalid identity zone id: " + unstoredZoneId);
        assertThat(userProvisioning.getUsersCountForZone(unstoredZoneId)).isZero();
    }

    @Test
    void create_afterFailedCreateInZoneWithUserLimit_releasesZoneLock() {
        ScimUser user = newUser();
        userProvisioning.create(user, zone.getId());
        assertThatThrownBy(() -> userProvisioning.create(user, zone.getId()))
                .isInstanceOf(ScimResourceAlreadyExistsException.class);

        // another thread would block on the zone row if the failed create had kept it locked
        Future<ScimUser> next = executor.submit(() -> userProvisioning.create(newUser(), zone.getId()));

        assertThat(next).succeedsWithin(Duration.ofSeconds(10));
        assertThat(userProvisioning.getUsersCountForZone(zone.getId())).isEqualTo(2);
    }

    private TransactionTemplate callerTransaction(int isolationLevel) {
        TransactionTemplate template = new TransactionTemplate(transactionManager);
        template.setIsolationLevel(isolationLevel);
        return template;
    }

    private boolean succeeded(Future<ScimUser> result) {
        return result.state() == Future.State.SUCCESS;
    }

    private List<Future<ScimUser>> createConcurrently(JdbcScimUserProvisioning provisioning) throws InterruptedException {
        return createConcurrently(() -> provisioning.create(newUser(), zone.getId()));
    }

    private List<Future<ScimUser>> createConcurrently(Callable<ScimUser> create) throws InterruptedException {
        List<Callable<ScimUser>> creates = new ArrayList<>();
        for (int i = 0; i < CONCURRENT_CREATES; i++) {
            creates.add(create);
        }
        return executor.invokeAll(creates, 30, TimeUnit.SECONDS);
    }

    private void createUsers(int count) {
        for (int i = 0; i < count; i++) {
            userProvisioning.create(newUser(), zone.getId());
        }
    }

    private ScimUser newUser() {
        String userName = "user-" + UUID.randomUUID();
        ScimUser user = new ScimUser(null, userName, "Given", "Family");
        user.addEmail(userName + "@example.com");
        user.setPassword(passwordEncoder.encode("password"));
        return user;
    }

    private JdbcScimUserProvisioning newProvisioning(CyclicBarrier afterCount) {
        return newProvisioning(namedJdbcTemplate, afterCount);
    }

    private JdbcScimUserProvisioning newProvisioning(NamedParameterJdbcTemplate namedJdbcTemplate, CyclicBarrier afterCount) {
        return newProvisioning(namedJdbcTemplate, IdentityZone.getUaa(), afterCount);
    }

    private JdbcScimUserProvisioning newProvisioning(NamedParameterJdbcTemplate namedJdbcTemplate, IdentityZone currentZone,
            CyclicBarrier afterCount) {
        IdentityZoneManager zoneManager = mock(IdentityZoneManager.class);
        when(zoneManager.getCurrentIdentityZone()).thenReturn(currentZone);
        SimpleSearchQueryConverter joinConverter = new SimpleSearchQueryConverter();
        joinConverter.setAttributeNameMapper(new JoinAttributeNameMapper("u"));
        return new CountBarrierScimUserProvisioning(
                namedJdbcTemplate,
                new JdbcPagingListFactory(namedJdbcTemplate, limitSqlAdapter),
                passwordEncoder,
                zoneManager,
                zoneProvisioning,
                new SimpleSearchQueryConverter(),
                joinConverter,
                transactionTemplate,
                afterCount
        );
    }

    /**
     * Waits after counting the zone's users until every concurrent create has counted, or until the
     * wait times out, so that the creates check the limit at the same time when nothing serializes them.
     */
    private static class CountBarrierScimUserProvisioning extends JdbcScimUserProvisioning {

        private final CyclicBarrier afterCount;

        CountBarrierScimUserProvisioning(
                NamedParameterJdbcTemplate namedJdbcTemplate,
                JdbcPagingListFactory pagingListFactory,
                PasswordEncoder passwordEncoder,
                IdentityZoneManager identityZoneManager,
                JdbcIdentityZoneProvisioning jdbcIdentityZoneProvisioning,
                SimpleSearchQueryConverter queryConverter,
                SimpleSearchQueryConverter joinConverter,
                TransactionTemplate transactionTemplate,
                CyclicBarrier afterCount
        ) {
            super(namedJdbcTemplate, pagingListFactory, passwordEncoder, identityZoneManager,
                    jdbcIdentityZoneProvisioning, queryConverter, joinConverter, new TimeServiceImpl(), false,
                    transactionTemplate);
            this.afterCount = afterCount;
        }

        @Override
        public int getUsersCountForZone(String zoneId) {
            int count = super.getUsersCountForZone(zoneId);
            if (afterCount != null) {
                try {
                    afterCount.await(1, TimeUnit.SECONDS);
                } catch (BrokenBarrierException | TimeoutException _) {
                    // another create is holding the zone lock; continue on our own
                } catch (InterruptedException _) {
                    Thread.currentThread().interrupt();
                }
            }
            return count;
        }
    }
}
