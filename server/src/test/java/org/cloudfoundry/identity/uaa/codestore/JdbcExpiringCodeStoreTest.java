package org.cloudfoundry.identity.uaa.codestore;

import org.cloudfoundry.identity.uaa.annotations.WithDatabaseContext;
import org.cloudfoundry.identity.uaa.test.TestUtils;
import org.cloudfoundry.identity.uaa.zone.IdentityZone;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.EmptyResultDataAccessException;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.test.util.ReflectionTestUtils;

import javax.sql.DataSource;
import java.sql.SQLException;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicInteger;

import static org.assertj.core.api.Assertions.assertThat;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.when;

@WithDatabaseContext
class JdbcExpiringCodeStoreTest extends ExpiringCodeStoreTests {

    @Override
    @BeforeEach
    public void setUp() throws Exception {
        super.setUp();

        super.expiringCodeStore = new JdbcExpiringCodeStore(
                super.jdbcTemplate.getDataSource(),
                super.mockTimeService);

        // confirm that everything is clean prior to test.
        TestUtils.deleteFrom(jdbcTemplate, JdbcExpiringCodeStore.tableName);
    }

    @Test
    void databaseDown() throws Exception {
        DataSource mockDataSource = mock(DataSource.class);
        Mockito.when(mockDataSource.getConnection()).thenThrow(new SQLException());
        ((JdbcExpiringCodeStore) expiringCodeStore).setDataSource(mockDataSource);
        String data = "{}";
        Timestamp expiresAt = new Timestamp(System.currentTimeMillis() + 10000000);
        assertThrows(DataAccessException.class,
                () -> expiringCodeStore.generateCode(data, expiresAt, null, IdentityZone.getUaaZoneId()));
    }

    @Test
    void expirationCleaner() {
        when(mockTimeService.getCurrentTimeMillis()).thenReturn(System.currentTimeMillis());
        jdbcTemplate.update(JdbcExpiringCodeStore.insert, "test", System.currentTimeMillis() - 1000, "{}", null, IdentityZone.getUaaZoneId());
        ((JdbcExpiringCodeStore) expiringCodeStore).cleanExpiredEntries();
        assertThrows(EmptyResultDataAccessException.class,
                () -> jdbcTemplate.queryForObject(
                        JdbcExpiringCodeStore.selectAllFields,
                        new JdbcExpiringCodeStore.JdbcExpiringCodeMapper(),
                        "test",
                        IdentityZone.getUaaZoneId()));
    }

    @Override
    int countCodes() {
        return jdbcTemplate.queryForObject("select count(*) from expiring_code_store", Integer.class);
    }

    @Test
    void retrieveCodeConcurrently() throws Exception {
        String data = "{}";
        Timestamp expiresAt = new Timestamp(System.currentTimeMillis() + 60000);
        ExpiringCode generatedCode = expiringCodeStore.generateCode(data, expiresAt, null, IdentityZone.getUaaZoneId());

        int threadCount = 5;
        ExecutorService executorService = Executors.newFixedThreadPool(threadCount);
        CountDownLatch latch = new CountDownLatch(1);
        CountDownLatch doneLatch = new CountDownLatch(threadCount);

        AtomicInteger successCount = new AtomicInteger(0);
        AtomicInteger nullCount = new AtomicInteger(0);

        try {
            for (int i = 0; i < threadCount; i++) {
                executorService.submit(() -> {
                    try {
                        latch.await();
                        ExpiringCode retrievedCode = expiringCodeStore.retrieveCode(generatedCode.getCode(), IdentityZone.getUaaZoneId());
                        if (retrievedCode != null) {
                            successCount.incrementAndGet();
                        } else {
                            nullCount.incrementAndGet();
                        }
                    } catch (Exception e) {
                        e.printStackTrace();
                    } finally {
                        doneLatch.countDown();
                    }
                });
            }

            latch.countDown();
            assertThat(doneLatch.await(10, TimeUnit.SECONDS)).isTrue();
        } finally {
            executorService.shutdownNow();
        }

        assertThat(successCount.get()).isEqualTo(1);
        assertThat(nullCount.get()).isEqualTo(threadCount - 1);
    }

    @Test
    void retrieveCode_whenCodeIsRemovedAfterItIsRead_returnsNull() {
        String data = "{}";
        Timestamp expiresAt = new Timestamp(System.currentTimeMillis() + 60000);
        ExpiringCode generatedCode = expiringCodeStore.generateCode(data, expiresAt, null, IdentityZone.getUaaZoneId());
        String zoneId = IdentityZone.getUaaZoneId();

        JdbcTemplate storeTemplate = spy((JdbcTemplate) ReflectionTestUtils.getField(expiringCodeStore, "jdbcTemplate"));
        ReflectionTestUtils.setField(expiringCodeStore, "jdbcTemplate", storeTemplate);
        doAnswer(invocation -> {
            // another caller removes the row between the read and the delete
            jdbcTemplate.update(JdbcExpiringCodeStore.delete, generatedCode.getCode(), zoneId);
            return invocation.callRealMethod();
        }).when(storeTemplate).update(JdbcExpiringCodeStore.delete, generatedCode.getCode(), zoneId);

        assertThat(expiringCodeStore.retrieveCode(generatedCode.getCode(), zoneId)).isNull();
        assertThat(countCodes()).isZero();
    }

    @Test
    void retrieveCodeConcurrently_withDifferentCodes_returnsEachCode() throws Exception {
        Timestamp expiresAt = new Timestamp(System.currentTimeMillis() + 60000);
        int threadCount = 5;
        List<ExpiringCode> generatedCodes = new ArrayList<>();
        for (int i = 0; i < threadCount; i++) {
            generatedCodes.add(expiringCodeStore.generateCode("{\"index\":" + i + "}", expiresAt, null, IdentityZone.getUaaZoneId()));
        }

        ExecutorService executorService = Executors.newFixedThreadPool(threadCount);
        CountDownLatch latch = new CountDownLatch(1);
        List<Future<ExpiringCode>> results = new ArrayList<>();
        try {
            for (ExpiringCode generatedCode : generatedCodes) {
                results.add(executorService.submit(() -> {
                    latch.await();
                    return expiringCodeStore.retrieveCode(generatedCode.getCode(), IdentityZone.getUaaZoneId());
                }));
            }
            latch.countDown();

            List<ExpiringCode> retrievedCodes = new ArrayList<>();
            for (Future<ExpiringCode> result : results) {
                retrievedCodes.add(result.get(10, TimeUnit.SECONDS));
            }
            assertThat(retrievedCodes).containsExactlyElementsOf(generatedCodes);
        } finally {
            executorService.shutdownNow();
        }
        assertThat(countCodes()).isZero();
    }

}