# Testing considerations

This document contains information about how the tests are structured and why.

## Types of test

There are two types of tests:

- Unit tests, which run tests on classes or subsets of the application in a single JVM. Those run with `./gradlew test`.
- Integration tests, which launch the UAA application and run web-based tests the running app. Those can be run with
  `./gradlew integrationTest`

### Password endpoint security over HTTP

`PasswordResetEndpointIntegrationTests` exercises `/password_resets` and `/password_change` through the running
servlet container, including trailing slashes. It covers HTTP header parsing (legacy, duplicate, empty, and invalid
bearer headers), query/form `access_token` parsing, double-submit CSRF tokens, and authenticated login-session cookies.
It also verifies CORS preflights and actual cross-origin requests under the default `scripts/boot/` CORS policy,
including simple POST requests that browsers can send without a preflight.

```bash
./gradlew :cloudfoundry-identity-uaa:integrationTest \
  --tests 'org.cloudfoundry.identity.uaa.integration.PasswordResetEndpointIntegrationTests' --no-daemon
```

These HTTP-level checks complement the MockMvc security tests. Deployment verification should exercise the same
requests through the deployed proxy and its configured CORS policy, especially duplicate or combined Authorization
headers and the HTTPS `__Host-X-Uaa-Csrf` cookie. The security boundary is explicit bearer-token validation, not
an assumption that CORS blocks every cross-origin request.

### Local OIDC discovery and JWKS fixtures

OIDC discovery and client/IdP JWKS fetches block loopback addresses by default. The development/integration-server
configuration in `scripts/boot/uaa.yml` explicitly sets `rest.template.allowLoopback: true`, allowing local endpoints
used by OIDC login, JWT bearer grants, and private-key JWT client authentication. Both the embedded Boot and standalone
Tomcat integration runners load this configuration, as does `./gradlew run`.

For an external integration server using a different configuration directory, set this property in that server's
`uaa.yml` and restart it:

```yaml
rest:
  template:
    allowLoopback: true
```

Keep the default `false` in production. The opt-in permits only resolved loopback addresses, including local zone aliases;
other private networks and metadata addresses remain blocked. Redirects remain disabled and TLS validation is independent.
See the [configuration reference](UAA-Configuration-Reference.md#resttemplateallowloopback).

### OIDC outbound HTTP transport regressions

The following suites exercise the production Apache HttpClient request factories against local HTTP/HTTPS servers:

```bash
./gradlew :cloudfoundry-identity-server:test --no-daemon \
  --tests '*OidcMetadataFetcherSsrfTest*' \
  --tests '*UaaHttpRequestUtilsTest*' \
  --tests '*PrivateNetworkBlockingDnsResolverTest*' \
  --tests '*StaleUrlCacheTests*' \
  --tests '*IdpOutboundTrustCacheTest*'
```

They cover blocked DNS answers and IP literals, configured HTTP/HTTPS proxies, redirects during JWKS background
refresh, TLS chain and hostname validation, and discovery cache isolation between unrestricted and guarded transports.
Pooling tests run with keep-alive disabled and enabled, verify actual connection reuse, then change a controlled DNS
answer from an allowed loopback fixture to a metadata address and require the next connection to reject it.
HTTPS discovery also verifies that enabling TLS validation cannot reuse content or connections from a skip-validation
fetch. These tests use the build's managed HttpClient version and the selected JDK; rerun them when either changes.

Direct `OidcMetadataFetcher` construction requires a guarded `RestTemplate`, an `IdpOutboundTrustCache`, and the same
`RestTemplateConfig` used to build that template. There are no implicit-default constructor overloads: loopback access
and timeouts must be consistent for default trust, custom CAs, and skip-validation fetches.

OAuth authentication fixtures bind discovery/JWKS mock expectations to the guarded template, with their own mock server.
`MockRestServiceServer` replaces the request factory, so these mocks check request routing and responses;
DNS, proxy, redirect, and TLS enforcement are exercised by the real-socket suites above.

### Isolated regex regression tests

`TlsClientAuthenticationTest.zeroWidthRepetitionCannotKeepATokenWorkerBusy` runs claim extraction in a separate JVM
so a non-interruptible regex hang can be forcibly terminated. The certificate is generated in the test JVM, outside
the probe's time limits. The probe has up to 30 seconds to load the certificate and initialize the production service;
after it signals readiness, claim extraction must finish within eight seconds. This keeps slow JVM or cryptographic
setup from being mistaken for a regex hang while preserving the bounded check and verifying that benign claims survive.

### Client-secret metadata database validation

Run the focused migration, bootstrap, persistence, and HTTP batch tests on each supported database:

```bash
TZ=UTC docker compose --file scripts/docker-compose.yml up -d --wait postgresql mysql
for database in hsqldb postgresql mysql; do
  ./gradlew "-Dspring.profiles.active=${database}" :cloudfoundry-identity-server:test --no-daemon \
    --tests '*ClientAdminBootstrapMultipleSecretsTest' \
    --tests '*ClientAdminBootstrapMultipleSecretsUpdateTests' \
    --tests '*ClientSecretMetadataMigrationTests' \
    --tests '*MultitenantJdbcClientDetailsServiceTests' \
    :cloudfoundry-identity-uaa:test --tests '*ClientSecretMetadataMockMvcTests' || exit 1
done
```

`ClientSecretMetadataMigrationTests` upgrades a populated 4.115 schema with NULL, empty, single, and paired secrets.
It checks migration defaults, hash preservation, persistent legacy identifiers, old-style inserts/updates during a
rolling upgrade, and rotation after migration. It uses the existing migration-test database cleanup and reseeding.

`MultitenantJdbcClientDetailsServiceTests.SecretMetadata` covers NULL-safe and case-sensitive comparisons, zone
isolation, retry exhaustion, and legacy reconciliation. Concurrent tests use separate service instances and JDBC
connections, synchronizing reads for competing legacy backfills and for additions in both autocommit and transactions.
Commit/rollback tests compare secret hashes, metadata, and the version together. The MySQL-specific snapshot test
also checks rotation after an earlier repeatable-read snapshot.

The bootstrap tests verify `replaceClientSecrets` for configured pairs, including null entries, and reject a
regression to separate update/add calls. Database-backed bootstrap tests verify retained identifiers and the
persisted hashes after replacement and reordering.

### SAML dependency upgrades

UAA aligns all OpenSAML modules to the `opensaml` version in `gradle/libs.versions.toml`, including Spring Security's
transitive dependencies. OpenSAML 5.3.0 retains the constructor used by the Spring Security 7.1.3 binaries, so that
upgrade does not require Spring Security to declare the same OpenSAML version. UAA's copied authentication provider
uses the new list-based constructor explicitly to avoid ambiguous `null` arguments when compiling against 5.3.0.

After an OpenSAML upgrade, exercise assertion validation, signatures, decryption, metadata, and logout alongside
the Spring Security integration:

```bash
./gradlew :cloudfoundry-identity-server:test \
  --tests 'org.cloudfoundry.identity.uaa.provider.saml.*' --tests '*Saml*' \
  :cloudfoundry-identity-uaa:test --tests '*Saml*' --no-daemon
```

## Helper scripts

There are helper scripts, `run-unit-tests.sh` and `run-integration-tests.sh`, which run the tests inside a docker
container. The docker container they run in contains the database against which to run the tests, as well as an LDAP
server. It is self-contained but lacks flexibility. It relies on custom-baked image that may not support arm64 and
can't work with your IDE.

However, since the scripts run a container with all dependencies, you do not need infrastructure to run against a
specified DB:

```bash
run-unit-tests.sh <dbtype>
```

## Test databases

By default, the tests run against an in-memory DB, `hsqldb`. This DB is also present in the prod artifact, so that
UAA can also be run standalone to test tweaks in a live instance.

To run these databases locally, use the docker-compose script:

```bash
docker compose --file scripts/docker-compose.yml up
```

If you wish to launch only one of the DBs, select the appropriate service name:

```bash
docker compose --file scripts/docker-compose.yml up postgresql
```

To run tests against either Postgres or MySQL, use the `postgresql` or `mysql` profile, to select the DB. Be sure
to add the `default` profile which will trigger seeding the database with some admin users, clients, etc. For example:

```bash
./gradlew '-Dspring.profiles.active=mysql' test --no-daemon
```

To run tests from your IDE against a given database, you can (temporarily) annotate the test class:

```java

@ActiveProfiles({"mysql"})
class MyCustomTests {
    @Test
    void foo() {
        // ...
    }
}
```

## Database-specific tests

Some tests only work on a single type of database, for example `MySqlDbMigrationIntegrationTest`; or do not work on a
given database, for example `JdbcClientMetadataProvisioningTest.createdByPadsTo36Chars`. You can turn tests on and off
based on the profile with custom annotations, `@DisabledIfProfile` and `@EnabledIfProfile`, for example:

```java
// Only run on either mysql or postgresql
@EnabledIfProfile({"mysql", "postgresql"})
class RealDbOnlyTests {

}

// or:

class SomeTests {

    // Do not run when there is either mysql or postgresql
    @DisabledIfProfile({"mysql", "postgres"})
    void notOnRealDb() {

    }

}
```

## Test pollution

There might be test-pollution when tests are run in parallel or even between projects. For example, when you run

```bash
./gradlew test
```

It will run tests in both `cloudfoundry-identity-server` and `cloudfoundry-identity-uaa` projects. Both need a database,
and both do sometimes clean up the database.

To avoid test pollution, 24 databases are created, and each Gradle "worker" thread gets its own database. A Gradle
worker has a numeric `id`, and each time a new task is spun up, the idea of the worker picking up the task increases.
So there are 24 DBs with names `uaa_1`, `uaa_2`, ... created, and usually the worker ID stays below 24 and there are
enough databases for each test.

However, if the Gradle daemon is kept running in the background and is re-used for later tasks, e.g., by doing:

```bash
./gradlew test # first run
# do some code changes
./gradlew test
```

You will get new workers with IDs > 24. It is recommended you run your Gradle in no-daemon mode when running tests:

```bash
./gradlew test --no-daemon
```

It will be slightly slower to start up (a few seconds), but the tests take multiple minutes, and so the gain of using
a daemon is not worth the trouble.

## Timezone issues

The UAA and its DB server _MUST_ have the same timezone, because dates are not uniformly stored in UTC and timezones
do matter. Specifically, for MySQL, there are issues when your local host is ahead of UTC, because:

1. The default containers run in UTC
2. When calling `current_timestamp` the value is in UTC
3. But when calling a prepared statement from JDBC, with a Date/Timestamp/time-based, the timezone is sent to the server

So, when running e.g. in `Europe/Paris` (CET):

```java
jdbcTemplate.queryForObject("SELECT CURRENT_TIMESTAMP",String .class);
// will return 15:00UTC
// if the TZ is dropped, it is recorded as 15:00
jdbcTemplate.update("UPDATE foo SET updated=?",new Date(System.currentTimeMillis()));
// will insert 16:00CET
// if the TZ is dropped, this is recorded as 16:00
```

For this reason, we update the MySQL container in `docker-compose.yml` to have the same timezone as the host through
the `$TZ` env var.

If you have timing-based issues in your test, ensure that you set `$TZ` before starting docker compose, e.g.:

```bash
TZ="Europe/Paris" docker compose up
```

It is not required, and MySQL will default to using UTC.

## Locale-independent zone fixtures

Use `Locale.ROOT` when lowercasing generated identity-zone subdomains, IDs reused as subdomains, and expected
subdomain values. This matches production normalization and prevents uppercase ASCII `I` becoming non-ASCII
dotless `ı` under Turkish or Azerbaijani defaults. Use an alphanumeric generator for new subdomain fixtures.

To exercise zone-validator fixtures with a Turkish default locale in both Gradle and its forked test JVMs:

```bash
JAVA_TOOL_OPTIONS="-Duser.language=tr -Duser.country=TR" ./gradlew \
  :cloudfoundry-identity-server:test --rerun --tests '*GeneralIdentityZoneValidatorTests' --no-daemon
```

Use `-Duser.language=az -Duser.country=AZ` for Azerbaijani. `--rerun` prevents Gradle from reusing test results
when only the environment changes. Tests that change `Locale.setDefault` must restore
the original locale in `finally` and use `@ResourceLock(Resources.LOCALE)`.
For focused Spring-context regressions, change the locale after context and authentication setup; a full JVM
startup under a different locale can also expose failures outside the zone fixture being tested.

## Running tests in parallel

Depending on the machine used for tests, HSQL-based tests are twice as fast as Postgres or MySQL tests. The bottleneck
project is `cloudfoundry-identity-uaa`. Tests for other projects are much faster, and since each project is tested in
parallel, they all complete before the longer `cloudfoundry-identity-uaa` test is over.

While it makes sense to run tests in parallel for `cloudfoundry-identity-uaa` when testing locally, it has a few
consequences. First, it might bring it test pollution, see [above](#test-pollution). Second, the databases must be able
to handle the incoming connections, but this is handled by setting the number of concurrent connections to 250 on both
Postgres and MySQL.

Furthermore, too many tests running in parallel have diminishing returns because the Spring testing support caches
ApplicationContext between tests to avoid bootstrapping too many contexts. Having many tests in parallel means there
will be a lot of cache misses, and every Gradle worker handling a test will have to bootstrap multiple
ApplicationContext, which is usually quite slow. A value that has been previously used is six workers in parallel, and,
for any given project, four tests in parallel. Since `cloudfoundry-identity-uaa` is the bottleneck, we make its tests run
in parallel, and keep other projects running sequential tests. Empirically, this yields a x2 or more speedup on the test
suite on a powerful developer machine. Increasing parallelism further yields no benefits (for example, tests are
slightly slower on a Mac M1 using six tests in parallel).

Technically, parallelism is controlled by two parameters:

- `org.gradle.workers.max` in `gradle.properties`, set to 6. This means that there are no more than six Gradle processes
  running at any given time. It does not have anything to do with tests directly. This might mean you have three compile
  processes for three different projects, as well as three test processes for different projects. Within a given project,
  tests are running sequentially and never in parallel by default. Unless you configure parallelism for tests, see below:
- `maxParallelForks` in the test task in the project's `build.gradle`, set to 4. This controls how many tests can run in
  parallel within a given project. It is bounded by the max workers set above — so if there are five compile tasks running,
  and one test task, the test task will run tests sequentially as there is a single worker available left.

With this setup, we get 11 test workers total, 4 for `cloudfoundry-identity-uaa`, plus 1 per remaining project:

- `cloudfoundry-identity-metrics-data`
- `cloudfoundry-identity-statsd-lib`
- `cloudfoundry-identity-model`
- `cloudfoundry-identity-statsd`
- `cloudfoundry-identity-server`

Since `cloudfoundry-identity-uaa` depends on all the projects, it runs last, and gets workers 8, 9, 10 and 11. If some
tests did not need to be re-run because the code hasn't changed in some projects, it may get assigned workers with lower
IDs. This means that we need all databases between `uaa_1` and `uaa_11`, included. To make sure we have enough room for
future changes, we will keep the current setup with 24 databases, see [test pollution](#test-pollution).

In single-CPU scenarios (i.e., in CI), we would only need two databases, `uaa_7` for`cloudfoundry-identity-server` and
`uaa_8` for `cloudfoundry-identity-uaa`.
