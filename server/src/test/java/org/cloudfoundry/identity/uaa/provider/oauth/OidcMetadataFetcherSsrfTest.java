package org.cloudfoundry.identity.uaa.provider.oauth;

import com.github.benmanes.caffeine.cache.Ticker;
import com.sun.net.httpserver.HttpServer;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.cloudfoundry.identity.uaa.cache.StaleUrlCache;
import org.cloudfoundry.identity.uaa.client.ClientJwtConfiguration;
import org.cloudfoundry.identity.uaa.impl.config.RestTemplateConfig;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.saml.FixedHttpMetaDataProvider;
import org.cloudfoundry.identity.uaa.security.IdpOutboundTrustCache;
import org.cloudfoundry.identity.uaa.test.network.NetworkTestUtils;
import org.cloudfoundry.identity.uaa.util.TimeServiceImpl;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.io.ClassPathResource;

import java.net.URI;
import java.net.SocketTimeoutException;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ThreadPoolExecutor;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

@ResourceLock(Resources.SYSTEM_PROPERTIES)
class OidcMetadataFetcherSsrfTest {

    private HttpServer server;
    private OidcMetadataFetcher fetcher;
    private StaleUrlCache contentCache;
    private final AtomicInteger hits = new AtomicInteger();
    private final AtomicLong nanos = new AtomicLong();

    @BeforeAll
    static void registerCryptoProvider() {
        Security.addProvider(new BouncyCastleFipsProvider());
    }

    @BeforeEach
    void setUp() throws Exception {
        server = NetworkTestUtils.startHttpServer(exchange -> {
            hits.incrementAndGet();
            String json = exchange.getRequestURI().getPath().equals("/discovery")
                    ? "{\"issuer\":\"http://localhost\",\"jwks_uri\":\"" + uriFor("localhost") + "\"}"
                    : "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"id\",\"n\":\"AQAB\",\"e\":\"AQAB\"}]}";
            byte[] body = json.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        contentCache = new StaleUrlCache(Duration.ofMinutes(2), new TimeServiceImpl(), 10, Ticker.systemTicker());
        configureFetcher(false);
    }

    private void configureFetcher(boolean allowLoopback) {
        configureFetcher(allowLoopback, 0);
    }

    private void configureFetcher(boolean allowLoopback, int maxKeepAlive) {
        if (fetcher != null) {
            fetcher.destroy();
        }
        RestTemplateConfig config = RestTemplateConfig.createDefaults();
        config.allowLoopback = allowLoopback;
        config.maxKeepAlive = maxKeepAlive;
        fetcher = new OidcMetadataFetcher(
                contentCache,
                config.safeRestTemplate(),
                new IdpOutboundTrustCache(), config, nanos::get);
    }

    @AfterEach
    void tearDown() {
        fetcher.destroy();
        server.stop(0);
    }

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "127.0.0.1", "[::1]", "[::ffff:7f00:1]"})
    void clientJwks_blocksLoopbackBeforeConnecting(String host) {
        ClientJwtConfiguration client = new ClientJwtConfiguration(uriFor(host).toString(), null);

        assertThatThrownBy(() -> fetcher.fetchWebKeySet(client)).hasRootCauseInstanceOf(UnknownHostException.class);
        assertThatThrownBy(() -> fetcher.fetchJwkSet(client)).hasRootCauseInstanceOf(UnknownHostException.class);
        assertThat(hits).hasValue(0);
    }

    @ParameterizedTest
    @CsvSource({"default,true", "default,false", "skip,true", "skip,false", "custom,true", "custom,false"})
    void idpJwks_blocksLoopbackForEveryTrustAndCacheMode(String trust, boolean cache) throws Exception {
        OIDCIdentityProviderDefinition definition = definitionFor(trust);
        definition.setTokenKeyUrl(uriFor("localhost").toURL());
        definition.setCacheJwks(cache);

        assertThatThrownBy(() -> fetcher.fetchWebKeySet(definition)).hasRootCauseInstanceOf(UnknownHostException.class);
        assertThatThrownBy(() -> fetcher.fetchJwkSet(definition)).hasRootCauseInstanceOf(UnknownHostException.class);
        assertThat(hits).hasValue(0);
    }

    @ParameterizedTest
    @ValueSource(strings = {"default", "skip", "custom"})
    void discovery_blocksLoopbackForEveryTrustMode(String trust) throws Exception {
        OIDCIdentityProviderDefinition definition = definitionFor(trust);
        definition.setDiscoveryUrl(uriFor("localhost").toURL());

        assertThatThrownBy(() -> fetcher.fetchMetadataAndUpdateDefinition(definition))
                .hasRootCauseInstanceOf(UnknownHostException.class);
        assertThat(hits).hasValue(0);
    }

    @ParameterizedTest
    @ValueSource(strings = {"default", "skip", "custom"})
    void metadataAndJwks_useConfiguredTimeoutForEveryTrustMode(String trust) throws Exception {
        RestTemplateConfig config = RestTemplateConfig.createDefaults();
        config.allowLoopback = true;
        config.timeout = 200;
        fetcher.destroy();
        fetcher = new OidcMetadataFetcher(contentCache, config.safeRestTemplate(), new IdpOutboundTrustCache(), config);
        CountDownLatch releaseResponse = new CountDownLatch(1);
        server.createContext("/slow", exchange -> {
            try {
                releaseResponse.await();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                exchange.close();
            }
        });
        URI uri = uriFor("localhost").resolve("/slow");
        OIDCIdentityProviderDefinition definition = definitionFor(trust);
        definition.setDiscoveryUrl(uri.toURL());
        definition.setTokenKeyUrl(uri.toURL());
        ClientJwtConfiguration client = new ClientJwtConfiguration(uri.toString(), null);
        long start = System.nanoTime();

        try {
            assertThatThrownBy(() -> fetcher.fetchMetadataAndUpdateDefinition(definition))
                    .hasRootCauseInstanceOf(SocketTimeoutException.class);
            assertThatThrownBy(() -> fetcher.fetchWebKeySet(definition))
                    .hasRootCauseInstanceOf(SocketTimeoutException.class);
            assertThatThrownBy(() -> fetcher.fetchWebKeySet(client))
                    .hasRootCauseInstanceOf(SocketTimeoutException.class);
            assertThat(Duration.ofNanos(System.nanoTime() - start)).isLessThan(Duration.ofSeconds(5));
        } finally {
            releaseResponse.countDown();
        }
    }

    @ParameterizedTest
    @ValueSource(strings = {"default", "skip", "custom"})
    void discovery_doesNotReuseUnrestrictedSamlCacheEntry(String trust) throws Exception {
        String uri = uriFor("localhost").resolve("/discovery").toString();
        RestTemplateConfig config = RestTemplateConfig.createDefaults();
        FixedHttpMetaDataProvider samlProvider = new FixedHttpMetaDataProvider(
                config.trustingRestTemplate(), config.nonTrustingRestTemplate(), contentCache);
        assertThat(samlProvider.fetchMetadata(uri, false, List.of(), "saml-idp")).isNotEmpty();
        assertThat(hits).hasValue(1);
        OIDCIdentityProviderDefinition definition = definitionFor(trust);
        definition.setDiscoveryUrl(URI.create(uri).toURL());

        assertThatThrownBy(() -> fetcher.fetchMetadataAndUpdateDefinition(definition))
                .hasRootCauseInstanceOf(UnknownHostException.class);
        assertThat(definition.getIssuer()).isNull();
        assertThat(hits).hasValue(1);
    }

    @ParameterizedTest
    @ValueSource(strings = {"default", "skip"})
    void discovery_doesNotReuseCacheEntryFromLoopbackEnabledTransport(String trust) throws Exception {
        configureFetcher(true);
        OIDCIdentityProviderDefinition allowed = definitionFor(trust);
        allowed.setDiscoveryUrl(uriFor("localhost").resolve("/discovery").toURL());
        fetcher.fetchMetadataAndUpdateDefinition(allowed);
        assertThat(allowed.getIssuer()).isEqualTo("http://localhost");
        assertThat(contentCache.size()).isOne();
        configureFetcher(false);
        OIDCIdentityProviderDefinition blocked = definitionFor(trust);
        blocked.setDiscoveryUrl(allowed.getDiscoveryUrl());

        assertThatThrownBy(() -> fetcher.fetchMetadataAndUpdateDefinition(blocked))
                .hasRootCauseInstanceOf(UnknownHostException.class);
        assertThat(blocked.getIssuer()).isNull();
        assertThat(hits).hasValue(1);
    }

    @ParameterizedTest
    @MethodSource("privateTargets")
    void metadataAndJwks_blockPrivateAndMetadataAddresses(String host, String trust, boolean allowLoopback) throws Exception {
        configureFetcher(allowLoopback);
        OIDCIdentityProviderDefinition definition = definitionFor(trust);
        definition.setTokenKeyUrl(uriFor(host).toURL());
        definition.setDiscoveryUrl(uriFor(host).toURL());
        ClientJwtConfiguration client = new ClientJwtConfiguration(uriFor(host).toString(), null);

        assertThatThrownBy(() -> fetcher.fetchWebKeySet(client)).hasRootCauseInstanceOf(UnknownHostException.class);
        assertThatThrownBy(() -> fetcher.fetchWebKeySet(definition)).hasRootCauseInstanceOf(UnknownHostException.class);
        assertThatThrownBy(() -> fetcher.fetchMetadataAndUpdateDefinition(definition))
                .hasRootCauseInstanceOf(UnknownHostException.class);
        assertThat(hits).hasValue(0);
    }

    private static Stream<Arguments> privateTargets() {
        return Stream.of("10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.169.254", "[fd00::1]",
                        "[::ffff:c0a8:101]")
                .flatMap(host -> Stream.of("default", "skip", "custom")
                        .flatMap(trust -> Stream.of(false, true).map(allow -> Arguments.of(host, trust, allow))));
    }

    @ParameterizedTest
    @CsvSource({"http,default", "http,skip", "http,custom", "https,default", "https,skip", "https,custom"})
    void metadataAndJwks_blockPrivateTargetsEvenWithSystemProxy(String scheme, String trust) throws Exception {
        String hostProperty = scheme + ".proxyHost";
        String portProperty = scheme + ".proxyPort";
        String originalHost = System.getProperty(hostProperty);
        String originalPort = System.getProperty(portProperty);
        String originalNonProxyHosts = System.getProperty("http.nonProxyHosts");
        try {
            System.setProperty(hostProperty, "localhost");
            System.setProperty(portProperty, String.valueOf(server.getAddress().getPort()));
            System.setProperty("http.nonProxyHosts", "");
            configureFetcher(false);
            URI target = URI.create(scheme + "://169.254.169.254/jwks");
            OIDCIdentityProviderDefinition definition = definitionFor(trust);
            definition.setDiscoveryUrl(target.toURL());
            definition.setTokenKeyUrl(target.toURL());
            ClientJwtConfiguration client = new ClientJwtConfiguration(target.toString(), null);

            assertThatThrownBy(() -> fetcher.fetchMetadataAndUpdateDefinition(definition))
                    .hasRootCauseInstanceOf(UnknownHostException.class);
            assertThatThrownBy(() -> fetcher.fetchWebKeySet(definition))
                    .hasRootCauseInstanceOf(UnknownHostException.class);
            assertThatThrownBy(() -> fetcher.fetchWebKeySet(client))
                    .hasRootCauseInstanceOf(UnknownHostException.class);
            assertThat(hits).hasValue(0);
        } finally {
            restoreProperty(hostProperty, originalHost);
            restoreProperty(portProperty, originalPort);
            restoreProperty("http.nonProxyHosts", originalNonProxyHosts);
        }
    }

    @Nested
    class LoopbackEnabled {

        @BeforeEach
        void enableLoopback() {
            configureFetcher(true);
        }

        @ParameterizedTest
        @ValueSource(strings = {"localhost", "127.0.0.1"})
        void clientJwks_fetchesLocalKeys(String host) throws Exception {
            ClientJwtConfiguration client = new ClientJwtConfiguration(uriFor(host).toString(), null);

            assertThat(fetcher.fetchWebKeySet(client).getKeys()).hasSize(1);
            assertThat(fetcher.fetchJwkSet(client).getKeys()).hasSize(1);
            assertThat(hits).hasValue(1);
        }

        @ParameterizedTest
        @CsvSource({"default,true", "default,false", "skip,true", "skip,false", "custom,true", "custom,false"})
        void idpJwks_fetchesLocalKeysForEveryTrustAndCacheMode(String trust, boolean cache) throws Exception {
            OIDCIdentityProviderDefinition definition = definitionFor(trust);
            definition.setTokenKeyUrl(uriFor("localhost").toURL());
            definition.setCacheJwks(cache);

            assertThat(fetcher.fetchWebKeySet(definition).getKeys()).hasSize(1);
            assertThat(fetcher.fetchJwkSet(definition).getKeys()).hasSize(1);
            assertThat(hits).hasValue(cache ? 1 : 2);
        }

        @ParameterizedTest
        @ValueSource(strings = {"default", "skip", "custom"})
        void discovery_fetchesLocalMetadataForEveryTrustMode(String trust) throws Exception {
            OIDCIdentityProviderDefinition definition = definitionFor(trust);
            definition.setDiscoveryUrl(uriFor("localhost").resolve("/discovery").toURL());

            fetcher.fetchMetadataAndUpdateDefinition(definition);

            assertThat(definition.getTokenKeyUrl()).isEqualTo(uriFor("localhost").toURL());
            assertThat(definition.getIssuer()).isEqualTo("http://localhost");
            assertThat(hits).hasValue(1);
        }

        @ParameterizedTest
        @ValueSource(strings = {"client", "default", "skip", "custom"})
        void backgroundRefresh_canFetchLocalKeys(String trust) throws Exception {
            OIDCIdentityProviderDefinition definition = definitionFor(trust);
            definition.setTokenKeyUrl(uriFor("localhost").toURL());
            definition.setCacheJwks(true);
            ClientJwtConfiguration client = new ClientJwtConfiguration(uriFor("localhost").toString(), null);

            if ("client".equals(trust)) {
                fetcher.fetchWebKeySet(client);
            } else {
                fetcher.fetchWebKeySet(definition);
            }
            assertThat(hits).hasValue(1);
            nanos.addAndGet(Duration.ofMinutes(11).toNanos());
            if ("client".equals(trust)) {
                fetcher.fetchWebKeySet(client);
            } else {
                fetcher.fetchWebKeySet(definition);
            }

            await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> assertThat(hits).hasValue(2));
        }

        @ParameterizedTest
        @CsvSource({"client,0", "client,60000", "default,0", "default,60000",
                "skip,0", "skip,60000", "custom,0", "custom,60000"})
        void backgroundRefresh_rejectsRedirectAndRetainsLastGoodKeys(String trust, int maxKeepAlive) throws Exception {
            configureFetcher(true, maxKeepAlive);
            AtomicBoolean redirect = new AtomicBoolean();
            AtomicInteger refreshHits = new AtomicInteger();
            server.createContext("/refresh", exchange -> {
                refreshHits.incrementAndGet();
                if (redirect.get()) {
                    exchange.getResponseHeaders().add("Location", uriFor("127.0.0.1").toString());
                    exchange.sendResponseHeaders(302, -1);
                } else {
                    byte[] body = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"original\",\"n\":\"AQAB\",\"e\":\"AQAB\"}]}"
                            .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, body.length);
                    exchange.getResponseBody().write(body);
                }
                exchange.close();
            });
            URI uri = uriFor("localhost").resolve("/refresh");
            OIDCIdentityProviderDefinition definition = definitionFor(trust);
            definition.setTokenKeyUrl(uri.toURL());
            definition.setCacheJwks(true);
            ClientJwtConfiguration client = new ClientJwtConfiguration(uri.toString(), null);
            var original = "client".equals(trust) ? fetcher.fetchWebKeySet(client) : fetcher.fetchWebKeySet(definition);
            assertThat(original.getKeys().getFirst().getKid()).isEqualTo("original");
            redirect.set(true);
            nanos.addAndGet(Duration.ofMinutes(11).toNanos());

            assertThat("client".equals(trust) ? fetcher.fetchWebKeySet(client) : fetcher.fetchWebKeySet(definition))
                    .isSameAs(original);
            ThreadPoolExecutor executor = (ThreadPoolExecutor) fetcher.jwksRefreshExecutor();
            await().atMost(Duration.ofSeconds(5)).untilAsserted(() -> assertThat(refreshHits).hasValue(2));
            await().atMost(Duration.ofSeconds(5))
                    .until(() -> executor.getActiveCount() == 0 && executor.getQueue().isEmpty());
            assertThat("client".equals(trust) ? fetcher.fetchWebKeySet(client) : fetcher.fetchWebKeySet(definition))
                    .isSameAs(original);
            assertThat(hits).hasValue(0);
        }
    }

    private static void restoreProperty(String name, String value) {
        if (value == null) {
            System.clearProperty(name);
        } else {
            System.setProperty(name, value);
        }
    }

    private OIDCIdentityProviderDefinition definitionFor(String trust) throws Exception {
        OIDCIdentityProviderDefinition definition = new OIDCIdentityProviderDefinition();
        definition.setSkipSslValidation("skip".equals(trust));
        if ("custom".equals(trust)) {
            definition.setCaCertificates(List.of(new ClassPathResource(
                    "org/cloudfoundry/identity/uaa/oauth/jwt/certificate.pem").getContentAsString(StandardCharsets.UTF_8)));
        }
        return definition;
    }

    private URI uriFor(String host) {
        return URI.create("http://" + host + ":" + server.getAddress().getPort() + "/jwks");
    }
}
