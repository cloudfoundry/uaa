package org.cloudfoundry.identity.uaa.provider.oauth;

import com.github.benmanes.caffeine.cache.Ticker;
import com.sun.net.httpserver.HttpServer;
import org.bouncycastle.jcajce.provider.BouncyCastleFipsProvider;
import org.cloudfoundry.identity.uaa.cache.StaleUrlCache;
import org.cloudfoundry.identity.uaa.client.ClientJwtConfiguration;
import org.cloudfoundry.identity.uaa.impl.config.RestTemplateConfig;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.security.IdpOutboundTrustCache;
import org.cloudfoundry.identity.uaa.test.network.NetworkTestUtils;
import org.cloudfoundry.identity.uaa.util.TimeServiceImpl;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.Arguments;
import org.junit.jupiter.params.provider.MethodSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.core.io.ClassPathResource;

import java.net.URI;
import java.net.UnknownHostException;
import java.nio.charset.StandardCharsets;
import java.security.Security;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicLong;
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.awaitility.Awaitility.await;

class OidcMetadataFetcherSsrfTest {

    private HttpServer server;
    private OidcMetadataFetcher fetcher;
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
        configureFetcher(false);
    }

    private void configureFetcher(boolean allowLoopback) {
        if (fetcher != null) {
            fetcher.destroy();
        }
        RestTemplateConfig config = RestTemplateConfig.createDefaults();
        config.allowLoopback = allowLoopback;
        fetcher = new OidcMetadataFetcher(
                new StaleUrlCache(Duration.ofMinutes(2), new TimeServiceImpl(), 10, Ticker.systemTicker()),
                config.trustingRestTemplate(), config.nonTrustingRestTemplate(), config.safeRestTemplate(),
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
