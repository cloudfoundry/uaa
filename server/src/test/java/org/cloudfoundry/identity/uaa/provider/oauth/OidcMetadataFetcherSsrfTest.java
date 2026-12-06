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
import java.util.stream.Stream;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class OidcMetadataFetcherSsrfTest {

    private HttpServer server;
    private OidcMetadataFetcher fetcher;
    private final AtomicInteger hits = new AtomicInteger();

    @BeforeAll
    static void registerCryptoProvider() {
        Security.addProvider(new BouncyCastleFipsProvider());
    }

    @BeforeEach
    void setUp() throws Exception {
        server = NetworkTestUtils.startHttpServer(exchange -> {
            hits.incrementAndGet();
            byte[] body = "{\"keys\":[{\"kty\":\"RSA\",\"kid\":\"id\",\"n\":\"n\",\"e\":\"e\"}]}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        RestTemplateConfig config = RestTemplateConfig.createDefaults();
        fetcher = new OidcMetadataFetcher(
                new StaleUrlCache(Duration.ofMinutes(2), new TimeServiceImpl(), 10, Ticker.systemTicker()),
                config.trustingRestTemplate(), config.nonTrustingRestTemplate(), config.safeRestTemplate(),
                new IdpOutboundTrustCache(), config);
    }

    @AfterEach
    void tearDown() {
        fetcher.destroy();
        server.stop(0);
    }

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "127.0.0.1", "[::1]"})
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
    void metadataAndJwks_blockPrivateAndMetadataAddresses(String host, String trust) throws Exception {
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
                        "[::ffff:7f00:1]")
                .flatMap(host -> Stream.of("default", "skip", "custom").map(trust -> Arguments.of(host, trust)));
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
