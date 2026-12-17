package org.cloudfoundry.identity.uaa.util;

import com.sun.net.httpserver.HttpServer;
import com.sun.net.httpserver.HttpsServer;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.HttpRoute;
import org.apache.hc.client5.http.impl.classic.HttpClientBuilder;
import org.apache.hc.client5.http.routing.HttpRoutePlanner;
import org.apache.hc.client5.http.protocol.HttpClientContext;
import org.apache.hc.core5.http.HttpException;
import org.apache.hc.core5.http.HttpHost;
import org.apache.hc.core5.http.HttpRequest;
import org.apache.hc.core5.http.protocol.HttpContext;
import org.cloudfoundry.identity.uaa.cache.StaleUrlCache;
import org.cloudfoundry.identity.uaa.impl.config.RestTemplateConfig;
import org.cloudfoundry.identity.uaa.provider.OIDCIdentityProviderDefinition;
import org.cloudfoundry.identity.uaa.provider.oauth.OidcMetadataFetcher;
import org.cloudfoundry.identity.uaa.security.IdpOutboundTrustCache;
import org.cloudfoundry.identity.uaa.test.network.NetworkTestUtils;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.ResourceAccessException;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestTemplate;

import javax.net.ssl.SSLHandshakeException;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLPeerUnverifiedException;
import javax.net.ssl.TrustManagerFactory;
import java.io.BufferedReader;
import java.io.File;
import java.io.FileInputStream;
import java.io.InputStreamReader;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.ServerSocket;
import java.net.URI;
import java.net.UnknownHostException;
import java.nio.file.Files;
import java.security.KeyStore;
import java.security.cert.CertificateEncodingException;
import java.security.cert.X509Certificate;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Base64;
import java.util.Date;
import java.util.HashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;
import static org.assertj.core.api.Assertions.fail;
import static org.cloudfoundry.identity.uaa.util.UaaHttpRequestUtils.createRequestFactory;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;
import static org.springframework.http.HttpStatus.OK;

@ResourceLock(Resources.SYSTEM_PROPERTIES)
class UaaHttpRequestUtilsTest {

    private static final String HTTP_HOST_PROPERTY = "http.proxyHost";
    private static final String HTTP_PORT_PROPERTY = "http.proxyPort";
    private static final String HTTPS_HOST_PROPERTY = "https.proxyHost";
    private static final String HTTPS_PORT_PROPERTY = "https.proxyPort";

    private static final Map<String, String> systemProxyConfig = new HashMap<>();
    private NetworkTestUtils.SimpleHttpResponseHandler httpResponseHandler;

    @BeforeAll
    static void storeSystemProxyConfig() {
        for (String s : Arrays.asList(HTTP_HOST_PROPERTY, HTTP_PORT_PROPERTY, HTTPS_HOST_PROPERTY, HTTPS_PORT_PROPERTY)) {
            systemProxyConfig.put(s, System.getProperty(s));
        }
    }

    @AfterAll
    static void restoreSystemProxyConfig() {
        for (Map.Entry<String, String> entry : systemProxyConfig.entrySet()) {
            if (entry.getValue() != null) {
                System.setProperty(entry.getKey(), entry.getValue());
            } else {
                System.clearProperty(entry.getKey());
            }
        }
    }

    public void clearSystemProxyConfig() {
        System.clearProperty(HTTPS_HOST_PROPERTY);
        System.clearProperty(HTTPS_PORT_PROPERTY);
        System.clearProperty(HTTP_HOST_PROPERTY);
        System.clearProperty(HTTP_PORT_PROPERTY);
    }

    HttpsServer httpsServer;
    HttpServer httpServer;
    private String httpsUrl;
    private File keystore;

    @BeforeEach
    void setup() throws Exception {
        clearSystemProxyConfig();
        keystore = NetworkTestUtils.getKeystore(new Date(), 10);
        HttpHeaders headers = new HttpHeaders();
        headers.setContentType(MediaType.APPLICATION_JSON);
        httpResponseHandler = new NetworkTestUtils.SimpleHttpResponseHandler(headers, "OK");
        NetworkTestUtils.SimpleHttpResponseHandler httpsResponseHandler = new NetworkTestUtils.SimpleHttpResponseHandler(headers, "OK");

        httpsServer = NetworkTestUtils.startHttpsServer(keystore, NetworkTestUtils.keyPass, httpsResponseHandler);
        httpServer = NetworkTestUtils.startHttpServer(httpResponseHandler);
        httpsUrl = "https://localhost:" + httpsServer.getAddress().getPort() + "/";
    }

    @AfterEach
    void teardown() {
        httpsServer.stop(0);
        httpServer.stop(0);
    }

    @Test
    void httpProxy() {
        String host = "localhost";
        System.setProperty(HTTP_HOST_PROPERTY, host);
        System.setProperty(HTTP_PORT_PROPERTY, String.valueOf(httpServer.getAddress().getPort()));
        testHttpProxy("http://google.com:80/", httpServer.getAddress().getPort(), host, true);
    }

    @Test
    void httpsProxy() {
        String host = "localhost";
        System.setProperty("https.protocols", " TLSv1.2, TLSv1.3 ");
        System.setProperty(HTTPS_HOST_PROPERTY, host);
        System.setProperty(HTTPS_PORT_PROPERTY, String.valueOf(httpServer.getAddress().getPort()));
        testHttpProxy("https://google.com:443/", httpServer.getAddress().getPort(), host, false);
    }

    @Test
    void httpIpProxy() {
        String ip = "127.0.0.1";
        System.setProperty(HTTP_HOST_PROPERTY, ip);
        System.setProperty(HTTP_PORT_PROPERTY, String.valueOf(httpServer.getAddress().getPort()));
        testHttpProxy("http://google.com:80/", httpServer.getAddress().getPort(), ip, true);
    }

    @Test
    void httpsIpProxy() {
        String ip = "127.0.0.1";
        System.setProperty(HTTPS_HOST_PROPERTY, ip);
        System.setProperty(HTTPS_PORT_PROPERTY, String.valueOf(httpServer.getAddress().getPort()));
        testHttpProxy("https://google.com:443/", httpServer.getAddress().getPort(), ip, false);
    }

    @Test
    void safeRequestFactory_doesNotDelegateTargetResolutionToSystemProxy() throws Exception {
        System.setProperty(HTTP_HOST_PROPERTY, "localhost");
        System.setProperty(HTTP_PORT_PROPERTY, String.valueOf(httpServer.getAddress().getPort()));
        HttpComponentsClientHttpRequestFactory factory = (HttpComponentsClientHttpRequestFactory)
                UaaHttpRequestUtils.createSafeRequestFactory(RestTemplateConfig.createDefaults());
        HttpRoutePlanner planner = (HttpRoutePlanner) ReflectionTestUtils.getField(factory.getHttpClient(), "routePlanner");

        assertThat(planner.determineRoute(new HttpHost("http", "example.com", 80), HttpClientContext.create()).getProxyHost())
                .isNull();
    }

    @ParameterizedTest
    @CsvSource({"default,0", "default,60000", "skip,0", "skip,60000", "custom,0", "custom,60000"})
    void safeTransport_rechecksDnsAfterConnectionCloses(String trust, int maxKeepAlive) throws Exception {
        AtomicReference<InetAddress> address = new AtomicReference<>(InetAddress.getByName("127.0.0.1"));
        DnsResolver delegate = mock(DnsResolver.class);
        when(delegate.resolve("idp.example.org")).thenAnswer(_ -> new InetAddress[]{address.get()});
        DnsResolver resolver = new PrivateNetworkBlockingDnsResolver(delegate, true);
        UaaHttpRequestUtils.HttpClientConfig config = new UaaHttpRequestUtils.HttpClientConfig(
                10, 5, maxKeepAlive, 2000, 0, 2000, 2000, 2000);
        HttpClientBuilder builder = "custom".equals(trust)
                ? UaaHttpRequestUtils.getClientBuilder(SSLContext.getDefault(), config, resolver)
                : UaaHttpRequestUtils.getClientBuilder("skip".equals(trust), config, resolver);
        HttpComponentsClientHttpRequestFactory factory = (HttpComponentsClientHttpRequestFactory)
                createRequestFactory(builder, 2000);
        RestTemplate template = new RestTemplate(factory);
        List<InetSocketAddress> connections = new CopyOnWriteArrayList<>();
        AtomicBoolean closeConnection = new AtomicBoolean();
        httpServer.createContext("/dns", exchange -> {
            connections.add(exchange.getRemoteAddress());
            if (closeConnection.get()) {
                exchange.getResponseHeaders().add("Connection", "close");
            }
            byte[] body = "OK".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, body.length);
            exchange.getResponseBody().write(body);
            exchange.close();
        });
        String url = "http://idp.example.org:" + httpServer.getAddress().getPort() + "/dns";

        try {
            assertThat(template.getForObject(url, String.class)).isEqualTo("OK");
            assertThat(template.getForObject(url, String.class)).isEqualTo("OK");
            assertThat(connections).hasSize(2);
            if (maxKeepAlive > 0) {
                assertThat(connections.get(1)).isEqualTo(connections.getFirst());
            } else {
                assertThat(connections.get(1)).isNotEqualTo(connections.getFirst());
            }
            closeConnection.set(true);
            assertThat(template.getForObject(url, String.class)).isEqualTo("OK");
            address.set(InetAddress.getByName("169.254.169.254"));

            assertThatThrownBy(() -> template.getForObject(url, String.class))
                    .hasRootCauseInstanceOf(UnknownHostException.class)
                    .hasStackTraceContaining("blocked address: 169.254.169.254");
            assertThat(connections).hasSize(3);
        } finally {
            factory.destroy();
        }
    }

    public void testHttpProxy(String url, int expectedPort, String expectedHost, boolean wantHandlerInvoked) {
        HttpClientBuilder builder = UaaHttpRequestUtils.getClientBuilder(true, new UaaHttpRequestUtils.HttpClientConfig(20, 2, 5, 2000, 2, 3000, 3000, Integer.MAX_VALUE));
        HttpRoutePlanner planner = (HttpRoutePlanner) ReflectionTestUtils.getField(builder.build(), "routePlanner");
        SystemProxyRoutePlanner routePlanner = new SystemProxyRoutePlanner(planner);
        builder.setRoutePlanner(routePlanner);
        RestTemplate template = new RestTemplate(UaaHttpRequestUtils.createRequestFactory(builder, Integer.MAX_VALUE));
        try {
            template.getForObject(url, String.class);
        } catch (Exception _) {
            // ignored
        }
        assertThat(routePlanner.routes).hasSize(1);
        assertThat(routePlanner.routes.getFirst().getProxyHost().getHostName()).isEqualTo(expectedHost);
        assertThat(routePlanner.routes.getFirst().getProxyHost().getPort()).isEqualTo(expectedPort);
        assertThat(httpResponseHandler.wasInvoked()).isEqualTo(wantHandlerInvoked);
    }

    @Test
    void skipSslValidation() {
        RestTemplate restTemplate = new RestTemplate(createRequestFactory(true, 10_000));
        assertThat(restTemplate.getForEntity(httpsUrl, String.class).getStatusCode()).isEqualTo(OK);
    }

    @Test
    void clientBuilderAppliesReadTimeout() throws Exception {
        int readTimeoutMs = 300;
        var loopback = java.net.InetAddress.getLoopbackAddress();
        // Accept the connection but hold it open without writing a response to trigger the read timeout.
        try (ServerSocket ss = new ServerSocket(0, 1, loopback)) {
            int port = ss.getLocalPort();
            Thread acceptThread = new Thread(() -> {
                try (var _ = ss.accept()) {
                    // Sleep longer than the read timeout so the client times out first.
                    Thread.sleep(readTimeoutMs * 10L);
                } catch (Exception _) {
                    // ignore
                }
            });
            acceptThread.setDaemon(true);
            acceptThread.start();

            HttpClientBuilder builder = UaaHttpRequestUtils.getClientBuilder(false,
                    new UaaHttpRequestUtils.HttpClientConfig(10, 5, 0, 2000, 0, 4000, readTimeoutMs, 4000));
            RestTemplate template = new RestTemplate(UaaHttpRequestUtils.createRequestFactory(builder, 4000));
            long start = System.currentTimeMillis();
            assertThat(catchThrowable(
                    () -> template.getForObject("http://" + loopback.getHostAddress() + ":" + port + "/", String.class)))
                    .isInstanceOf(ResourceAccessException.class);
            long elapsed = System.currentTimeMillis() - start;
            // Must have waited at least readTimeoutMs, and well under the connect timeout
            assertThat(elapsed).isGreaterThanOrEqualTo(readTimeoutMs).isLessThan(4_000);
        }
    }

    @Test
    void clientBuilderWithZeroTimeoutsDoesNotTimeOut() throws Exception {
        // Zero timeouts should disable the timeout — a real request to the local HTTP server must succeed.
        var loopback = java.net.InetAddress.getLoopbackAddress();
        try (ServerSocket ss = new ServerSocket(0, 1, loopback)) {
            int port = ss.getLocalPort();
            Thread serverThread = new Thread(() -> {
                try {
                    var clientSocket = ss.accept();
                    var out = clientSocket.getOutputStream();
                    var in = clientSocket.getInputStream();
                    // Read until end of HTTP request headers
                    var headerReader = new BufferedReader(new InputStreamReader(in, StandardCharsets.US_ASCII));
                    String line;
                    while ((line = headerReader.readLine()) != null && !line.isEmpty()) {
                        // do nothing
                    }
                    String response = "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    out.write(response.getBytes(StandardCharsets.US_ASCII));
                    out.flush();
                    clientSocket.close();
                } catch (Exception _) {
                    // ignore
                }
            });
            serverThread.setDaemon(true);
            serverThread.start();

            HttpClientBuilder builder = UaaHttpRequestUtils.getClientBuilder(false,
                    new UaaHttpRequestUtils.HttpClientConfig(10, 5, 0, 2000, 0, 0, 0, 0));
            RestTemplate template = new RestTemplate(UaaHttpRequestUtils.createRequestFactory(builder, 0));
            assertThat(template.getForEntity("http://" + loopback.getHostAddress() + ":" + port + "/", String.class).getStatusCode().value()).isEqualTo(200);
        }
    }

    @Test
    void trustedOnly() {
        RestTemplate restTemplate = new RestTemplate(UaaHttpRequestUtils.createRequestFactory(false, 10_000));
        try {
            restTemplate.getForEntity(httpsUrl, String.class);
            fail("We should not reach this step if the above URL is using a self signed certificate");
        } catch (RestClientException e) {
            assertThat(e.getCause().getClass()).isEqualTo(SSLHandshakeException.class);
        }
    }

    @Nested
    class SslContextOverload {

        @Test
        void trustsServerWhenCertIsInTrustStore() throws Exception {
            KeyStore ks = KeyStore.getInstance("JKS");
            try (FileInputStream fis = new FileInputStream(keystore)) {
                ks.load(fis, NetworkTestUtils.keyPass.toCharArray());
            }
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init(ks);
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, tmf.getTrustManagers(), null);

            RestTemplate restTemplate = new RestTemplate(createRequestFactory(sslContext, 10_000, 10_000, RestTemplateConfig.createDefaults()));
            assertThat(restTemplate.getForEntity(httpsUrl, String.class).getStatusCode()).isEqualTo(OK);
        }

        @Test
        void rejectsServerWhenCertIsNotInTrustStore() throws Exception {
            TrustManagerFactory tmf = TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init((KeyStore) null);
            SSLContext sslContext = SSLContext.getInstance("TLS");
            sslContext.init(null, tmf.getTrustManagers(), null);

            RestTemplate restTemplate = new RestTemplate(createRequestFactory(sslContext, 10_000, 10_000, RestTemplateConfig.createDefaults()));
            try {
                restTemplate.getForEntity(httpsUrl, String.class);
                fail("We should not reach this step if the above URL is using a self signed certificate");
            } catch (RestClientException e) {
                assertThat(e.getCause().getClass()).isEqualTo(SSLHandshakeException.class);
            }
        }
    }

    /**
     * The rest of this class exercises a server presenting a single self-signed certificate. These
     * tests use a server presenting a full leaf -&gt; intermediate -&gt; root chain, which is what real
     * identity providers behind a CA hierarchy serve, and which is the case that
     * {@code skipSslValidation=true} must also cover.
     */
    @Nested
    class CertificateChain {

        private NetworkTestUtils.ChainedKeystore chained;
        private HttpsServer chainedServer;
        private String chainedUrl;

        @BeforeEach
        void startChainedServer() throws Exception {
            chained = NetworkTestUtils.getChainedKeystore(new Date(), 10);
            HttpHeaders headers = new HttpHeaders();
            headers.setContentType(MediaType.APPLICATION_JSON);
            chainedServer = NetworkTestUtils.startHttpsServer(chained.file(), NetworkTestUtils.keyPass,
                    new NetworkTestUtils.SimpleHttpResponseHandler(headers, "OK"));
            chainedUrl = "https://localhost:" + chainedServer.getAddress().getPort() + "/";
        }

        /**
         * Null-guarded so that a failure part-way through {@link #startChainedServer()} surfaces its
         * own cause rather than being masked by a NullPointerException here.
         */
        @AfterEach
        void stopChainedServer() throws Exception {
            if (chainedServer != null) {
                chainedServer.stop(0);
            }
            if (chained != null) {
                Files.deleteIfExists(chained.file().toPath());
            }
        }

        /**
         * Guards the fixture itself: if this chain were malformed, the tests below would pass or
         * fail for the wrong reasons.
         */
        @Test
        void fixtureBuildsAThreeCertificateChain() {
            assertThat(chained.leafCertificate().getIssuerX500Principal())
                    .isEqualTo(chained.intermediateCertificate().getSubjectX500Principal());
            assertThat(chained.intermediateCertificate().getIssuerX500Principal())
                    .isEqualTo(chained.rootCertificate().getSubjectX500Principal());
            assertThat(chained.rootCertificate().getIssuerX500Principal())
                    .isEqualTo(chained.rootCertificate().getSubjectX500Principal());
        }

        @Test
        void skipSslValidationTrustsFullCertificateChain() {
            RestTemplate restTemplate = new RestTemplate(createRequestFactory(true, 10_000));
            assertThat(restTemplate.getForEntity(chainedUrl, String.class).getStatusCode()).isEqualTo(OK);
        }

        @Test
        void trustedOnlyRejectsUntrustedCertificateChain() {
            RestTemplate restTemplate = new RestTemplate(createRequestFactory(false, 10_000));
            assertThatThrownBy(() -> restTemplate.getForEntity(chainedUrl, String.class))
                    .isInstanceOf(RestClientException.class)
                    .hasCauseInstanceOf(SSLHandshakeException.class);
        }

        /**
         * The secure alternative to {@code skipSslValidation}: trusting only the chain's root via
         * per-IDP {@code caCertificates} validates the whole chain, with hostname verification left on.
         */
        @Test
        void caCertificatesWithRootOnlyValidatesFullChain() {
            SSLContext sslContext = new IdpOutboundTrustCache()
                    .resolveSslContext("test-idp", List.of(pem(chained.rootCertificate())), false);

            RestTemplate restTemplate = new RestTemplate(
                    createRequestFactory(sslContext, 10_000, 10_000, RestTemplateConfig.createDefaults()));
            assertThat(restTemplate.getForEntity(chainedUrl, String.class).getStatusCode()).isEqualTo(OK);
        }

        @ParameterizedTest
        @ValueSource(strings = {"skip", "custom"})
        void safeTransport_preservesConfiguredTlsTrust(String trust) {
            assertThat(safeTemplate(trust).getForEntity(chainedUrl, String.class).getStatusCode()).isEqualTo(OK);
        }

        @Test
        void safeTransport_withDefaultTrust_rejectsUntrustedChain() {
            assertThatThrownBy(() -> safeTemplate("default").getForEntity(chainedUrl, String.class))
                    .hasCauseInstanceOf(SSLHandshakeException.class);
        }

        @Test
        void safeTransport_withCustomTrust_rejectsWrongHostname() {
            assertThatThrownBy(() -> safeTemplate("custom").getForEntity(
                    chainedUrl.replace("localhost", "127.0.0.1"), String.class))
                    .hasRootCauseInstanceOf(SSLPeerUnverifiedException.class);
        }

        @ParameterizedTest
        @ValueSource(ints = {0, 60000})
        void discovery_afterSkipValidation_cannotReuseCachedContentOrConnectionWithDefaultTrust(int maxKeepAlive)
                throws Exception {
            chainedServer.createContext("/discovery", exchange -> {
                byte[] body = "{\"issuer\":\"https://localhost\"}".getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(200, body.length);
                exchange.getResponseBody().write(body);
                exchange.close();
            });
            RestTemplateConfig config = RestTemplateConfig.createDefaults();
            config.allowLoopback = true;
            config.maxKeepAlive = maxKeepAlive;
            StaleUrlCache cache = new StaleUrlCache(new TimeServiceImpl());
            OidcMetadataFetcher fetcher = new OidcMetadataFetcher(cache,
                    config.safeRestTemplate(),
                    new IdpOutboundTrustCache(), config);
            OIDCIdentityProviderDefinition definition = new OIDCIdentityProviderDefinition();
            definition.setDiscoveryUrl(URI.create(chainedUrl + "discovery").toURL());
            definition.setSkipSslValidation(true);

            try {
                fetcher.fetchMetadataAndUpdateDefinition(definition);
                assertThat(definition.getIssuer()).isEqualTo("https://localhost");
                assertThat(cache.size()).isOne();
                definition.setSkipSslValidation(false);

                assertThatThrownBy(() -> fetcher.fetchMetadataAndUpdateDefinition(definition))
                        .hasCauseInstanceOf(SSLHandshakeException.class);
            } finally {
                fetcher.destroy();
            }
        }

        @ParameterizedTest
        @ValueSource(strings = {"default", "skip", "custom"})
        void safeTransport_neverFollowsRedirects(String trust) {
            httpServer.createContext("/redirect", exchange -> {
                exchange.getResponseHeaders().add("Location", "http://127.0.0.1:" + httpServer.getAddress().getPort() + "/");
                exchange.sendResponseHeaders(302, -1);
                exchange.close();
            });
            var response = safeTemplate(trust).getForEntity(
                    "http://localhost:" + httpServer.getAddress().getPort() + "/redirect", String.class);

            assertThat(response.getStatusCode().value()).isEqualTo(302);
            assertThat(httpResponseHandler.wasInvoked()).isFalse();
        }

        private RestTemplate safeTemplate(String trust) {
            RestTemplateConfig config = RestTemplateConfig.createDefaults();
            config.allowLoopback = true;
            return new IdpOutboundTrustCache().resolveSafeRestTemplate("test-idp",
                    "custom".equals(trust) ? List.of(pem(chained.rootCertificate())) : List.of(),
                    "skip".equals(trust), 10_000, 10_000, config, config.safeRestTemplate());
        }

        private String pem(X509Certificate certificate) {
            try {
                return "-----BEGIN CERTIFICATE-----\n"
                        + Base64.getMimeEncoder(64, "\n".getBytes(StandardCharsets.UTF_8))
                                .encodeToString(certificate.getEncoded())
                        + "\n-----END CERTIFICATE-----\n";
            } catch (CertificateEncodingException e) {
                throw new IllegalStateException(e);
            }
        }
    }

    public static class SystemProxyRoutePlanner implements HttpRoutePlanner {
        private final HttpRoutePlanner delegate;
        public List<HttpRoute> routes = new LinkedList<>();

        public SystemProxyRoutePlanner(HttpRoutePlanner delegate) {
            this.delegate = delegate;
        }

        @Override
        public HttpRoute determineRoute(HttpHost target, HttpContext context) throws HttpException {
            HttpRoute route = delegate.determineRoute(target, context);
            routes.add(route);
            return route;
        }

        @Override
        public HttpRoute determineRoute(HttpHost target, HttpRequest request, HttpContext context) throws HttpException {
            HttpRoute route = delegate.determineRoute(target, request, context);
            routes.add(route);
            return route;
        }
    }
}
