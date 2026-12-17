/*
 * *****************************************************************************
 * Cloud Foundry
 * Copyright (c) [2009-2016] Pivotal Software, Inc. All Rights Reserved.
 * <p>
 * This product is licensed to you under the Apache License, Version 2.0 (the "License").
 * You may not use this product except in compliance with the License.
 * <p>
 * This product includes a number of subcomponents with
 * separate copyright notices and license terms. Your use of these
 * subcomponents is subject to the terms and conditions of the
 * subcomponent's license, as noted in the LICENSE file.
 *******************************************************************************/
package org.cloudfoundry.identity.uaa.util;

import tools.jackson.core.type.TypeReference;
import jakarta.servlet.http.HttpServletRequest;
import org.apache.hc.client5.http.ConnectionKeepAliveStrategy;
import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.HttpRequestRetryStrategy;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.impl.DefaultRedirectStrategy;
import org.apache.hc.client5.http.impl.DefaultSchemePortResolver;
import org.apache.hc.client5.http.impl.NoopUserTokenHandler;
import org.apache.hc.client5.http.impl.classic.HttpClientBuilder;
import org.apache.hc.client5.http.impl.classic.HttpClients;
import org.apache.hc.client5.http.impl.io.PoolingHttpClientConnectionManager;
import org.apache.hc.client5.http.impl.routing.DefaultRoutePlanner;
import org.apache.hc.client5.http.socket.ConnectionSocketFactory;
import org.apache.hc.client5.http.socket.PlainConnectionSocketFactory;
import org.apache.hc.client5.http.ssl.DefaultHostnameVerifier;
import org.apache.hc.client5.http.ssl.NoopHostnameVerifier;
import org.apache.hc.client5.http.ssl.SSLConnectionSocketFactory;
import org.apache.hc.client5.http.ssl.TrustAllStrategy;
import org.apache.hc.core5.http.HeaderElement;
import org.apache.hc.core5.http.HttpHeaders;
import org.apache.hc.core5.http.HttpRequest;
import org.apache.hc.core5.http.HttpResponse;
import org.apache.hc.core5.http.config.Registry;
import org.apache.hc.core5.http.config.RegistryBuilder;
import org.apache.hc.core5.http.io.SocketConfig;
import org.apache.hc.core5.http.message.BasicHeaderElementIterator;
import org.apache.hc.core5.http.protocol.HttpContext;
import org.apache.hc.core5.ssl.SSLContextBuilder;
import org.apache.hc.core5.util.TextUtils;
import org.apache.hc.core5.util.TimeValue;
import org.apache.hc.core5.util.Timeout;
import org.cloudfoundry.identity.uaa.impl.config.RestTemplateConfig;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.client.ClientHttpRequestFactory;
import org.springframework.http.client.HttpComponentsClientHttpRequestFactory;
import org.springframework.web.context.request.RequestAttributes;
import org.springframework.web.context.request.RequestContextHolder;

import javax.net.ssl.HostnameVerifier;
import javax.net.ssl.SSLContext;
import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.security.KeyManagementException;
import java.security.KeyStoreException;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.concurrent.TimeUnit;
import java.util.stream.Collectors;

import static java.util.Arrays.stream;

public abstract class UaaHttpRequestUtils {

    private static final Logger logger = LoggerFactory.getLogger(UaaHttpRequestUtils.class);
    private static final String INVITATION_ACCEPTANCE_ATTRIBUTE = "IS_INVITE_ACCEPTANCE";
    private static final String INVITED_USER_ID_ATTRIBUTE = "user_id";
    private static final String INVITATION_ORIGIN_ATTRIBUTE = "invitation_origin";

    record HttpClientConfig(
            int poolSize,
            int defaultMaxPerRoute,
            int maxKeepAlive,
            int validateAfterInactivity,
            int retryCount,
            int connectTimeoutInMs,
            int readTimeoutInMs,
            int connectionRequestTimeoutInMs
    ) {
        public static HttpClientConfig defaults(int connectTimeoutInMs, int readTimeoutInMs) {
            return new HttpClientConfig(10, 5, 0, 2000, 0, connectTimeoutInMs, readTimeoutInMs, connectTimeoutInMs);
        }
    }

    public static ClientHttpRequestFactory createRequestFactory(boolean skipSslValidation, int timeout) {
        HttpClientConfig config = HttpClientConfig.defaults(timeout, timeout);
        return createRequestFactory(getClientBuilder(skipSslValidation, config), config.connectionRequestTimeoutInMs());
    }

    /**
     * Creates a request factory whose DNS resolver blocks private/loopback/link-local
     * addresses at connection time. Redirects are disabled to prevent SSRF via a
     * redirect to a private IP literal that would bypass DNS-based blocking.
     * Connections are direct: a proxy could resolve the target itself and bypass the guarded resolver.
     * The development-only allowLoopback setting exempts loopback addresses, not other private networks.
     * Use this for outbound fetches to operator-supplied URLs (e.g. jwks_uri).
     */
    public static ClientHttpRequestFactory createSafeRequestFactory(RestTemplateConfig restTemplateConfig) {
        return createSafeRequestFactory(false, restTemplateConfig.timeout, restTemplateConfig.timeout, restTemplateConfig);
    }

    public static ClientHttpRequestFactory createSafeRequestFactory(boolean skipSslValidation, int connectTimeout,
            int readTimeout, RestTemplateConfig restTemplateConfig) {
        HttpClientConfig config = new HttpClientConfig(restTemplateConfig.maxTotal, restTemplateConfig.maxPerRoute,
                restTemplateConfig.maxKeepAlive, restTemplateConfig.validateAfterInactivity,
                restTemplateConfig.retryCount, connectTimeout, readTimeout, connectTimeout);
        return createRequestFactory(getClientBuilder(skipSslValidation, config, safeDnsResolver(restTemplateConfig)), config.connectionRequestTimeoutInMs());
    }

    public static ClientHttpRequestFactory createSafeRequestFactory(SSLContext sslContext, int connectTimeout,
            int readTimeout, RestTemplateConfig restTemplateConfig) {
        HttpClientConfig config = new HttpClientConfig(restTemplateConfig.maxTotal, restTemplateConfig.maxPerRoute,
                restTemplateConfig.maxKeepAlive, restTemplateConfig.validateAfterInactivity,
                restTemplateConfig.retryCount, connectTimeout, readTimeout, connectTimeout);
        return createRequestFactory(getClientBuilder(sslContext, config, safeDnsResolver(restTemplateConfig)), config.connectionRequestTimeoutInMs());
    }

    private static DnsResolver safeDnsResolver(RestTemplateConfig config) {
        return config.allowLoopback ? new PrivateNetworkBlockingDnsResolver(true) : PrivateNetworkBlockingDnsResolver.INSTANCE;
    }

    public static ClientHttpRequestFactory createRequestFactory(boolean skipSslValidation, int connectTimeout, int readTimeout, RestTemplateConfig restTemplateConfig) {
        HttpClientConfig config = new HttpClientConfig(restTemplateConfig.maxTotal, restTemplateConfig.maxPerRoute, restTemplateConfig.maxKeepAlive, restTemplateConfig.validateAfterInactivity, restTemplateConfig.retryCount, connectTimeout, readTimeout, connectTimeout);
        return createRequestFactory(getClientBuilder(skipSslValidation, config), config.connectionRequestTimeoutInMs());
    }

    public static ClientHttpRequestFactory createRequestFactory(SSLContext sslContext, int connectTimeout, int readTimeout, RestTemplateConfig restTemplateConfig) {
        HttpClientConfig config = new HttpClientConfig(restTemplateConfig.maxTotal, restTemplateConfig.maxPerRoute, restTemplateConfig.maxKeepAlive, restTemplateConfig.validateAfterInactivity, restTemplateConfig.retryCount, connectTimeout, readTimeout, connectTimeout);
        return createRequestFactory(getClientBuilder(sslContext, config), config.connectionRequestTimeoutInMs());
    }

    protected static ClientHttpRequestFactory createRequestFactory(HttpClientBuilder builder, int connectionRequestTimeoutInMs) {
        HttpComponentsClientHttpRequestFactory factory = new HttpComponentsClientHttpRequestFactory(builder.build());
        factory.setConnectionRequestTimeout(connectionRequestTimeoutInMs);
        return factory;
    }

    static HttpClientBuilder getClientBuilder(boolean skipSslValidation, HttpClientConfig config) {
        return getClientBuilder(skipSslValidation, config, null);
    }

    private static HttpClientBuilder getClientBuilder(boolean skipSslValidation, HttpClientConfig config,
            DnsResolver dnsResolver) {
        HttpClientBuilder builder = newClientBuilder(dnsResolver != null);
        PoolingHttpClientConnectionManager cm;
        if (skipSslValidation) {
            SSLContext sslContext = getNonValidatingSslContext();
            final String[] supportedProtocols = split(System.getProperty("https.protocols"));
            final String[] supportedCipherSuites = split(System.getProperty("https.cipherSuites"));
            HostnameVerifier hostnameVerifierCopy = new NoopHostnameVerifier();
            SSLConnectionSocketFactory sslSocketFactory = new SSLConnectionSocketFactory(sslContext, supportedProtocols, supportedCipherSuites, hostnameVerifierCopy);
            Registry<ConnectionSocketFactory> socketFactoryRegistry = RegistryBuilder.<ConnectionSocketFactory>create()
                    .register("https", sslSocketFactory)
                    .register("http", PlainConnectionSocketFactory.getSocketFactory())
                    .build();
            cm = newConnectionManager(socketFactoryRegistry, dnsResolver);
        } else {
            cm = dnsResolver != null ? newConnectionManager(
                    RegistryBuilder.<ConnectionSocketFactory>create()
                            .register("https", SSLConnectionSocketFactory.getSocketFactory())
                            .register("http", PlainConnectionSocketFactory.getSocketFactory())
                            .build(), dnsResolver) : new PoolingHttpClientConnectionManager();
        }
        return configureConnectionManager(builder, cm, config);
    }

    /**
     * Like {@link #getClientBuilder(boolean, HttpClientConfig)}, but validates against a caller-supplied
     * {@link SSLContext} instead of choosing between the skip-validation and JDK-default-truststore paths.
     * This is a real-validation path (not skip-validation), so hostname verification stays on.
     */
    static HttpClientBuilder getClientBuilder(SSLContext sslContext, HttpClientConfig config) {
        return getClientBuilder(sslContext, config, null);
    }

    private static HttpClientBuilder getClientBuilder(SSLContext sslContext, HttpClientConfig config,
            DnsResolver dnsResolver) {
        HttpClientBuilder builder = newClientBuilder(dnsResolver != null);
        final String[] supportedProtocols = split(System.getProperty("https.protocols"));
        final String[] supportedCipherSuites = split(System.getProperty("https.cipherSuites"));
        SSLConnectionSocketFactory sslSocketFactory = new SSLConnectionSocketFactory(sslContext, supportedProtocols, supportedCipherSuites, new DefaultHostnameVerifier());
        Registry<ConnectionSocketFactory> socketFactoryRegistry = RegistryBuilder.<ConnectionSocketFactory>create()
                .register("https", sslSocketFactory)
                .register("http", PlainConnectionSocketFactory.getSocketFactory())
                .build();
        PoolingHttpClientConnectionManager cm = newConnectionManager(socketFactoryRegistry, dnsResolver);
        return configureConnectionManager(builder, cm, config);
    }

    private static PoolingHttpClientConnectionManager newConnectionManager(
            Registry<ConnectionSocketFactory> socketFactoryRegistry, DnsResolver dnsResolver) {
        return dnsResolver != null
                ? new PoolingHttpClientConnectionManager(socketFactoryRegistry, null, null, null, null,
                        dnsResolver, null)
                : new PoolingHttpClientConnectionManager(socketFactoryRegistry);
    }

    private static HttpClientBuilder newClientBuilder(boolean blockPrivateNetworks) {
        HttpClientBuilder builder = HttpClients.custom()
                .useSystemProperties()
                .setUserTokenHandler(NoopUserTokenHandler.INSTANCE)
                .setRedirectStrategy(new DefaultRedirectStrategy());
        if (blockPrivateNetworks) {
            return builder.disableRedirectHandling()
                    .setRoutePlanner(new DefaultRoutePlanner(DefaultSchemePortResolver.INSTANCE));
        }
        return builder;
    }

    private static HttpClientBuilder configureConnectionManager(HttpClientBuilder builder, PoolingHttpClientConnectionManager cm, HttpClientConfig config) {
        cm.setMaxTotal(config.poolSize());
        cm.setDefaultMaxPerRoute(config.defaultMaxPerRoute());
        cm.setValidateAfterInactivity(TimeValue.of(config.validateAfterInactivity(), TimeUnit.MILLISECONDS));

        cm.setDefaultConnectionConfig(ConnectionConfig.custom()
                .setConnectTimeout(toTimeout(config.connectTimeoutInMs()))
                .build());
        cm.setDefaultSocketConfig(SocketConfig.custom()
                .setSoTimeout(toTimeout(config.readTimeoutInMs()))
                .build());

        builder.setConnectionManager(cm);

        if (config.maxKeepAlive() <= 0) {
            builder.setConnectionReuseStrategy((_, _, _) -> false);
        } else {
            builder.setKeepAliveStrategy(new UaaConnectionKeepAliveStrategy(config.maxKeepAlive()));
        }

        if (config.retryCount() > 0) {
            builder.setRetryStrategy(new UaaHttpRequestRetryHandler(config.retryCount()));
        }

        return builder;
    }

    private static Timeout toTimeout(int millis) {
        return millis <= 0 ? Timeout.DISABLED : Timeout.ofMilliseconds(millis);
    }

    /**
     * The {@code skipSslValidation=true} escape hatch: accepts <em>any</em> server certificate chain,
     * of any length, from any issuer. Combined with the {@link NoopHostnameVerifier} applied alongside
     * it in {@link #getClientBuilder(boolean, HttpClientConfig)}, this disables peer authentication
     * entirely and offers no protection against man-in-the-middle attacks.
     * <p>
     * This must be {@link TrustAllStrategy}, not {@code TrustSelfSignedStrategy}. The latter's
     * {@code isTrusted} is {@code chain.length == 1}, and Apache's {@code TrustManagerDelegate} falls
     * through to normal JDK PKIX validation whenever a strategy returns false -- so it silently
     * validated (and rejected) every chain of two or more certificates, which is what any real
     * identity provider behind a CA hierarchy serves. That made the flag a no-op precisely where
     * operators needed it.
     * <p>
     * To trust a private CA <em>without</em> giving up validation, use the per-IDP
     * {@code caCertificates} property instead, which is served by
     * {@link org.cloudfoundry.identity.uaa.security.IdpOutboundTrustCache} and keeps both chain
     * validation and hostname verification switched on.
     */
    private static SSLContext getNonValidatingSslContext() {
        try {
            return new SSLContextBuilder().loadTrustMaterial(TrustAllStrategy.INSTANCE).build();
        } catch (KeyManagementException | KeyStoreException | NoSuchAlgorithmException e) {
            throw new RuntimeException(e);
        }
    }

    public static String paramsToQueryString(Map<String, String[]> parameterMap) {
        return parameterMap.entrySet().stream()
                .flatMap(param -> stream(param.getValue()).map(value -> param.getKey() + "=" + encodeParameter(value)))
                .collect(Collectors.joining("&"));
    }

    private static String encodeParameter(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    public static boolean isAcceptedInvitationAuthentication() {
        return Boolean.TRUE.equals(getInvitationSessionAttribute(INVITATION_ACCEPTANCE_ATTRIBUTE));
    }

    public static String getInvitedUserId() {
        return (String) getInvitationSessionAttribute(INVITED_USER_ID_ATTRIBUTE);
    }

    public static String getInvitationOrigin() {
        return (String) getInvitationSessionAttribute(INVITATION_ORIGIN_ATTRIBUTE);
    }

    public static void setInvitationSessionAttributes(String userId, String origin) {
        RequestAttributes attributes = RequestContextHolder.currentRequestAttributes();
        attributes.setAttribute(INVITATION_ACCEPTANCE_ATTRIBUTE, true, RequestAttributes.SCOPE_SESSION);
        attributes.setAttribute(INVITED_USER_ID_ATTRIBUTE, userId, RequestAttributes.SCOPE_SESSION);
        attributes.setAttribute(INVITATION_ORIGIN_ATTRIBUTE, origin, RequestAttributes.SCOPE_SESSION);
    }

    public static void clearInvitationSessionAttributes() {
        try {
            RequestAttributes attributes = RequestContextHolder.currentRequestAttributes();
            attributes.removeAttribute(INVITATION_ACCEPTANCE_ATTRIBUTE, RequestAttributes.SCOPE_SESSION);
            attributes.removeAttribute(INVITED_USER_ID_ATTRIBUTE, RequestAttributes.SCOPE_SESSION);
            attributes.removeAttribute(INVITATION_ORIGIN_ATTRIBUTE, RequestAttributes.SCOPE_SESSION);
        } catch (IllegalStateException _) {
            logger.debug("Unable to retrieve request attributes while clearing invitation.");
        }
    }

    private static Object getInvitationSessionAttribute(String name) {
        try {
            return RequestContextHolder.currentRequestAttributes().getAttribute(name, RequestAttributes.SCOPE_SESSION);
        } catch (IllegalStateException _) {
            logger.debug("Unable to retrieve request attributes looking for invitation.");
            return null;
        }
    }

    private static class UaaConnectionKeepAliveStrategy implements ConnectionKeepAliveStrategy {

        private static final String TIMEOUT = "timeout";

        private final long connectionKeepAliveMax;

        public UaaConnectionKeepAliveStrategy(long connectionKeepAliveMax) {
            this.connectionKeepAliveMax = connectionKeepAliveMax;
        }

        @Override
        public TimeValue getKeepAliveDuration(HttpResponse httpResponse, HttpContext httpContext) {
            BasicHeaderElementIterator elementIterator = new BasicHeaderElementIterator(httpResponse.headerIterator(HttpHeaders.KEEP_ALIVE));
            long result = connectionKeepAliveMax;

            while (elementIterator.hasNext()) {
                HeaderElement element = elementIterator.next();
                String elementName = element.getName();
                String elementValue = element.getValue();
                if (elementValue != null && elementName != null && elementName.equalsIgnoreCase(TIMEOUT)) {
                    try {
                        result = Math.min(TimeUnit.SECONDS.toMillis(Long.parseLong(elementValue)), connectionKeepAliveMax);
                    } catch (NumberFormatException _) {
                        //Ignore Exception and keep current elementValue of result
                    }
                    break;
                }
            }
            return TimeValue.of(result, TimeUnit.MILLISECONDS);
        }
    }

    private static class UaaHttpRequestRetryHandler implements HttpRequestRetryStrategy {

        private final int executionCount;

        public UaaHttpRequestRetryHandler(int executionCount) {
            this.executionCount = executionCount;
        }

        @Override
        public boolean retryRequest(HttpRequest request, IOException exception, int execCount, HttpContext context) {
            if (execCount > this.executionCount) {
                return false;
            }
            if (exception instanceof org.apache.hc.core5.http.NoHttpResponseException) {
                return true;
            }
            return false;
        }

        @Override
        public boolean retryRequest(HttpResponse response, int execCount, HttpContext context) {
            return execCount <= this.executionCount;
        }

        @Override
        public TimeValue getRetryInterval(HttpResponse response, int execCount, HttpContext context) {
            return TimeValue.of(1, TimeUnit.SECONDS);
        }
    }

    @SuppressWarnings("java:S1168")
    private static String[] split(final String s) {
        if (TextUtils.isBlank(s)) {
            return null;
        }
        return stream(s.split(",")).map(String::trim).toList().toArray(String[]::new);
    }

    public static Map<String, String> getCredentials(HttpServletRequest request, List<String> parameterNames) {
        Map<String, String> credentials = new HashMap<>();

        for (String paramName : parameterNames) {
            String value = request.getParameter(paramName);
            if (value != null) {
                if (value.startsWith("{")) {
                    try {
                        Map<String, String> jsonCredentials = JsonUtils.readValue(value,
                                new TypeReference<>() {
                                });
                        credentials.putAll(jsonCredentials);
                    } catch (JsonUtils.JsonUtilException _) {
                        logger.warn("Unknown format of value for request param: {}. Ignoring.", paramName);
                    }
                } else {
                    credentials.put(paramName, value);
                }
            }
        }
        return credentials;
    }
}
