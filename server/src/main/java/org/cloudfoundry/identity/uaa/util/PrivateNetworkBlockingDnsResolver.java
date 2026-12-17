package org.cloudfoundry.identity.uaa.util;

import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.SystemDefaultDnsResolver;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Arrays;

/**
 * DNS resolver that delegates to the system resolver and then rejects any address
 * that falls in a private, loopback, link-local, or cloud-metadata range.
 *
 * Used for OIDC discovery and client/IdP JWKS fetches, including background refreshes.
 * Development servers may explicitly allow loopback addresses while retaining all other checks.
 */
public class PrivateNetworkBlockingDnsResolver implements DnsResolver {

    public static final PrivateNetworkBlockingDnsResolver INSTANCE = new PrivateNetworkBlockingDnsResolver(false);

    private final DnsResolver delegate;
    private final boolean allowLoopback;

    public PrivateNetworkBlockingDnsResolver(boolean allowLoopback) {
        this(SystemDefaultDnsResolver.INSTANCE, allowLoopback);
    }

    PrivateNetworkBlockingDnsResolver(DnsResolver delegate, boolean allowLoopback) {
        this.delegate = delegate;
        this.allowLoopback = allowLoopback;
    }

    @Override
    public InetAddress[] resolve(String host) throws UnknownHostException {
        InetAddress[] addresses = delegate.resolve(host);
        InetAddress blocked = Arrays.stream(addresses)
                .filter(address -> !allowLoopback || !address.isLoopbackAddress())
                .filter(PrivateNetworkGuard::isBlocked)
                .findFirst()
                .orElse(null);
        if (blocked != null) {
            throw new UnknownHostException(
                    "Host " + host + " resolves to a blocked address: " + blocked.getHostAddress());
        }
        return addresses;
    }

    @Override
    public String resolveCanonicalHostname(String host) throws UnknownHostException {
        return delegate.resolveCanonicalHostname(host);
    }
}
