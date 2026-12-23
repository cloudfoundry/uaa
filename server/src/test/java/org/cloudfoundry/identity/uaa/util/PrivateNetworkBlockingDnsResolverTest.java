package org.cloudfoundry.identity.uaa.util;

import org.apache.hc.client5.http.DnsResolver;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

import java.net.InetAddress;
import java.net.UnknownHostException;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class PrivateNetworkBlockingDnsResolverTest {

    @ParameterizedTest
    @ValueSource(strings = {"localhost", "127.0.0.1", "127.0.0.2", "::1", "::ffff:127.0.0.1"})
    void loopbackRequiresExplicitOptIn(String host) throws Exception {
        assertThatThrownBy(() -> PrivateNetworkBlockingDnsResolver.INSTANCE.resolve(host))
                .isInstanceOf(UnknownHostException.class).hasMessageContaining("blocked address");
        assertThat(new PrivateNetworkBlockingDnsResolver(true).resolve(host))
                .isNotEmpty().allMatch(InetAddress::isLoopbackAddress);
    }

    @ParameterizedTest
    @ValueSource(strings = {"10.0.0.1", "172.16.0.1", "192.168.1.1", "169.254.1.1", "169.254.169.254",
            "100.100.100.100", "fc00::1", "fd00::1", "fe80::1", "224.0.0.1", "ff02::1", "0.0.0.0", "::",
            "::ffff:192.168.1.1"})
    void loopbackOptInStillBlocksOtherNonPublicAddresses(String host) {
        assertThatThrownBy(() -> new PrivateNetworkBlockingDnsResolver(true).resolve(host))
                .isInstanceOf(UnknownHostException.class).hasMessageContaining("blocked address");
    }

    @ParameterizedTest
    @ValueSource(booleans = {false, true})
    void rechecksEveryResolutionAndRejectsMixedAnswers(boolean allowLoopback) throws Exception {
        DnsResolver delegate = mock(DnsResolver.class);
        InetAddress publicAddress = InetAddress.getByName("1.1.1.1");
        InetAddress privateAddress = InetAddress.getByName("169.254.169.254");
        when(delegate.resolve("idp.example.org")).thenReturn(
                new InetAddress[]{publicAddress}, new InetAddress[]{publicAddress, privateAddress});
        DnsResolver resolver = new PrivateNetworkBlockingDnsResolver(delegate, allowLoopback);

        assertThat(resolver.resolve("idp.example.org")).containsExactly(publicAddress);
        assertThatThrownBy(() -> resolver.resolve("idp.example.org"))
                .isInstanceOf(UnknownHostException.class).hasMessageContaining("169.254.169.254");
    }

    @Test
    void loopbackHostnameDoesNotExemptPrivateAddresses() throws Exception {
        DnsResolver delegate = mock(DnsResolver.class);
        when(delegate.resolve("testzone.localhost")).thenReturn(new InetAddress[]{
                InetAddress.getByName("127.0.0.1"), InetAddress.getByName("10.0.0.1")});

        assertThatThrownBy(() -> new PrivateNetworkBlockingDnsResolver(delegate, true).resolve("testzone.localhost"))
                .isInstanceOf(UnknownHostException.class).hasMessageContaining("10.0.0.1");
    }
}
