package org.cloudfoundry.identity.uaa.provider.saml;

import org.junit.jupiter.api.Test;
import org.opensaml.common.SAMLException;
import org.opensaml.xml.signature.Signature;
import org.springframework.security.saml.context.SAMLMessageContext;

import static org.assertj.core.api.Assertions.assertThatCode;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class UaaWebSSOProfileConsumerImplTest {

    static final class ConsumerUnderTest extends UaaWebSSOProfileConsumerImpl {
        void verifyAssertionSignatureExposed(Signature signature, SAMLMessageContext context)
                throws org.opensaml.xml.security.SecurityException, org.opensaml.xml.validation.ValidationException,
                SAMLException {
            verifyAssertionSignature(signature, context);
        }
    }

    @Test
    void whenAssertionUnsignedAndResponseNotAuthenticated_thenSamlException() {
        SAMLMessageContext context = mock(SAMLMessageContext.class);
        when(context.isInboundSAMLMessageAuthenticated()).thenReturn(false);

        assertThatThrownBy(() -> new ConsumerUnderTest().verifyAssertionSignatureExposed(null, context))
                .isInstanceOf(SAMLException.class)
                .hasMessageContaining("Assertion is not signed");
    }

    @Test
    void whenAssertionUnsignedButResponseAuthenticated_thenSucceeds() {
        SAMLMessageContext context = mock(SAMLMessageContext.class);
        when(context.isInboundSAMLMessageAuthenticated()).thenReturn(true);

        assertThatCode(() -> new ConsumerUnderTest().verifyAssertionSignatureExposed(null, context))
                .doesNotThrowAnyException();
    }
}
