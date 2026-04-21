/*
 * *****************************************************************************
 *     Cloud Foundry
 *     Copyright (c) [2009-2026] Broadcom, Inc. All Rights Reserved.
 * *****************************************************************************
 */

package org.cloudfoundry.identity.uaa.provider.saml;

import org.opensaml.common.SAMLException;
import org.opensaml.xml.security.SecurityException;
import org.opensaml.xml.signature.Signature;
import org.opensaml.xml.validation.ValidationException;
import org.springframework.security.saml.context.SAMLMessageContext;
import org.springframework.security.saml.websso.WebSSOProfileConsumerHoKImpl;

/**
 * Same assertion signature policy as {@link UaaWebSSOProfileConsumerImpl} for the Holder-of-Key profile.
 */
public class UaaWebSSOProfileConsumerHoKImpl extends WebSSOProfileConsumerHoKImpl {

    @Override
    protected void verifyAssertionSignature(Signature signature, SAMLMessageContext context)
            throws SAMLException, SecurityException, ValidationException {
        if (signature != null) {
            super.verifyAssertionSignature(signature, context);
            return;
        }
        if (context.isInboundSAMLMessageAuthenticated()) {
            return;
        }
        throw new SAMLException(
                "Assertion is not signed and SAML Response is not signed. "
                        + "Either the Response or the Assertion must include a verifiable XML signature from the identity provider.");
    }
}
