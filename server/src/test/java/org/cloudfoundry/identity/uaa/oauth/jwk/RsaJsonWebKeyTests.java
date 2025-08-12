/*
 * ****************************************************************************
 *     Cloud Foundry
 *     Copyright (c) [2009-2016] Pivotal Software, Inc. All Rights Reserved.
 *
 *     This product is licensed to you under the Apache License, Version 2.0 (the "License").
 *     You may not use this product except in compliance with the License.
 *
 *     This product includes a number of subcomponents with
 *     separate copyright notices and license terms. Your use of these
 *     subcomponents is subject to the terms and conditions of the
 *     subcomponent's license, as noted in the LICENSE file.
 * ****************************************************************************
 */

package org.cloudfoundry.identity.uaa.oauth.jwk;

import com.fasterxml.jackson.core.type.TypeReference;
import com.nimbusds.jose.util.Base64URL;
import com.nimbusds.jose.util.BigIntegerUtils;
import org.apache.commons.codec.binary.Base64;
import org.apache.commons.collections4.map.HashedMap;
import org.bouncycastle.asn1.ASN1Sequence;
import org.cloudfoundry.identity.uaa.oauth.KeyInfo;
import org.cloudfoundry.identity.uaa.oauth.KeyInfoBuilder;
import org.cloudfoundry.identity.uaa.oauth.token.VerificationKeyResponse;
import org.cloudfoundry.identity.uaa.util.JsonUtils;
import org.junit.Test;

import java.math.BigInteger;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.InvalidKeySpecException;
import java.security.spec.KeySpec;
import java.security.spec.RSAPrivateCrtKeySpec;
import java.security.spec.RSAPublicKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import static org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKey.KeyType.RSA;
import static org.cloudfoundry.identity.uaa.oauth.jwk.JsonWebKey.KeyUse.sig;
import static org.cloudfoundry.identity.uaa.oauth.jwk.RsaJsonWebKeyTestUtils.SAMPLE_RSA_KEYS;
import static org.cloudfoundry.identity.uaa.oauth.jwk.RsaJsonWebKeyTestUtils.SAMPLE_RSA_PRIVATE_KEY;
import static org.cloudfoundry.identity.uaa.oauth.jwk.RsaJsonWebKeyTestUtils.parseKeyPair;
import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertNotEquals;
import static org.junit.Assert.assertNotNull;
import static org.junit.Assert.fail;

public class RsaJsonWebKeyTests {
    private static final String ISSUER = "http://localhost:8080/issuer";

    @Test
    public void create_key_from_pem_string() {
        KeyInfo keyInfo = KeyInfoBuilder.build("id", sampleRsaPrivateKey, ISSUER);
        assertEquals("RSA", keyInfo.type());
        assertNotNull(keyInfo.getVerifier());

        JsonWebKey key = new JsonWebKey(KeyInfoBuilder.build("id", sampleRsaPrivateKey, ISSUER).getJwkMap()).setKid("id");

        assertEquals(RSA, key.getKty());
        assertEquals("RSA", key.getKeyProperties().get("kty"));
        assertEquals("id", key.getKid());
        assertEquals(sig, key.getUse());
        assertEquals("sig", key.getKeyProperties().get("use"));
        assertNotNull(key.getValue());

        PublicKey pk = parseKeyPair(keyInfo.verifierKey()).getPublic();

        BigInteger exponent = ((RSAPublicKey) pk).getPublicExponent();
        BigInteger modulus = ((RSAPublicKey) pk).getModulus();
        java.util.Base64.Encoder encoder = java.util.Base64.getUrlEncoder().withoutPadding();
        assertEquals(encoder.encodeToString(exponent.toByteArray()), key.getKeyProperties().get("e"));
        assertEquals(encoder.encodeToString(BigIntegerUtils.toBytesUnsigned(modulus)), key.getKeyProperties().get("n"));
    }

    @Test
    public void create_key_from_public_pem_string() {
        KeyInfo keyInfo = KeyInfoBuilder.build("id", sampleRsaPrivateKey, ISSUER);
        assertEquals("RSA", keyInfo.type());
        assertNotNull(keyInfo.getVerifier());

        Map<String, Object> jwkMap = keyInfo.getJwkMap();
        JsonWebKey jsonWebKey = new JsonWebKey(jwkMap);
        JsonWebKey key = jsonWebKey.setKid("id");
        assertEquals(RSA, key.getKty());
        assertEquals("RSA", key.getKeyProperties().get("kty"));
        assertEquals("id", key.getKid());
        assertEquals(sig, key.getUse());
        assertEquals("sig", key.getKeyProperties().get("use"));
        assertNotNull(key.getValue());

        PublicKey pk = parseKeyPair(keyInfo.verifierKey()).getPublic();
        BigInteger exponent = ((RSAPublicKey) pk).getPublicExponent();
        BigInteger modulus = ((RSAPublicKey) pk).getModulus();

        java.util.Base64.Encoder encoder = java.util.Base64.getUrlEncoder().withoutPadding();
        assertEquals(encoder.encodeToString(exponent.toByteArray()), key.getKeyProperties().get("e"));
        assertEquals(encoder.encodeToString(BigIntegerUtils.toBytesUnsigned(modulus)), key.getKeyProperties().get("n"));
    }

    @Test
    public void deserialize_azure_keys() {
        deserialize_azure_keys(sampleRsaKeys);
    }

    @Test
    public void ensure_that_duplicates_are_removed() {
        JsonWebKeySet<JsonWebKey> keys = JsonUtils.readValue(sampleRsaKeys, new TypeReference<JsonWebKeySet<JsonWebKey>>() {
        });
        List<JsonWebKey> list = new ArrayList<>(keys.getKeys());
        list.addAll(keys.getKeys());
        assertEquals(6, list.size());
        keys = new JsonWebKeySet<>(list);
        deserialize_azure_keys(JsonUtils.writeValueAsString(keys));
    }

    @Test
    public void ensure_that_duplicates_get_the_last_object() {
        JsonWebKeySet<JsonWebKey> keys = JsonUtils.readValue(sampleRsaKeys, new TypeReference<JsonWebKeySet<JsonWebKey>>() {
        });
        List<JsonWebKey> list = new ArrayList<>(keys.getKeys());
        list.addAll(keys.getKeys());
        assertEquals(6, list.size());

        Map<String, Object> p = new HashedMap(list.get(5).getKeyProperties());
        p.put("issuer", ISSUER);
        list.add(new VerificationKeyResponse(p));
        assertEquals(7, list.size());

        keys = new JsonWebKeySet<>(list);
        keys = deserialize_azure_keys(JsonUtils.writeValueAsString(keys));

        assertEquals(ISSUER, keys.getKeys().get(2).getKeyProperties().get("issuer"));
    }

    @Test
    public void test_required_properties() {
        Map<String, Object> map = new HashMap();
        test_create_with_error(map);
        map.put("kty", "RSA");
        new VerificationKeyResponse(map);
    }

    @Test
    public void test_equals() {
        Map<String, Object> p1 = new HashMap<>();
        p1.put("kty", "RSA");
        Map<String, Object> p2 = new HashMap<>(p1);
        assertEquals(new VerificationKeyResponse(p1), new VerificationKeyResponse(p2));
        p1.put("kid", "id");
        assertNotEquals(new VerificationKeyResponse(p1), new VerificationKeyResponse(p2));
        p2.put("kid", "id");
        assertEquals(new VerificationKeyResponse(p1), new VerificationKeyResponse(p2));
        p1.put("issuer", "issuer1");
        p2.put("issuer", "issuer2");
        assertEquals(new VerificationKeyResponse(p1), new VerificationKeyResponse(p2));
        p1.remove("kid");
        p2.remove("kid");
        assertNotEquals(new VerificationKeyResponse(p1), new VerificationKeyResponse(p2));
        p2.put("issuer", "issuer1");
        assertEquals(new VerificationKeyResponse(p1), new VerificationKeyResponse(p2));
    }

    private void test_create_with_error(Map p) {
        try {
            new VerificationKeyResponse(p);
            fail("Creation of key with properties:" + p + " should fail.");
        } catch (IllegalArgumentException ignored) {
        }
    }


    private JsonWebKeySet<JsonWebKey> deserialize_azure_keys(String json) {
        JsonWebKeySet<JsonWebKey> keys = JsonUtils.readValue(json, new TypeReference<JsonWebKeySet<JsonWebKey>>() {
        });
        assertNotNull(keys);
        assertNotNull(keys.getKeys());
        assertEquals(3, keys.getKeys().size());
        for (JsonWebKey key : keys.getKeys()) {
            assertNotNull(key);
            assertNotNull(JsonWebKey.getRsaPublicKey(key));

        }
        return keys;
    }

    private static final String sampleRsaPrivateKey = SAMPLE_RSA_PRIVATE_KEY;

    private static final String sampleRsaKeys = SAMPLE_RSA_KEYS;

    // see https://github.com/cloudfoundry/uaa/issues/1514
    private static final String issue1514Key = "-----BEGIN PUBLIC KEY-----\\n" + "MIIBIjANBgkqhkiG9w0BAQEFAAOCAQ8AMIIBCgKCAQEAyH6kYCP29faDAUPKtei3\\n"
        + "V/Zh8eCHyHRDHrD0iosvgHuaakK1AFHjD19ojuPiTQm8r8nEeQtHb6mDi1LvZ03e\\n" + "EWxpvWwFfFVtCyBqWr5wn6IkY+ZFXfERLn2NCn6sMVxcFV12sUtuqD+jrW8MnTG7\\n"
        + "hofQqxmVVKKsZiXCvUSzfiKxDgoiRuD3MJSoZ0nQTHVmYxlFHuhTEETuTqSPmOXd\\n" + "/xJBVRi5WYCjt1aKRRZEz04zVEBVhVkr2H84qcVJHcfXFu4JM6dg0nmTjgd5cZUN\\n"
        + "cwA1KhK2/Qru9N0xlk9FGD2cvrVCCPWFPvZ1W7U7PBWOSBBH6GergA+dk2vQr7Ho\\n" + "lQIDAQAB\\n" + "-----END PUBLIC KEY-----";

    public static final String issue1514KeyJson = "{\n" +
        "    \"alg\": \"RS256\",\n" +
        "    \"e\": \"AQAB\",\n" +
        "    \"kid\": \"legacy\",\n" +
        "    \"kty\": \"RSA\",\n" +
        "    \"n\": \"yH6kYCP29faDAUPKtei3V_Zh8eCHyHRDHrD0iosvgHuaakK1AFHjD19ojuPiTQm8r8nEeQtHb6mDi1LvZ03eEWxpvWwFfFVtCyBqWr5wn6IkY-ZFXfERLn2NCn6sMVxcFV12sUtuqD-jrW8MnTG7hofQqxmVVKKsZiXCvUSzfiKxDgoiRuD3MJSoZ0nQTHVmYxlFHuhTEETuTqSPmOXd_xJBVRi5WYCjt1aKRRZEz04zVEBVhVkr2H84qcVJHcfXFu4JM6dg0nmTjgd5cZUNcwA1KhK2_Qru9N0xlk9FGD2cvrVCCPWFPvZ1W7U7PBWOSBBH6GergA-dk2vQr7HolQ\",\n" +
        "    \"use\": \"sig\",\n" +
        "    \"value\": \"" + issue1514Key +"\"\n" +
        "}";
    @Test
    public void test_jwtKeyEndoding() {
        JsonWebKeySet<JsonWebKey> keys = JsonWebKeyHelper.deserialize(issue1514KeyJson);
        PublicKey pk = parseKeyPair(issue1514Key.replace("\\n", "\n")).getPublic();
        assertNotNull(keys);
        assertNotNull(keys.getKeys());
        JsonWebKey key = keys.getKeys().get(0);
        BigInteger exponent = ((RSAPublicKey) pk).getPublicExponent();
        BigInteger modulus = ((RSAPublicKey) pk).getModulus();
        assertEquals(key.getKeyProperties().get("n"), Base64URL.encode(((RSAPublicKey) pk).getModulus()).toString());
    }
}
