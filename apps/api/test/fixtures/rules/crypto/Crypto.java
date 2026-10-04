// Fixtures for the shared cryptography rules in Java (coverage wave 2).
// Keys here are made-up placeholders; the point is where they come from, not what they are.
package com.example.crypto;

import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Properties;
import java.util.Random;
import javax.crypto.Cipher;
import javax.crypto.spec.IvParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import javax.servlet.http.Cookie;
import javax.servlet.http.HttpServletResponse;
import com.auth0.jwt.algorithms.Algorithm;

public class Crypto {
    // ruleid: aise.generic.crypto.hardcoded-key
    private static final String SIGNING_SECRET = "placeholder-signing-secret";
    private static final byte[] KEY = "0123456789abcdef".getBytes();
    private final Properties props = new Properties();

    public byte[] encryptFixed(byte[] data) throws Exception {
        // ruleid: aise.generic.crypto.hardcoded-key
        SecretKeySpec key = new SecretKeySpec(KEY, "AES");
        // ruleid: aise.generic.crypto.static-iv
        IvParameterSpec iv = new IvParameterSpec(new byte[16]);
        // ok: aise.generic.crypto.weak-cipher
        Cipher cipher = Cipher.getInstance("AES/CBC/PKCS5Padding");
        cipher.init(Cipher.ENCRYPT_MODE, key, iv);
        return cipher.doFinal(data);
    }

    public byte[] encryptWith(byte[] data, byte[] keyBytes) throws Exception {
        byte[] ivBytes = new byte[16];
        new SecureRandom().nextBytes(ivBytes);
        // ok: aise.generic.crypto.hardcoded-key
        SecretKeySpec key = new SecretKeySpec(keyBytes, "AES");
        // ok: aise.generic.crypto.static-iv
        IvParameterSpec iv = new IvParameterSpec(ivBytes);
        // ok: aise.generic.crypto.weak-cipher
        Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
        cipher.init(Cipher.ENCRYPT_MODE, key, iv);
        return cipher.doFinal(data);
    }

    public Cipher legacy() throws Exception {
        // ruleid: aise.generic.crypto.weak-cipher
        return Cipher.getInstance("DESede/CBC/PKCS5Padding");
    }

    public Cipher ecbByDefault() throws Exception {
        // ruleid: aise.generic.crypto.weak-cipher
        return Cipher.getInstance("AES");
    }

    public Cipher fromProperties() throws Exception {
        String algorithm = props.getProperty("cryptoAlg1", "DES/ECB/PKCS5Padding");
        // ruleid: aise.generic.crypto.weak-cipher
        return Cipher.getInstance(algorithm);
    }

    public Cipher fromPropertiesStrong() throws Exception {
        String algorithm = props.getProperty("cryptoAlg2", "AES/CCM/NoPadding");
        // ok: aise.generic.crypto.weak-cipher
        return Cipher.getInstance(algorithm);
    }

    public byte[] checksum(byte[] data) throws Exception {
        // ruleid: aise.generic.crypto.weak-hash
        MessageDigest md = MessageDigest.getInstance("MD5");
        return md.digest(data);
    }

    public byte[] strongChecksum(byte[] data) throws Exception {
        // ok: aise.generic.crypto.weak-hash
        MessageDigest md = MessageDigest.getInstance("SHA-256");
        return md.digest(data);
    }

    public Algorithm signer() {
        // ruleid: aise.generic.crypto.hardcoded-key
        return Algorithm.HMAC256(SIGNING_SECRET);
    }

    public void rememberMe(HttpServletResponse response) {
        // ruleid: aise.generic.crypto.weak-random
        String rememberMeKey = Long.toString(new Random().nextLong());
        Cookie cookie = new Cookie("rememberMe", rememberMeKey);
        cookie.setHttpOnly(true);
        response.addCookie(cookie);
    }

    public String strongRememberMe() {
        // ok: aise.generic.crypto.weak-random
        return Long.toString(new SecureRandom().nextLong());
    }

    public void keys() throws Exception {
        KeyPairGenerator weak = KeyPairGenerator.getInstance("RSA");
        // ruleid: aise.generic.crypto.short-key
        weak.initialize(1024);
        KeyPairGenerator strong = KeyPairGenerator.getInstance("RSA");
        // ok: aise.generic.crypto.short-key
        strong.initialize(3072);
    }
}
