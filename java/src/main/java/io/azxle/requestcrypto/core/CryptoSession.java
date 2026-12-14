package io.azxle.requestcrypto.core;

import java.util.Objects;

/**
 * 服务端会话密钥材料。密钥数组在构造和读取时复制，避免调用方意外修改。
 *
 * @author: azxle
 * @date: 2026-11-25
 */
public final class CryptoSession {

    private final String sessionId;
    private final String keyId;
    private final byte[] masterKey;
    private final byte[] c2sKey;
    private final byte[] s2cKey;
    private final long expiresAt;

    public CryptoSession(String sessionId, String keyId, byte[] masterKey,
                         byte[] c2sKey, byte[] s2cKey, long expiresAt) {
        this.sessionId = Objects.requireNonNull(sessionId, "sessionId");
        this.keyId = Objects.requireNonNull(keyId, "keyId");
        this.masterKey = copy(masterKey, CryptoAlgorithm.AES_KEY_BYTES);
        this.c2sKey = copy(c2sKey, CryptoAlgorithm.AES_KEY_BYTES);
        this.s2cKey = copy(s2cKey, CryptoAlgorithm.AES_KEY_BYTES);
        this.expiresAt = expiresAt;
    }

    public String getSessionId() {
        return sessionId;
    }

    public String getKeyId() {
        return keyId;
    }

    public byte[] getMasterKey() {
        return masterKey.clone();
    }

    public byte[] getC2sKey() {
        return c2sKey.clone();
    }

    public byte[] getS2cKey() {
        return s2cKey.clone();
    }

    public long getExpiresAt() {
        return expiresAt;
    }

    private static byte[] copy(byte[] value, int expectedLength) {
        Objects.requireNonNull(value, "key material");
        if (value.length != expectedLength) {
            throw new IllegalArgumentException("密钥材料长度必须为 " + expectedLength + " 字节");
        }
        return value.clone();
    }
}
