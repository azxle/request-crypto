package io.azxle.requestcrypto.core;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;

/**
 * 协议核心密码学操作，不持有会话状态
 *
 * @author: azxle
 * @date: 2026-11-25
 */
public class CryptoService {

    public static final String DEFAULT_KEY_ID = "2026-01";
    public static final long SESSION_TTL_SECONDS = 900L;

    private static final String AES_TRANSFORMATION = "AES/GCM/NoPadding";
    private static final String RSA_TRANSFORMATION = "RSA/ECB/OAEPPadding";
    private static final OAEPParameterSpec RSA_OAEP_SHA256 = new OAEPParameterSpec(
            "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT);
    private static final String SESSION_PROOF_PREFIX = "EC1:SESSION|";

    private final KeyPair keyPair;
    private final SecureRandom random;

    public CryptoService(KeyPair keyPair, SecureRandom random) {
        this.keyPair = Objects.requireNonNull(keyPair, "keyPair");
        this.random = Objects.requireNonNull(random, "random");
    }

    public BootstrapInfo bootstrap() {
        try {
            byte[] encoded = keyPair.getPublic().getEncoded();
            byte[] hash = MessageDigest.getInstance("SHA-256").digest(encoded);
            Base64.Encoder encoder = Base64.getMimeEncoder(64, new byte[]{'\n'});
            String publicKeyPem = "-----BEGIN PUBLIC KEY-----\n"
                    + encoder.encodeToString(encoded) + "\n-----END PUBLIC KEY-----\n";
            String fingerprint = "SHA-256:" + Base64.getUrlEncoder().withoutPadding().encodeToString(hash);
            return new BootstrapInfo(CryptoAlgorithm.VERSION, DEFAULT_KEY_ID, publicKeyPem, fingerprint,
                    Instant.now().getEpochSecond() + SESSION_TTL_SECONDS);
        } catch (NoSuchAlgorithmException exception) {
            throw new CryptoException("CRYPTO_BOOTSTRAP_FAILED", "加密服务初始化失败", exception);
        }
    }

    /**
     * 一次性建立服务端会话：解包主密钥、派生方向密钥、计算会话证明，返回可直接入库的
     * {@link CryptoSession} 与握手响应所需的 serverRandom/serverProof。证明格式由
     * {@code serverProofInput} 单一来源给出，避免宿主侧重复实现导致漂移。
     *
     * @param keyId        客户端回传的密钥标识，须等于 {@link #DEFAULT_KEY_ID}
     * @param clientRandom 客户端随机数，32 字节
     * @param wrappedKey   RSA-OAEP 包装后的主密钥
     * @param ttlSeconds   会话存活秒数
     */
    public EstablishedSession establishSession(String keyId, byte[] clientRandom, byte[] wrappedKey, long ttlSeconds) {
        if (!DEFAULT_KEY_ID.equals(keyId)) {
            throw new CryptoException("CRYPTO_UNSUPPORTED", "不支持该加密密钥");
        }
        requireLength(clientRandom, 32, "clientRandom");
        byte[] masterKey = unwrapKey(wrappedKey, keyPair.getPrivate());
        try {
            byte[] serverRandom = randomBytes(32);
            DerivedKeys keys = deriveKeys(masterKey, clientRandom, serverRandom);
            String sessionId = Base64.getUrlEncoder().withoutPadding().encodeToString(randomBytes(32));
            long expiresAt = Instant.now().getEpochSecond() + ttlSeconds;
            byte[] serverProof = hmac(new SecretKeySpec(masterKey, "HmacSHA256"),
                    serverProofInput(sessionId, serverRandom, expiresAt));
            CryptoSession session = new CryptoSession(sessionId, keyId, masterKey,
                    keys.c2sKey(), keys.s2cKey(), expiresAt);
            return new EstablishedSession(session, serverRandom, serverProof);
        } catch (GeneralSecurityException exception) {
            throw new CryptoException("CRYPTO_SESSION_FAILED", "加密会话创建失败", exception);
        } finally {
            Arrays.fill(masterKey, (byte) 0);
        }
    }

    private byte[] serverProofInput(String sessionId, byte[] serverRandom, long expiresAt) {
        return (SESSION_PROOF_PREFIX + sessionId + "|"
                + Base64.getUrlEncoder().withoutPadding().encodeToString(serverRandom) + "|" + expiresAt)
                .getBytes(StandardCharsets.UTF_8);
    }

    public DerivedKeys deriveKeys(byte[] masterKey, byte[] clientRandom, byte[] serverRandom) {
        requireLength(masterKey, CryptoAlgorithm.AES_KEY_BYTES, "masterKey");
        requireLength(clientRandom, 32, "clientRandom");
        requireLength(serverRandom, 32, "serverRandom");
        try {
            byte[] salt = new byte[clientRandom.length + serverRandom.length];
            System.arraycopy(clientRandom, 0, salt, 0, clientRandom.length);
            System.arraycopy(serverRandom, 0, salt, clientRandom.length, serverRandom.length);
            byte[] c2sKey = hkdfSha256(masterKey, salt, CryptoAlgorithm.C2S_INFO);
            byte[] s2cKey = hkdfSha256(masterKey, salt, CryptoAlgorithm.S2C_INFO);
            return new DerivedKeys(c2sKey, s2cKey);
        } catch (GeneralSecurityException exception) {
            throw new CryptoException("CRYPTO_KEY_DERIVATION_FAILED", "会话密钥派生失败", exception);
        }
    }

    public CiphertextAndTag encrypt(byte[] plaintext, byte[] key, byte[] iv, String aad) {
        Objects.requireNonNull(plaintext, "plaintext");
        requireLength(key, CryptoAlgorithm.AES_KEY_BYTES, "key");
        requireLength(iv, CryptoAlgorithm.GCM_IV_BYTES, "iv");
        Objects.requireNonNull(aad, "aad");
        try {
            Cipher aes = Cipher.getInstance(AES_TRANSFORMATION);
            aes.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(CryptoAlgorithm.GCM_TAG_BITS, iv));
            aes.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            byte[] encrypted = aes.doFinal(plaintext);
            int tagBytes = CryptoAlgorithm.GCM_TAG_BITS / Byte.SIZE;
            byte[] ciphertext = Arrays.copyOfRange(encrypted, 0, encrypted.length - tagBytes);
            byte[] tag = Arrays.copyOfRange(encrypted, encrypted.length - tagBytes, encrypted.length);
            return new CiphertextAndTag(ciphertext, tag);
        } catch (GeneralSecurityException exception) {
            throw new CryptoException("CRYPTO_ENCRYPT_FAILED", "数据加密失败", exception);
        }
    }

    public byte[] decrypt(byte[] ciphertext, byte[] tag, byte[] key, byte[] iv, String aad)
            throws AEADBadTagException {
        Objects.requireNonNull(ciphertext, "ciphertext");
        Objects.requireNonNull(tag, "tag");
        requireLength(tag, CryptoAlgorithm.GCM_TAG_BITS / Byte.SIZE, "tag");
        requireLength(key, CryptoAlgorithm.AES_KEY_BYTES, "key");
        requireLength(iv, CryptoAlgorithm.GCM_IV_BYTES, "iv");
        Objects.requireNonNull(aad, "aad");
        try {
            Cipher aes = Cipher.getInstance(AES_TRANSFORMATION);
            aes.init(Cipher.DECRYPT_MODE, new SecretKeySpec(key, "AES"),
                    new GCMParameterSpec(CryptoAlgorithm.GCM_TAG_BITS, iv));
            aes.updateAAD(aad.getBytes(StandardCharsets.UTF_8));
            byte[] encrypted = new byte[ciphertext.length + tag.length];
            System.arraycopy(ciphertext, 0, encrypted, 0, ciphertext.length);
            System.arraycopy(tag, 0, encrypted, ciphertext.length, tag.length);
            return aes.doFinal(encrypted);
        } catch (AEADBadTagException exception) {
            throw exception;
        } catch (GeneralSecurityException exception) {
            throw new CryptoException("CRYPTO_DECRYPT_FAILED", "数据解密失败", exception);
        }
    }

    public byte[] wrapKey(byte[] masterKey, PublicKey publicKey) {
        requireLength(masterKey, CryptoAlgorithm.AES_KEY_BYTES, "masterKey");
        Objects.requireNonNull(publicKey, "publicKey");
        try {
            Cipher rsa = Cipher.getInstance(RSA_TRANSFORMATION);
            rsa.init(Cipher.WRAP_MODE, publicKey, RSA_OAEP_SHA256);
            return rsa.wrap(new SecretKeySpec(masterKey, "AES"));
        } catch (GeneralSecurityException exception) {
            throw new CryptoException("CRYPTO_WRAP_FAILED", "密钥包装失败", exception);
        }
    }

    public byte[] unwrapKey(byte[] wrappedKey, PrivateKey privateKey) {
        Objects.requireNonNull(wrappedKey, "wrappedKey");
        Objects.requireNonNull(privateKey, "privateKey");
        try {
            Cipher rsa = Cipher.getInstance(RSA_TRANSFORMATION);
            rsa.init(Cipher.UNWRAP_MODE, privateKey, RSA_OAEP_SHA256);
            SecretKey key = (SecretKey) rsa.unwrap(wrappedKey, "AES", Cipher.SECRET_KEY);
            byte[] masterKey = key.getEncoded();
            if (masterKey == null || masterKey.length != CryptoAlgorithm.AES_KEY_BYTES) {
                if (masterKey != null) {
                    Arrays.fill(masterKey, (byte) 0);
                }
                throw new CryptoException("CRYPTO_UNWRAP_FAILED", "密钥解包失败");
            }
            return masterKey;
        } catch (GeneralSecurityException exception) {
            throw new CryptoException("CRYPTO_UNWRAP_FAILED", "密钥解包失败", exception);
        }
    }

    private byte[] hkdfSha256(byte[] ikm, byte[] salt, String info) throws GeneralSecurityException {
        byte[] prk = hmac(new SecretKeySpec(salt, "HmacSHA256"), ikm);
        try {
            byte[] infoBytes = info.getBytes(StandardCharsets.UTF_8);
            byte[] input = new byte[infoBytes.length + 1];
            System.arraycopy(infoBytes, 0, input, 0, infoBytes.length);
            input[input.length - 1] = 1;
            return hmac(new SecretKeySpec(prk, "HmacSHA256"), input);
        } finally {
            Arrays.fill(prk, (byte) 0);
        }
    }

    private byte[] hmac(SecretKey key, byte[] input) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(key);
        return mac.doFinal(input);
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    private static void requireLength(byte[] value, int expectedLength, String name) {
        Objects.requireNonNull(value, name);
        if (value.length != expectedLength) {
            throw new IllegalArgumentException(name + " 长度必须为 " + expectedLength + " 字节");
        }
    }

    public record BootstrapInfo(int version, String keyId, String publicKeyPem, String fingerprint, long expiresAt) {
    }

    public record DerivedKeys(byte[] c2sKey, byte[] s2cKey) {
        public DerivedKeys {
            c2sKey = c2sKey.clone();
            s2cKey = s2cKey.clone();
        }

        @Override
        public byte[] c2sKey() {
            return c2sKey.clone();
        }

        @Override
        public byte[] s2cKey() {
            return s2cKey.clone();
        }
    }

    public record CiphertextAndTag(byte[] ciphertext, byte[] tag) {
    }

    public record EstablishedSession(CryptoSession session, byte[] serverRandom, byte[] serverProof) {
        public EstablishedSession {
            serverRandom = serverRandom.clone();
            serverProof = serverProof.clone();
        }

        @Override
        public byte[] serverRandom() {
            return serverRandom.clone();
        }

        @Override
        public byte[] serverProof() {
            return serverProof.clone();
        }
    }
}
