package io.azxle.requestcrypto.core;

import io.azxle.requestcrypto.core.CryptoService.BootstrapInfo;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import javax.crypto.AEADBadTagException;
import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.OAEPParameterSpec;
import javax.crypto.spec.PSource;
import javax.crypto.spec.SecretKeySpec;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.security.spec.MGF1ParameterSpec;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 协议核心密码学服务测试
 *
 * @author: azxle
 * @date: 2026-11-26
 */
class CryptoServiceTest {

    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();
    private static final Map<String, Object> VECTORS = readVectors();
    private static KeyPair keyPair;
    private static SecureRandom random;
    private CryptoService service;

    @BeforeAll
    static void createKeyPair() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        keyPair = generator.generateKeyPair();
        random = new SecureRandom();
    }

    @BeforeEach
    void createService() {
        service = new CryptoService(keyPair, random);
    }

    @Test
    void 按固定向量派生双向密钥且两向不同() {
        byte[] masterKey = decode(vector("masterKey"));
        byte[] clientRandom = decode(vector("clientRandom"));
        byte[] serverRandom = decode(vector("serverRandom"));

        CryptoService.DerivedKeys keys = service.deriveKeys(masterKey, clientRandom, serverRandom);

        assertArrayEquals(decode(vector("c2sKey")), keys.c2sKey());
        assertArrayEquals(decode(vector("s2cKey")), keys.s2cKey());
        assertFalse(Arrays.equals(keys.c2sKey(), keys.s2cKey()));
    }

    @Test
    void 派生密钥数组对外防御性拷贝() {
        byte[] c2sKey = decode(vector("c2sKey"));
        byte[] s2cKey = decode(vector("s2cKey"));
        byte[] expectedC2sKey = c2sKey.clone();
        byte[] expectedS2cKey = s2cKey.clone();
        CryptoService.DerivedKeys keys = new CryptoService.DerivedKeys(c2sKey, s2cKey);

        c2sKey[0] ^= 1;
        s2cKey[0] ^= 1;

        assertArrayEquals(expectedC2sKey, keys.c2sKey());
        assertArrayEquals(expectedS2cKey, keys.s2cKey());
        byte[] exposedC2sKey = keys.c2sKey();
        byte[] exposedS2cKey = keys.s2cKey();
        exposedC2sKey[1] ^= 1;
        exposedS2cKey[1] ^= 1;
        assertArrayEquals(expectedC2sKey, keys.c2sKey());
        assertArrayEquals(expectedS2cKey, keys.s2cKey());
    }

    @Test
    void GCM加解密往返且tag为16字节() throws Exception {
        byte[] plaintext = "{\"name\":\" 	\"}".getBytes(StandardCharsets.UTF_8);
        byte[] key = fixedKey();
        byte[] iv = fixedIv();
        String aad = CryptoAlgorithm.requestAad("POST", "/api/users/list", "session-1", 1795497600L, "nonce-1");

        CryptoService.CiphertextAndTag encrypted = service.encrypt(plaintext, key, iv, aad);
        byte[] decrypted = service.decrypt(encrypted.ciphertext(), encrypted.tag(), key, iv, aad);

        assertArrayEquals(plaintext, decrypted);
        assertEquals(16, encrypted.tag().length);
    }

    @Test
    void POST请求体与固定向量逐字节一致() throws Exception {
        assertMatchesVector(requestVector(), "body",
                "{\"query\":{},\"body\":{\"name\":\"alice\"}}");
    }

    @Test
    void GET查询参数与固定向量逐字节一致() throws Exception {
        assertMatchesVector(getRequestVector(), "query",
                "{\"query\":{\"pageNum\":1,\"pageSize\":10},\"body\":null}");
    }

    @Test
    void 篡改tag导致解密完整性校验失败() {
        byte[] key = fixedKey();
        byte[] iv = fixedIv();
        String aad = CryptoAlgorithm.requestAad("POST", "/api/users/list", "session-1", 1795497600L, "nonce-1");
        CryptoService.CiphertextAndTag encrypted = service.encrypt(new byte[]{1, 2, 3}, key, iv, aad);
        byte[] tampered = encrypted.tag().clone();
        tampered[0] ^= 1;

        assertThrows(AEADBadTagException.class,
                () -> service.decrypt(encrypted.ciphertext(), tampered, key, iv, aad));
    }

    @Test
    void tag长度非16字节在解密前即拒绝() {
        byte[] key = fixedKey();
        byte[] iv = fixedIv();
        String aad = CryptoAlgorithm.requestAad("POST", "/api/users/list", "session-1", 1795497600L, "nonce-1");

        for (int tagLength : new int[]{0, 15, 17}) {
            assertThrows(IllegalArgumentException.class, () -> service.decrypt(
                    new byte[]{1, 2, 3}, new byte[tagLength], key, iv, aad));
        }
    }

    @Test
    void 篡改密文或AAD均导致解密失败() {
        byte[] key = fixedKey();
        byte[] iv = fixedIv();
        String aad = CryptoAlgorithm.requestAad("POST", "/api/users/list", "session-1", 1795497600L, "nonce-1");
        CryptoService.CiphertextAndTag encrypted = service.encrypt(new byte[]{1, 2, 3}, key, iv, aad);
        byte[] tampered = encrypted.ciphertext().clone();
        tampered[0] ^= 1;

        assertThrows(AEADBadTagException.class,
                () -> service.decrypt(tampered, encrypted.tag(), key, iv, aad));
        assertThrows(AEADBadTagException.class,
                () -> service.decrypt(encrypted.ciphertext(), encrypted.tag(), key, iv, aad + "|changed"));
    }

    @Test
    void 主密钥经RSA包装解包往返一致() {
        byte[] masterKey = fixedKey();

        byte[] wrapped = service.wrapKey(masterKey, keyPair.getPublic());

        assertFalse(Arrays.equals(masterKey, wrapped));
        assertArrayEquals(masterKey, service.unwrapKey(wrapped, keyPair.getPrivate()));
    }

    @Test
    void 包装使用显式OAEP与MGF1均为SHA256参数() throws Exception {
        byte[] masterKey = fixedKey();
        byte[] wrapped = service.wrapKey(masterKey, keyPair.getPublic());
        Cipher rsa = Cipher.getInstance("RSA/ECB/OAEPPadding");
        rsa.init(Cipher.DECRYPT_MODE, keyPair.getPrivate(), new OAEPParameterSpec(
                "SHA-256", "MGF1", MGF1ParameterSpec.SHA256, PSource.PSpecified.DEFAULT));

        assertArrayEquals(masterKey, rsa.doFinal(wrapped));
    }

    @Test
    void 解包失败时不泄露底层提供者细节() {
        byte[] wrapped = service.wrapKey(fixedKey(), keyPair.getPublic());
        byte[] tampered = wrapped.clone();
        tampered[0] ^= 1;

        CryptoException error = assertThrows(CryptoException.class,
                () -> service.unwrapKey(tampered, keyPair.getPrivate()));

        assertEquals("CRYPTO_UNWRAP_FAILED", error.getCode());
        assertEquals("密钥解包失败", error.getMessage());
        assertFalse(error.getMessage().contains("padding"));
        assertNotNull(error.getCause());
    }

    @Test
    void 规范化请求与响应AAD拼接格式() {
        assertEquals("EC1|REQUEST|POST|/api/users/list|session-1|1795497600|nonce-1",
                CryptoAlgorithm.requestAad("POST", "/api/users/list", "session-1", 1795497600L, "nonce-1"));
        assertEquals("EC1|RESPONSE|POST|/api/users/list|session-1|1795497600|nonce-1",
                CryptoAlgorithm.responseAad("POST", "/api/users/list", "session-1", 1795497600L, "nonce-1"));
    }

    @Test
    void bootstrap返回公钥与SHA256指纹() throws Exception {
        CryptoService crypto = new CryptoService(keyPair, random);
        long before = Instant.now().getEpochSecond();

        BootstrapInfo bootstrap = crypto.bootstrap();

        assertEquals(1, bootstrap.version());
        assertEquals("2026-01", bootstrap.keyId());
        assertTrue(bootstrap.publicKeyPem().startsWith("-----BEGIN PUBLIC KEY-----"));
        assertFalse(bootstrap.publicKeyPem().contains("PRIVATE KEY"));
        byte[] expectedHash = MessageDigest.getInstance("SHA-256").digest(keyPair.getPublic().getEncoded());
        assertEquals("SHA-256:" + URL_ENCODER.encodeToString(expectedHash), bootstrap.fingerprint());
        assertTrue(bootstrap.expiresAt() > before);
    }

    @Test
    void 会话密钥材料对外防御性拷贝() {
        byte[] masterKey = fixedKey();
        byte[] c2sKey = decode(vector("c2sKey"));
        byte[] s2cKey = decode(vector("s2cKey"));
        CryptoSession session = new CryptoSession(
                "session-1", "2026-01", masterKey, c2sKey, s2cKey, 1795498500L);
        masterKey[0] ^= 1;
        c2sKey[0] ^= 1;
        s2cKey[0] ^= 1;

        assertArrayEquals(fixedKey(), session.getMasterKey());
        assertArrayEquals(decode(vector("c2sKey")), session.getC2sKey());
        assertArrayEquals(decode(vector("s2cKey")), session.getS2cKey());
        byte[] exposed = session.getMasterKey();
        exposed[0] ^= 1;
        assertArrayEquals(fixedKey(), session.getMasterKey());
        assertEquals("session-1", session.getSessionId());
        assertEquals("2026-01", session.getKeyId());
        assertEquals(1795498500L, session.getExpiresAt());
    }

    @Test
    void 密钥或IV长度非法即在解密前拒绝() {
        assertThrows(IllegalArgumentException.class,
                () -> service.deriveKeys(new byte[31], randomBytes(32), randomBytes(32)));
        assertThrows(IllegalArgumentException.class,
                () -> service.deriveKeys(fixedKey(), new byte[31], randomBytes(32)));
        assertThrows(IllegalArgumentException.class,
                () -> service.deriveKeys(fixedKey(), randomBytes(32), new byte[31]));
        assertThrows(IllegalArgumentException.class,
                () -> service.encrypt(new byte[0], new byte[31], fixedIv(), "aad"));
        assertThrows(IllegalArgumentException.class,
                () -> service.encrypt(new byte[0], fixedKey(), new byte[11], "aad"));
    }

    @Test
    void 信封默认算法版本与字段读写() {
        CryptoEnvelope envelope = new CryptoEnvelope();

        assertEquals(1, envelope.getV());
        assertEquals("AES-256-GCM+RSA-OAEP-256+HKDF-SHA256", envelope.getAlg());
        envelope.setSessionId("session-1");
        envelope.setTs(1795497600L);
        assertEquals("session-1", envelope.getSessionId());
        assertEquals(1795497600L, envelope.getTs());
    }

    @Test
    void 建立会话的证明与方向密钥可被独立算法复算() throws Exception {
        byte[] masterKey = fixedKey();
        byte[] clientRandom = randomBytes(32);
        byte[] wrapped = service.wrapKey(masterKey, keyPair.getPublic());

        CryptoService.EstablishedSession established =
                service.establishSession("2026-01", clientRandom, wrapped, 900L);
        CryptoSession session = established.session();

        // serverRandom 每次新生成，方向密钥不可能等于固定向量；用独立 deriveKeys 作 oracle 验证同口径
        CryptoService.DerivedKeys expected = service.deriveKeys(masterKey, clientRandom, established.serverRandom());
        assertArrayEquals(expected.c2sKey(), session.getC2sKey());
        assertArrayEquals(expected.s2cKey(), session.getS2cKey());
        assertEquals("2026-01", session.getKeyId());
        assertEquals(32, established.serverRandom().length);
        assertEquals(32, URL_DECODER.decode(session.getSessionId()).length);
        assertTrue(session.getExpiresAt() >= Instant.now().getEpochSecond() + 900 - 1);

        // 用独立 HMAC 按 EC1:SESSION 口径复算 serverProof，须与端点产出逐字节一致（跨端握手互通的前提）
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(masterKey, "HmacSHA256"));
        byte[] proofInput = ("EC1:SESSION|" + session.getSessionId() + "|"
                + URL_ENCODER.encodeToString(established.serverRandom()) + "|" + session.getExpiresAt())
                .getBytes(StandardCharsets.UTF_8);
        assertArrayEquals(mac.doFinal(proofInput), established.serverProof(),
                "establishSession 的 serverProof 必须可被客户端用 masterKey 独立复算命中，否则跨端握手不互通");
    }

    @Test
    void 每次建立会话返回全新会话标识与随机数() {
        byte[] masterKey = fixedKey();
        byte[] wrapped = service.wrapKey(masterKey, keyPair.getPublic());
        CryptoService.EstablishedSession first =
                service.establishSession("2026-01", randomBytes(32), wrapped, 900L);
        CryptoService.EstablishedSession second =
                service.establishSession("2026-01", randomBytes(32), wrapped, 900L);
        assertNotEquals(first.session().getSessionId(), second.session().getSessionId());
        assertFalse(Arrays.equals(first.serverRandom(), second.serverRandom()));
    }

    @Test
    void 未知密钥标识建立会话即拒绝() {
        byte[] wrapped = service.wrapKey(fixedKey(), keyPair.getPublic());
        CryptoException error = assertThrows(CryptoException.class,
                () -> service.establishSession("nope", randomBytes(32), wrapped, 900L));
        assertEquals("CRYPTO_UNSUPPORTED", error.getCode());
        assertEquals("不支持该加密密钥", error.getMessage());
    }

    @Test
    void clientRandom长度非法建立会话即拒绝() {
        byte[] wrapped = service.wrapKey(fixedKey(), keyPair.getPublic());
        assertThrows(IllegalArgumentException.class,
                () -> service.establishSession("2026-01", randomBytes(31), wrapped, 900L));
    }

    @Test
    void 建立会话返回的证明与随机数防御性拷贝() {
        byte[] wrapped = service.wrapKey(fixedKey(), keyPair.getPublic());
        CryptoService.EstablishedSession established =
                service.establishSession("2026-01", randomBytes(32), wrapped, 900L);
        byte[] proofBefore = established.serverProof().clone();
        byte[] randomBefore = established.serverRandom().clone();
        established.serverProof()[0] ^= 1;   // 改写返回的副本
        established.serverRandom()[0] ^= 1;
        assertArrayEquals(proofBefore, established.serverProof(), "再次取值不应被上次改写影响");
        assertArrayEquals(randomBefore, established.serverRandom());
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }

    private static byte[] fixedKey() {
        return URL_DECODER.decode(vector("masterKey"));
    }

    private static byte[] fixedIv() {
        return URL_DECODER.decode((String) requestVector().get("iv"));
    }

    private static String vector(String name) {
        return (String) VECTORS.get(name);
    }

    private void assertMatchesVector(Map<String, Object> vector, String transport,
                                     String expectedPlaintext) throws Exception {
        assertNotNull(vector, "crypto test vector is missing");
        assertEquals(transport, vector.get("transport"));
        byte[] plaintext = decode((String) vector.get("plaintext"));
        assertEquals(expectedPlaintext, new String(plaintext, StandardCharsets.UTF_8));
        byte[] key = decode(vector("c2sKey"));
        byte[] iv = decode((String) vector.get("iv"));
        String aad = CryptoAlgorithm.requestAad(
                (String) vector.get("method"), (String) vector.get("path"),
                (String) vector.get("sessionId"), ((Number) vector.get("ts")).longValue(),
                (String) vector.get("nonce"));

        CryptoService.CiphertextAndTag encrypted = service.encrypt(plaintext, key, iv, aad);

        assertArrayEquals(decode((String) vector.get("ciphertext")), encrypted.ciphertext());
        assertArrayEquals(decode((String) vector.get("tag")), encrypted.tag());
        assertArrayEquals(plaintext, service.decrypt(
                decode((String) vector.get("ciphertext")), decode((String) vector.get("tag")), key, iv, aad));
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> requestVector() {
        return (Map<String, Object>) VECTORS.get("request");
    }

    @SuppressWarnings("unchecked")
    private static Map<String, Object> getRequestVector() {
        return (Map<String, Object>) VECTORS.get("getRequest");
    }

    private static byte[] decode(String value) {
        return URL_DECODER.decode(value);
    }

    private static Map<String, Object> readVectors() {
        try (InputStream input = CryptoServiceTest.class.getResourceAsStream("/crypto/vectors-v1.json")) {
            assertNotNull(input, "crypto test vector resource is missing");
            return new ObjectMapper().readValue(input, new TypeReference<Map<String, Object>>() {
            });
        } catch (Exception exception) {
            throw new ExceptionInInitializerError(exception);
        }
    }
}
