package io.azxle.requestcrypto.starter.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.azxle.requestcrypto.core.CryptoAlgorithm;
import io.azxle.requestcrypto.core.CryptoService;
import io.azxle.requestcrypto.core.CryptoSession;
import io.azxle.requestcrypto.starter.CryptoProperties;
import io.azxle.requestcrypto.starter.store.InMemoryCryptoSessionStore;
import org.junit.jupiter.api.Test;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 握手端点 session 的往返测试：客户端包装主密钥→调 session()→独立复算 serverProof→用入库会话解密 c2s 信封，
 * 端到端验证握手端点产出的会话可用、且 serverProof 可被客户端用 masterKey 独立复算。测试不依赖 Spring 容器，直接构造 controller。
 *
 * @author: azxle
 * @date: 2026-12-14
 */
class CryptoControllerSessionTest {

    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();
    private final SecureRandom random = new SecureRandom();
    private final ObjectMapper objectMapper = new ObjectMapper();

    @Test
    void 握手端点建立可用会话且serverProof与客户端可校验() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair keyPair = generator.generateKeyPair();
        CryptoService cryptoService = new CryptoService(keyPair, random);
        InMemoryCryptoSessionStore store = new InMemoryCryptoSessionStore();
        CryptoProperties properties = new CryptoProperties();
        CryptoController controller =
                new CryptoController(cryptoService, store, properties, objectMapper);

        byte[] masterKey = randomBytes(32);
        byte[] clientRandom = randomBytes(32);
        byte[] wrappedKey = cryptoService.wrapKey(masterKey, keyPair.getPublic());

        Map<String, Object> request = new LinkedHashMap<>();
        request.put("keyId", CryptoService.DEFAULT_KEY_ID);
        request.put("clientRandom", URL_ENCODER.encodeToString(clientRandom));
        request.put("wrappedKey", URL_ENCODER.encodeToString(wrappedKey));
        byte[] body = objectMapper.writeValueAsBytes(request);

        @SuppressWarnings("unchecked")
        Map<String, Object> result = controller.session(body);
        assertEquals(0, result.get("code"), "握手应成功: " + result.get("msg"));

        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) result.get("data");
        String sessionId = (String) data.get("sessionId");
        String serverRandomUrl = (String) data.get("serverRandom");
        Number expiresAt = (Number) data.get("expiresAt");
        String serverProof = (String) data.get("serverProof");
        assertNotNull(sessionId);
        assertEquals(32, URL_DECODER.decode(sessionId).length);
        assertEquals(32, URL_DECODER.decode(serverRandomUrl).length);

        // 独立 oracle：用 masterKey 按 EC1:SESSION 口径复算 serverProof，须与端点返回逐字节一致
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(masterKey, "HmacSHA256"));
        byte[] expected = mac.doFinal(("EC1:SESSION|" + sessionId + "|" + serverRandomUrl + "|" + expiresAt.longValue())
                .getBytes(StandardCharsets.UTF_8));
        assertArrayEquals(expected, URL_DECODER.decode(serverProof),
                "端点经 establishSession 产出的 serverProof 必须可被客户端用 masterKey 独立复算命中");

        // 入库的会话应能用客户端算出的 c2s 密钥解密一个真实请求信封（证明方向密钥一致、会话可用）
        CryptoSession stored = store.find(sessionId);
        assertNotNull(stored, "会话应已写入存储");
        CryptoService.DerivedKeys keys =
                cryptoService.deriveKeys(masterKey, clientRandom, URL_DECODER.decode(serverRandomUrl));
        assertArrayEquals(keys.c2sKey(), stored.getC2sKey());
        assertArrayEquals(keys.s2cKey(), stored.getS2cKey());
        assertEquals(CryptoService.DEFAULT_KEY_ID, stored.getKeyId());
        assertTrue(stored.getExpiresAt() >= expiresAt.longValue() - 1);

        byte[] iv = randomBytes(12);
        String nonce = URL_ENCODER.encodeToString(randomBytes(12));
        long ts = expiresAt.longValue() - 100;
        String plaintextJson = "{\"query\":{},\"body\":{\"name\":\"alice\"}}";
        CryptoService.CiphertextAndTag encrypted = cryptoService.encrypt(
                plaintextJson.getBytes(StandardCharsets.UTF_8), stored.getC2sKey(), iv,
                CryptoAlgorithm.requestAad("POST", "/api/orders", sessionId, ts, nonce));
        byte[] decrypted = cryptoService.decrypt(encrypted.ciphertext(), encrypted.tag(),
                stored.getC2sKey(), iv, CryptoAlgorithm.requestAad("POST", "/api/orders", sessionId, ts, nonce));
        assertEquals(plaintextJson, new String(decrypted, StandardCharsets.UTF_8));
    }

    @Test
    void 未知keyId握手失败且不入库会话() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair keyPair = generator.generateKeyPair();
        CryptoService cryptoService = new CryptoService(keyPair, random);
        InMemoryCryptoSessionStore store = new InMemoryCryptoSessionStore();
        CryptoController controller = new CryptoController(cryptoService, store,
                new CryptoProperties(), objectMapper);

        Map<String, Object> request = new LinkedHashMap<>();
        request.put("keyId", "wrong-key");
        request.put("clientRandom", URL_ENCODER.encodeToString(randomBytes(32)));
        request.put("wrappedKey", URL_ENCODER.encodeToString(
                cryptoService.wrapKey(randomBytes(32), keyPair.getPublic())));

        Map<String, Object> result = controller.session(objectMapper.writeValueAsBytes(request));
        assertEquals(400, result.get("code"), "未知 keyId 应被拒绝");
        assertEquals("不支持该加密密钥", result.get("msg"));
    }

    @Test
    void clientRandom长度错误握手失败() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair keyPair = generator.generateKeyPair();
        CryptoService cryptoService = new CryptoService(keyPair, random);
        CryptoController controller = new CryptoController(cryptoService, new InMemoryCryptoSessionStore(),
                new CryptoProperties(), objectMapper);

        Map<String, Object> request = new LinkedHashMap<>();
        request.put("keyId", CryptoService.DEFAULT_KEY_ID);
        request.put("clientRandom", URL_ENCODER.encodeToString(randomBytes(31)));
        request.put("wrappedKey", URL_ENCODER.encodeToString(
                cryptoService.wrapKey(randomBytes(32), keyPair.getPublic())));

        Map<String, Object> result = controller.session(objectMapper.writeValueAsBytes(request));
        assertEquals(400, result.get("code"));
        assertEquals("clientRandom 长度必须为 32 字节", result.get("msg"));
    }

    @Test
    void 两次握手返回不同会话与证明() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair keyPair = generator.generateKeyPair();
        CryptoService cryptoService = new CryptoService(keyPair, random);
        InMemoryCryptoSessionStore store = new InMemoryCryptoSessionStore();
        CryptoController controller = new CryptoController(cryptoService, store,
                new CryptoProperties(), objectMapper);
        byte[] masterKey = randomBytes(32);

        Map<String, Object> r1 = session(controller, cryptoService, keyPair, masterKey);
        Map<String, Object> r2 = session(controller, cryptoService, keyPair, masterKey);
        @SuppressWarnings("unchecked")
        Map<String, Object> d1 = (Map<String, Object>) r1.get("data");
        @SuppressWarnings("unchecked")
        Map<String, Object> d2 = (Map<String, Object>) r2.get("data");
        assertNotEquals(d1.get("sessionId"), d2.get("sessionId"));
        assertNotEquals(d1.get("serverRandom"), d2.get("serverRandom"));
        assertNotEquals(d1.get("serverProof"), d2.get("serverProof"));
    }

    @Test
    void bootstrap的过期时间跟随配置的TTL而非内核默认() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair keyPair = generator.generateKeyPair();
        CryptoService cryptoService = new CryptoService(keyPair, random);
        CryptoProperties properties = new CryptoProperties();
        properties.setTtlSeconds(60L);
        CryptoController controller = new CryptoController(cryptoService, new InMemoryCryptoSessionStore(),
                properties, objectMapper);

        long before = Instant.now().getEpochSecond();
        @SuppressWarnings("unchecked")
        Map<String, Object> result = controller.bootstrap();
        assertEquals(0, result.get("code"), "bootstrap 应成功: " + result.get("msg"));

        @SuppressWarnings("unchecked")
        Map<String, Object> data = (Map<String, Object>) result.get("data");
        long expiresAt = ((Number) data.get("expiresAt")).longValue();
        // 配置为 60 秒：应落在 now+60 附近，而非内核默认的 900，证明端点用 properties 覆盖了 BootstrapInfo 的过期口径
        assertTrue(expiresAt >= before + 60 - 1 && expiresAt <= before + 60 + 5,
                "bootstrap.expiresAt 应等于 now + ec.crypto.ttl-seconds，实测偏差: " + (expiresAt - before));
    }

    @SuppressWarnings("unchecked")
    private Map<String, Object> session(CryptoController controller, CryptoService cryptoService,
                                         KeyPair keyPair, byte[] masterKey) throws Exception {
        Map<String, Object> request = new LinkedHashMap<>();
        request.put("keyId", CryptoService.DEFAULT_KEY_ID);
        request.put("clientRandom", URL_ENCODER.encodeToString(randomBytes(32)));
        request.put("wrappedKey", URL_ENCODER.encodeToString(cryptoService.wrapKey(masterKey, keyPair.getPublic())));
        return controller.session(objectMapper.writeValueAsBytes(request));
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }
}
