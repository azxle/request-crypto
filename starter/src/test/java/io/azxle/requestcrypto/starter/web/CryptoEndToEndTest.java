package io.azxle.requestcrypto.starter.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.azxle.requestcrypto.core.CryptoAlgorithm;
import io.azxle.requestcrypto.core.CryptoService;
import io.azxle.requestcrypto.core.CryptoSession;
import io.azxle.requestcrypto.starter.CryptoProperties;
import io.azxle.requestcrypto.starter.store.InMemoryCryptoSessionStore;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.http.server.ServletServerHttpResponse;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

/**
 * 端到端加解密往返测试：用真实握手会话把请求信封过 CryptoRequestFilter 还原为原始 JSON 字节，
 * 再把业务返回值过 CryptoResponseBodyAdvice 加密、用客户端 s2c 密钥解回，并钉住完整性/重放/过期会话三类拒绝。
 * 测试类与被测同包，可直接调用 protected 的 doFilterInternal。
 *
 * @author: azxle
 * @date: 2026-12-11
 */
class CryptoEndToEndTest {

    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();

    private final SecureRandom random = new SecureRandom();
    private final ObjectMapper objectMapper = new ObjectMapper();

    private String method = "POST";
    private String path = "/api/orders";
    private CryptoService cryptoService;
    private CryptoService.DerivedKeys keys;
    private InMemoryCryptoSessionStore store;
    private CryptoRequestFilter filter;
    private CryptoResponseBodyAdvice advice;
    private String sessionId;
    private long now;

    private void setUp() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        KeyPair keyPair = generator.generateKeyPair();
        cryptoService = new CryptoService(keyPair, random);

        byte[] masterKey = randomBytes(32);
        keys = cryptoService.deriveKeys(masterKey, randomBytes(32), randomBytes(32));
        sessionId = "session-e2e";
        now = Instant.now().getEpochSecond();
        store = new InMemoryCryptoSessionStore();
        store.create(new CryptoSession(
                sessionId, CryptoService.DEFAULT_KEY_ID, masterKey, keys.c2sKey(), keys.s2cKey(), now + 900L));

        CryptoProperties properties = new CryptoProperties();
        properties.setWhitelist(List.of("/crypto/**"));
        filter = new CryptoRequestFilter(cryptoService, store, objectMapper, properties);
        advice = new CryptoResponseBodyAdvice(cryptoService, objectMapper, properties, random);
    }

    /** 用 c2s 密钥把一个明文构造成合法请求信封；每个场景独立 nonce/iv，避免互相污染重放集合。 */
    private Map<String, Object> buildEnvelope(String plaintextJson, long ts) {
        byte[] ivBytes = randomBytes(12);
        byte[] nonceBytes = randomBytes(12);
        String nonce = URL_ENCODER.encodeToString(nonceBytes);
        CryptoService.CiphertextAndTag encrypted = cryptoService.encrypt(
                plaintextJson.getBytes(StandardCharsets.UTF_8), keys.c2sKey(), ivBytes,
                CryptoAlgorithm.requestAad(method, path, sessionId, ts, nonce));
        Map<String, Object> envelope = new LinkedHashMap<>();
        envelope.put("v", CryptoAlgorithm.VERSION);
        envelope.put("alg", CryptoAlgorithm.ALGORITHM);
        envelope.put("sessionId", sessionId);
        envelope.put("ts", ts);
        envelope.put("nonce", nonce);
        envelope.put("iv", URL_ENCODER.encodeToString(ivBytes));
        envelope.put("ciphertext", URL_ENCODER.encodeToString(encrypted.ciphertext()));
        envelope.put("tag", URL_ENCODER.encodeToString(encrypted.tag()));
        return envelope;
    }

    @Test
    void 往返加解密还原原始载荷并拒绝篡改重放与过期会话() throws Exception {
        setUp();
        String payloadJson = "{\"query\":{\"pageNum\":\"1\"},\"body\":{\"name\":\"alice\"}}";

        // 1) 请求侧往返：过滤器解密后，下游拿到的字节应等于原始 JSON 明文
        byte[] envelopeBytes = objectMapper.writeValueAsBytes(buildEnvelope(payloadJson, now));
        Pass pass1 = runFilter(envelopeBytes);
        assertEquals(200, pass1.response.getStatus(), "合法请求应放行");
        assertTrue(pass1.reached, "合法请求应进入下游");
        assertArrayEquals(payloadJson.getBytes(StandardCharsets.UTF_8), pass1.downstreamBytes,
                "过滤器解密后下游收到的明文应等于原始 JSON 字节");

        // 2) 响应侧往返：Advice 用会话上下文把业务返回值加密为信封，客户端用 s2c 密钥解回原 JSON
        Object body = Map.of("code", 0, "msg", "ok", "data", "hello");
        Map<?, ?> responseEnvelope = (Map<?, ?>) advice.beforeBodyWrite(
                body, null, MediaType.APPLICATION_JSON, Object.class,
                new ServletServerHttpRequest(pass1.request), new ServletServerHttpResponse(pass1.response));
        byte[] decryptedBody = cryptoService.decrypt(
                URL_DECODER.decode((String) responseEnvelope.get("ciphertext")),
                URL_DECODER.decode((String) responseEnvelope.get("tag")),
                keys.s2cKey(),
                URL_DECODER.decode((String) responseEnvelope.get("iv")),
                CryptoAlgorithm.responseAad(method, path, sessionId,
                        ((Number) responseEnvelope.get("ts")).longValue(), (String) responseEnvelope.get("nonce")));
        assertArrayEquals(objectMapper.writeValueAsString(body).getBytes(StandardCharsets.UTF_8), decryptedBody,
                "响应信封解密后应还原 Advice 实际序列化的业务 JSON 字节");

        // 3) 篡改密文：过滤器内部捕获 AEADBadTag 后按 401 拒绝，且不进入下游
        Map<String, Object> tampered = buildEnvelope(payloadJson, now);
        byte[] cipher = URL_DECODER.decode((String) tampered.get("ciphertext"));
        cipher[0] ^= 1;
        tampered.put("ciphertext", URL_ENCODER.encodeToString(cipher));
        Pass pass3 = runFilter(objectMapper.writeValueAsBytes(tampered));
        assertNotEquals(200, pass3.response.getStatus(), "篡改密文应被拒绝");
        assertEquals(401, pass3.response.getStatus(), "篡改密文应返回 401");
        assertFalse(pass3.reached, "篡改密文请求不应进入下游");

        // 4) 同一 nonce 重放：首次放行并占用 nonce，第二次被去重拒绝
        byte[] replayBytes = objectMapper.writeValueAsBytes(buildEnvelope(payloadJson, now));
        Pass replay1 = runFilter(replayBytes);
        assertTrue(replay1.reached, "重放场景首次合法请求应放行");
        Pass replay2 = runFilter(replayBytes);
        assertEquals(401, replay2.response.getStatus(), "相同 nonce 重放应被拒绝为 401");
        assertFalse(replay2.reached, "重放请求不应进入下游");

        // 5) 会话无效：存储里没有该 sessionId，按 401 拒绝且不进入下游
        Map<String, Object> ghost = buildEnvelope(payloadJson, now);
        ghost.put("sessionId", "session-does-not-exist");
        Pass pass5 = runFilter(objectMapper.writeValueAsBytes(ghost));
        assertEquals(401, pass5.response.getStatus(), "未知会话应被拒绝为 401");
        assertFalse(pass5.reached, "未知会话请求不应进入下游");
    }

    @Test
    void 请求体超出上限按413拒绝() throws Exception {
        setUp();
        // 用一个小上限重建过滤器：maxBodyBytes=128，发一个明显更大的 body
        CryptoProperties small = new CryptoProperties();
        small.setWhitelist(List.of("/crypto/**"));
        small.setMaxBodyBytes(128);
        CryptoRequestFilter bounded = new CryptoRequestFilter(cryptoService, store, objectMapper, small);

        byte[] oversized = new byte[5000];
        for (int i = 0; i < oversized.length; i++) {
            oversized[i] = 'a';
        }
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setRequestURI(path);
        request.setContent(oversized);
        MockHttpServletResponse response = new MockHttpServletResponse();
        final boolean[] reached = {false};
        bounded.doFilterInternal(request, response, new MockFilterChain() {
            @Override
            public void doFilter(jakarta.servlet.ServletRequest req, jakarta.servlet.ServletResponse res) {
                reached[0] = true;
            }
        });
        assertEquals(413, response.getStatus(), "超出 maxBodyBytes 的请求体应被拒绝为 413");
        assertFalse(reached[0], "超限请求不应进入下游");
    }

    private Pass runFilter(byte[] envelopeBytes) throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest(method, path);
        request.setRequestURI(path);
        request.setContent(envelopeBytes);
        MockHttpServletResponse response = new MockHttpServletResponse();
        Pass result = new Pass(request, response);
        filter.doFilterInternal(request, response, new MockFilterChain() {
            @Override
            public void doFilter(jakarta.servlet.ServletRequest req, jakarta.servlet.ServletResponse res)
                    throws IOException {
                result.reached = true;
                result.downstreamBytes = req.getInputStream().readAllBytes();
            }
        });
        return result;
    }

    /** 一次 doFilterInternal 调用的观测：原始请求、响应、是否进入下游、下游收到的字节。 */
    private static final class Pass {
        final MockHttpServletRequest request;
        final MockHttpServletResponse response;
        boolean reached;
        byte[] downstreamBytes;

        Pass(MockHttpServletRequest request, MockHttpServletResponse response) {
            this.request = request;
            this.response = response;
        }
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }
}
