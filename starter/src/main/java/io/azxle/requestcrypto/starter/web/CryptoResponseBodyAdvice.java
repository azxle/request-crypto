package io.azxle.requestcrypto.starter.web;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.azxle.requestcrypto.core.CryptoAlgorithm;
import io.azxle.requestcrypto.core.CryptoService;
import io.azxle.requestcrypto.core.CryptoSession;
import io.azxle.requestcrypto.starter.CryptoProperties;
import org.springframework.core.MethodParameter;
import org.springframework.http.MediaType;
import org.springframework.http.server.ServerHttpRequest;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.http.server.ServletServerHttpRequest;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.servlet.mvc.method.annotation.ResponseBodyAdvice;

import jakarta.servlet.http.HttpServletRequest;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 响应加密 Advice：把业务返回值序列化后用会话 s2c 密钥加密为信封。仅在请求经 CryptoRequestFilter 解密并在请求属性上挂好会话上下文时才会加密响应。
 *
 * @author: azxle
 * @date: 2026-12-11
 */
@RestControllerAdvice
public class CryptoResponseBodyAdvice implements ResponseBodyAdvice<Object> {

    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final CryptoService cryptoService;
    private final ObjectMapper objectMapper;
    private final CryptoProperties properties;
    private final SecureRandom random;

    public CryptoResponseBodyAdvice(CryptoService cryptoService, ObjectMapper objectMapper, CryptoProperties properties,
                                    SecureRandom random) {
        this.cryptoService = cryptoService;
        this.objectMapper = objectMapper;
        this.properties = properties;
        this.random = random;
    }

    @Override
    public boolean supports(MethodParameter returnType, Class converterType) {
        return properties.isEnabled();
    }

    @Override
    public Object beforeBodyWrite(Object body, MethodParameter returnType, MediaType selectedContentType,
                                 Class selectedConverterType, ServerHttpRequest request, ServerHttpResponse response) {
        if (!properties.isEnabled()) {
            return body;
        }
        HttpServletRequest servletRequest = ((ServletServerHttpRequest) request).getServletRequest();
        CryptoSession session = (CryptoSession) servletRequest.getAttribute(CryptoRequestFilter.ATTR_SESSION);
        String method = (String) servletRequest.getAttribute(CryptoRequestFilter.ATTR_METHOD);
        String path = (String) servletRequest.getAttribute(CryptoRequestFilter.ATTR_PATH);
        if (session == null || method == null || path == null) {
            return body;
        }

        try {
            byte[] plaintext = objectMapper.writeValueAsString(body).getBytes(StandardCharsets.UTF_8);
            long ts = Instant.now().getEpochSecond();
            byte[] nonceBytes = randomBytes(12);
            byte[] ivBytes = randomBytes(12);
            String nonce = URL_ENCODER.encodeToString(nonceBytes);
            String iv = URL_ENCODER.encodeToString(ivBytes);
            String aad = CryptoAlgorithm.responseAad(method, path, session.getSessionId(), ts, nonce);
            CryptoService.CiphertextAndTag encrypted = cryptoService.encrypt(plaintext, session.getS2cKey(), ivBytes, aad);

            Map<String, Object> envelope = new LinkedHashMap<>();
            envelope.put("v", CryptoAlgorithm.VERSION);
            envelope.put("alg", CryptoAlgorithm.ALGORITHM);
            envelope.put("sessionId", session.getSessionId());
            envelope.put("ts", ts);
            envelope.put("nonce", nonce);
            envelope.put("iv", iv);
            envelope.put("ciphertext", URL_ENCODER.encodeToString(encrypted.ciphertext()));
            envelope.put("tag", URL_ENCODER.encodeToString(encrypted.tag()));
            return envelope;
        } catch (Exception exception) {
            throw new IllegalStateException("响应加密失败", exception);
        }
    }

    private byte[] randomBytes(int length) {
        byte[] bytes = new byte[length];
        random.nextBytes(bytes);
        return bytes;
    }
}
