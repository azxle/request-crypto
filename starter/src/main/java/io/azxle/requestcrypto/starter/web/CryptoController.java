package io.azxle.requestcrypto.starter.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.azxle.requestcrypto.core.CryptoException;
import io.azxle.requestcrypto.core.CryptoService;
import io.azxle.requestcrypto.core.CryptoSession;
import io.azxle.requestcrypto.core.CryptoSessionStore;
import io.azxle.requestcrypto.starter.CryptoProperties;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Instant;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 加密握手端点：bootstrap 下发公钥与指纹，session 用 OAEP 包装的 masterKey 建立会话并回 serverProof。
 * 响应不经 CryptoRequestFilter 处理，故为明文 JSON（客户端据此再建立加密通道）。
 *
 * @author: azxle
 * @date: 2026-12-11
 */
@RestController
@RequestMapping("/crypto")
public class CryptoController {

    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();
    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();

    private final CryptoService cryptoService;
    private final CryptoSessionStore sessionStore;
    private final CryptoProperties properties;
    private final ObjectMapper objectMapper;

    public CryptoController(CryptoService cryptoService, CryptoSessionStore sessionStore,
                            CryptoProperties properties, ObjectMapper objectMapper) {
        this.cryptoService = cryptoService;
        this.sessionStore = sessionStore;
        this.properties = properties;
        this.objectMapper = objectMapper;
    }

    @GetMapping("/bootstrap")
    public Map<String, Object> bootstrap() {
        CryptoService.BootstrapInfo info = cryptoService.bootstrap();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("version", info.version());
        body.put("keyId", info.keyId());
        body.put("publicKeyPem", info.publicKeyPem());
        body.put("fingerprint", info.fingerprint());
        // core 的 BootstrapInfo.expiresAt 基于内置默认 TTL，这里改用宿主配置的 ttlSeconds，
        // 与 session 端点建会话时的过期口径保持一致。
        body.put("expiresAt", Instant.now().getEpochSecond() + properties.getTtlSeconds());
        return ErrorResponder.ok(body).toMap();
    }

    @PostMapping("/session")
    public Map<String, Object> session(@RequestBody(required = false) byte[] raw) {
        try {
            if (raw == null || raw.length == 0) {
                return ErrorResponder.of(400, "会话请求体缺失").toMap();
            }
            JsonNode request = objectMapper.readTree(raw);
            String keyId = request.path("keyId").asText();
            if (!CryptoService.DEFAULT_KEY_ID.equals(keyId)) {
                throw new CryptoException("CRYPTO_UNSUPPORTED", "不支持该加密密钥");
            }
            byte[] clientRandom = URL_DECODER.decode(request.path("clientRandom").asText());
            byte[] wrappedKey = URL_DECODER.decode(request.path("wrappedKey").asText());
            if (clientRandom.length != 32) {
                throw new CryptoException("CRYPTO_INVALID", "clientRandom 长度必须为 32 字节");
            }

            CryptoService.EstablishedSession established =
                    cryptoService.establishSession(keyId, clientRandom, wrappedKey, properties.getTtlSeconds());
            CryptoSession session = established.session();
            sessionStore.create(session);

            Map<String, Object> body = new LinkedHashMap<>();
            body.put("sessionId", session.getSessionId());
            body.put("serverRandom", URL_ENCODER.encodeToString(established.serverRandom()));
            body.put("expiresAt", session.getExpiresAt());
            body.put("serverProof", URL_ENCODER.encodeToString(established.serverProof()));
            return ErrorResponder.ok(body).toMap();
        } catch (CryptoException exception) {
            return ErrorResponder.of(400, exception.getMessage()).toMap();
        } catch (Exception exception) {
            return ErrorResponder.of(400, "会话建立失败").toMap();
        }
    }
}
