package io.azxle.requestcrypto.starter.web;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.azxle.requestcrypto.core.CryptoAlgorithm;
import io.azxle.requestcrypto.core.CryptoException;
import io.azxle.requestcrypto.core.CryptoService;
import io.azxle.requestcrypto.core.CryptoSession;
import io.azxle.requestcrypto.core.CryptoSessionStore;
import io.azxle.requestcrypto.starter.CryptoProperties;
import jakarta.servlet.FilterChain;
import jakarta.servlet.ReadListener;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletInputStream;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletRequestWrapper;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import javax.crypto.AEADBadTagException;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.time.Instant;
import java.util.Base64;
import java.util.List;

/**
 * 请求解密过滤器：把加密信封还原为业务载荷再交给下游，并把会话上下文挂到请求属性供响应加密 Advice 使用。
 *
 * @author: azxle
 * @date: 2026-12-11
 */
public class CryptoRequestFilter extends OncePerRequestFilter {

    public static final String ATTR_SESSION = "ec.crypto.session";
    public static final String ATTR_METHOD = "ec.crypto.method";
    public static final String ATTR_PATH = "ec.crypto.path";

    private static final Base64.Decoder URL_DECODER = Base64.getUrlDecoder();
    private final AntPathMatcher matcher = new AntPathMatcher();

    private final CryptoService cryptoService;
    private final CryptoSessionStore sessionStore;
    private final ObjectMapper objectMapper;
    private final CryptoProperties properties;

    public CryptoRequestFilter(CryptoService cryptoService, CryptoSessionStore sessionStore,
                               ObjectMapper objectMapper, CryptoProperties properties) {
        this.cryptoService = cryptoService;
        this.sessionStore = sessionStore;
        this.objectMapper = objectMapper;
        this.properties = properties;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response, FilterChain chain)
            throws ServletException, IOException {
        if (!properties.isEnabled()) {
            chain.doFilter(request, response);
            return;
        }
        String path = request.getRequestURI();
        if (isExcluded(path)) {
            chain.doFilter(request, response);
            return;
        }

        try {
            byte[] raw = readBounded(request.getInputStream(), properties.getMaxBodyBytes());
            JsonNode envelope = objectMapper.readTree(raw);
            String sessionId = envelope.path("sessionId").asText();
            CryptoSession session = sessionStore.find(sessionId);
            if (session == null) {
                reject(response, 401, "加密会话无效或已过期");
                return;
            }
            String method = request.getMethod();
            long ts = envelope.path("ts").asLong();
            if (Math.abs(Instant.now().getEpochSecond() - ts) > properties.getMaxTimestampSkewSeconds()) {
                reject(response, 401, "请求时间戳超出允许范围");
                return;
            }
            String nonce = envelope.path("nonce").asText();
            if (!sessionStore.markNonce(session.getSessionId(), nonce)) {
                reject(response, 401, "重复请求已拒绝");
                return;
            }
            String aad = CryptoAlgorithm.requestAad(method, path, session.getSessionId(), ts, nonce);
            byte[] payload = cryptoService.decrypt(
                    URL_DECODER.decode(envelope.path("ciphertext").asText()),
                    URL_DECODER.decode(envelope.path("tag").asText()),
                    session.getC2sKey(),
                    URL_DECODER.decode(envelope.path("iv").asText()),
                    aad);

            request.setAttribute(ATTR_SESSION, session);
            request.setAttribute(ATTR_METHOD, method);
            request.setAttribute(ATTR_PATH, path);
            chain.doFilter(new DecryptedRequest(request, payload), response);
        } catch (BodyExceededException exception) {
            reject(response, 413, "请求体超出允许上限");
        } catch (AEADBadTagException exception) {
            reject(response, 401, "报文完整性校验失败");
        } catch (CryptoException exception) {
            reject(response, 400, exception.getMessage());
        } catch (IllegalArgumentException exception) {
            reject(response, 400, "加密报文格式无效");
        }
    }

    private boolean isExcluded(String path) {
        if (path.startsWith("/crypto/")) {
            return true;
        }
        List<String> whitelist = properties.getWhitelist();
        return whitelist != null && whitelist.stream().anyMatch(pattern -> matcher.match(pattern, path));
    }

    private void reject(HttpServletResponse response, int status, String message) throws IOException {
        response.setStatus(status);
        response.setContentType("application/json;charset=UTF-8");
        response.getWriter().write(objectMapper.writeValueAsString(ErrorResponder.of(status, message).toMap()));
    }

    /** 有界读取：累计超过 maxBytes 立即抛 {@link BodyExceededException}，不先把超大请求体整体读入内存。 */
    private static byte[] readBounded(ServletInputStream input, int maxBytes) throws IOException {
        ByteArrayOutputStream buffer = new ByteArrayOutputStream(Math.min(maxBytes, 8192));
        byte[] chunk = new byte[8192];
        int total = 0;
        int read;
        while ((read = input.read(chunk)) != -1) {
            total += read;
            if (total > maxBytes) {
                throw new BodyExceededException();
            }
            buffer.write(chunk, 0, read);
        }
        return buffer.toByteArray();
    }

    private static final class BodyExceededException extends IOException {
        private static final long serialVersionUID = 1L;
    }

    private static final class DecryptedRequest extends HttpServletRequestWrapper {
        private final byte[] body;

        DecryptedRequest(HttpServletRequest request, byte[] body) {
            super(request);
            this.body = body;
        }

        @Override
        public ServletInputStream getInputStream() {
            ByteArrayInputStream source = new ByteArrayInputStream(body);
            return new ServletInputStream() {
                @Override
                public boolean isFinished() {
                    return source.available() == 0;
                }

                @Override
                public boolean isReady() {
                    return true;
                }

                @Override
                public void setReadListener(ReadListener readListener) {
                }

                @Override
                public int read() {
                    return source.read();
                }
            };
        }

        @Override
        public int getContentLength() {
            return body.length;
        }

        @Override
        public long getContentLengthLong() {
            return body.length;
        }
    }
}
