package io.azxle.requestcrypto.core;

/**
 * 加密会话与 nonce 去重存储
 *
 * @author: azxle
 * @date: 2026-11-25
 */
public interface CryptoSessionStore {

    void create(CryptoSession session);

    CryptoSession find(String sessionId);

    boolean markNonce(String sessionId, String nonce);

    void delete(String sessionId);
}
