package io.azxle.requestcrypto.starter.store;

import io.azxle.requestcrypto.core.CryptoSession;
import io.azxle.requestcrypto.core.CryptoSessionStore;

import java.time.Instant;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;

/**
 * 基于内存的会话与 nonce 去重存储，用于开发/测试与无 Redis 环境。生产建议提供分布式实现。
 *
 * @author: azxle
 * @date: 2026-12-11
 */
public class InMemoryCryptoSessionStore implements CryptoSessionStore {

    private final Map<String, CryptoSession> sessions = new ConcurrentHashMap<>();
    private final Map<String, Set<String>> usedNonces = new ConcurrentHashMap<>();

    @Override
    public void create(CryptoSession session) {
        sessions.put(session.getSessionId(), session);
    }

    @Override
    public CryptoSession find(String sessionId) {
        CryptoSession session = sessions.get(sessionId);
        if (session == null) {
            return null;
        }
        if (session.getExpiresAt() <= Instant.now().getEpochSecond()) {
            sessions.remove(sessionId);
            usedNonces.remove(sessionId);
            return null;
        }
        return session;
    }

    @Override
    public boolean markNonce(String sessionId, String nonce) {
        Set<String> nonces = usedNonces.computeIfAbsent(sessionId, key -> ConcurrentHashMap.newKeySet());
        return nonces.add(nonce);
    }

    @Override
    public void delete(String sessionId) {
        sessions.remove(sessionId);
        usedNonces.remove(sessionId);
    }
}
