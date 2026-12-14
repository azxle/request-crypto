package io.azxle.requestcrypto.starter.store;

import io.azxle.requestcrypto.core.CryptoSession;
import io.azxle.requestcrypto.core.CryptoSessionStore;

/**
 * Redis 会话存储的骨架实现。默认不接入真实 Redis；当宿主设置 ec.crypto.store=redis 时，自动配置会启动报错并提示
 * 由宿主自行提供实现。构造函数保留 Object 以锁定签名而不引入 spring-data-redis 编译依赖；需要 Redis 会话存储时，
 * 由宿主基于 starter-data-redis 实现本接口（含 markNonce 的 SETNX+TTL 与 find 的 TTL 过期）并声明为 CryptoSessionStore Bean。
 *
 * @author: azxle
 * @date: 2026-12-11
 */
public class RedisCryptoSessionStore implements CryptoSessionStore {

    private final Object redisTemplate;

    public RedisCryptoSessionStore(Object redisTemplate) {
        this.redisTemplate = redisTemplate;
    }

    @Override
    public void create(CryptoSession session) {
        // TODO: 写入 Hash/String 并设置 expiresAt 对应的 TTL（redisTemplate 为 Object，启用时转型使用）。
        throw new UnsupportedOperationException("Redis 会话存储待接入");
    }

    @Override
    public CryptoSession find(String sessionId) {
        // TODO: 读取并反序列化，缺键即视为过期。
        throw new UnsupportedOperationException("Redis 会话存储待接入");
    }

    @Override
    public boolean markNonce(String sessionId, String nonce) {
        // TODO: 用 SETNX + TTL 实现 nonce 去重，返回是否为首次出现。
        throw new UnsupportedOperationException("Redis 会话存储待接入");
    }

    @Override
    public void delete(String sessionId) {
        // TODO: 删除会话及其 nonce 集合。
        throw new UnsupportedOperationException("Redis 会话存储待接入");
    }
}
