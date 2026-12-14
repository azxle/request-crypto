package io.azxle.requestcrypto.starter;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.azxle.requestcrypto.core.CryptoService;
import io.azxle.requestcrypto.core.CryptoSessionStore;
import io.azxle.requestcrypto.starter.store.InMemoryCryptoSessionStore;
import io.azxle.requestcrypto.starter.web.CryptoController;
import io.azxle.requestcrypto.starter.web.CryptoRequestFilter;
import io.azxle.requestcrypto.starter.web.CryptoResponseBodyAdvice;
import org.springframework.boot.autoconfigure.AutoConfiguration;
import org.springframework.boot.autoconfigure.condition.ConditionalOnMissingBean;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.boot.context.properties.EnableConfigurationProperties;
import org.springframework.boot.web.servlet.FilterRegistrationBean;
import org.springframework.context.annotation.Bean;

import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

/**
 * ec.crypto 自动配置：装配内核服务、会话存储、握手端点、请求过滤器与响应加密 Advice。
 * 仅当 ec.crypto.enabled=true（缺省即启用）时生效。默认使用内存会话存储。
 *
 * @author: azxle
 * @date: 2026-12-11
 */
@AutoConfiguration
@EnableConfigurationProperties(CryptoProperties.class)
@ConditionalOnProperty(prefix = "ec.crypto", name = "enabled", havingValue = "true", matchIfMissing = true)
public class CryptoAutoConfiguration {

    /** 让解密过滤器尽量靠前执行（仍晚于 Spring 的极早期过滤器），留 100 的量给更高优先级组件。 */
    private static final int FILTER_ORDER = Integer.MIN_VALUE + 100;

    @Bean
    @ConditionalOnMissingBean
    public SecureRandom cryptoSecureRandom() {
        return new SecureRandom();
    }

    @Bean
    @ConditionalOnMissingBean
    public KeyPair cryptoKeyPair(CryptoProperties properties) throws Exception {
        if (!properties.getPrivateKeyPem().isBlank() && !properties.getPublicKeyPem().isBlank()) {
            return new KeyPair(
                    parsePublicKey(properties.getPublicKeyPem()),
                    parsePrivateKey(properties.getPrivateKeyPem()));
        }
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(3072);
        return generator.generateKeyPair();
    }

    @Bean
    @ConditionalOnMissingBean
    public CryptoService cryptoService(KeyPair cryptoKeyPair, SecureRandom cryptoSecureRandom) {
        return new CryptoService(cryptoKeyPair, cryptoSecureRandom);
    }

    @Bean
    @ConditionalOnMissingBean
    public CryptoSessionStore cryptoSessionStore(CryptoProperties properties) {
        String store = properties.getStore();
        if ("redis".equalsIgnoreCase(store)) {
            throw new IllegalStateException("ec.crypto.store=redis 尚未内置实现：RedisCryptoSessionStore 仅为骨架，"
                    + "启用 Redis 会话存储需宿主自行提供一个 CryptoSessionStore Bean 覆盖默认实现，或改回 ec.crypto.store=memory。");
        }
        if (!"memory".equalsIgnoreCase(store)) {
            throw new IllegalStateException("不支持的 ec.crypto.store 取值: " + store + "（可选 memory 或 redis）");
        }
        return new InMemoryCryptoSessionStore();
    }

    @Bean
    @ConditionalOnMissingBean
    public CryptoController cryptoController(CryptoService cryptoService, CryptoSessionStore cryptoSessionStore,
                                             CryptoProperties properties, ObjectMapper objectMapper) {
        return new CryptoController(cryptoService, cryptoSessionStore, properties, objectMapper);
    }

    @Bean
    @ConditionalOnMissingBean
    public CryptoRequestFilter cryptoRequestFilter(CryptoService cryptoService, CryptoSessionStore cryptoSessionStore,
                                                   ObjectMapper objectMapper, CryptoProperties properties) {
        return new CryptoRequestFilter(cryptoService, cryptoSessionStore, objectMapper, properties);
    }

    @Bean
    public FilterRegistrationBean<CryptoRequestFilter> cryptoRequestFilterRegistration(
            CryptoRequestFilter cryptoRequestFilter) {
        FilterRegistrationBean<CryptoRequestFilter> registration = new FilterRegistrationBean<>(cryptoRequestFilter);
        registration.addUrlPatterns("/*");
        registration.setOrder(FILTER_ORDER);
        return registration;
    }

    @Bean
    @ConditionalOnMissingBean
    public CryptoResponseBodyAdvice cryptoResponseBodyAdvice(CryptoService cryptoService, ObjectMapper objectMapper,
                                                             CryptoProperties properties, SecureRandom cryptoSecureRandom) {
        return new CryptoResponseBodyAdvice(cryptoService, objectMapper, properties, cryptoSecureRandom);
    }

    private PublicKey parsePublicKey(String pem) throws Exception {
        byte[] der = Base64.getMimeDecoder().decode(stripPem(pem));
        return KeyFactory.getInstance("RSA").generatePublic(new X509EncodedKeySpec(der));
    }

    private PrivateKey parsePrivateKey(String pem) throws Exception {
        byte[] der = Base64.getMimeDecoder().decode(stripPem(pem));
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
    }

    private String stripPem(String pem) {
        return pem.replaceAll("-----BEGIN [^-]+-----", "")
                .replaceAll("-----END [^-]+-----", "")
                .replaceAll("\\s", "");
    }
}
