package io.azxle.requestcrypto.starter;

import org.springframework.boot.context.properties.ConfigurationProperties;

import java.util.ArrayList;
import java.util.List;

/**
 * ec.crypto.* 配置项。白名单默认只放占位示例路径，由宿主替换为真实路由。
 *
 * @author: azxle
 * @date: 2026-12-11
 */
@ConfigurationProperties(prefix = "ec.crypto")
public class CryptoProperties {

    private boolean enabled = true;
    private long ttlSeconds = 900L;
    private long maxTimestampSkewSeconds = 300L;
    private int maxBodyBytes = 2 * 1024 * 1024;

    /** 免加解密的路径（Ant 风格）。默认占位示例，宿主按需用属性覆盖。 */
    private List<String> whitelist = new ArrayList<>(List.of("/api/users", "/api/users/list"));

    private String sessionHeader = "X-Crypto-Session";
    private String proofHeader = "X-Crypto-Proof";

    /** 服务端 RSA 公钥（SPKI PEM）与私钥（PKCS#8 PEM），留空则自动配置临时生成 RSA 密钥对。 */
    private String publicKeyPem = "";
    private String privateKeyPem = "";

    /** 会话存储类型：memory（默认，内置）；redis 需宿主自行声明 CryptoSessionStore Bean（无内置实现时设为 redis 会启动失败）。 */
    private String store = "memory";

    public boolean isEnabled() {
        return enabled;
    }

    public void setEnabled(boolean enabled) {
        this.enabled = enabled;
    }

    public long getTtlSeconds() {
        return ttlSeconds;
    }

    public void setTtlSeconds(long ttlSeconds) {
        this.ttlSeconds = ttlSeconds;
    }

    public long getMaxTimestampSkewSeconds() {
        return maxTimestampSkewSeconds;
    }

    public void setMaxTimestampSkewSeconds(long maxTimestampSkewSeconds) {
        this.maxTimestampSkewSeconds = maxTimestampSkewSeconds;
    }

    public int getMaxBodyBytes() {
        return maxBodyBytes;
    }

    public void setMaxBodyBytes(int maxBodyBytes) {
        this.maxBodyBytes = maxBodyBytes;
    }

    public List<String> getWhitelist() {
        return whitelist;
    }

    public void setWhitelist(List<String> whitelist) {
        this.whitelist = whitelist;
    }

    public String getSessionHeader() {
        return sessionHeader;
    }

    public void setSessionHeader(String sessionHeader) {
        this.sessionHeader = sessionHeader;
    }

    public String getProofHeader() {
        return proofHeader;
    }

    public void setProofHeader(String proofHeader) {
        this.proofHeader = proofHeader;
    }

    public String getPublicKeyPem() {
        return publicKeyPem;
    }

    public void setPublicKeyPem(String publicKeyPem) {
        this.publicKeyPem = publicKeyPem;
    }

    public String getPrivateKeyPem() {
        return privateKeyPem;
    }

    public void setPrivateKeyPem(String privateKeyPem) {
        this.privateKeyPem = privateKeyPem;
    }

    public String getStore() {
        return store;
    }

    public void setStore(String store) {
        this.store = store;
    }
}
