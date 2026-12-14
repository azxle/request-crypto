package io.azxle.requestcrypto.core;

/**
 * 加密请求或响应的业务信封
 *
 * @author: azxle
 * @date: 2026-11-25
 */
public class CryptoEnvelope {

    private int v = CryptoAlgorithm.VERSION;
    private String alg = CryptoAlgorithm.ALGORITHM;
    private String sessionId;
    private long ts;
    private String nonce;
    private String iv;
    private String ciphertext;
    private String tag;

    public int getV() {
        return v;
    }

    public void setV(int v) {
        this.v = v;
    }

    public String getAlg() {
        return alg;
    }

    public void setAlg(String alg) {
        this.alg = alg;
    }

    public String getSessionId() {
        return sessionId;
    }

    public void setSessionId(String sessionId) {
        this.sessionId = sessionId;
    }

    public long getTs() {
        return ts;
    }

    public void setTs(long ts) {
        this.ts = ts;
    }

    public String getNonce() {
        return nonce;
    }

    public void setNonce(String nonce) {
        this.nonce = nonce;
    }

    public String getIv() {
        return iv;
    }

    public void setIv(String iv) {
        this.iv = iv;
    }

    public String getCiphertext() {
        return ciphertext;
    }

    public void setCiphertext(String ciphertext) {
        this.ciphertext = ciphertext;
    }

    public String getTag() {
        return tag;
    }

    public void setTag(String tag) {
        this.tag = tag;
    }
}
