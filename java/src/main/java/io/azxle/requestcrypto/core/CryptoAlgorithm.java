package io.azxle.requestcrypto.core;

/**
 * 跨端请求加密协议常量与 AAD 拼接
 *
 * @author: azxle
 * @date: 2026-11-25
 */
public final class CryptoAlgorithm {

    public static final int VERSION = 1;
    public static final String ALGORITHM = "AES-256-GCM+RSA-OAEP-256+HKDF-SHA256";
    public static final int AES_KEY_BYTES = 32;
    public static final int GCM_IV_BYTES = 12;
    public static final int GCM_TAG_BITS = 16 * 8;
    public static final String C2S_INFO = "EC1:C2S";
    public static final String S2C_INFO = "EC1:S2C";
    public static final int MAX_JSON_BODY_BYTES = 2 * 1024 * 1024;

    private CryptoAlgorithm() {
    }

    public static String requestAad(String method, String path, String sessionId, long ts, String nonce) {
        return aad("REQUEST", method, path, sessionId, ts, nonce);
    }

    public static String responseAad(String method, String path, String sessionId, long ts, String nonce) {
        return aad("RESPONSE", method, path, sessionId, ts, nonce);
    }

    private static String aad(String direction, String method, String path, String sessionId, long ts, String nonce) {
        return "EC1|" + direction + "|" + method + "|" + path + "|" + sessionId + "|" + ts + "|" + nonce;
    }
}
