package io.azxle.requestcrypto.core;

/**
 * 密码学业务异常。前端只接收固定错误码与通用消息
 *
 * @author: azxle
 * @date: 2026-11-25
 */
public class CryptoException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    private final String code;

    public CryptoException(String code, String message) {
        super(message);
        this.code = code;
    }

    public CryptoException(String code, String message, Throwable cause) {
        super(message, cause);
        this.code = code;
    }

    public String getCode() {
        return code;
    }
}
