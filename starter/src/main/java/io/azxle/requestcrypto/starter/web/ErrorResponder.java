package io.azxle.requestcrypto.starter.web;

import java.util.LinkedHashMap;
import java.util.Map;

/**
 * 中立错误响应体，不依赖任何宿主框架的响应包装类。固定 code/msg/data 三字段。
 *
 * @author: azxle
 * @date: 2026-12-11
 */
public class ErrorResponder {

    private int code;
    private String msg;
    private Object data;

    public ErrorResponder() {
    }

    public ErrorResponder(int code, String msg, Object data) {
        this.code = code;
        this.msg = msg;
        this.data = data;
    }

    public static ErrorResponder of(int code, String msg) {
        return new ErrorResponder(code, msg, null);
    }

    public static ErrorResponder ok(Object data) {
        return new ErrorResponder(0, "success", data);
    }

    public Map<String, Object> toMap() {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("code", code);
        map.put("msg", msg);
        map.put("data", data);
        return map;
    }

    public int getCode() {
        return code;
    }

    public void setCode(int code) {
        this.code = code;
    }

    public String getMsg() {
        return msg;
    }

    public void setMsg(String msg) {
        this.msg = msg;
    }

    public Object getData() {
        return data;
    }

    public void setData(Object data) {
        this.data = data;
    }
}
