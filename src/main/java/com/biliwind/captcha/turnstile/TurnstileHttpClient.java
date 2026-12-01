package com.biliwind.captcha.turnstile;

import java.time.Duration;
import java.util.Map;

/**
 * Turnstile HTTP 传输抽象，默认使用 JDK 21 {@code java.net.http.HttpClient}，
 * 也可在单元测试或代理环境中自定义替换。
 */
@FunctionalInterface
public interface TurnstileHttpClient {

    /**
     * 以 {@code application/x-www-form-urlencoded} 提交表单并返回响应体 JSON 字符串。
     */
    String postForm(String endpoint, Map<String, String> formFields, Duration timeout) throws Exception;
}
