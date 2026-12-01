package com.biliwind.captcha.spi;

import java.util.Map;

/**
 * 挑战校验请求参数。
 */
public record CaptchaVerifyRequest(
        String challengeId,
        String response,
        String expectedScope,
        boolean markUsed,
        Map<String, Object> attributes) {

    public CaptchaVerifyRequest {
        attributes = attributes == null ? Map.of() : Map.copyOf(attributes);
    }

    public static CaptchaVerifyRequest of(String challengeId, String response, String expectedScope) {
        return new CaptchaVerifyRequest(challengeId, response, expectedScope, true, Map.of());
    }

    public static CaptchaVerifyRequest of(String challengeId, String response, String expectedScope, boolean markUsed) {
        return new CaptchaVerifyRequest(challengeId, response, expectedScope, markUsed, Map.of());
    }
}
