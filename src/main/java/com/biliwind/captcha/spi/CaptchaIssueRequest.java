package com.biliwind.captcha.spi;

import java.util.Map;

/**
 * 挑战签发请求参数。
 */
public record CaptchaIssueRequest(
        String scope,
        Integer difficulty,
        Integer ttlSeconds,
        Long issuedAtEpochSeconds,
        Map<String, Object> attributes) {

    public CaptchaIssueRequest {
        attributes = attributes == null ? Map.of() : Map.copyOf(attributes);
    }

    public static CaptchaIssueRequest of(String scope, Integer difficulty, Integer ttlSeconds) {
        return new CaptchaIssueRequest(scope, difficulty, ttlSeconds, null, Map.of());
    }

    public static CaptchaIssueRequest of(String scope, Integer difficulty, Integer ttlSeconds, Long issuedAtEpochSeconds) {
        return new CaptchaIssueRequest(scope, difficulty, ttlSeconds, issuedAtEpochSeconds, Map.of());
    }
}
