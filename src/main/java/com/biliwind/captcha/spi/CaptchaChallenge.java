package com.biliwind.captcha.spi;

import java.util.Map;

/**
 * 一次由验证器签发的人机验证挑战。
 */
public record CaptchaChallenge(
        String providerId,
        String id,
        String scope,
        int difficulty,
        long expiresAt,
        Map<String, Object> metadata) {

    public CaptchaChallenge {
        metadata = metadata == null ? Map.of() : Map.copyOf(metadata);
    }
}
