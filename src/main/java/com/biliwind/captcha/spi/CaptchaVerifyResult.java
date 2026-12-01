package com.biliwind.captcha.spi;

/**
 * 人机验证校验结果。
 */
public record CaptchaVerifyResult(
        boolean valid,
        String reasonCode,
        String message,
        String scope,
        int difficulty,
        long expiresAt) {

    public static CaptchaVerifyResult ok(String scope, int difficulty, long expiresAt) {
        return new CaptchaVerifyResult(true, "OK", "ok", scope, difficulty, expiresAt);
    }

    public static CaptchaVerifyResult fail(String reasonCode, String message) {
        return new CaptchaVerifyResult(false, reasonCode, message, null, 0, 0L);
    }
}
