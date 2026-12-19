package com.biliwind.captcha.spi;

import java.util.Map;

/**
 * 人机验证校验结果。
 *
 * <p>对于支持二次校验（如高风险滑块的独立用户验证或 Coding 模式的多子题 PoW）的提供者，
 * 第一阶段校验通过但仍需二次验证时，{@code valid} 为 {@code false}，
 * {@link #nextChallenge()} 包含需要继续完成的二次挑战，{@link #metadata()} 携带风控分析详情。</p>
 */
public record CaptchaVerifyResult(
        boolean valid,
        String reasonCode,
        String message,
        String scope,
        int difficulty,
        long expiresAt,
        CaptchaChallenge nextChallenge,
        Map<String, Object> metadata) {

    public CaptchaVerifyResult {
        metadata = metadata == null ? Map.of() : Map.copyOf(metadata);
    }

    public CaptchaVerifyResult(
            boolean valid,
            String reasonCode,
            String message,
            String scope,
            int difficulty,
            long expiresAt) {
        this(valid, reasonCode, message, scope, difficulty, expiresAt, null, Map.of());
    }

    public static CaptchaVerifyResult ok(String scope, int difficulty, long expiresAt) {
        return new CaptchaVerifyResult(true, "OK", "ok", scope, difficulty, expiresAt, null, Map.of());
    }

    public static CaptchaVerifyResult ok(
            String scope,
            int difficulty,
            long expiresAt,
            Map<String, Object> metadata) {
        return new CaptchaVerifyResult(true, "OK", "ok", scope, difficulty, expiresAt, null, metadata);
    }

    public static CaptchaVerifyResult fail(String reasonCode, String message) {
        return new CaptchaVerifyResult(false, reasonCode, message, null, 0, 0L, null, Map.of());
    }

    public static CaptchaVerifyResult fail(String reasonCode, String message, Map<String, Object> metadata) {
        return new CaptchaVerifyResult(false, reasonCode, message, null, 0, 0L, null, metadata);
    }

    public static CaptchaVerifyResult requireSecondary(
            String reasonCode,
            String message,
            String scope,
            int difficulty,
            long expiresAt,
            CaptchaChallenge nextChallenge,
            Map<String, Object> metadata) {
        return new CaptchaVerifyResult(false, reasonCode, message, scope, difficulty, expiresAt, nextChallenge, metadata);
    }

    /**
     * 是否需要客户端继续完成二次校验挑战。
     */
    public boolean requiresSecondaryChallenge() {
        return !valid && nextChallenge != null;
    }
}
