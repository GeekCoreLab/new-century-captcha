package com.biliwind.captcha.spi;

/**
 * 带门禁决策的挑战签发结果。
 *
 * <p>当门禁放行时，{@link #allowed()} 为 {@code true} 且 {@link #challenge()} 包含目标挑战；
 * 当门禁拦截（例如要求先完成一次 PoW 才能请求新验证码）时，{@link #allowed()} 为 {@code false}，
 * 且 {@link #requiredChallenge()} 可直接携带需要客户端先完成的前置挑战。</p>
 */
public record CaptchaIssueResult(
        boolean allowed,
        CaptchaChallenge challenge,
        String reasonCode,
        String message,
        CaptchaChallenge requiredChallenge) {

    public static CaptchaIssueResult issued(CaptchaChallenge challenge) {
        return new CaptchaIssueResult(true, challenge, "OK", "ok", null);
    }

    public static CaptchaIssueResult denied(CaptchaGateResult gateResult) {
        return new CaptchaIssueResult(
                false,
                null,
                gateResult.reasonCode(),
                gateResult.message(),
                gateResult.requiredChallenge());
    }
}
