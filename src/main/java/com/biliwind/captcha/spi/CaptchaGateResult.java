package com.biliwind.captcha.spi;

/**
 * 节点门禁校验结果（用于签发前或自定义生命周期节点的放行/拦截决策）。
 *
 * <p>当被拦截且需要客户端先完成另一项前置验证（例如签发滑块验证码前先完成一次 PoW）时，
 * 可通过 {@link #requiredChallenge()} 直接下发前置挑战。</p>
 */
public record CaptchaGateResult(
        boolean allowed,
        String reasonCode,
        String message,
        CaptchaChallenge requiredChallenge) {

    public static CaptchaGateResult allow() {
        return new CaptchaGateResult(true, "OK", "ok", null);
    }

    public static CaptchaGateResult deny(String reasonCode, String message) {
        return new CaptchaGateResult(false, reasonCode, message, null);
    }

    public static CaptchaGateResult requireChallenge(String reasonCode, String message, CaptchaChallenge requiredChallenge) {
        return new CaptchaGateResult(false, reasonCode, message, requiredChallenge);
    }
}
