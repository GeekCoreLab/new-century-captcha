package com.biliwind.captcha.spi;

/**
 * 当签发节点门禁（如前置 PoW 验证）未通过且调用方使用 {@code issue(...)} 时抛出的异常。
 *
 * <p>若希望以无异常返回值方式处理门禁拦截与前置挑战，可改用 {@code tryIssue(...)}。</p>
 */
public final class CaptchaGateException extends RuntimeException {

    private final String reasonCode;
    private final CaptchaChallenge requiredChallenge;

    public CaptchaGateException(String reasonCode, String message, CaptchaChallenge requiredChallenge) {
        super(message);
        this.reasonCode = reasonCode;
        this.requiredChallenge = requiredChallenge;
    }

    public String reasonCode() {
        return reasonCode;
    }

    public CaptchaChallenge requiredChallenge() {
        return requiredChallenge;
    }
}
