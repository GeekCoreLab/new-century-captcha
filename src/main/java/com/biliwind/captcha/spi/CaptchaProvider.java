package com.biliwind.captcha.spi;

/**
 * 可插拔人机验证提供者 SPI。
 * <p>后续扩展滑块、点选、Turnstile 等验证方式时，只需实现此接口并注册到
 * {@link com.biliwind.captcha.NewCenturyCaptcha}。</p>
 */
public interface CaptchaProvider {

    /** 提供者唯一标识（如 {@code "pow"}）。 */
    String id();

    /** 人类可读名称（如 {@code "Proof-of-Work"}）。 */
    String displayName();

    /** 签发一次人机验证挑战。 */
    CaptchaChallenge issue(CaptchaIssueRequest request);

    /** 校验客户端提交的验证响应。 */
    CaptchaVerifyResult verify(CaptchaVerifyRequest request);
}
