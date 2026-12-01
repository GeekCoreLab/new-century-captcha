package com.biliwind.captcha.spi;

/**
 * 验证码生命周期节点拦截器 SPI。
 *
 * <p>可在以下节点插入自定义验证逻辑（全局或绑定到特定 {@code providerId}）：
 * <ul>
 *     <li>{@link #beforeIssue(CaptchaIssueContext)}：签发挑战前（例如请求交互式验证码前必须先完成一次 PoW）；</li>
 *     <li>{@link #afterIssue(CaptchaIssueContext, CaptchaChallenge)}：签发挑战后（例如追加审计元数据、记录签发指标）；</li>
 *     <li>{@link #beforeVerify(CaptchaVerifyContext)}：校验前（例如限流、上下文校验或前置自定义校验）；</li>
 *     <li>{@link #afterVerify(CaptchaVerifyContext, CaptchaVerifyResult)}：校验后（例如风控打分、审计日志、二次校验）。</li>
 * </ul>
 */
public interface CaptchaInterceptor {

    /**
     * 判断该拦截器是否作用于指定提供者（默认对所有提供者生效）。
     */
    default boolean supports(String providerId) {
        return true;
    }

    /**
     * 签发前门禁检查。返回 {@link CaptchaGateResult#allow()} 放行，否则拦截签发。
     */
    default CaptchaGateResult beforeIssue(CaptchaIssueContext context) {
        return CaptchaGateResult.allow();
    }

    /**
     * 签发后钩子，可对签发出的挑战做包装或补充元数据。
     */
    default CaptchaChallenge afterIssue(CaptchaIssueContext context, CaptchaChallenge challenge) {
        return challenge;
    }

    /**
     * 校验前钩子。返回 {@code null} 表示放行继续执行真实校验；返回非空 {@link CaptchaVerifyResult} 将直接短路返回。
     */
    default CaptchaVerifyResult beforeVerify(CaptchaVerifyContext context) {
        return null;
    }

    /**
     * 校验后钩子，可记录结果、做风控上报或追加二次验证决策。
     */
    default CaptchaVerifyResult afterVerify(CaptchaVerifyContext context, CaptchaVerifyResult result) {
        return result;
    }
}
