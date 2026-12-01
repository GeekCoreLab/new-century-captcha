package com.biliwind.captcha.spi;

import com.biliwind.captcha.NewCenturyCaptcha;

/**
 * 签发节点上下文，传递给 {@link CaptchaInterceptor}。
 */
public record CaptchaIssueContext(
        NewCenturyCaptcha engine,
        String providerId,
        CaptchaIssueRequest request) {
}
