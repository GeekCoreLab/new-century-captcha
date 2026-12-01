package com.biliwind.captcha.spi;

import com.biliwind.captcha.NewCenturyCaptcha;

/**
 * 校验节点上下文，传递给 {@link CaptchaInterceptor}。
 */
public record CaptchaVerifyContext(
        NewCenturyCaptcha engine,
        String providerId,
        CaptchaVerifyRequest request) {
}
