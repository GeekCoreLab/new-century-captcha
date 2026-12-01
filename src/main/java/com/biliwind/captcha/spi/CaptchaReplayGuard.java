package com.biliwind.captcha.spi;

/**
 * 可插拔的单次使用防重放存储接口（如 Redis SET NX EX）。
 */
@FunctionalInterface
public interface CaptchaReplayGuard {

    /** 不做重放记录的空实现。 */
    CaptchaReplayGuard NOOP = (challengeId, remainingSeconds) -> true;

    /**
     * 标记挑战已消费。
     *
     * @param challengeId      挑战唯一 ID
     * @param remainingSeconds 挑战剩余有效秒数
     * @return {@code true} 表示首次消费放行；{@code false} 表示已被使用过（重放拦截）
     */
    boolean markOnce(String challengeId, long remainingSeconds);
}
