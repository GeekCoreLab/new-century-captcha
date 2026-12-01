package com.biliwind.captcha.behavior;

/**
 * 行为轨迹分析器参数配置。
 */
public record TrajectoryConfig(
        int minPoints,
        long minDurationMs,
        long maxDurationMs,
        double minYVariance,
        double minVelocityCv,
        int minPassScore) {

    public static final TrajectoryConfig DEFAULT = new TrajectoryConfig(
            6,
            180L,
            15_000L,
            0.05,
            0.12,
            60);

    public TrajectoryConfig {
        if (minPoints < 2) {
            throw new IllegalArgumentException("minPoints must be >= 2");
        }
        if (minDurationMs < 0 || maxDurationMs <= minDurationMs) {
            throw new IllegalArgumentException("Invalid duration bounds");
        }
        if (minPassScore < 0 || minPassScore > 100) {
            throw new IllegalArgumentException("minPassScore must be in [0, 100]");
        }
    }
}
