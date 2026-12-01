package com.biliwind.captcha.rotate;

import com.biliwind.captcha.behavior.TrajectoryConfig;

import java.util.List;

/**
 * 纯 SVG 图形旋转对齐验证码配置。
 */
public record SvgRotateConfig(
        String secret,
        String derivationDomain,
        int size,
        int toleranceDegrees,
        boolean requireTrajectory,
        TrajectoryConfig trajectoryConfig,
        int minTtlSeconds,
        int maxTtlSeconds,
        int defaultTtlSeconds,
        long minSolveMillis,
        long maxClockSkewSeconds,
        List<String> contextBindingKeys) {

    public static final String DEFAULT_DERIVATION_DOMAIN = "new-century-captcha/svg-rotate/v1";
    public static final int DEFAULT_SIZE = 160;
    public static final int DEFAULT_TOLERANCE_DEGREES = 10;
    public static final int DEFAULT_MIN_TTL_SECONDS = 30;
    public static final int DEFAULT_MAX_TTL_SECONDS = 600;
    public static final int DEFAULT_TTL_SECONDS = 180;
    public static final long DEFAULT_MIN_SOLVE_MILLIS = 250L;
    public static final long DEFAULT_MAX_CLOCK_SKEW_SECONDS = 30L;

    public SvgRotateConfig {
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("secret must not be empty");
        }
        derivationDomain = (derivationDomain == null || derivationDomain.isBlank())
                ? DEFAULT_DERIVATION_DOMAIN
                : derivationDomain;
        if (size < 80) {
            throw new IllegalArgumentException("size must be >= 80");
        }
        if (toleranceDegrees < 1 || toleranceDegrees > 45) {
            throw new IllegalArgumentException("toleranceDegrees must be in [1, 45]");
        }
        trajectoryConfig = trajectoryConfig == null ? TrajectoryConfig.DEFAULT : trajectoryConfig;
        if (minTtlSeconds < 1 || maxTtlSeconds < minTtlSeconds) {
            throw new IllegalArgumentException("Invalid TTL bounds");
        }
        contextBindingKeys = contextBindingKeys == null ? List.of() : List.copyOf(contextBindingKeys);
    }

    public static Builder builder(String secret) {
        return new Builder(secret);
    }

    public static final class Builder {
        private final String secret;
        private String derivationDomain = DEFAULT_DERIVATION_DOMAIN;
        private int size = DEFAULT_SIZE;
        private int toleranceDegrees = DEFAULT_TOLERANCE_DEGREES;
        private boolean requireTrajectory = false;
        private TrajectoryConfig trajectoryConfig = TrajectoryConfig.DEFAULT;
        private int minTtlSeconds = DEFAULT_MIN_TTL_SECONDS;
        private int maxTtlSeconds = DEFAULT_MAX_TTL_SECONDS;
        private int defaultTtlSeconds = DEFAULT_TTL_SECONDS;
        private long minSolveMillis = DEFAULT_MIN_SOLVE_MILLIS;
        private long maxClockSkewSeconds = DEFAULT_MAX_CLOCK_SKEW_SECONDS;
        private List<String> contextBindingKeys = List.of();

        private Builder(String secret) {
            this.secret = secret;
        }

        public Builder derivationDomain(String derivationDomain) {
            this.derivationDomain = derivationDomain;
            return this;
        }

        public Builder size(int size) {
            this.size = size;
            return this;
        }

        public Builder toleranceDegrees(int toleranceDegrees) {
            this.toleranceDegrees = toleranceDegrees;
            return this;
        }

        public Builder requireTrajectory(boolean requireTrajectory) {
            this.requireTrajectory = requireTrajectory;
            return this;
        }

        public Builder trajectoryConfig(TrajectoryConfig trajectoryConfig) {
            this.trajectoryConfig = trajectoryConfig;
            return this;
        }

        public Builder ttlBounds(int min, int max, int defaultVal) {
            this.minTtlSeconds = min;
            this.maxTtlSeconds = max;
            this.defaultTtlSeconds = defaultVal;
            return this;
        }

        public Builder minSolveMillis(long minSolveMillis) {
            this.minSolveMillis = minSolveMillis;
            return this;
        }

        public Builder maxClockSkewSeconds(long maxClockSkewSeconds) {
            this.maxClockSkewSeconds = maxClockSkewSeconds;
            return this;
        }

        public Builder contextBindingKeys(String... keys) {
            this.contextBindingKeys = keys == null ? List.of() : List.of(keys);
            return this;
        }

        public SvgRotateConfig build() {
            return new SvgRotateConfig(
                    secret,
                    derivationDomain,
                    size,
                    toleranceDegrees,
                    requireTrajectory,
                    trajectoryConfig,
                    minTtlSeconds,
                    maxTtlSeconds,
                    defaultTtlSeconds,
                    minSolveMillis,
                    maxClockSkewSeconds,
                    contextBindingKeys);
        }
    }
}
