package com.biliwind.captcha.slider;

import com.biliwind.captcha.behavior.TrajectoryConfig;

import java.util.List;

/**
 * 纯 SVG 滑动拼图验证码配置（含位置容差与行为轨迹分析参数）。
 */
public record SvgSliderConfig(
        String secret,
        String derivationDomain,
        int width,
        int height,
        int pieceSize,
        int tolerancePx,
        boolean requireTrajectory,
        TrajectoryConfig trajectoryConfig,
        int minTtlSeconds,
        int maxTtlSeconds,
        int defaultTtlSeconds,
        long minSolveMillis,
        long maxClockSkewSeconds,
        List<String> contextBindingKeys) {

    public static final String DEFAULT_DERIVATION_DOMAIN = "new-century-captcha/svg-slider/v1";
    public static final int DEFAULT_WIDTH = 320;
    public static final int DEFAULT_HEIGHT = 160;
    public static final int DEFAULT_PIECE_SIZE = 44;
    public static final int DEFAULT_TOLERANCE_PX = 5;
    public static final int DEFAULT_MIN_TTL_SECONDS = 30;
    public static final int DEFAULT_MAX_TTL_SECONDS = 600;
    public static final int DEFAULT_TTL_SECONDS = 180;
    public static final long DEFAULT_MIN_SOLVE_MILLIS = 250L;
    public static final long DEFAULT_MAX_CLOCK_SKEW_SECONDS = 30L;

    public SvgSliderConfig {
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("secret must not be empty");
        }
        derivationDomain = (derivationDomain == null || derivationDomain.isBlank())
                ? DEFAULT_DERIVATION_DOMAIN
                : derivationDomain;
        if (width < 160 || height < 80 || pieceSize < 24 || pieceSize >= height - 16) {
            throw new IllegalArgumentException("Invalid slider dimensions");
        }
        if (tolerancePx < 1) {
            throw new IllegalArgumentException("tolerancePx must be >= 1");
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
        private int width = DEFAULT_WIDTH;
        private int height = DEFAULT_HEIGHT;
        private int pieceSize = DEFAULT_PIECE_SIZE;
        private int tolerancePx = DEFAULT_TOLERANCE_PX;
        private boolean requireTrajectory = true;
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

        public Builder dimensions(int width, int height, int pieceSize) {
            this.width = width;
            this.height = height;
            this.pieceSize = pieceSize;
            return this;
        }

        public Builder tolerancePx(int tolerancePx) {
            this.tolerancePx = tolerancePx;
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

        public SvgSliderConfig build() {
            return new SvgSliderConfig(
                    secret,
                    derivationDomain,
                    width,
                    height,
                    pieceSize,
                    tolerancePx,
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
