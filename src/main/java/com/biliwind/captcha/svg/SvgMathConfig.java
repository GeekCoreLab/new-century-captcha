package com.biliwind.captcha.svg;

import java.util.List;

/**
 * 纯 SVG 算术验证码配置（零 AWT 依赖、无系统字体问题）。
 */
public record SvgMathConfig(
        String secret,
        String derivationDomain,
        int width,
        int height,
        int defaultDifficulty,
        int minTtlSeconds,
        int maxTtlSeconds,
        int defaultTtlSeconds,
        long minSolveMillis,
        long maxClockSkewSeconds,
        List<String> contextBindingKeys) {

    public static final String DEFAULT_DERIVATION_DOMAIN = "new-century-captcha/svg-math/v1";
    public static final int DEFAULT_WIDTH = 180;
    public static final int DEFAULT_HEIGHT = 60;
    public static final int DEFAULT_DIFFICULTY = 2;
    public static final int DEFAULT_MIN_TTL_SECONDS = 30;
    public static final int DEFAULT_MAX_TTL_SECONDS = 600;
    public static final int DEFAULT_TTL_SECONDS = 180;
    public static final long DEFAULT_MIN_SOLVE_MILLIS = 300L;
    public static final long DEFAULT_MAX_CLOCK_SKEW_SECONDS = 30L;

    public SvgMathConfig {
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("secret must not be empty");
        }
        derivationDomain = (derivationDomain == null || derivationDomain.isBlank())
                ? DEFAULT_DERIVATION_DOMAIN
                : derivationDomain;
        if (width < 80 || height < 30) {
            throw new IllegalArgumentException("Invalid SVG canvas dimensions");
        }
        if (minTtlSeconds < 1 || maxTtlSeconds < minTtlSeconds) {
            throw new IllegalArgumentException("Invalid TTL bounds");
        }
        if (minSolveMillis < 0) {
            throw new IllegalArgumentException("minSolveMillis must be >= 0");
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
        private int defaultDifficulty = DEFAULT_DIFFICULTY;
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

        public Builder size(int width, int height) {
            this.width = width;
            this.height = height;
            return this;
        }

        public Builder defaultDifficulty(int defaultDifficulty) {
            this.defaultDifficulty = defaultDifficulty;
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

        public SvgMathConfig build() {
            return new SvgMathConfig(
                    secret,
                    derivationDomain,
                    width,
                    height,
                    defaultDifficulty,
                    minTtlSeconds,
                    maxTtlSeconds,
                    defaultTtlSeconds,
                    minSolveMillis,
                    maxClockSkewSeconds,
                    contextBindingKeys);
        }
    }
}
