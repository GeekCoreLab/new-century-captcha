package com.biliwind.captcha.pow;

/**
 * PoW（工作量证明）验证器配置。
 */
public record PowConfig(
        String secret,
        String derivationDomain,
        int minDifficulty,
        int maxDifficulty,
        int defaultDifficulty,
        int minTtlSeconds,
        int maxTtlSeconds,
        int defaultTtlSeconds,
        long maxClockSkewSeconds) {

    public static final int DEFAULT_MIN_DIFFICULTY = 12;
    public static final int DEFAULT_MAX_DIFFICULTY = 24;
    public static final int DEFAULT_DIFFICULTY = 16;
    public static final int DEFAULT_MIN_TTL_SECONDS = 60;
    public static final int DEFAULT_MAX_TTL_SECONDS = 1800;
    public static final int DEFAULT_TTL_SECONDS = 300;
    public static final long DEFAULT_MAX_CLOCK_SKEW_SECONDS = 30L;
    public static final String DEFAULT_DERIVATION_DOMAIN = "new-century-captcha/pow/v1";

    public PowConfig {
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("PoW secret must not be empty");
        }
        derivationDomain = (derivationDomain == null || derivationDomain.isBlank())
                ? DEFAULT_DERIVATION_DOMAIN
                : derivationDomain;
        if (minDifficulty < 1 || maxDifficulty < minDifficulty) {
            throw new IllegalArgumentException("Invalid difficulty bounds");
        }
        if (minTtlSeconds < 1 || maxTtlSeconds < minTtlSeconds) {
            throw new IllegalArgumentException("Invalid TTL bounds");
        }
    }

    public static Builder builder(String secret) {
        return new Builder(secret);
    }

    public static final class Builder {
        private final String secret;
        private String derivationDomain = DEFAULT_DERIVATION_DOMAIN;
        private int minDifficulty = DEFAULT_MIN_DIFFICULTY;
        private int maxDifficulty = DEFAULT_MAX_DIFFICULTY;
        private int defaultDifficulty = DEFAULT_DIFFICULTY;
        private int minTtlSeconds = DEFAULT_MIN_TTL_SECONDS;
        private int maxTtlSeconds = DEFAULT_MAX_TTL_SECONDS;
        private int defaultTtlSeconds = DEFAULT_TTL_SECONDS;
        private long maxClockSkewSeconds = DEFAULT_MAX_CLOCK_SKEW_SECONDS;

        private Builder(String secret) {
            this.secret = secret;
        }

        public Builder derivationDomain(String derivationDomain) {
            this.derivationDomain = derivationDomain;
            return this;
        }

        public Builder difficultyBounds(int min, int max, int defaultVal) {
            this.minDifficulty = min;
            this.maxDifficulty = max;
            this.defaultDifficulty = defaultVal;
            return this;
        }

        public Builder ttlBounds(int min, int max, int defaultVal) {
            this.minTtlSeconds = min;
            this.maxTtlSeconds = max;
            this.defaultTtlSeconds = defaultVal;
            return this;
        }

        public Builder maxClockSkewSeconds(long maxClockSkewSeconds) {
            this.maxClockSkewSeconds = maxClockSkewSeconds;
            return this;
        }

        public PowConfig build() {
            return new PowConfig(
                    secret,
                    derivationDomain,
                    minDifficulty,
                    maxDifficulty,
                    defaultDifficulty,
                    minTtlSeconds,
                    maxTtlSeconds,
                    defaultTtlSeconds,
                    maxClockSkewSeconds);
        }
    }
}
