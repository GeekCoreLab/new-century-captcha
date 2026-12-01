package com.biliwind.captcha.pow;

import java.util.List;

/**
 * 批量子题 PoW（Batch Proof-of-Work）验证器配置。
 *
 * <p>相比单题高难度 PoW，将工作量拆分为多个低难度子题可显著降低求解耗时方差，
 * 便于前端实时展示校验进度条。</p>
 */
public record BatchPowConfig(
        String secret,
        String derivationDomain,
        int defaultSubChallenges,
        int minSubChallenges,
        int maxSubChallenges,
        int minBitsPerChallenge,
        int maxBitsPerChallenge,
        int defaultBitsPerChallenge,
        int minTtlSeconds,
        int maxTtlSeconds,
        int defaultTtlSeconds,
        long maxClockSkewSeconds,
        List<String> contextBindingKeys) {

    public static final String DEFAULT_DERIVATION_DOMAIN = "new-century-captcha/batch-pow/v1";
    public static final int DEFAULT_SUB_CHALLENGES = 12;
    public static final int DEFAULT_MIN_SUB_CHALLENGES = 2;
    public static final int DEFAULT_MAX_SUB_CHALLENGES = 64;
    public static final int DEFAULT_MIN_BITS = 6;
    public static final int DEFAULT_MAX_BITS = 20;
    public static final int DEFAULT_BITS = 10;
    public static final int DEFAULT_MIN_TTL_SECONDS = 60;
    public static final int DEFAULT_MAX_TTL_SECONDS = 1800;
    public static final int DEFAULT_TTL_SECONDS = 300;
    public static final long DEFAULT_MAX_CLOCK_SKEW_SECONDS = 30L;

    public BatchPowConfig {
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("BatchPoW secret must not be empty");
        }
        derivationDomain = (derivationDomain == null || derivationDomain.isBlank())
                ? DEFAULT_DERIVATION_DOMAIN
                : derivationDomain;
        if (minSubChallenges < 1 || maxSubChallenges < minSubChallenges) {
            throw new IllegalArgumentException("Invalid sub-challenge bounds");
        }
        if (minBitsPerChallenge < 1 || maxBitsPerChallenge < minBitsPerChallenge) {
            throw new IllegalArgumentException("Invalid bits bounds");
        }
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
        private int defaultSubChallenges = DEFAULT_SUB_CHALLENGES;
        private int minSubChallenges = DEFAULT_MIN_SUB_CHALLENGES;
        private int maxSubChallenges = DEFAULT_MAX_SUB_CHALLENGES;
        private int minBitsPerChallenge = DEFAULT_MIN_BITS;
        private int maxBitsPerChallenge = DEFAULT_MAX_BITS;
        private int defaultBitsPerChallenge = DEFAULT_BITS;
        private int minTtlSeconds = DEFAULT_MIN_TTL_SECONDS;
        private int maxTtlSeconds = DEFAULT_MAX_TTL_SECONDS;
        private int defaultTtlSeconds = DEFAULT_TTL_SECONDS;
        private long maxClockSkewSeconds = DEFAULT_MAX_CLOCK_SKEW_SECONDS;
        private List<String> contextBindingKeys = List.of();

        private Builder(String secret) {
            this.secret = secret;
        }

        public Builder derivationDomain(String derivationDomain) {
            this.derivationDomain = derivationDomain;
            return this;
        }

        public Builder subChallengeBounds(int min, int max, int defaultVal) {
            this.minSubChallenges = min;
            this.maxSubChallenges = max;
            this.defaultSubChallenges = defaultVal;
            return this;
        }

        public Builder bitsBounds(int min, int max, int defaultVal) {
            this.minBitsPerChallenge = min;
            this.maxBitsPerChallenge = max;
            this.defaultBitsPerChallenge = defaultVal;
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

        public Builder contextBindingKeys(String... keys) {
            this.contextBindingKeys = keys == null ? List.of() : List.of(keys);
            return this;
        }

        public BatchPowConfig build() {
            return new BatchPowConfig(
                    secret,
                    derivationDomain,
                    defaultSubChallenges,
                    minSubChallenges,
                    maxSubChallenges,
                    minBitsPerChallenge,
                    maxBitsPerChallenge,
                    defaultBitsPerChallenge,
                    minTtlSeconds,
                    maxTtlSeconds,
                    defaultTtlSeconds,
                    maxClockSkewSeconds,
                    contextBindingKeys);
        }
    }
}
