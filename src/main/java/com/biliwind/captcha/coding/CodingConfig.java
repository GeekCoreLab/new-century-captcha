package com.biliwind.captcha.coding;

import java.util.List;

/**
 * Coding 验证模式配置。
 *
 * <p>包含多语言代码生成范围、行匹配规则、输入时间戳机器人检测阈值，
 * 以及不同风险等级（LOW / MEDIUM / HIGH / EXTREME）对应的多子题 PoW 二次验证难度。</p>
 */
public record CodingConfig(
        String secret,
        String derivationDomain,
        String powDerivationDomain,
        List<CodingLanguage> allowedLanguages,
        boolean ignoreTrailingWhitespace,
        int minTtlSeconds,
        int maxTtlSeconds,
        int defaultTtlSeconds,
        int secondaryPowTtlSeconds,
        long maxClockSkewSeconds,
        TypingBehaviorConfig typingBehaviorConfig,
        PowTier lowRiskPow,
        PowTier mediumRiskPow,
        PowTier highRiskPow,
        PowTier extremeRiskPow,
        List<String> contextBindingKeys) {

    public static final String DEFAULT_DERIVATION_DOMAIN = "new-century-captcha/coding/v1";
    public static final String DEFAULT_POW_DERIVATION_DOMAIN = "new-century-captcha/coding-pow/v1";
    public static final int DEFAULT_MIN_TTL_SECONDS = 60;
    public static final int DEFAULT_MAX_TTL_SECONDS = 1800;
    public static final int DEFAULT_TTL_SECONDS = 300;
    public static final int DEFAULT_SECONDARY_POW_TTL_SECONDS = 180;
    public static final long DEFAULT_MAX_CLOCK_SKEW_SECONDS = 30L;

    public static final PowTier DEFAULT_LOW_RISK_POW = new PowTier(4, 8);
    public static final PowTier DEFAULT_MEDIUM_RISK_POW = new PowTier(12, 12);
    public static final PowTier DEFAULT_HIGH_RISK_POW = new PowTier(24, 14);
    public static final PowTier DEFAULT_EXTREME_RISK_POW = new PowTier(36, 16);

    /**
     * 二次多子题 PoW 难度档位。
     *
     * @param subChallenges    子题数量（1~128）
     * @param bitsPerChallenge 单子题前导零位数（1~24）
     */
    public record PowTier(int subChallenges, int bitsPerChallenge) {
        public PowTier {
            if (subChallenges < 1 || subChallenges > 128) {
                throw new IllegalArgumentException("subChallenges must be in [1, 128]");
            }
            if (bitsPerChallenge < 1 || bitsPerChallenge > 24) {
                throw new IllegalArgumentException("bitsPerChallenge must be in [1, 24]");
            }
        }
    }

    public CodingConfig {
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("Coding captcha secret must not be empty");
        }
        derivationDomain = (derivationDomain == null || derivationDomain.isBlank())
                ? DEFAULT_DERIVATION_DOMAIN
                : derivationDomain;
        powDerivationDomain = (powDerivationDomain == null || powDerivationDomain.isBlank())
                ? DEFAULT_POW_DERIVATION_DOMAIN
                : powDerivationDomain;
        allowedLanguages = (allowedLanguages == null || allowedLanguages.isEmpty())
                ? List.of(CodingLanguage.values())
                : List.copyOf(allowedLanguages);
        if (minTtlSeconds < 1 || maxTtlSeconds < minTtlSeconds) {
            throw new IllegalArgumentException("Invalid TTL bounds");
        }
        if (secondaryPowTtlSeconds < 10 || secondaryPowTtlSeconds > 3600) {
            throw new IllegalArgumentException("secondaryPowTtlSeconds must be in [10, 3600]");
        }
        typingBehaviorConfig = typingBehaviorConfig == null
                ? TypingBehaviorConfig.defaults()
                : typingBehaviorConfig;
        lowRiskPow = lowRiskPow == null ? DEFAULT_LOW_RISK_POW : lowRiskPow;
        mediumRiskPow = mediumRiskPow == null ? DEFAULT_MEDIUM_RISK_POW : mediumRiskPow;
        highRiskPow = highRiskPow == null ? DEFAULT_HIGH_RISK_POW : highRiskPow;
        extremeRiskPow = extremeRiskPow == null ? DEFAULT_EXTREME_RISK_POW : extremeRiskPow;
        contextBindingKeys = contextBindingKeys == null ? List.of() : List.copyOf(contextBindingKeys);
    }

    public PowTier powTierFor(TypingAnalysisResult.RiskLevel level) {
        return switch (level) {
            case LOW -> lowRiskPow;
            case MEDIUM -> mediumRiskPow;
            case HIGH -> highRiskPow;
            case EXTREME -> extremeRiskPow;
        };
    }

    public static Builder builder(String secret) {
        return new Builder(secret);
    }

    public static final class Builder {
        private final String secret;
        private String derivationDomain = DEFAULT_DERIVATION_DOMAIN;
        private String powDerivationDomain = DEFAULT_POW_DERIVATION_DOMAIN;
        private List<CodingLanguage> allowedLanguages = List.of(CodingLanguage.values());
        private boolean ignoreTrailingWhitespace = true;
        private int minTtlSeconds = DEFAULT_MIN_TTL_SECONDS;
        private int maxTtlSeconds = DEFAULT_MAX_TTL_SECONDS;
        private int defaultTtlSeconds = DEFAULT_TTL_SECONDS;
        private int secondaryPowTtlSeconds = DEFAULT_SECONDARY_POW_TTL_SECONDS;
        private long maxClockSkewSeconds = DEFAULT_MAX_CLOCK_SKEW_SECONDS;
        private TypingBehaviorConfig typingBehaviorConfig = TypingBehaviorConfig.defaults();
        private PowTier lowRiskPow = DEFAULT_LOW_RISK_POW;
        private PowTier mediumRiskPow = DEFAULT_MEDIUM_RISK_POW;
        private PowTier highRiskPow = DEFAULT_HIGH_RISK_POW;
        private PowTier extremeRiskPow = DEFAULT_EXTREME_RISK_POW;
        private List<String> contextBindingKeys = List.of();

        private Builder(String secret) {
            this.secret = secret;
        }

        public Builder derivationDomain(String domain) {
            this.derivationDomain = domain;
            return this;
        }

        public Builder powDerivationDomain(String domain) {
            this.powDerivationDomain = domain;
            return this;
        }

        public Builder allowedLanguages(CodingLanguage... languages) {
            this.allowedLanguages = (languages == null || languages.length == 0)
                    ? List.of(CodingLanguage.values())
                    : List.of(languages);
            return this;
        }

        public Builder allowedLanguages(List<CodingLanguage> languages) {
            this.allowedLanguages = (languages == null || languages.isEmpty())
                    ? List.of(CodingLanguage.values())
                    : List.copyOf(languages);
            return this;
        }

        public Builder ignoreTrailingWhitespace(boolean ignore) {
            this.ignoreTrailingWhitespace = ignore;
            return this;
        }

        public Builder ttlBounds(int min, int max, int defaultVal) {
            this.minTtlSeconds = min;
            this.maxTtlSeconds = max;
            this.defaultTtlSeconds = defaultVal;
            return this;
        }

        public Builder secondaryPowTtlSeconds(int seconds) {
            this.secondaryPowTtlSeconds = seconds;
            return this;
        }

        public Builder maxClockSkewSeconds(long seconds) {
            this.maxClockSkewSeconds = seconds;
            return this;
        }

        public Builder typingBehaviorConfig(TypingBehaviorConfig config) {
            this.typingBehaviorConfig = config;
            return this;
        }

        public Builder lowRiskPow(int subChallenges, int bitsPerChallenge) {
            this.lowRiskPow = new PowTier(subChallenges, bitsPerChallenge);
            return this;
        }

        public Builder mediumRiskPow(int subChallenges, int bitsPerChallenge) {
            this.mediumRiskPow = new PowTier(subChallenges, bitsPerChallenge);
            return this;
        }

        public Builder highRiskPow(int subChallenges, int bitsPerChallenge) {
            this.highRiskPow = new PowTier(subChallenges, bitsPerChallenge);
            return this;
        }

        public Builder extremeRiskPow(int subChallenges, int bitsPerChallenge) {
            this.extremeRiskPow = new PowTier(subChallenges, bitsPerChallenge);
            return this;
        }

        public Builder contextBindingKeys(String... keys) {
            this.contextBindingKeys = keys == null ? List.of() : List.of(keys);
            return this;
        }

        public CodingConfig build() {
            return new CodingConfig(
                    secret,
                    derivationDomain,
                    powDerivationDomain,
                    allowedLanguages,
                    ignoreTrailingWhitespace,
                    minTtlSeconds,
                    maxTtlSeconds,
                    defaultTtlSeconds,
                    secondaryPowTtlSeconds,
                    maxClockSkewSeconds,
                    typingBehaviorConfig,
                    lowRiskPow,
                    mediumRiskPow,
                    highRiskPow,
                    extremeRiskPow,
                    contextBindingKeys);
        }
    }
}
