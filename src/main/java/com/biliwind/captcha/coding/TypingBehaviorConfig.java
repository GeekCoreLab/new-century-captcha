package com.biliwind.captcha.coding;

/**
 * Coding 验证模式输入时间戳行为分析配置。
 */
public record TypingBehaviorConfig(
        long minServerElapsedMs,
        long instantReactionMs,
        long minHumanReactionMs,
        long minTypingMs,
        double botMsPerCharThreshold,
        double suspiciousMsPerCharThreshold,
        long minHumanSubmitDelayMs,
        long suspiciousSubmitDelayMs,
        long maxDurationDriftMs,
        long maxClockSkewMs,
        int botRiskThreshold) {

    public static final long DEFAULT_MIN_SERVER_ELAPSED_MS = 1200L;
    public static final long DEFAULT_INSTANT_REACTION_MS = 300L;
    public static final long DEFAULT_MIN_HUMAN_REACTION_MS = 900L;
    public static final long DEFAULT_MIN_TYPING_MS = 250L;
    public static final double DEFAULT_BOT_MS_PER_CHAR = 30.0;
    public static final double DEFAULT_SUSPICIOUS_MS_PER_CHAR = 55.0;
    public static final long DEFAULT_MIN_HUMAN_SUBMIT_DELAY_MS = 40L;
    public static final long DEFAULT_SUSPICIOUS_SUBMIT_DELAY_MS = 100L;
    public static final long DEFAULT_MAX_DURATION_DRIFT_MS = 2000L;
    public static final long DEFAULT_MAX_CLOCK_SKEW_MS = 5000L;
    public static final int DEFAULT_BOT_RISK_THRESHOLD = 60;

    public TypingBehaviorConfig {
        if (botRiskThreshold < 1 || botRiskThreshold > 100) {
            throw new IllegalArgumentException("botRiskThreshold must be in [1, 100]");
        }
    }

    public static TypingBehaviorConfig defaults() {
        return new TypingBehaviorConfig(
                DEFAULT_MIN_SERVER_ELAPSED_MS,
                DEFAULT_INSTANT_REACTION_MS,
                DEFAULT_MIN_HUMAN_REACTION_MS,
                DEFAULT_MIN_TYPING_MS,
                DEFAULT_BOT_MS_PER_CHAR,
                DEFAULT_SUSPICIOUS_MS_PER_CHAR,
                DEFAULT_MIN_HUMAN_SUBMIT_DELAY_MS,
                DEFAULT_SUSPICIOUS_SUBMIT_DELAY_MS,
                DEFAULT_MAX_DURATION_DRIFT_MS,
                DEFAULT_MAX_CLOCK_SKEW_MS,
                DEFAULT_BOT_RISK_THRESHOLD);
    }

    public static Builder builder() {
        return new Builder();
    }

    public static final class Builder {
        private long minServerElapsedMs = DEFAULT_MIN_SERVER_ELAPSED_MS;
        private long instantReactionMs = DEFAULT_INSTANT_REACTION_MS;
        private long minHumanReactionMs = DEFAULT_MIN_HUMAN_REACTION_MS;
        private long minTypingMs = DEFAULT_MIN_TYPING_MS;
        private double botMsPerCharThreshold = DEFAULT_BOT_MS_PER_CHAR;
        private double suspiciousMsPerCharThreshold = DEFAULT_SUSPICIOUS_MS_PER_CHAR;
        private long minHumanSubmitDelayMs = DEFAULT_MIN_HUMAN_SUBMIT_DELAY_MS;
        private long suspiciousSubmitDelayMs = DEFAULT_SUSPICIOUS_SUBMIT_DELAY_MS;
        private long maxDurationDriftMs = DEFAULT_MAX_DURATION_DRIFT_MS;
        private long maxClockSkewMs = DEFAULT_MAX_CLOCK_SKEW_MS;
        private int botRiskThreshold = DEFAULT_BOT_RISK_THRESHOLD;

        public Builder minServerElapsedMs(long val) {
            this.minServerElapsedMs = val;
            return this;
        }

        public Builder instantReactionMs(long val) {
            this.instantReactionMs = val;
            return this;
        }

        public Builder minHumanReactionMs(long val) {
            this.minHumanReactionMs = val;
            return this;
        }

        public Builder minTypingMs(long val) {
            this.minTypingMs = val;
            return this;
        }

        public Builder botMsPerCharThreshold(double val) {
            this.botMsPerCharThreshold = val;
            return this;
        }

        public Builder suspiciousMsPerCharThreshold(double val) {
            this.suspiciousMsPerCharThreshold = val;
            return this;
        }

        public Builder minHumanSubmitDelayMs(long val) {
            this.minHumanSubmitDelayMs = val;
            return this;
        }

        public Builder suspiciousSubmitDelayMs(long val) {
            this.suspiciousSubmitDelayMs = val;
            return this;
        }

        public Builder maxDurationDriftMs(long val) {
            this.maxDurationDriftMs = val;
            return this;
        }

        public Builder maxClockSkewMs(long val) {
            this.maxClockSkewMs = val;
            return this;
        }

        public Builder botRiskThreshold(int val) {
            this.botRiskThreshold = val;
            return this;
        }

        public TypingBehaviorConfig build() {
            return new TypingBehaviorConfig(
                    minServerElapsedMs,
                    instantReactionMs,
                    minHumanReactionMs,
                    minTypingMs,
                    botMsPerCharThreshold,
                    suspiciousMsPerCharThreshold,
                    minHumanSubmitDelayMs,
                    suspiciousSubmitDelayMs,
                    maxDurationDriftMs,
                    maxClockSkewMs,
                    botRiskThreshold);
        }
    }
}
