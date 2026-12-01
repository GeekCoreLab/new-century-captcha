package com.biliwind.captcha.turnstile;

import java.time.Duration;

/**
 * Cloudflare Turnstile 适配器配置（基于 JDK 21 {@code java.net.http.HttpClient}，零外部依赖）。
 */
public record TurnstileConfig(
        String siteKey,
        String secretKey,
        String verifyEndpoint,
        String expectedHostname,
        Duration timeout,
        int defaultTtlSeconds) {

    public static final String DEFAULT_VERIFY_ENDPOINT = "https://challenges.cloudflare.com/turnstile/v0/siteverify";
    public static final Duration DEFAULT_TIMEOUT = Duration.ofSeconds(5);
    public static final int DEFAULT_TTL_SECONDS = 300;

    public TurnstileConfig {
        if (siteKey == null || siteKey.isBlank()) {
            throw new IllegalArgumentException("siteKey must not be blank");
        }
        if (secretKey == null || secretKey.isBlank()) {
            throw new IllegalArgumentException("secretKey must not be blank");
        }
        verifyEndpoint = (verifyEndpoint == null || verifyEndpoint.isBlank())
                ? DEFAULT_VERIFY_ENDPOINT
                : verifyEndpoint;
        timeout = timeout == null ? DEFAULT_TIMEOUT : timeout;
        if (defaultTtlSeconds < 1) {
            throw new IllegalArgumentException("defaultTtlSeconds must be >= 1");
        }
    }

    public static Builder builder(String siteKey, String secretKey) {
        return new Builder(siteKey, secretKey);
    }

    public static final class Builder {
        private final String siteKey;
        private final String secretKey;
        private String verifyEndpoint = DEFAULT_VERIFY_ENDPOINT;
        private String expectedHostname;
        private Duration timeout = DEFAULT_TIMEOUT;
        private int defaultTtlSeconds = DEFAULT_TTL_SECONDS;

        private Builder(String siteKey, String secretKey) {
            this.siteKey = siteKey;
            this.secretKey = secretKey;
        }

        public Builder verifyEndpoint(String verifyEndpoint) {
            this.verifyEndpoint = verifyEndpoint;
            return this;
        }

        public Builder expectedHostname(String expectedHostname) {
            this.expectedHostname = expectedHostname;
            return this;
        }

        public Builder timeout(Duration timeout) {
            this.timeout = timeout;
            return this;
        }

        public Builder defaultTtlSeconds(int defaultTtlSeconds) {
            this.defaultTtlSeconds = defaultTtlSeconds;
            return this;
        }

        public TurnstileConfig build() {
            return new TurnstileConfig(
                    siteKey,
                    secretKey,
                    verifyEndpoint,
                    expectedHostname,
                    timeout,
                    defaultTtlSeconds);
        }
    }
}
