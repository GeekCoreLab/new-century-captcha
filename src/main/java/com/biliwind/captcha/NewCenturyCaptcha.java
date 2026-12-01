package com.biliwind.captcha;

import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaProvider;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;

import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.ServiceLoader;

/**
 * 新世纪验证码（New Century Captcha）可插拔核心引擎。
 *
 * <p>负责管理多个 {@link CaptchaProvider} 插件并按默认提供者或指定 ID 调度签发与校验。</p>
 */
public final class NewCenturyCaptcha {

    private final Map<String, CaptchaProvider> providers;
    private final String defaultProviderId;

    private NewCenturyCaptcha(Map<String, CaptchaProvider> providers, String defaultProviderId) {
        if (providers.isEmpty()) {
            throw new IllegalStateException("At least one CaptchaProvider must be registered");
        }
        this.providers = Collections.unmodifiableMap(new LinkedHashMap<>(providers));
        this.defaultProviderId = defaultProviderId != null && this.providers.containsKey(defaultProviderId)
                ? defaultProviderId
                : this.providers.keySet().iterator().next();
    }

    public static Builder builder() {
        return new Builder();
    }

    public String defaultProviderId() {
        return defaultProviderId;
    }

    public Map<String, CaptchaProvider> providers() {
        return providers;
    }

    public Optional<CaptchaProvider> provider(String providerId) {
        if (providerId == null || providerId.isBlank()) {
            return Optional.ofNullable(providers.get(defaultProviderId));
        }
        return Optional.ofNullable(providers.get(providerId.trim()));
    }

    public CaptchaProvider requireProvider(String providerId) {
        return provider(providerId).orElseThrow(() ->
                new IllegalArgumentException("Unknown captcha provider: " + providerId));
    }

    public CaptchaChallenge issue(CaptchaIssueRequest request) {
        return issue(defaultProviderId, request);
    }

    public CaptchaChallenge issue(String providerId, CaptchaIssueRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        return requireProvider(providerId).issue(request);
    }

    public CaptchaVerifyResult verify(CaptchaVerifyRequest request) {
        return verify(defaultProviderId, request);
    }

    public CaptchaVerifyResult verify(String providerId, CaptchaVerifyRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        return requireProvider(providerId).verify(request);
    }

    public static final class Builder {
        private final Map<String, CaptchaProvider> providers = new LinkedHashMap<>();
        private String defaultProviderId;

        public Builder register(CaptchaProvider provider) {
            Objects.requireNonNull(provider, "provider must not be null");
            if (provider.id() == null || provider.id().isBlank()) {
                throw new IllegalArgumentException("provider id must not be blank");
            }
            providers.put(provider.id().trim(), provider);
            return this;
        }

        public Builder discoverWithServiceLoader() {
            for (CaptchaProvider provider : ServiceLoader.load(CaptchaProvider.class)) {
                register(provider);
            }
            return this;
        }

        public Builder defaultProvider(String providerId) {
            this.defaultProviderId = providerId;
            return this;
        }

        public NewCenturyCaptcha build() {
            return new NewCenturyCaptcha(providers, defaultProviderId);
        }
    }
}
