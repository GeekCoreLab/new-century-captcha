package com.biliwind.captcha;

import com.biliwind.captcha.hook.PrerequisiteCaptchaInterceptor;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaGateException;
import com.biliwind.captcha.spi.CaptchaGateResult;
import com.biliwind.captcha.spi.CaptchaInterceptor;
import com.biliwind.captcha.spi.CaptchaIssueContext;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaIssueResult;
import com.biliwind.captcha.spi.CaptchaProvider;
import com.biliwind.captcha.spi.CaptchaVerifyContext;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.ServiceLoader;
import java.util.function.Predicate;

/**
 * 新世纪验证码（New Century Captcha）可插拔核心引擎。
 *
 * <p>负责管理多个 {@link CaptchaProvider} 插件与 {@link CaptchaInterceptor} 生命周期节点拦截器，
 * 支持按默认提供者或指定 ID 调度签发与校验，并可在签发前/签发后/校验前/校验后节点挂载自定义验证逻辑
 * （例如配置请求交互式验证码前必须先通过一次 PoW）。</p>
 */
public final class NewCenturyCaptcha {

    private final Map<String, CaptchaProvider> providers;
    private final String defaultProviderId;
    private final List<CaptchaInterceptor> interceptors;

    private NewCenturyCaptcha(
            Map<String, CaptchaProvider> providers,
            String defaultProviderId,
            List<CaptchaInterceptor> interceptors) {
        if (providers.isEmpty()) {
            throw new IllegalStateException("At least one CaptchaProvider must be registered");
        }
        this.providers = Collections.unmodifiableMap(new LinkedHashMap<>(providers));
        this.defaultProviderId = defaultProviderId != null && this.providers.containsKey(defaultProviderId)
                ? defaultProviderId
                : this.providers.keySet().iterator().next();
        this.interceptors = List.copyOf(interceptors);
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

    public List<CaptchaInterceptor> interceptors() {
        return interceptors;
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

    /**
     * 签发挑战（使用默认提供者）。若被签发前节点门禁拦截，将抛出 {@link CaptchaGateException}。
     */
    public CaptchaChallenge issue(CaptchaIssueRequest request) {
        return issue(defaultProviderId, request);
    }

    /**
     * 签发挑战。若被签发前节点门禁拦截，将抛出 {@link CaptchaGateException}
     * （异常内包含 {@code requiredChallenge} 供客户端先完成前置验证）。
     */
    public CaptchaChallenge issue(String providerId, CaptchaIssueRequest request) {
        CaptchaIssueResult result = tryIssue(providerId, request);
        if (!result.allowed()) {
            throw new CaptchaGateException(result.reasonCode(), result.message(), result.requiredChallenge());
        }
        return result.challenge();
    }

    /**
     * 无异常方式签发挑战（使用默认提供者），当被签发前节点门禁拦截时通过 {@link CaptchaIssueResult} 返回结果与前置挑战。
     */
    public CaptchaIssueResult tryIssue(CaptchaIssueRequest request) {
        return tryIssue(defaultProviderId, request);
    }

    /**
     * 无异常方式签发挑战，完整执行 {@code beforeIssue -> provider.issue -> afterIssue} 节点链。
     */
    public CaptchaIssueResult tryIssue(String providerId, CaptchaIssueRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        CaptchaProvider target = requireProvider(providerId);
        String resolvedId = target.id();
        CaptchaIssueContext context = new CaptchaIssueContext(this, resolvedId, request);

        for (CaptchaInterceptor interceptor : interceptors) {
            if (!interceptor.supports(resolvedId)) {
                continue;
            }
            CaptchaGateResult gate = interceptor.beforeIssue(context);
            if (gate != null && !gate.allowed()) {
                return CaptchaIssueResult.denied(gate);
            }
        }

        CaptchaChallenge challenge = target.issue(request);

        for (CaptchaInterceptor interceptor : interceptors) {
            if (!interceptor.supports(resolvedId)) {
                continue;
            }
            CaptchaChallenge updated = interceptor.afterIssue(context, challenge);
            if (updated != null) {
                challenge = updated;
            }
        }
        return CaptchaIssueResult.issued(challenge);
    }

    public CaptchaVerifyResult verify(CaptchaVerifyRequest request) {
        return verify(defaultProviderId, request);
    }

    /**
     * 校验挑战响应，完整执行 {@code beforeVerify -> provider.verify -> afterVerify} 节点链。
     */
    public CaptchaVerifyResult verify(String providerId, CaptchaVerifyRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        CaptchaProvider target = requireProvider(providerId);
        String resolvedId = target.id();
        CaptchaVerifyContext context = new CaptchaVerifyContext(this, resolvedId, request);

        CaptchaVerifyResult result = null;
        for (CaptchaInterceptor interceptor : interceptors) {
            if (!interceptor.supports(resolvedId)) {
                continue;
            }
            CaptchaVerifyResult shortCircuit = interceptor.beforeVerify(context);
            if (shortCircuit != null) {
                result = shortCircuit;
                break;
            }
        }

        if (result == null) {
            result = target.verify(request);
        }

        for (CaptchaInterceptor interceptor : interceptors) {
            if (!interceptor.supports(resolvedId)) {
                continue;
            }
            CaptchaVerifyResult updated = interceptor.afterVerify(context, result);
            if (updated != null) {
                result = updated;
            }
        }
        return result;
    }

    public static final class Builder {
        private final Map<String, CaptchaProvider> providers = new LinkedHashMap<>();
        private final List<CaptchaInterceptor> interceptors = new ArrayList<>();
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

        /**
         * 注册自定义生命周期节点拦截器。
         */
        public Builder addInterceptor(CaptchaInterceptor interceptor) {
            this.interceptors.add(Objects.requireNonNull(interceptor, "interceptor must not be null"));
            return this;
        }

        /**
         * 快捷配置：请求 {@code targetProviderId} 签发新验证码前，必须先通过一次 {@code prerequisiteProviderId} 验证。
         */
        public Builder requireBeforeIssue(String targetProviderId, String prerequisiteProviderId) {
            return addInterceptor(PrerequisiteCaptchaInterceptor
                    .builder(prerequisiteProviderId, targetProviderId)
                    .build());
        }

        /**
         * 快捷配置：请求 {@code targetProviderId} 签发新验证码前，必须先通过指定难度与有效期的 {@code prerequisiteProviderId} 验证。
         */
        public Builder requireBeforeIssue(
                String targetProviderId,
                String prerequisiteProviderId,
                Integer difficulty,
                Integer ttlSeconds) {
            return addInterceptor(PrerequisiteCaptchaInterceptor
                    .builder(prerequisiteProviderId, targetProviderId)
                    .difficulty(difficulty)
                    .ttlSeconds(ttlSeconds)
                    .build());
        }

        /**
         * 快捷配置：满足自定义条件时，请求 {@code targetProviderId} 前必须先通过 {@code prerequisiteProviderId} 验证。
         */
        public Builder requireBeforeIssueWhen(
                String targetProviderId,
                String prerequisiteProviderId,
                Predicate<CaptchaIssueContext> condition) {
            return addInterceptor(PrerequisiteCaptchaInterceptor
                    .builder(prerequisiteProviderId, targetProviderId)
                    .when(condition)
                    .build());
        }

        public NewCenturyCaptcha build() {
            return new NewCenturyCaptcha(providers, defaultProviderId, interceptors);
        }
    }
}
