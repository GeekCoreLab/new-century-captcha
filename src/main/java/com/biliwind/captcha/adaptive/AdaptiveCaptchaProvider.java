package com.biliwind.captcha.adaptive;

import com.biliwind.captcha.coding.CodingCaptchaProvider;
import com.biliwind.captcha.core.CaptchaContextKeys;
import com.biliwind.captcha.pow.BatchPowCaptchaProvider;
import com.biliwind.captcha.pow.PowCaptchaProvider;
import com.biliwind.captcha.rotate.SvgRotateCaptchaProvider;
import com.biliwind.captcha.slider.SvgSliderCaptchaProvider;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaProvider;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;
import com.biliwind.captcha.svg.SvgMathCaptchaProvider;
import com.biliwind.captcha.turnstile.TurnstileCaptchaProvider;
import com.biliwind.captcha.verification.HumanVerificationProvider;

import java.util.ArrayList;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.function.Function;

/**
 * 自适应风控策略组合验证器。
 *
 * <p>签发时依据风控风险分（{@link CaptchaContextKeys#RISK_SCORE}）或自定义路由函数，
 * 将请求动态路由至合适的底层验证器（例如低风险走无感 {@code batch-pow}，中风险走 {@code svg-slider}，
 * 高风险走 {@code svg-rotate} 或 {@code turnstile}）；校验时自动根据挑战令牌前缀或
 * {@link CaptchaContextKeys#TARGET_PROVIDER_ID} 路由回对应底层验证器。</p>
 */
public final class AdaptiveCaptchaProvider implements CaptchaProvider {

    public static final String PROVIDER_ID = "adaptive";

    private final Map<String, CaptchaProvider> delegates;
    private final Function<CaptchaIssueRequest, String> issueRouter;
    private final String fallbackProviderId;

    private AdaptiveCaptchaProvider(
            Map<String, CaptchaProvider> delegates,
            Function<CaptchaIssueRequest, String> issueRouter,
            String fallbackProviderId) {
        if (delegates.isEmpty()) {
            throw new IllegalStateException("AdaptiveCaptchaProvider requires at least one delegate provider");
        }
        this.delegates = Collections.unmodifiableMap(new LinkedHashMap<>(delegates));
        this.issueRouter = Objects.requireNonNull(issueRouter, "issueRouter must not be null");
        this.fallbackProviderId = fallbackProviderId != null && this.delegates.containsKey(fallbackProviderId)
                ? fallbackProviderId
                : this.delegates.keySet().iterator().next();
    }

    public static Builder builder() {
        return new Builder();
    }

    @Override
    public String id() {
        return PROVIDER_ID;
    }

    @Override
    public String displayName() {
        return "Adaptive Risk-Based Captcha";
    }

    @Override
    public CaptchaChallenge issue(CaptchaIssueRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        String selectedId = issueRouter.apply(request);
        CaptchaProvider target = (selectedId != null && delegates.containsKey(selectedId))
                ? delegates.get(selectedId)
                : delegates.get(fallbackProviderId);
        return target.issue(request);
    }

    @Override
    public CaptchaVerifyResult verify(CaptchaVerifyRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        CaptchaProvider target = resolveVerifyProvider(request);
        if (target == null) {
            return CaptchaVerifyResult.fail("UNKNOWN_PROVIDER", "无法识别对应的验证码提供者");
        }
        return target.verify(request);
    }

    private CaptchaProvider resolveVerifyProvider(CaptchaVerifyRequest request) {
        Object hint = request.attributes().get(CaptchaContextKeys.TARGET_PROVIDER_ID);
        if (hint != null && delegates.containsKey(hint.toString().trim())) {
            return delegates.get(hint.toString().trim());
        }
        String cid = request.challengeId();
        if (cid != null) {
            String detectedId = detectProviderIdByPrefix(cid);
            if (detectedId != null && delegates.containsKey(detectedId)) {
                return delegates.get(detectedId);
            }
        }
        return delegates.get(fallbackProviderId);
    }

    private static String detectProviderIdByPrefix(String challengeId) {
        if (challengeId.startsWith(HumanVerificationProvider.TOKEN_PREFIX + ".")) {
            return HumanVerificationProvider.PROVIDER_ID;
        }
        if (challengeId.startsWith(BatchPowCaptchaProvider.TOKEN_PREFIX + ".")) {
            return BatchPowCaptchaProvider.PROVIDER_ID;
        }
        if (challengeId.startsWith(PowCaptchaProvider.VERSION_V1 + ".")
                || challengeId.startsWith(PowCaptchaProvider.VERSION_V2 + ".")) {
            return PowCaptchaProvider.PROVIDER_ID;
        }
        if (challengeId.startsWith(SvgMathCaptchaProvider.TOKEN_PREFIX + ".")) {
            return SvgMathCaptchaProvider.PROVIDER_ID;
        }
        if (challengeId.startsWith(SvgSliderCaptchaProvider.TOKEN_PREFIX + ".")) {
            return SvgSliderCaptchaProvider.PROVIDER_ID;
        }
        if (challengeId.startsWith(SvgRotateCaptchaProvider.TOKEN_PREFIX + ".")) {
            return SvgRotateCaptchaProvider.PROVIDER_ID;
        }
        if (challengeId.startsWith(TurnstileCaptchaProvider.TOKEN_PREFIX + ".")) {
            return TurnstileCaptchaProvider.PROVIDER_ID;
        }
        if (challengeId.startsWith(CodingCaptchaProvider.TOKEN_PREFIX + ".")
                || challengeId.startsWith(CodingCaptchaProvider.SECONDARY_POW_TOKEN_PREFIX + ".")) {
            return CodingCaptchaProvider.PROVIDER_ID;
        }
        return null;
    }

    private record RiskRule(int maxRiskScoreInclusive, String providerId) {
    }

    public static final class Builder {
        private final Map<String, CaptchaProvider> delegates = new LinkedHashMap<>();
        private final List<RiskRule> riskRules = new ArrayList<>();
        private Function<CaptchaIssueRequest, String> customRouter;
        private String fallbackProviderId;

        public Builder register(CaptchaProvider provider) {
            Objects.requireNonNull(provider, "provider must not be null");
            delegates.put(provider.id(), provider);
            return this;
        }

        /**
         * 配置风险分阈值规则：当 {@code riskScore <= maxRiskScoreInclusive} 时选用 {@code providerId}。
         * 按添加顺序匹配。
         */
        public Builder whenRiskAtMost(int maxRiskScoreInclusive, String providerId) {
            riskRules.add(new RiskRule(maxRiskScoreInclusive, Objects.requireNonNull(providerId)));
            return this;
        }

        /**
         * 使用自定义路由函数决定签发提供者（覆盖基于 {@code riskScore} 的规则表）。
         */
        public Builder router(Function<CaptchaIssueRequest, String> router) {
            this.customRouter = router;
            return this;
        }

        public Builder fallbackProvider(String fallbackProviderId) {
            this.fallbackProviderId = fallbackProviderId;
            return this;
        }

        public AdaptiveCaptchaProvider build() {
            Function<CaptchaIssueRequest, String> effectiveRouter = customRouter != null
                    ? customRouter
                    : request -> {
                        int risk = extractRiskScore(request.attributes());
                        for (RiskRule rule : riskRules) {
                            if (risk <= rule.maxRiskScoreInclusive()) {
                                return rule.providerId();
                            }
                        }
                        return fallbackProviderId;
                    };
            return new AdaptiveCaptchaProvider(delegates, effectiveRouter, fallbackProviderId);
        }

        private static int extractRiskScore(Map<String, Object> attrs) {
            if (attrs == null) {
                return 0;
            }
            Object raw = attrs.get(CaptchaContextKeys.RISK_SCORE);
            if (raw instanceof Number n) {
                return n.intValue();
            }
            if (raw != null) {
                try {
                    return Integer.parseInt(raw.toString().trim());
                } catch (NumberFormatException ignored) {
                    return 0;
                }
            }
            return 0;
        }
    }
}
