package com.biliwind.captcha.hook;

import com.biliwind.captcha.core.CaptchaContextKeys;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaGateResult;
import com.biliwind.captcha.spi.CaptchaInterceptor;
import com.biliwind.captcha.spi.CaptchaIssueContext;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;

import java.util.Objects;
import java.util.Set;
import java.util.function.Predicate;

/**
 * 签发前置验证门禁拦截器。
 *
 * <p>典型场景：外部配置交互式验证码（如 {@code svg-slider}、{@code svg-math}、{@code svg-rotate}）时，
 * 要求客户端必须先完成一次 {@code pow} 或 {@code batch-pow} 验证，才允许签发新的交互式验证码，
 * 从而防止恶意脚本高频刷图或耗尽服务端渲染资源。</p>
 *
 * <p>门禁流程：
 * <ol>
 *     <li>客户端首次请求签发目标验证码时未携带 {@code gateChallengeId}/{@code gateResponse}，
 *         拦截器自动签发一个前置挑战（scope 为 {@code gate:<targetProviderId>}）并通过
 *         {@link CaptchaGateResult#requiredChallenge()} 返回；</li>
 *     <li>客户端完成前置挑战后，将 {@code gateChallengeId} 与 {@code gateResponse} 放入
 *         {@code request.attributes()} 再次请求签发；</li>
 *     <li>拦截器校验前置证明（含防重放消耗），通过后放行并签发真正的目标验证码。</li>
 * </ol>
 */
public final class PrerequisiteCaptchaInterceptor implements CaptchaInterceptor {

    private final Set<String> targetProviderIds;
    private final String prerequisiteProviderId;
    private final Integer prerequisiteDifficulty;
    private final Integer prerequisiteTtlSeconds;
    private final String gateScopePrefix;
    private final Predicate<CaptchaIssueContext> condition;

    private PrerequisiteCaptchaInterceptor(
            Set<String> targetProviderIds,
            String prerequisiteProviderId,
            Integer prerequisiteDifficulty,
            Integer prerequisiteTtlSeconds,
            String gateScopePrefix,
            Predicate<CaptchaIssueContext> condition) {
        if (targetProviderIds == null || targetProviderIds.isEmpty()) {
            throw new IllegalArgumentException("targetProviderIds must not be empty");
        }
        if (prerequisiteProviderId == null || prerequisiteProviderId.isBlank()) {
            throw new IllegalArgumentException("prerequisiteProviderId must not be blank");
        }
        String trimmedPre = prerequisiteProviderId.trim();
        if (targetProviderIds.contains(trimmedPre)) {
            throw new IllegalArgumentException("prerequisiteProviderId must not be in targetProviderIds to avoid recursion");
        }
        this.targetProviderIds = Set.copyOf(targetProviderIds);
        this.prerequisiteProviderId = trimmedPre;
        this.prerequisiteDifficulty = prerequisiteDifficulty;
        this.prerequisiteTtlSeconds = prerequisiteTtlSeconds;
        this.gateScopePrefix = (gateScopePrefix == null || gateScopePrefix.isBlank())
                ? "gate-"
                : gateScopePrefix.trim();
        this.condition = condition == null ? ctx -> true : condition;
    }

    public static Builder builder(String prerequisiteProviderId, String... targetProviderIds) {
        return new Builder(prerequisiteProviderId, targetProviderIds);
    }

    @Override
    public boolean supports(String providerId) {
        return providerId != null && targetProviderIds.contains(providerId);
    }

    @Override
    public CaptchaGateResult beforeIssue(CaptchaIssueContext context) {
        Objects.requireNonNull(context, "context must not be null");
        if (!condition.test(context)) {
            return CaptchaGateResult.allow();
        }

        String gateScope = buildGateScope(context.providerId());
        Object rawId = context.request().attributes().get(CaptchaContextKeys.GATE_CHALLENGE_ID);
        Object rawResp = context.request().attributes().get(CaptchaContextKeys.GATE_RESPONSE);
        String gateChallengeId = rawId == null ? null : rawId.toString().trim();
        String gateResponse = rawResp == null ? null : rawResp.toString().trim();

        if (gateChallengeId == null || gateChallengeId.isEmpty()
                || gateResponse == null || gateResponse.isEmpty()) {
            CaptchaChallenge required = issuePrerequisite(context, gateScope);
            return CaptchaGateResult.requireChallenge(
                    "PREREQUISITE_REQUIRED",
                    "请求新验证码前需先完成前置验证（" + prerequisiteProviderId + "）",
                    required);
        }

        CaptchaVerifyRequest verifyReq = new CaptchaVerifyRequest(
                gateChallengeId,
                gateResponse,
                gateScope,
                true,
                context.request().attributes());
        CaptchaVerifyResult verifyRes = context.engine().verify(prerequisiteProviderId, verifyReq);
        if (verifyRes.valid()) {
            return CaptchaGateResult.allow();
        }

        CaptchaChallenge refreshed = issuePrerequisite(context, gateScope);
        return CaptchaGateResult.requireChallenge(
                "PREREQUISITE_FAILED",
                "前置验证未通过（" + verifyRes.reasonCode() + "）：" + verifyRes.message(),
                refreshed);
    }

    private CaptchaChallenge issuePrerequisite(CaptchaIssueContext context, String gateScope) {
        CaptchaIssueRequest preReq = new CaptchaIssueRequest(
                gateScope,
                prerequisiteDifficulty,
                prerequisiteTtlSeconds,
                context.request().issuedAtEpochSeconds(),
                context.request().attributes());
        return context.engine().issue(prerequisiteProviderId, preReq);
    }

    private String buildGateScope(String targetProviderId) {
        String combined = gateScopePrefix + targetProviderId;
        return combined.length() <= 32 ? combined : combined.substring(0, 32);
    }

    public static final class Builder {
        private final String prerequisiteProviderId;
        private final Set<String> targetProviderIds;
        private Integer prerequisiteDifficulty;
        private Integer prerequisiteTtlSeconds;
        private String gateScopePrefix = "gate-";
        private Predicate<CaptchaIssueContext> condition = ctx -> true;

        private Builder(String prerequisiteProviderId, String... targetProviderIds) {
            this.prerequisiteProviderId = prerequisiteProviderId;
            this.targetProviderIds = targetProviderIds == null ? Set.of() : Set.of(targetProviderIds);
        }

        public Builder difficulty(Integer difficulty) {
            this.prerequisiteDifficulty = difficulty;
            return this;
        }

        public Builder ttlSeconds(Integer ttlSeconds) {
            this.prerequisiteTtlSeconds = ttlSeconds;
            return this;
        }

        public Builder gateScopePrefix(String gateScopePrefix) {
            this.gateScopePrefix = gateScopePrefix;
            return this;
        }

        /**
         * 配置触发前置验证的条件（例如仅当 {@code riskScore >= 40} 或刷新次数大于 0 时才要求先做 PoW）。
         */
        public Builder when(Predicate<CaptchaIssueContext> condition) {
            this.condition = condition;
            return this;
        }

        public PrerequisiteCaptchaInterceptor build() {
            return new PrerequisiteCaptchaInterceptor(
                    targetProviderIds,
                    prerequisiteProviderId,
                    prerequisiteDifficulty,
                    prerequisiteTtlSeconds,
                    gateScopePrefix,
                    condition);
        }
    }
}
