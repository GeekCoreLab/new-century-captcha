package com.biliwind.captcha.verification;

import com.biliwind.captcha.core.CaptchaContextKeys;
import com.biliwind.captcha.core.StatelessTokenCodec;
import com.biliwind.captcha.slider.SvgSliderCaptchaProvider;
import com.biliwind.captcha.slider.SvgSliderConfig;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaProvider;
import com.biliwind.captcha.spi.CaptchaReplayGuard;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;

import java.nio.charset.StandardCharsets;
import java.security.PublicKey;
import java.security.interfaces.EdECPublicKey;
import java.time.Clock;
import java.util.HashMap;
import java.util.Map;
import java.util.Objects;
import java.util.Set;

/**
 * 一次性、按操作绑定的人机验证。签名程序与交互验证互斥，程序放行须由校验端显式启用。
 * 交互判断仅提供概率性证据。高风险时必须追加由业务服务端校验的独立用户证明。
 */
public final class HumanVerificationProvider implements CaptchaProvider {
    public static final String PROVIDER_ID = "human-verification";
    public static final String TOKEN_PREFIX = "hv1";
    private static final String DOMAIN = "new-century-captcha/human-verification/v1";
    private static final int MAX_RESPONSE_LENGTH = 32768;
    private static final int MIN_UNASSISTED_SCORE = 80;

    private record Registration(PublicKey key, Set<String> scopes) { }

    private final StatelessTokenCodec codec;
    private final SvgSliderCaptchaProvider slider;
    private final CaptchaReplayGuard replayGuard;
    private final Map<String, Registration> registrations;
    private final UserVerification userVerification;
    private final int stepUpAt;
    private final Clock clock;

    HumanVerificationProvider(Builder builder, Clock clock) {
        this.clock = clock;
        codec = new StatelessTokenCodec(builder.secret, DOMAIN);
        // 外层在分流前原子消费挑战，内层不再重复写入防重放存储。
        slider = new SvgSliderCaptchaProvider(SvgSliderConfig.builder(builder.secret)
                .derivationDomain(DOMAIN + "/slider").build(), CaptchaReplayGuard.NOOP, clock);
        replayGuard = builder.replayGuard;
        registrations = Map.copyOf(builder.registrations);
        userVerification = builder.userVerification;
        stepUpAt = builder.stepUpAt;
    }

    public static Builder builder(String secret, CaptchaReplayGuard replayGuard) {
        return new Builder(secret, replayGuard);
    }

    @Override
    public String id() {
        return PROVIDER_ID;
    }

    @Override
    public String displayName() {
        return "Human Verification and Verified Automation";
    }

    @Override
    public CaptchaChallenge issue(CaptchaIssueRequest request) {
        Context context = Context.from(request.scope(), request.attributes());
        if (context == null) {
            throw new IllegalArgumentException("Expected scope, sessionId, operationId and integer riskScore (0-100)");
        }
        // 内层只使用固定场景，真实业务上下文由外层认证，且签发时间完全由服务端决定。
        CaptchaChallenge puzzle = slider.issue(CaptchaIssueRequest.of(PROVIDER_ID, request.difficulty(),
                request.ttlSeconds()));
        String id = seal(context, puzzle.expiresAt(), puzzle.difficulty(), puzzle.id());
        Map<String, Object> metadata = new HashMap<>(puzzle.metadata());
        metadata.put("stage", "SLIDER");
        metadata.put("relativeTrack", true);
        return new CaptchaChallenge(PROVIDER_ID, id, context.scope(), puzzle.difficulty(), puzzle.expiresAt(), metadata);
    }

    private String seal(Context context, long expiresAt, int difficulty, String innerId) {
        return codec.sealEncrypted(TOKEN_PREFIX, context.binding(codec) + "|" + expiresAt + "|" + difficulty
                + "|" + context.risk() + "|" + innerId);
    }

    @Override
    public CaptchaVerifyResult verify(CaptchaVerifyRequest request) {
        Context context = Context.from(request.expectedScope(), request.attributes());
        if (context == null || !request.markUsed()) {
            return deny("INVALID_CONTEXT", "缺少服务端上下文或未启用一次性校验");
        }
        String id = request.challengeId();
        String payload = codec.openEncrypted(TOKEN_PREFIX, id, 2048);
        if (payload == null) {
            return deny("INVALID_CHALLENGE", "无效的验证挑战");
        }
        String[] parts = payload.split("\\|", -1);
        if (parts.length != 5 || !StatelessTokenCodec.constantTimeEquals(parts[0], context.binding(codec))) {
            return deny("CONTEXT_MISMATCH", "验证上下文不匹配");
        }
        long expiresAt = Long.parseLong(parts[1]);
        int difficulty = Integer.parseInt(parts[2]);
        int risk = Math.max(context.risk(), Integer.parseInt(parts[3]));
        long remaining = expiresAt - clock.instant().getEpochSecond();
        if (remaining <= 0) {
            return deny("EXPIRED", "验证已过期");
        }
        // 对密文原始字节取摘要，同一密文的等价 Base64 表示只可消费一次。
        byte[] ciphertext = StatelessTokenCodec.decodeBase64Url(id.substring(TOKEN_PREFIX.length() + 1));
        String replayKey = TOKEN_PREFIX + ":" + digest(ciphertext);
        try {
            if (!replayGuard.markOnce(replayKey, remaining)) {
                return deny("REPLAYED", "挑战已消费或存储容量不足");
            }
        } catch (RuntimeException unavailable) {
            return deny("REPLAY_GUARD_UNAVAILABLE", "一次性校验服务不可用");
        }
        String response = request.response();
        if (response == null || response.length() > MAX_RESPONSE_LENGTH || response.isBlank()) {
            return deny("INVALID_RESPONSE", "无效的验证响应");
        }
        CaptchaVerifyResult result;
        if (parts[4].isEmpty()) {
            result = verifyUser(context, id, response, difficulty, expiresAt);
        } else if (response.startsWith(AutomationProof.PREFIX)) {
            result = verifyAutomation(context, request, difficulty, expiresAt);
        } else {
            result = verifySlider(context, parts[4], response, difficulty, expiresAt, risk);
        }
        // 等待防重放存储或远程验证结果的时间也计入有效期。
        return clock.instant().getEpochSecond() >= expiresAt ? deny("EXPIRED", "验证已过期") : result;
    }

    private CaptchaVerifyResult verifySlider(Context context, String innerId, String response, int difficulty,
                                             long expiresAt, int risk) {
        if (!response.startsWith("x=") || response.indexOf(';') != response.lastIndexOf(';')
                || !response.contains(";track=")) {
            return deny("INVALID_RESPONSE", "应提交位置与相对轨迹");
        }
        CaptchaVerifyResult result = slider.verifyStrict(CaptchaVerifyRequest.of(innerId, response, PROVIDER_ID));
        if (!result.valid()) {
            boolean suspicious = result.reasonCode().startsWith("BOT_TRAJECTORY_")
                    || result.reasonCode().equals("INCONSISTENT_TRAJECTORY") || result.reasonCode().equals("TOO_FAST");
            return CaptchaVerifyResult.fail(result.reasonCode(), result.message(),
                    Map.of("actor", suspicious ? "SUSPECTED_AUTOMATION" : "UNKNOWN"));
        }
        int score = (int) result.metadata().get("trajectoryScore");
        if (risk >= stepUpAt || score < MIN_UNASSISTED_SCORE) {
            if (userVerification == null) {
                return deny("USER_VERIFICATION_UNAVAILABLE", "需要独立用户验证，当前未配置");
            }
            String nextId = seal(context, expiresAt, difficulty, "");
            CaptchaChallenge next = new CaptchaChallenge(PROVIDER_ID, nextId, context.scope(), difficulty, expiresAt,
                    Map.of("stage", "USER_VERIFICATION", "challenge", userChallenge(nextId)));
            return CaptchaVerifyResult.requireSecondary("USER_VERIFICATION_REQUIRED", "请完成独立用户验证",
                    context.scope(), difficulty, expiresAt, next, Map.of("actor", "UNKNOWN", "trajectoryScore", score));
        }
        return CaptchaVerifyResult.ok(context.scope(), difficulty, expiresAt,
                Map.of("actor", "LIKELY_HUMAN", "trajectoryScore", score, "stepUpPassed", false));
    }

    private CaptchaVerifyResult verifyAutomation(Context context, CaptchaVerifyRequest request, int difficulty,
                                                 long expiresAt) {
        String[] fields = request.response().split("\\.", 3);
        Registration registered = fields.length == 3 ? registrations.get(fields[1]) : null;
        if (registered == null || !AutomationProof.verify(fields[1], registered.key(), context.scope(),
                context.operation(), request.challengeId(), fields[2])) {
            return deny("INVALID_AUTOMATION_PROOF", "程序身份校验失败");
        }
        Map<String, Object> metadata = Map.of("actor", "VERIFIED_AUTOMATION", "automationId", fields[1]);
        if (request.attributes().get(CaptchaContextKeys.AUTOMATION_POLICY) != AutomationPolicy.ALLOW_VERIFIED
                || !registered.scopes().contains(context.scope())) {
            return CaptchaVerifyResult.fail("AUTOMATION_NOT_ALLOWED", "当前操作未授权该程序", metadata);
        }
        return CaptchaVerifyResult.ok(context.scope(), difficulty, expiresAt, metadata);
    }

    private CaptchaVerifyResult verifyUser(Context context, String id, String assertion, int difficulty, long expiresAt) {
        if (userVerification == null || assertion.startsWith(AutomationProof.PREFIX)) {
            return deny("USER_VERIFICATION_FAILED", "独立用户验证失败");
        }
        try {
            if (!userVerification.verify(context.session(), context.scope(), context.operation(),
                    userChallenge(id), assertion)) {
                return deny("USER_VERIFICATION_FAILED", "独立用户验证失败");
            }
        } catch (RuntimeException unavailable) {
            return deny("USER_VERIFICATION_UNAVAILABLE", "独立用户验证服务不可用");
        }
        return CaptchaVerifyResult.ok(context.scope(), difficulty, expiresAt,
                Map.of("actor", "LIKELY_HUMAN", "stepUpPassed", true));
    }

    private static String userChallenge(String id) {
        return digest(id.getBytes(StandardCharsets.UTF_8));
    }

    private static String digest(byte[] bytes) {
        return StatelessTokenCodec.encodeBase64Url(StatelessTokenCodec.sha256(bytes));
    }

    private static CaptchaVerifyResult deny(String code, String message) {
        return CaptchaVerifyResult.fail(code, message, Map.of("actor", "UNKNOWN"));
    }

    private record Context(String scope, String session, String operation, int risk) {
        static Context from(String scope, Map<String, Object> attributes) {
            if (scope == null || scope.isBlank()
                    || !(attributes.get(CaptchaContextKeys.SESSION_ID) instanceof String session) || session.isBlank()
                    || !(attributes.get(CaptchaContextKeys.OPERATION_ID) instanceof String operation) || operation.isBlank()
                    || !(attributes.get(CaptchaContextKeys.RISK_SCORE) instanceof Integer risk) || risk < 0 || risk > 100) {
                return null;
            }
            return new Context(scope, session, operation, risk);
        }

        String binding(StatelessTokenCodec codec) {
            return codec.sign(AutomationProof.encode(scope) + "." + AutomationProof.encode(session)
                    + "." + AutomationProof.encode(operation));
        }
    }

    public static final class Builder {
        private final String secret;
        private final CaptchaReplayGuard replayGuard;
        private final Map<String, Registration> registrations = new HashMap<>();
        private UserVerification userVerification;
        private int stepUpAt = 70;

        private Builder(String secret, CaptchaReplayGuard replayGuard) {
            if (secret == null || secret.isBlank() || secret.getBytes(StandardCharsets.UTF_8).length < 32) {
                throw new IllegalArgumentException("Use a random server secret of at least 32 bytes");
            }
            if (replayGuard == null || replayGuard == CaptchaReplayGuard.NOOP) {
                throw new IllegalArgumentException("A one-time replay guard is required");
            }
            this.secret = secret;
            this.replayGuard = replayGuard;
        }

        public Builder trustAutomation(String keyId, PublicKey key, String... scopes) {
            AutomationProof.checkKeyId(keyId);
            if (!(key instanceof EdECPublicKey ed) || !"Ed25519".equalsIgnoreCase(ed.getParams().getName())) {
                throw new IllegalArgumentException("Expected an Ed25519 public key");
            }
            Set<String> allowed = Set.of(scopes);
            if (allowed.isEmpty() || allowed.stream().anyMatch(String::isBlank)) {
                throw new IllegalArgumentException("At least one explicit scope is required");
            }
            if (registrations.putIfAbsent(keyId, new Registration(key, allowed)) != null) {
                throw new IllegalArgumentException("Duplicate automation key ID");
            }
            return this;
        }

        /** 设为 0 时所有交互请求都需独立验证。 */
        public Builder stepUpAt(int riskScore) {
            if (riskScore < 0 || riskScore > 100) {
                throw new IllegalArgumentException("Risk threshold must be in [0, 100]");
            }
            this.stepUpAt = riskScore;
            return this;
        }

        public Builder userVerification(UserVerification verifier) {
            userVerification = Objects.requireNonNull(verifier);
            return this;
        }

        public HumanVerificationProvider build() {
            return new HumanVerificationProvider(this, Clock.systemUTC());
        }
    }
}
