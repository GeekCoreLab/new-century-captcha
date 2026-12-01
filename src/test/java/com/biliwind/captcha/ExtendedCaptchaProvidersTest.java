package com.biliwind.captcha;

import com.biliwind.captcha.adaptive.AdaptiveCaptchaProvider;
import com.biliwind.captcha.behavior.TrajectoryAnalysisResult;
import com.biliwind.captcha.behavior.TrajectoryAnalyzer;
import com.biliwind.captcha.core.CaptchaContextKeys;
import com.biliwind.captcha.core.StatelessTokenCodec;
import com.biliwind.captcha.pow.BatchPowCaptchaProvider;
import com.biliwind.captcha.pow.BatchPowConfig;
import com.biliwind.captcha.pow.PowCaptchaProvider;
import com.biliwind.captcha.pow.PowConfig;
import com.biliwind.captcha.rotate.SvgRotateCaptchaProvider;
import com.biliwind.captcha.rotate.SvgRotateConfig;
import com.biliwind.captcha.slider.SvgSliderCaptchaProvider;
import com.biliwind.captcha.slider.SvgSliderConfig;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaGateException;
import com.biliwind.captcha.spi.CaptchaInterceptor;
import com.biliwind.captcha.spi.CaptchaIssueContext;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaIssueResult;
import com.biliwind.captcha.spi.CaptchaVerifyContext;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;
import com.biliwind.captcha.svg.SvgMathCaptchaProvider;
import com.biliwind.captcha.svg.SvgMathConfig;
import com.biliwind.captcha.turnstile.TurnstileCaptchaProvider;
import com.biliwind.captcha.turnstile.TurnstileConfig;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicInteger;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class ExtendedCaptchaProvidersTest {

    private static final String SECRET = "new-century-captcha-extended-secret-9876543210";

    @Test
    void batchPowSolvesAndEnforcesContextBindingAndReplayGuard() {
        Set<String> consumed = new HashSet<>();
        BatchPowCaptchaProvider batchPow = new BatchPowCaptchaProvider(
                BatchPowConfig.builder(SECRET)
                        .subChallengeBounds(2, 16, 4)
                        .bitsBounds(6, 16, 8)
                        .contextBindingKeys(CaptchaContextKeys.CLIENT_IP, CaptchaContextKeys.USER_AGENT)
                        .build(),
                (id, ttl) -> consumed.add(id));

        Map<String, Object> ctx = Map.of(
                CaptchaContextKeys.CLIENT_IP, "203.0.113.10",
                CaptchaContextKeys.USER_AGENT, "TestBrowser/1.0");
        CaptchaChallenge challenge = batchPow.issue(new CaptchaIssueRequest("login", 8, 300, null, ctx));
        assertEquals(BatchPowCaptchaProvider.PROVIDER_ID, challenge.providerId());
        int count = (int) challenge.metadata().get("count");
        assertEquals(4, count);

        String proof = solveBatchPow(challenge.id(), count, 8);

        // 上下文不匹配应拒绝
        CaptchaVerifyResult badCtx = batchPow.verify(new CaptchaVerifyRequest(
                challenge.id(), proof, "login", true,
                Map.of(CaptchaContextKeys.CLIENT_IP, "198.51.100.2", CaptchaContextKeys.USER_AGENT, "Other")));
        assertFalse(badCtx.valid());
        assertEquals("CONTEXT_MISMATCH", badCtx.reasonCode());

        // 正确上下文首次通过
        CaptchaVerifyResult ok = batchPow.verify(new CaptchaVerifyRequest(challenge.id(), proof, "login", true, ctx));
        assertTrue(ok.valid());

        // 重放拦截
        CaptchaVerifyResult replay = batchPow.verify(new CaptchaVerifyRequest(challenge.id(), proof, "login", true, ctx));
        assertFalse(replay.valid());
        assertEquals("REPLAYED", replay.reasonCode());
    }

    @Test
    void svgMathGeneratesValidSvgAndEnforcesMinSolveTime() {
        SvgMathConfig config = SvgMathConfig.builder(SECRET).minSolveMillis(500).build();
        SvgMathCaptchaProvider provider = new SvgMathCaptchaProvider(config);
        StatelessTokenCodec codec = new StatelessTokenCodec(SECRET, SvgMathConfig.DEFAULT_DERIVATION_DOMAIN);

        // 立即提交应触发 TOO_FAST
        CaptchaChallenge fastChallenge = provider.issue(CaptchaIssueRequest.of("comment", 2, 180));
        assertTrue(fastChallenge.metadata().get("svg").toString().startsWith("<svg "));
        String fastAnswer = codec.openEncrypted(SvgMathCaptchaProvider.TOKEN_PREFIX, fastChallenge.id(), 1024).split("\\|", -1)[4];
        CaptchaVerifyResult tooFast = provider.verify(CaptchaVerifyRequest.of(fastChallenge.id(), fastAnswer, "comment"));
        assertFalse(tooFast.valid());
        assertEquals("TOO_FAST", tooFast.reasonCode());

        // 2 秒前签发的挑战可正常通过
        CaptchaChallenge normal = provider.issue(CaptchaIssueRequest.of("comment", 2, 180, Instant.now().getEpochSecond() - 2));
        String answer = codec.openEncrypted(SvgMathCaptchaProvider.TOKEN_PREFIX, normal.id(), 1024).split("\\|", -1)[4];
        assertFalse(provider.verify(CaptchaVerifyRequest.of(normal.id(), "99999", "comment")).valid());
        assertTrue(provider.verify(CaptchaVerifyRequest.of(normal.id(), answer, "comment")).valid());
    }

    @Test
    void trajectoryAnalyzerDistinguishesHumanFromBot() {
        TrajectoryAnalyzer analyzer = new TrajectoryAnalyzer();

        // 机械匀速直线 + 固定间隔 + 零 Y 抖动 -> 拦截
        String botTrack = "0,0,0|20,0,50|40,0,100|60,0,150|80,0,200|100,0,250|120,0,300|140,0,350";
        TrajectoryAnalysisResult botResult = analyzer.analyze(TrajectoryAnalyzer.parseCompact(botTrack));
        assertFalse(botResult.human());

        // 人类加速-匀速-减速 + Y 轴微抖动 + 轻微回拉 -> 放行
        String humanTrack = "0,0,0|8,1,32|25,2,61|58,1,95|96,0,140|126,-1,198|144,-1,275|142,0,360";
        TrajectoryAnalysisResult humanResult = analyzer.analyze(TrajectoryAnalyzer.parseCompact(humanTrack));
        assertTrue(humanResult.human(), "Expected human trajectory to pass, got: " + humanResult);
        assertTrue(humanResult.score() >= 60);
    }

    @Test
    void svgSliderVerifiesPositionAndTrajectory() {
        SvgSliderConfig config = SvgSliderConfig.builder(SECRET)
                .tolerancePx(5)
                .requireTrajectory(true)
                .minSolveMillis(0)
                .build();
        SvgSliderCaptchaProvider slider = new SvgSliderCaptchaProvider(config);
        StatelessTokenCodec codec = new StatelessTokenCodec(SECRET, SvgSliderConfig.DEFAULT_DERIVATION_DOMAIN);

        CaptchaChallenge challenge = slider.issue(CaptchaIssueRequest.of("login", 2, 180));
        assertTrue(challenge.metadata().get("backgroundSvg").toString().contains("<svg "));
        assertTrue(challenge.metadata().get("pieceSvg").toString().contains("<svg "));

        int targetX = Integer.parseInt(
                codec.openEncrypted(SvgSliderCaptchaProvider.TOKEN_PREFIX, challenge.id(), 1024).split("\\|", -1)[4]);

        // 位置对但轨迹是机器人直线 -> 拒绝
        String botResp = "x=" + targetX + ";track=0,0,0|20,0,50|40,0,100|60,0,150|80,0,200|100,0,250|120,0,300";
        CaptchaVerifyResult botVerify = slider.verify(CaptchaVerifyRequest.of(challenge.id(), botResp, "login"));
        assertFalse(botVerify.valid());
        assertTrue(botVerify.reasonCode().startsWith("BOT_TRAJECTORY_"));

        // 位置在容差内 + 人类轨迹 -> 通过
        String humanResp = "x=" + (targetX + 3) + ";track=0,0,0|9,1,35|31,2,68|74,1,105|112,0,158|139,-1,225|145,-1,310|142,0,410";
        CaptchaVerifyResult ok = slider.verify(CaptchaVerifyRequest.of(challenge.id(), humanResp, "login"));
        assertTrue(ok.valid());
    }

    @Test
    void svgRotateVerifiesCircularAngleDistance() {
        SvgRotateConfig config = SvgRotateConfig.builder(SECRET)
                .toleranceDegrees(10)
                .minSolveMillis(0)
                .build();
        SvgRotateCaptchaProvider rotate = new SvgRotateCaptchaProvider(config);
        StatelessTokenCodec codec = new StatelessTokenCodec(SECRET, SvgRotateConfig.DEFAULT_DERIVATION_DOMAIN);

        CaptchaChallenge challenge = rotate.issue(CaptchaIssueRequest.of("register", 2, 180));
        assertTrue(challenge.metadata().get("svg").toString().contains("<svg "));
        int expectedAngle = Integer.parseInt(
                codec.openEncrypted(SvgRotateCaptchaProvider.TOKEN_PREFIX, challenge.id(), 1024).split("\\|", -1)[4]);

        assertFalse(rotate.verify(CaptchaVerifyRequest.of(challenge.id(), String.valueOf((expectedAngle + 90) % 360), "register")).valid());
        assertTrue(rotate.verify(CaptchaVerifyRequest.of(challenge.id(), String.valueOf((expectedAngle + 5) % 360), "register")).valid());
        assertEquals(2.0, SvgRotateCaptchaProvider.circularAngleDistance(359, 1));
    }

    @Test
    void turnstileAdapterVerifiesWithMockHttpClient() {
        TurnstileConfig config = TurnstileConfig.builder("site-key-1", "secret-key-1")
                .expectedHostname("example.com")
                .build();
        TurnstileCaptchaProvider turnstile = new TurnstileCaptchaProvider(
                config,
                (endpoint, form, timeout) -> "{\"success\":true,\"action\":\"checkout\",\"hostname\":\"example.com\"}",
                null);

        CaptchaChallenge issued = turnstile.issue(CaptchaIssueRequest.of("checkout", 1, 300));
        assertEquals("site-key-1", issued.metadata().get("siteKey"));

        CaptchaVerifyResult ok = turnstile.verify(CaptchaVerifyRequest.of(issued.id(), "cf-token-abc", "checkout"));
        assertTrue(ok.valid());

        CaptchaVerifyResult wrongScope = turnstile.verify(CaptchaVerifyRequest.of(issued.id(), "cf-token-abc", "login"));
        assertFalse(wrongScope.valid());
        assertEquals("SCOPE_MISMATCH", wrongScope.reasonCode());
    }

    @Test
    void adaptiveProviderRoutesByRiskScoreAndAutoDetectsOnVerify() {
        BatchPowCaptchaProvider batchPow = new BatchPowCaptchaProvider(
                BatchPowConfig.builder(SECRET).subChallengeBounds(2, 8, 2).bitsBounds(6, 12, 6).build());
        SvgSliderCaptchaProvider slider = new SvgSliderCaptchaProvider(
                SvgSliderConfig.builder(SECRET).requireTrajectory(false).minSolveMillis(0).build());
        SvgRotateCaptchaProvider rotate = new SvgRotateCaptchaProvider(
                SvgRotateConfig.builder(SECRET).minSolveMillis(0).build());

        AdaptiveCaptchaProvider adaptive = AdaptiveCaptchaProvider.builder()
                .register(batchPow)
                .register(slider)
                .register(rotate)
                .whenRiskAtMost(30, BatchPowCaptchaProvider.PROVIDER_ID)
                .whenRiskAtMost(70, SvgSliderCaptchaProvider.PROVIDER_ID)
                .fallbackProvider(SvgRotateCaptchaProvider.PROVIDER_ID)
                .build();

        CaptchaChallenge low = adaptive.issue(new CaptchaIssueRequest("login", null, 180, null,
                Map.of(CaptchaContextKeys.RISK_SCORE, 15)));
        assertEquals(BatchPowCaptchaProvider.PROVIDER_ID, low.providerId());
        String lowProof = solveBatchPow(low.id(), (int) low.metadata().get("count"), low.difficulty());
        assertTrue(adaptive.verify(CaptchaVerifyRequest.of(low.id(), lowProof, "login")).valid());

        CaptchaChallenge mid = adaptive.issue(new CaptchaIssueRequest("login", null, 180, null,
                Map.of(CaptchaContextKeys.RISK_SCORE, 55)));
        assertEquals(SvgSliderCaptchaProvider.PROVIDER_ID, mid.providerId());

        CaptchaChallenge high = adaptive.issue(new CaptchaIssueRequest("login", null, 180, null,
                Map.of(CaptchaContextKeys.RISK_SCORE, 90)));
        assertEquals(SvgRotateCaptchaProvider.PROVIDER_ID, high.providerId());
    }

    @Test
    void interactiveCaptchaCanRequirePowBeforeIssuingNewChallenge() {
        Set<String> powConsumed = new HashSet<>();
        PowCaptchaProvider pow = new PowCaptchaProvider(
                PowConfig.builder(SECRET).difficultyBounds(8, 20, 10).build(),
                (id, ttl) -> powConsumed.add(id));
        SvgSliderCaptchaProvider slider = new SvgSliderCaptchaProvider(
                SvgSliderConfig.builder(SECRET).requireTrajectory(false).minSolveMillis(0).build());

        NewCenturyCaptcha engine = NewCenturyCaptcha.builder()
                .register(pow)
                .register(slider)
                .defaultProvider(SvgSliderCaptchaProvider.PROVIDER_ID)
                // 配置：请求签发 svg-slider 之前，必须先完成一次难度 10 的 pow 验证
                .requireBeforeIssue(SvgSliderCaptchaProvider.PROVIDER_ID, PowCaptchaProvider.PROVIDER_ID, 10, 120)
                .build();

        // 1. 直接调用 tryIssue("svg-slider") 未携带前置 PoW -> 被拦截并自动下发所需 PoW 挑战
        CaptchaIssueResult denied = engine.tryIssue(SvgSliderCaptchaProvider.PROVIDER_ID, CaptchaIssueRequest.of("login", 2, 180));
        assertFalse(denied.allowed());
        assertEquals("PREREQUISITE_REQUIRED", denied.reasonCode());
        assertNotNull(denied.requiredChallenge());
        assertEquals(PowCaptchaProvider.PROVIDER_ID, denied.requiredChallenge().providerId());

        // 若直接调用 issue(...) 也会抛出携带 requiredChallenge 的 CaptchaGateException
        CaptchaGateException ex = assertThrows(CaptchaGateException.class,
                () -> engine.issue(SvgSliderCaptchaProvider.PROVIDER_ID, CaptchaIssueRequest.of("login", 2, 180)));
        assertEquals("PREREQUISITE_REQUIRED", ex.reasonCode());
        assertNotNull(ex.requiredChallenge());

        // 2. 完成前置 PoW 后携带 gateChallengeId + gateResponse 再次请求 -> 成功签发滑块挑战
        CaptchaChallenge gatePow = denied.requiredChallenge();
        String powProof = solveSinglePow(gatePow.id(), gatePow.difficulty());
        Map<String, Object> withGateProof = Map.of(
                CaptchaContextKeys.GATE_CHALLENGE_ID, gatePow.id(),
                CaptchaContextKeys.GATE_RESPONSE, powProof);

        CaptchaIssueResult allowed = engine.tryIssue(
                SvgSliderCaptchaProvider.PROVIDER_ID,
                new CaptchaIssueRequest("login", 2, 180, null, withGateProof));
        assertTrue(allowed.allowed());
        assertNotNull(allowed.challenge());
        assertEquals(SvgSliderCaptchaProvider.PROVIDER_ID, allowed.challenge().providerId());

        // 3. 复用同一个前置 PoW 试图再次刷取新滑块 -> 因 PoW 已消费被防重放拦截
        CaptchaIssueResult replayedGate = engine.tryIssue(
                SvgSliderCaptchaProvider.PROVIDER_ID,
                new CaptchaIssueRequest("login", 2, 180, null, withGateProof));
        assertFalse(replayedGate.allowed());
        assertEquals("PREREQUISITE_FAILED", replayedGate.reasonCode());
        assertNotNull(replayedGate.requiredChallenge());
    }

    @Test
    void customNodeInterceptorsHookIntoAllLifecycleStages() {
        PowCaptchaProvider pow = new PowCaptchaProvider(PowConfig.builder(SECRET).difficultyBounds(8, 20, 8).build());
        List<String> events = new ArrayList<>();
        AtomicInteger verifyCount = new AtomicInteger();

        CaptchaInterceptor auditAndCustomGate = new CaptchaInterceptor() {
            @Override
            public CaptchaChallenge afterIssue(CaptchaIssueContext context, CaptchaChallenge challenge) {
                events.add("afterIssue:" + context.providerId());
                Map<String, Object> merged = new LinkedHashMap<>(challenge.metadata());
                merged.put("audited", true);
                return new CaptchaChallenge(
                        challenge.providerId(), challenge.id(), challenge.scope(),
                        challenge.difficulty(), challenge.expiresAt(), merged);
            }

            @Override
            public CaptchaVerifyResult beforeVerify(CaptchaVerifyContext context) {
                events.add("beforeVerify:" + context.providerId());
                if ("blocked-client".equals(context.request().attributes().get("clientId"))) {
                    return CaptchaVerifyResult.fail("CUSTOM_NODE_BLOCKED", "自定义校验节点拦截");
                }
                return null;
            }

            @Override
            public CaptchaVerifyResult afterVerify(CaptchaVerifyContext context, CaptchaVerifyResult result) {
                events.add("afterVerify:" + result.reasonCode());
                verifyCount.incrementAndGet();
                return result;
            }
        };

        NewCenturyCaptcha engine = NewCenturyCaptcha.builder()
                .register(pow)
                .addInterceptor(auditAndCustomGate)
                .build();

        CaptchaChallenge ch = engine.issue(CaptchaIssueRequest.of("login", 8, 120));
        assertEquals(Boolean.TRUE, ch.metadata().get("audited"));

        // 被自定义 beforeVerify 节点短路拦截
        CaptchaVerifyResult blocked = engine.verify(new CaptchaVerifyRequest(
                ch.id(), "0", "login", true, Map.of("clientId", "blocked-client")));
        assertFalse(blocked.valid());
        assertEquals("CUSTOM_NODE_BLOCKED", blocked.reasonCode());

        // 正常放行
        String proof = solveSinglePow(ch.id(), ch.difficulty());
        CaptchaVerifyResult passed = engine.verify(CaptchaVerifyRequest.of(ch.id(), proof, "login"));
        assertTrue(passed.valid());
        assertEquals(2, verifyCount.get());
        assertEquals(List.of(
                "afterIssue:pow",
                "beforeVerify:pow", "afterVerify:CUSTOM_NODE_BLOCKED",
                "beforeVerify:pow", "afterVerify:OK"), events);
    }

    private static String solveSinglePow(String id, int difficulty) {
        for (long nonce = 0; nonce < 5_000_000L; nonce++) {
            String proof = Long.toString(nonce);
            byte[] digest = PowCaptchaProvider.sha256((id + ":" + proof).getBytes(StandardCharsets.UTF_8));
            if (PowCaptchaProvider.hasLeadingZeroBits(digest, difficulty)) {
                return proof;
            }
        }
        throw new AssertionError("Failed to solve PoW");
    }

    private static String solveBatchPow(String id, int count, int bits) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < count; i++) {
            if (i > 0) {
                sb.append(',');
            }
            boolean found = false;
            for (long nonce = 0; nonce < 5_000_000L; nonce++) {
                String p = Long.toString(nonce);
                byte[] digest = StatelessTokenCodec.sha256((id + ":" + i + ":" + p).getBytes(StandardCharsets.UTF_8));
                if (PowCaptchaProvider.hasLeadingZeroBits(digest, bits)) {
                    sb.append(p);
                    found = true;
                    break;
                }
            }
            if (!found) {
                throw new AssertionError("Failed to solve Batch PoW index " + i);
            }
        }
        return sb.toString();
    }
}
