package com.biliwind.captcha;

import com.biliwind.captcha.adaptive.AdaptiveCaptchaProvider;
import com.biliwind.captcha.coding.CodingCaptchaProvider;
import com.biliwind.captcha.coding.CodingConfig;
import com.biliwind.captcha.coding.CodingLanguage;
import com.biliwind.captcha.coding.CodingProgramGenerator;
import com.biliwind.captcha.coding.GeneratedCodeChallenge;
import com.biliwind.captcha.coding.TypingAnalysisResult;
import com.biliwind.captcha.coding.TypingBehaviorAnalyzer;
import com.biliwind.captcha.core.CaptchaContextKeys;
import com.biliwind.captcha.core.StatelessTokenCodec;
import com.biliwind.captcha.pow.PowCaptchaProvider;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Random;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

class CodingCaptchaProviderTest {

    private static final String SECRET = "new-century-captcha-coding-secret-0123456789";

    @Test
    void programGeneratorSupportsAllMainstreamLanguagesAndRunsFast() {
        CodingProgramGenerator generator = new CodingProgramGenerator(new Random(42L));

        for (CodingLanguage lang : CodingLanguage.values()) {
            GeneratedCodeChallenge generated = generator.generate(lang);
            assertEquals(lang, generated.language());
            assertNotNull(generated.code());
            assertFalse(generated.lines().isEmpty());
            assertTrue(generated.typoLineNumber() >= 1 && generated.typoLineNumber() <= generated.lines().size());
            assertEquals(generated.typoLine(), generated.lines().get(generated.typoLineNumber() - 1));
            assertNotEquals(generated.originalWord(), generated.typoWord());
            assertTrue(generated.typoLine().contains(generated.typoWord()));
            assertTrue(generated.code().contains(generated.typoLine()));
        }

        // 快速生成性能检查：1000 次生成应在极短时间内完成
        long startNs = System.nanoTime();
        for (int i = 0; i < 1000; i++) {
            GeneratedCodeChallenge c = generator.generate(List.of(CodingLanguage.values()));
            assertNotEquals(c.originalWord(), c.typoWord());
        }
        long elapsedMs = (System.nanoTime() - startNs) / 1_000_000L;
        assertTrue(elapsedMs < 1000L, "Generating 1000 coding challenges should be fast, took " + elapsedMs + "ms");
    }

    @Test
    void typingAnalyzerDistinguishesHumanBotAndForgedTimestamps() {
        TypingBehaviorAnalyzer analyzer = new TypingBehaviorAnalyzer();
        long serverIssued = 1_700_000_000_000L;
        int charCount = 36;

        // 1. 正常人类：阅读 2.5s + 打字 6.3s (~180ms/字) + 停顿 0.4s，服务端耗时 9.3s
        TypingAnalysisResult human = analyzer.analyze(
                serverIssued,
                serverIssued,
                serverIssued + 2500,
                serverIssued + 8800,
                serverIssued + 9200,
                serverIssued + 9300,
                charCount);
        assertFalse(human.botDetected());
        assertEquals(TypingAnalysisResult.RiskLevel.LOW, human.riskLevel());
        assertEquals(0, human.riskScore());
        assertTrue(human.reasons().isEmpty());

        // 2. 疑似快速/可疑行为：反应略快 + 较快打字 + 快速提交
        TypingAnalysisResult medium = analyzer.analyze(
                serverIssued,
                serverIssued,
                serverIssued + 600,
                serverIssued + 2100,
                serverIssued + 2160,
                serverIssued + 2200,
                charCount);
        assertFalse(medium.botDetected());
        assertEquals(TypingAnalysisResult.RiskLevel.MEDIUM, medium.riskLevel());

        // 3. 明显机器人（瞬时粘贴并提交）
        TypingAnalysisResult bot = analyzer.analyze(
                serverIssued,
                serverIssued,
                serverIssued + 80,
                serverIssued + 100,
                serverIssued + 110,
                serverIssued + 150,
                charCount);
        assertTrue(bot.botDetected());
        assertEquals(TypingAnalysisResult.RiskLevel.EXTREME, bot.riskLevel());
        assertTrue(bot.riskScore() >= 85);
        assertTrue(bot.reasons().contains("TYPING_INSTANT_OR_PASTE"));
        assertTrue(bot.reasons().contains("REACTION_INSTANT"));

        // 4. 伪造慢速时间戳（服务端真实耗时仅 300ms，客户端谎称耗时 10s）
        TypingAnalysisResult forged = analyzer.analyze(
                serverIssued,
                serverIssued,
                serverIssued + 2500,
                serverIssued + 9500,
                serverIssued + 10000,
                serverIssued + 300,
                charCount);
        assertTrue(forged.botDetected());
        assertTrue(forged.reasons().contains("TIMESTAMP_FORGED"));
        assertTrue(forged.reasons().contains("SERVER_ELAPSED_INSTANT"));

        // 5. 时间戳乱序（尾字时间早于首字时间）
        TypingAnalysisResult disordered = analyzer.analyze(
                serverIssued,
                serverIssued,
                serverIssued + 4000,
                serverIssued + 2000,
                serverIssued + 4500,
                serverIssued + 4600,
                charCount);
        assertTrue(disordered.botDetected());
        assertTrue(disordered.reasons().contains("TIMESTAMP_DISORDER"));
    }

    @Test
    void codingModeIgnoresLeadingSpacesAndIssuesRiskScaledBatchPow() {
        Set<String> consumed = new HashSet<>();
        CodingConfig config = CodingConfig.builder(SECRET)
                .lowRiskPow(2, 6)
                .mediumRiskPow(4, 7)
                .highRiskPow(6, 8)
                .extremeRiskPow(8, 9)
                .contextBindingKeys(CaptchaContextKeys.CLIENT_IP, CaptchaContextKeys.USER_AGENT)
                .build();
        CodingCaptchaProvider provider = new CodingCaptchaProvider(
                config,
                (id, ttl) -> consumed.add(id),
                new CodingProgramGenerator(new Random(7L)));

        Map<String, Object> ctx = Map.of(
                CaptchaContextKeys.CLIENT_IP, "203.0.113.55",
                CaptchaContextKeys.USER_AGENT, "CodingTest/1.0",
                CaptchaContextKeys.CODING_LANGUAGE, "java");

        // 模拟 10 秒前签发的挑战，便于模拟正常人类耗时
        long issuedSec = Instant.now().getEpochSecond() - 10;
        CaptchaChallenge challenge = provider.issue(new CaptchaIssueRequest("login", 2, 300, issuedSec, ctx));
        assertEquals(CodingCaptchaProvider.PROVIDER_ID, challenge.providerId());
        assertEquals("java", challenge.metadata().get("language"));
        assertTrue(challenge.id().startsWith(CodingCaptchaProvider.TOKEN_PREFIX + "."));

        String expectedLine = extractExpectedLine(challenge.id());

        // 错误内容或包含换行应拒绝（且不消耗重放令牌）
        CaptchaVerifyResult wrong = provider.verify(CodingCaptchaProvider.verifyRequest(
                challenge.id(), "not the right line", "login",
                issuedSec * 1000L, issuedSec * 1000L + 2000, issuedSec * 1000L + 8000, issuedSec * 1000L + 8500, ctx));
        assertFalse(wrong.valid());
        assertEquals("WRONG_ANSWER", wrong.reasonCode());

        CaptchaVerifyResult multiline = provider.verify(CodingCaptchaProvider.verifyRequest(
                challenge.id(), expectedLine + "\nextra", "login",
                issuedSec * 1000L, issuedSec * 1000L + 2000, issuedSec * 1000L + 8000, issuedSec * 1000L + 8500, ctx));
        assertFalse(multiline.valid());
        assertEquals("WRONG_ANSWER", multiline.reasonCode());

        // 不严格要求前导空格数量：增加任意空格与制表符均应匹配成功
        String answerWithDifferentIndent = "   \t   " + expectedLine;
        long issuedMs = issuedSec * 1000L;
        CaptchaVerifyResult stage1 = provider.verify(CodingCaptchaProvider.verifyRequest(
                challenge.id(),
                answerWithDifferentIndent,
                "login",
                issuedMs,
                issuedMs + 2200,
                issuedMs + 8200,
                issuedMs + 8800,
                ctx));

        assertFalse(stage1.valid());
        assertTrue(stage1.requiresSecondaryChallenge());
        assertEquals("SECONDARY_POW_REQUIRED", stage1.reasonCode());
        assertEquals(Boolean.FALSE, stage1.metadata().get("botDetected"));
        assertEquals("LOW", stage1.metadata().get("riskLevel"));

        CaptchaChallenge secondaryPow = stage1.nextChallenge();
        assertNotNull(secondaryPow);
        assertTrue(secondaryPow.id().startsWith(CodingCaptchaProvider.SECONDARY_POW_TOKEN_PREFIX + "."));
        assertEquals(2, secondaryPow.metadata().get("count"));
        assertEquals(6, secondaryPow.metadata().get("bitsPerChallenge"));

        // 阶段 1 重放应被拦截
        CaptchaVerifyResult replayStage1 = provider.verify(CodingCaptchaProvider.verifyRequest(
                challenge.id(), answerWithDifferentIndent, "login",
                issuedMs, issuedMs + 2200, issuedMs + 8200, issuedMs + 8800, ctx));
        assertFalse(replayStage1.valid());
        assertEquals("REPLAYED", replayStage1.reasonCode());

        // 阶段 2 上下文不匹配应拒绝
        String powProof = solveBatchPow(secondaryPow.id(), 2, 6);
        CaptchaVerifyResult badCtx = provider.verify(new CaptchaVerifyRequest(
                secondaryPow.id(), powProof, "login", true,
                Map.of(CaptchaContextKeys.CLIENT_IP, "198.51.100.9", CaptchaContextKeys.USER_AGENT, "Other")));
        assertFalse(badCtx.valid());
        assertEquals("CONTEXT_MISMATCH", badCtx.reasonCode());

        // 阶段 2 错误 proof 应拒绝
        CaptchaVerifyResult badProof = provider.verify(new CaptchaVerifyRequest(
                secondaryPow.id(), "0,invalid", "login", true, ctx));
        assertFalse(badProof.valid());
        assertEquals("INVALID_PROOF", badProof.reasonCode());

        // 阶段 2 正确 proof 通过
        CaptchaVerifyResult stage2 = provider.verify(new CaptchaVerifyRequest(
                secondaryPow.id(), powProof, "login", true, ctx));
        assertTrue(stage2.valid());
        assertEquals("OK", stage2.reasonCode());
        assertEquals("COMPLETED", stage2.metadata().get("stage"));

        // 阶段 2 重放应被拦截
        CaptchaVerifyResult replayStage2 = provider.verify(new CaptchaVerifyRequest(
                secondaryPow.id(), powProof, "login", true, ctx));
        assertFalse(replayStage2.valid());
        assertEquals("REPLAYED", replayStage2.reasonCode());
    }

    @Test
    void botSubmissionReceivesHigherDifficultySecondaryBatchPowAndWorksWithAdaptive() {
        CodingConfig config = CodingConfig.builder(SECRET)
                .lowRiskPow(2, 6)
                .mediumRiskPow(4, 7)
                .highRiskPow(6, 8)
                .extremeRiskPow(8, 9)
                .build();
        CodingCaptchaProvider coding = new CodingCaptchaProvider(
                config, null, new CodingProgramGenerator(new Random(99L)));

        AdaptiveCaptchaProvider adaptive = AdaptiveCaptchaProvider.builder()
                .register(coding)
                .fallbackProvider(CodingCaptchaProvider.PROVIDER_ID)
                .build();

        // 刚签发就瞬间提交（模拟机器人）
        CaptchaChallenge ch = adaptive.issue(CaptchaIssueRequest.of("register", 2, 300));
        String expectedLine = extractExpectedLine(ch.id());
        long issuedMs = (long) ch.metadata().get("issuedAtMillis");

        CaptchaVerifyResult stage1 = adaptive.verify(CodingCaptchaProvider.verifyRequest(
                ch.id(),
                expectedLine,
                "register",
                issuedMs,
                issuedMs + 50,
                issuedMs + 60,
                issuedMs + 70));

        assertFalse(stage1.valid());
        assertTrue(stage1.requiresSecondaryChallenge());
        assertEquals(Boolean.TRUE, stage1.metadata().get("botDetected"));
        assertEquals("EXTREME", stage1.metadata().get("riskLevel"));

        CaptchaChallenge hardPow = stage1.nextChallenge();
        assertNotNull(hardPow);
        assertEquals(8, hardPow.metadata().get("count"));
        assertEquals(9, hardPow.metadata().get("bitsPerChallenge"));

        // 通过 AdaptiveCaptchaProvider 自动识别 cpow1. 前缀完成二次校验
        String proof = solveBatchPow(hardPow.id(), 8, 9);
        CaptchaVerifyResult finalOk = adaptive.verify(CaptchaVerifyRequest.of(hardPow.id(), proof, "register"));
        assertTrue(finalOk.valid());
        assertEquals(Boolean.TRUE, finalOk.metadata().get("botDetected"));
    }

    @Test
    void languagePreferenceCannotOverrideTheConfiguredPool() {
        var provider = new CodingCaptchaProvider(CodingConfig.builder(SECRET)
                .allowedLanguages(CodingLanguage.JAVA).build());
        for (Object language : List.of("py", CodingLanguage.GO, "unknown")) {
            var challenge = provider.issue(new CaptchaIssueRequest("login", 2, 300, null,
                    Map.of(CaptchaContextKeys.CODING_LANGUAGE, language)));
            assertEquals("java", challenge.metadata().get("language"));
        }
    }

    @Test
    void bothStagesPreserveScopeAndCheckCanonicalTokens() {
        Set<String> used = new HashSet<>();
        var provider = new CodingCaptchaProvider(CodingConfig.builder(SECRET).extremeRiskPow(1, 4).build(),
                (id, ttl) -> used.add(id));
        for (String scope : List.of("报表.v2|导出", "", "a".repeat(512))) {
            var first = provider.issue(CaptchaIssueRequest.of(scope, 2, 300));
            String answer = extractExpectedLine(first.id());
            assertEquals("SCOPE_MISMATCH", provider.verify(CaptchaVerifyRequest.of(
                    first.id(), answer, "other")).reasonCode());
            assertEquals("WRONG_ANSWER", provider.verify(CaptchaVerifyRequest.of(
                    first.id(), answer + "\n".repeat(2048), scope)).reasonCode());
            var stage = provider.verify(CaptchaVerifyRequest.of(first.id(), answer, scope));
            assertTrue(stage.requiresSecondaryChallenge());
            assertEquals("EXTREME", stage.metadata().get("riskLevel"));
            assertEquals("INVALID_CHALLENGE", provider.verify(CaptchaVerifyRequest.of(
                    first.id() + "=", answer, scope)).reasonCode());
            String id = stage.nextChallenge().id();
            String proof = solveBatchPow(id, 1, 4);
            assertEquals("SCOPE_MISMATCH", provider.verify(CaptchaVerifyRequest.of(id, proof, "other")).reasonCode());
            assertEquals("INVALID_CHALLENGE", provider.verify(CaptchaVerifyRequest.of(id + "=", proof, scope)).reasonCode());
            var completed = provider.verify(CaptchaVerifyRequest.of(id, proof, scope));
            assertTrue(completed.valid());
            assertEquals(first.scope(), completed.scope());
        }
        assertThrows(IllegalArgumentException.class,
                () -> provider.issue(CaptchaIssueRequest.of("a".repeat(513), 2, 300)));
    }

    @Test
    void invalidTimesAndExpiredChallengesFailSafely() {
        var result = new TypingBehaviorAnalyzer().analyze(1000L, Long.MIN_VALUE, 100L, 200L, 300L, 8000L, 10);
        assertEquals(TypingAnalysisResult.RiskLevel.EXTREME, result.riskLevel());
        var provider = new CodingCaptchaProvider(CodingConfig.builder(SECRET).build());
        var expired = provider.issue(CaptchaIssueRequest.of("login", 2, 60, Instant.now().getEpochSecond() - 60));
        assertEquals("EXPIRED", provider.verify(CaptchaVerifyRequest.of(
                expired.id(), extractExpectedLine(expired.id()), "login")).reasonCode());
    }

    private static String extractExpectedLine(String challengeId) {
        StatelessTokenCodec codec = new StatelessTokenCodec(SECRET, CodingConfig.DEFAULT_DERIVATION_DOMAIN);
        String plain = codec.openEncrypted(CodingCaptchaProvider.TOKEN_PREFIX, challengeId, 2048);
        assertNotNull(plain);
        String encodedLine = plain.split("\\|", -1)[6];
        return new String(StatelessTokenCodec.decodeBase64Url(encodedLine), StandardCharsets.UTF_8);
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
