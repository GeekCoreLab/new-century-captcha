package com.biliwind.captcha.verification;

import com.biliwind.captcha.NewCenturyCaptcha;
import com.biliwind.captcha.adaptive.AdaptiveCaptchaProvider;
import com.biliwind.captcha.core.CaptchaContextKeys;
import com.biliwind.captcha.core.InMemoryReplayGuard;
import com.biliwind.captcha.core.StatelessTokenCodec;
import com.biliwind.captcha.pow.PowCaptchaProvider;
import com.biliwind.captcha.pow.PowConfig;
import com.biliwind.captcha.slider.SvgSliderCaptchaProvider;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaReplayGuard;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;
import com.biliwind.captcha.turnstile.TurnstileCaptchaProvider;
import com.biliwind.captcha.turnstile.TurnstileConfig;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneId;
import java.time.ZoneOffset;
import java.util.Map;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.IntStream;

import static org.junit.jupiter.api.Assertions.*;

class HumanVerificationProviderTest {
    private static final String SECRET = "test-only-human-verification-secret-0123456789";
    private static final String DOMAIN = "new-century-captcha/human-verification/v1";
    private static final String SCOPE = "export";
    private static final String OPERATION = "example.org/report/42";
    private static final String KEY_ID = "report-reader";
    private static final AutomationPolicy ALLOW = AutomationPolicy.ALLOW_VERIFIED;
    private static final Map<String, Object> CONTEXT = context("s1", OPERATION, 20);
    private static final Map<String, Object> HIGH = context("s1", OPERATION, 70);
    private final TestClock clock = new TestClock();
    private KeyPair keys;
    private HumanVerificationProvider provider;

    @BeforeEach
    void setup() throws GeneralSecurityException {
        keys = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        provider = new HumanVerificationProvider(builder(), clock);
    }

    private HumanVerificationProvider.Builder builder() {
        return HumanVerificationProvider.builder(SECRET, new InMemoryReplayGuard(128))
                .trustAutomation(KEY_ID, keys.getPublic(), SCOPE);
    }

    private static Map<String, Object> context(String session, String operation, int risk) {
        return Map.of(CaptchaContextKeys.SESSION_ID, session, CaptchaContextKeys.OPERATION_ID, operation,
                CaptchaContextKeys.RISK_SCORE, risk);
    }

    private static CaptchaIssueRequest issueRequest(Map<String, Object> attributes) {
        return new CaptchaIssueRequest(SCOPE, 2, 60, null, attributes);
    }

    private CaptchaChallenge issue() {
        return provider.issue(issueRequest(CONTEXT));
    }

    private String sign(CaptchaChallenge challenge) throws GeneralSecurityException {
        return AutomationProof.sign(KEY_ID, keys.getPrivate(), challenge.scope(), OPERATION, challenge.id());
    }

    private static CaptchaVerifyRequest submit(CaptchaChallenge challenge, String response, Object policy) {
        Map<String, Object> attrs = new java.util.HashMap<>(CONTEXT);
        if (policy != null) {
            attrs.put(CaptchaContextKeys.AUTOMATION_POLICY, policy);
        }
        return new CaptchaVerifyRequest(challenge.id(), response, challenge.scope(), true, attrs);
    }

    @Test
    void signedProgramNeedsAnExplicitServerPolicyAndAnAuthorizedScope() throws Exception {
        for (Object policy : new Object[] { null, AutomationPolicy.HUMAN_ONLY, "ALLOW_VERIFIED", true }) {
            CaptchaChallenge challenge = issue();
            String proof = sign(challenge);
            CaptchaVerifyResult denied = provider.verify(submit(challenge, proof, policy));
            assertFalse(denied.valid());
            assertEquals("AUTOMATION_NOT_ALLOWED", denied.reasonCode());
            assertEquals("VERIFIED_AUTOMATION", denied.metadata().get("actor"));
            assertEquals("REPLAYED", provider.verify(submit(challenge, proof, ALLOW)).reasonCode());
        }
        CaptchaChallenge other = provider.issue(new CaptchaIssueRequest("delete", 2, 60, null, CONTEXT));
        assertEquals("AUTOMATION_NOT_ALLOWED", provider.verify(submit(other, sign(other), ALLOW)).reasonCode());
        CaptchaChallenge challenge = issue();
        CaptchaVerifyResult ok = provider.verify(submit(challenge, sign(challenge), ALLOW));
        assertTrue(ok.valid());
        assertEquals(Map.of("actor", "VERIFIED_AUTOMATION", "automationId", KEY_ID), ok.metadata());
        assertEquals(challenge.expiresAt(), ok.expiresAt());
    }

    @Test
    void invalidProofsNeverFallThroughToHumanFlow() throws Exception {
        KeyPair other = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        CaptchaChallenge wrongKey = issue();
        CaptchaChallenge wrongOperation = issue();
        CaptchaChallenge unknown = issue();
        for (CaptchaVerifyRequest request : new CaptchaVerifyRequest[] {
                submit(wrongKey, AutomationProof.sign(KEY_ID, other.getPrivate(), SCOPE, OPERATION, wrongKey.id()), ALLOW),
                submit(wrongOperation, AutomationProof.sign(KEY_ID, keys.getPrivate(), SCOPE, "different", wrongOperation.id()), ALLOW),
                submit(unknown, AutomationProof.sign("unknown", keys.getPrivate(), SCOPE, OPERATION, unknown.id()), ALLOW),
                submit(issue(), sign(issue()), ALLOW), submit(issue(), "auto1.report-reader.malformed", ALLOW) }) {
            CaptchaVerifyResult result = provider.verify(request);
            assertEquals("INVALID_AUTOMATION_PROOF", result.reasonCode());
            assertEquals("UNKNOWN", result.metadata().get("actor"));
            assertFalse(result.requiresSecondaryChallenge());
            assertEquals("REPLAYED", provider.verify(request).reasonCode());
        }
    }

    @Test
    void scopeSessionOperationAndExpiryAreMandatory() throws Exception {
        CaptchaChallenge challenge = issue();
        String proof = sign(challenge);
        for (Map<String, Object> attributes : java.util.List.of(context("s2", OPERATION, 20), context("s1", "other", 20))) {
            assertEquals("CONTEXT_MISMATCH", provider.verify(new CaptchaVerifyRequest(challenge.id(), proof,
                    SCOPE, true, attributes)).reasonCode());
        }
        assertEquals("CONTEXT_MISMATCH", provider.verify(new CaptchaVerifyRequest(challenge.id(), proof,
                "different", true, CONTEXT)).reasonCode());
        assertEquals("INVALID_CONTEXT", provider.verify(new CaptchaVerifyRequest(challenge.id(), proof,
                SCOPE, false, CONTEXT)).reasonCode());
        assertEquals("INVALID_CHALLENGE", provider.verify(new CaptchaVerifyRequest(challenge.id() + "!", proof,
                SCOPE, true, CONTEXT)).reasonCode());
        clock.now = Instant.ofEpochSecond(challenge.expiresAt());
        assertEquals("EXPIRED", provider.verify(submit(challenge, proof, ALLOW)).reasonCode());
    }

    @Test
    void concurrentSubmissionsOnlyAllowOneAction() throws Exception {
        CaptchaChallenge challenge = issue();
        CaptchaVerifyRequest request = submit(challenge, sign(challenge), ALLOW);
        long allowed = IntStream.range(0, 64).parallel().filter(i -> provider.verify(request).valid()).count();
        assertEquals(1, allowed);
    }

    @Test
    void strictSliderChecksPositionTimingAndBehavior() {
        CaptchaChallenge fast = issue();
        assertEquals("TOO_FAST", provider.verify(submit(fast, answer(fast), null)).reasonCode());
        CaptchaChallenge normal = issue();
        CaptchaChallenge mismatch = issue();
        CaptchaChallenge future = issue();
        CaptchaChallenge mechanical = issue();
        clock.advance(500);
        CaptchaVerifyResult ok = provider.verify(submit(normal, answer(normal), null));
        assertTrue(ok.valid());
        assertEquals("LIKELY_HUMAN", ok.metadata().get("actor"));
        assertEquals(false, ok.metadata().get("stepUpPassed"));
        assertEquals("REPLAYED", provider.verify(submit(normal, answer(normal), null)).reasonCode());
        assertEquals("INCONSISTENT_TRAJECTORY", provider.verify(submit(mismatch,
                answer(mismatch) + "|0,0,490", null)).reasonCode());
        assertEquals("INCONSISTENT_TRAJECTORY", provider.verify(submit(future,
                answer(future).replace(",410", ",510"), null)).reasonCode());
        int x = target(mechanical);
        StringBuilder straight = new StringBuilder("x=" + x + ";track=0,0,0");
        for (int i = 1; i <= 8; i++) {
            straight.append('|').append(x * i / 8.0).append(",0,").append(50 * i);
        }
        CaptchaVerifyResult blocked = provider.verify(submit(mechanical, straight.toString(), ALLOW));
        assertFalse(blocked.valid());
        assertEquals("SUSPECTED_AUTOMATION", blocked.metadata().get("actor"));
    }

    @Test
    void highRiskCannotBeDowngradedOrSatisfiedWithAutomationInSecondStage() throws Exception {
        AtomicInteger checks = new AtomicInteger();
        provider = new HumanVerificationProvider(builder().userVerification((session, scope, operation, nonce, proof) -> {
            checks.incrementAndGet();
            assertEquals("s1", session);
            assertEquals(SCOPE, scope);
            assertEquals(OPERATION, operation);
            return proof.equals("test-assertion-" + nonce);
        }), clock);
        CaptchaChallenge highAtIssue = provider.issue(issueRequest(HIGH));
        CaptchaChallenge highAtVerify = issue();
        clock.advance(500);
        CaptchaVerifyResult step1 = provider.verify(submit(highAtIssue, answer(highAtIssue), null));
        assertTrue(step1.requiresSecondaryChallenge());
        CaptchaChallenge next = step1.nextChallenge();
        assertEquals(highAtIssue.expiresAt(), next.expiresAt());
        assertEquals("USER_VERIFICATION", next.metadata().get("stage"));
        String proof = "test-assertion-" + next.metadata().get("challenge");
        CaptchaVerifyResult verified = provider.verify(submit(next, proof, null));
        assertTrue(verified.valid());
        assertEquals(true, verified.metadata().get("stepUpPassed"));
        assertEquals("REPLAYED", provider.verify(submit(next, proof, null)).reasonCode());
        CaptchaChallenge second = provider.verify(new CaptchaVerifyRequest(highAtVerify.id(), answer(highAtVerify),
                SCOPE, true, HIGH)).nextChallenge();
        assertNotNull(second);
        assertEquals("USER_VERIFICATION_FAILED", provider.verify(submit(second, sign(second), ALLOW)).reasonCode());
        assertEquals(1, checks.get());
    }

    @Test
    void marginalTrackNeedsIndependentEvidenceEvenAtLowServerRisk() {
        provider = new HumanVerificationProvider(builder().userVerification((s, a, op, n, proof) -> false), clock);
        CaptchaChallenge first = issue();
        clock.advance(500);
        String lowJitter = answer(first).replaceAll(",-?[12],", ",0,");
        CaptchaVerifyResult result = provider.verify(submit(first, lowJitter, null));
        assertTrue(result.requiresSecondaryChallenge());
        assertTrue((int) result.metadata().get("trajectoryScore") < 80);
        assertEquals("USER_VERIFICATION_FAILED", provider.verify(submit(result.nextChallenge(), "bad", null)).reasonCode());
    }

    @Test
    void turnstileStepUpRequiresBoundDataActionAndHostname() {
        TurnstileConfig config = TurnstileConfig.builder("site", "server").expectedHostname("example.org").build();
        AtomicReference<String> body = new AtomicReference<>();
        TurnstileCaptchaProvider turnstile = new TurnstileCaptchaProvider(config, (endpoint, form, timeout) -> {
            assertEquals("widget-token", form.get("response"));
            return body.get();
        }, null);
        UserVerification verifier = turnstile.asUserVerification();
        provider = new HumanVerificationProvider(builder().stepUpAt(0).userVerification(verifier), clock);
        CaptchaChallenge first = issue();
        clock.advance(500);
        CaptchaChallenge second = provider.verify(submit(first, answer(first), null)).nextChallenge();
        String nonce = (String) second.metadata().get("challenge");
        String success = """
                {"success":true,"hostname":"example.org","action":"human_verification","cdata":"%s"}
                """.formatted(nonce);
        for (String invalid : new String[] { success.replace(nonce, "other"), success.replace("action", "absent"),
                success.replace("example.org", "other.org"), success.replace("true", "false"), "" }) {
            body.set(invalid);
            assertFalse(verifier.verify("s1", SCOPE, OPERATION, nonce, "widget-token"));
        }
        body.set(success);
        assertTrue(provider.verify(submit(second, "widget-token", null)).valid());
        UserVerification timedOut = new TurnstileCaptchaProvider(config, (endpoint, form, timeout) -> {
            throw new java.net.http.HttpTimeoutException("Timeout");
        }, null).asUserVerification();
        assertFalse(timedOut.verify("s1", SCOPE, OPERATION, nonce, "widget-token"));
        assertThrows(IllegalStateException.class, () -> new TurnstileCaptchaProvider(
                TurnstileConfig.builder("site", "server").build()).asUserVerification());
    }

    @Test
    void stepUpDoesNotExtendLifetimeAndRejectsLateOrUnavailableResults() {
        for (boolean late : new boolean[] { true, false }) {
            provider = new HumanVerificationProvider(builder().stepUpAt(0).userVerification((s, a, op, n, proof) -> {
                if (!late) {
                    throw new IllegalStateException("test upstream failure");
                }
                clock.advance(60_000);
                return true;
            }), clock);
            CaptchaChallenge first = issue();
            clock.advance(500);
            CaptchaChallenge second = provider.verify(submit(first, answer(first), null)).nextChallenge();
            assertEquals(late ? "EXPIRED" : "USER_VERIFICATION_UNAVAILABLE",
                    provider.verify(submit(second, "assertion", null)).reasonCode());
        }
    }

    @Test
    void dependencyFailuresDenyAccess() throws Exception {
        CaptchaChallenge high = provider.issue(issueRequest(HIGH));
        clock.advance(500);
        assertEquals("USER_VERIFICATION_UNAVAILABLE", provider.verify(submit(high, answer(high), null)).reasonCode());
        provider = HumanVerificationProvider.builder(SECRET, (key, ttl) -> { throw new IllegalStateException(); }).build();
        CaptchaChallenge challenge = issue();
        assertEquals("REPLAY_GUARD_UNAVAILABLE", provider.verify(submit(challenge, sign(challenge), ALLOW)).reasonCode());
    }

    @Test
    void integrationWithEngineAndAdaptiveRouting() throws Exception {
        AdaptiveCaptchaProvider adaptive = AdaptiveCaptchaProvider.builder()
                .register(new PowCaptchaProvider(PowConfig.builder(SECRET).build()))
                .register(provider).whenRiskAtMost(100, provider.id()).build();
        NewCenturyCaptcha engine = NewCenturyCaptcha.builder().register(adaptive).build();
        CaptchaChallenge challenge = engine.issue(issueRequest(CONTEXT));
        assertEquals(provider.id(), challenge.providerId());
        assertTrue(engine.verify(submit(challenge, sign(challenge), ALLOW)).valid());
    }

    @Test
    void rejectsUnsafeConfigurationAndMissingFields() {
        assertThrows(IllegalArgumentException.class, () -> HumanVerificationProvider.builder(SECRET, CaptchaReplayGuard.NOOP));
        assertThrows(IllegalArgumentException.class, () -> HumanVerificationProvider.builder("weak", new InMemoryReplayGuard(10)));
        assertThrows(IllegalArgumentException.class, () -> builder().trustAutomation(KEY_ID, keys.getPublic(), "other"));
        assertThrows(IllegalArgumentException.class, () -> builder().trustAutomation("other", keys.getPublic()));
        assertThrows(IllegalArgumentException.class, () -> provider.issue(issueRequest(Map.of())));
        assertThrows(IllegalArgumentException.class, () -> provider.issue(issueRequest(context("s1", OPERATION, 101))));
    }

    // 用测试服务端密钥读取随机题目，构造与题目匹配的交互样本。
    private int target(CaptchaChallenge challenge) {
        String inner = new StatelessTokenCodec(SECRET, DOMAIN)
                .openEncrypted(HumanVerificationProvider.TOKEN_PREFIX, challenge.id(), 2048).split("\\|")[4];
        String puzzle = new StatelessTokenCodec(SECRET, DOMAIN + "/slider")
                .openEncrypted(SvgSliderCaptchaProvider.TOKEN_PREFIX, inner, 1024);
        return Integer.parseInt(puzzle.split("\\|")[4]);
    }

    private String answer(CaptchaChallenge challenge) {
        int x = target(challenge);
        return "x=" + x + ";track=0,0,0|" + x / 15 + ",1,35|" + x / 5 + ",2,68|" + x / 2 + ",1,105|"
                + x * 4 / 5 + ",0,158|" + (x - 3) + ",-1,225|" + (x + 2) + ",-1,310|" + x + ",0,410";
    }

    private static final class TestClock extends Clock {
        private Instant now = Instant.ofEpochSecond(1_800_000_000L);
        void advance(long millis) { now = now.plusMillis(millis); }
        @Override public ZoneId getZone() { return ZoneOffset.UTC; }
        @Override public Clock withZone(ZoneId zone) { return Clock.fixed(now, zone); }
        @Override public Instant instant() { return now; }
    }
}
