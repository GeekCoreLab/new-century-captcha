package com.biliwind.captcha;

import com.biliwind.captcha.pow.PowCaptchaProvider;
import com.biliwind.captcha.pow.PowConfig;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;
import org.junit.jupiter.api.Test;

import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

class NewCenturyCaptchaTest {

    private static final String SECRET = "new-century-captcha-test-secret-0123456789";

    @Test
    void issuesAndVerifiesPowChallengeWithReplayProtection() {
        Set<String> consumed = new HashSet<>();
        PowCaptchaProvider pow = new PowCaptchaProvider(
                PowConfig.builder(SECRET).build(),
                (id, ttl) -> consumed.add(id));
        NewCenturyCaptcha engine = NewCenturyCaptcha.builder()
                .register(pow)
                .defaultProvider(PowCaptchaProvider.PROVIDER_ID)
                .build();

        CaptchaChallenge challenge = engine.issue(CaptchaIssueRequest.of("login", 12, 300));
        assertEquals("pow", challenge.providerId());
        assertEquals("login", challenge.scope());
        assertTrue(challenge.id().startsWith("v2.login."));

        String proof = solve(challenge.id(), challenge.difficulty());
        CaptchaVerifyResult first = engine.verify(CaptchaVerifyRequest.of(challenge.id(), proof, "login"));
        assertTrue(first.valid());
        assertEquals(12, first.difficulty());

        CaptchaVerifyResult replay = engine.verify(CaptchaVerifyRequest.of(challenge.id(), proof, "login"));
        assertFalse(replay.valid());
        assertEquals("REPLAYED", replay.reasonCode());
    }

    @Test
    void rejectsWrongScopeAndExpiredChallenge() {
        PowCaptchaProvider pow = new PowCaptchaProvider(PowConfig.builder(SECRET).build());
        NewCenturyCaptcha engine = NewCenturyCaptcha.builder().register(pow).build();

        CaptchaChallenge scoped = engine.issue(CaptchaIssueRequest.of("register", 12, 300));
        String proof = solve(scoped.id(), scoped.difficulty());
        CaptchaVerifyResult wrongScope = engine.verify(CaptchaVerifyRequest.of(scoped.id(), proof, "login"));
        assertFalse(wrongScope.valid());
        assertEquals("SCOPE_MISMATCH", wrongScope.reasonCode());

        CaptchaChallenge expired = engine.issue(CaptchaIssueRequest.of("login", 12, 300, Instant.now().getEpochSecond() - 600));
        CaptchaVerifyResult expiredResult = engine.verify(CaptchaVerifyRequest.of(expired.id(), "0", "login"));
        assertFalse(expiredResult.valid());
        assertEquals("EXPIRED", expiredResult.reasonCode());
    }

    private static String solve(String id, int difficulty) {
        for (long nonce = 0; nonce < 5_000_000L; nonce++) {
            String proof = Long.toString(nonce);
            byte[] digest = PowCaptchaProvider.sha256((id + ":" + proof).getBytes(StandardCharsets.UTF_8));
            if (PowCaptchaProvider.hasLeadingZeroBits(digest, difficulty)) {
                return proof;
            }
        }
        throw new AssertionError("Failed to solve PoW in test budget");
    }
}
