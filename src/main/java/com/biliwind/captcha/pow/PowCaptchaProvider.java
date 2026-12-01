package com.biliwind.captcha.pow;

import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaProvider;
import com.biliwind.captcha.spi.CaptchaReplayGuard;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;

import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.Base64;
import java.util.Map;
import java.util.Objects;

/**
 * 新世纪验证码内置的无状态 HMAC-SHA256 工作量证明（PoW）验证器。
 *
 * <p>兼容 v1（无作用域）与 v2（带 scope 作用域）令牌格式：</p>
 * <ul>
 *     <li>{@code v1.<issuedAt>.<ttl>.<difficulty>.<nonce>.<hmac>}</li>
 *     <li>{@code v2.<scope>.<issuedAt>.<ttl>.<difficulty>.<nonce>.<hmac>}</li>
 * </ul>
 */
public final class PowCaptchaProvider implements CaptchaProvider {

    public static final String PROVIDER_ID = "pow";
    public static final String VERSION_V1 = "v1";
    public static final String VERSION_V2 = "v2";

    private static final int MAX_ID_LENGTH = 512;
    private static final int NONCE_BYTES = 16;
    private static final int DIGEST_BYTES = 32;
    private static final int MAX_PROOF_LENGTH = 16;

    private final PowConfig config;
    private final byte[] signingKey;
    private final CaptchaReplayGuard replayGuard;
    private final SecureRandom random = new SecureRandom();

    public PowCaptchaProvider(PowConfig config) {
        this(config, CaptchaReplayGuard.NOOP);
    }

    public PowCaptchaProvider(PowConfig config, CaptchaReplayGuard replayGuard) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.replayGuard = replayGuard == null ? CaptchaReplayGuard.NOOP : replayGuard;
        this.signingKey = hmac(
                config.secret().getBytes(StandardCharsets.UTF_8),
                config.derivationDomain().getBytes(StandardCharsets.UTF_8));
    }

    @Override
    public String id() {
        return PROVIDER_ID;
    }

    @Override
    public String displayName() {
        return "Proof-of-Work";
    }

    @Override
    public CaptchaChallenge issue(CaptchaIssueRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        long issuedAt = request.issuedAtEpochSeconds() != null
                ? request.issuedAtEpochSeconds()
                : Instant.now().getEpochSecond();
        int ttlSeconds = clampTtl(request.ttlSeconds() != null ? request.ttlSeconds() : config.defaultTtlSeconds());
        int difficulty = clampDifficulty(request.difficulty() != null ? request.difficulty() : config.defaultDifficulty());

        byte[] nonce = new byte[NONCE_BYTES];
        random.nextBytes(nonce);

        String scope = hasText(request.scope()) ? request.scope().trim() : null;
        String payload = scope == null
                ? VERSION_V1 + "." + issuedAt + "." + ttlSeconds + "." + difficulty + "." + encode(nonce)
                : VERSION_V2 + "." + scope + "." + issuedAt + "." + ttlSeconds + "." + difficulty + "." + encode(nonce);
        String id = payload + "." + encode(hmac(signingKey, payload.getBytes(StandardCharsets.UTF_8)));

        return new CaptchaChallenge(
                PROVIDER_ID,
                id,
                scope,
                difficulty,
                issuedAt + ttlSeconds,
                Map.of("algorithm", "SHA-256", "version", scope == null ? VERSION_V1 : VERSION_V2));
    }

    @Override
    public CaptchaVerifyResult verify(CaptchaVerifyRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        ChallengeParts parts = parse(request.challengeId());
        if (parts == null) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "请先完成安全校验");
        }
        if (hasText(request.expectedScope()) && !request.expectedScope().trim().equals(parts.scope())) {
            return CaptchaVerifyResult.fail("SCOPE_MISMATCH", "安全校验场景不匹配，请重试");
        }
        long now = Instant.now().getEpochSecond();
        if (parts.issuedAt() > now + config.maxClockSkewSeconds() || now > parts.expiresAt()) {
            return CaptchaVerifyResult.fail("EXPIRED", "安全校验已过期，请重新提交");
        }
        if (!validProof(request.challengeId(), request.response(), parts.difficulty())) {
            return CaptchaVerifyResult.fail("INVALID_PROOF", "安全校验未通过，请重试");
        }
        if (request.markUsed()) {
            long remaining = parts.expiresAt() - now;
            if (remaining > 0 && !replayGuard.markOnce(request.challengeId(), remaining)) {
                return CaptchaVerifyResult.fail("REPLAYED", "安全校验已失效，请重新提交");
            }
        }
        return CaptchaVerifyResult.ok(parts.scope(), parts.difficulty(), parts.expiresAt());
    }

    public int clampDifficulty(int difficulty) {
        return Math.max(config.minDifficulty(), Math.min(config.maxDifficulty(), difficulty));
    }

    public int clampTtl(int ttlSeconds) {
        return Math.max(config.minTtlSeconds(), Math.min(config.maxTtlSeconds(), ttlSeconds));
    }

    public static boolean hasLeadingZeroBits(byte[] digest, int bits) {
        if (digest == null || bits < 0 || digest.length * 8 < bits) {
            return false;
        }
        int fullBytes = bits / 8;
        for (int index = 0; index < fullBytes; index++) {
            if (digest[index] != 0) {
                return false;
            }
        }
        int remainingBits = bits % 8;
        if (remainingBits == 0) {
            return true;
        }
        int mask = 0xFF << (8 - remainingBits);
        return (digest[fullBytes] & 0xFF & mask) == 0;
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to compute SHA-256 digest", exception);
        }
    }

    private ChallengeParts parse(String id) {
        if (id == null || id.isEmpty() || id.length() > MAX_ID_LENGTH) {
            return null;
        }
        String[] parts = id.split("\\.", -1);
        if (parts.length == 6 && VERSION_V1.equals(parts[0])) {
            return parsePayload(null, parts[1], parts[2], parts[3], parts[4], parts[5],
                    String.join(".", parts[0], parts[1], parts[2], parts[3], parts[4]));
        }
        if (parts.length == 7 && VERSION_V2.equals(parts[0])) {
            if (!hasText(parts[1]) || parts[1].length() > 32) {
                return null;
            }
            return parsePayload(parts[1], parts[2], parts[3], parts[4], parts[5], parts[6],
                    String.join(".", parts[0], parts[1], parts[2], parts[3], parts[4], parts[5]));
        }
        return null;
    }

    private ChallengeParts parsePayload(String scope, String issuedAtRaw, String ttlRaw,
                                        String difficultyRaw, String nonceRaw, String signatureRaw,
                                        String payload) {
        long issuedAt;
        int ttlSeconds;
        int difficulty;
        try {
            issuedAt = Long.parseLong(issuedAtRaw);
            ttlSeconds = Integer.parseInt(ttlRaw);
            difficulty = Integer.parseInt(difficultyRaw);
        } catch (NumberFormatException exception) {
            return null;
        }
        if (issuedAt <= 0
                || ttlSeconds < config.minTtlSeconds() || ttlSeconds > config.maxTtlSeconds()
                || difficulty < config.minDifficulty() || difficulty > config.maxDifficulty()) {
            return null;
        }
        byte[] nonce = decode(nonceRaw);
        if (nonce == null || nonce.length != NONCE_BYTES) {
            return null;
        }
        byte[] signature = decode(signatureRaw);
        if (signature == null || signature.length != DIGEST_BYTES) {
            return null;
        }
        byte[] expectedSig = hmac(signingKey, payload.getBytes(StandardCharsets.UTF_8));
        if (!MessageDigest.isEqual(signature, expectedSig)) {
            return null;
        }
        return new ChallengeParts(scope, issuedAt, difficulty, issuedAt + ttlSeconds);
    }

    private static boolean validProof(String id, String proof, int difficulty) {
        if (proof == null || proof.isEmpty() || proof.length() > MAX_PROOF_LENGTH) {
            return false;
        }
        for (int index = 0; index < proof.length(); index++) {
            char current = proof.charAt(index);
            if (current < '0' || current > '9') {
                return false;
            }
        }
        byte[] digest = sha256((id + ":" + proof).getBytes(StandardCharsets.UTF_8));
        return hasLeadingZeroBits(digest, difficulty);
    }

    private static byte[] hmac(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception exception) {
            throw new IllegalStateException("Unable to compute HMAC-SHA256", exception);
        }
    }

    private static String encode(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    private static byte[] decode(String value) {
        try {
            return Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException exception) {
            return null;
        }
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private record ChallengeParts(String scope, long issuedAt, int difficulty, long expiresAt) {
    }
}
