package com.biliwind.captcha.pow;

import com.biliwind.captcha.core.StatelessTokenCodec;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaProvider;
import com.biliwind.captcha.spi.CaptchaReplayGuard;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * 批量子题无状态 PoW 验证器（类似 Cap.js / ALTCHA 思路）。
 *
 * <p>每个子题 {@code i ∈ [0, count - 1]} 需要客户端找到非负十进制整数 {@code nonce_i}，
 * 使得 {@code SHA-256(challengeId + ":" + i + ":" + nonce_i)} 具有至少 {@code bits} 位前导零。
 * 客户端提交的 {@code response} 为逗号分隔的 nonce 列表：{@code n0,n1,...,n_{count-1}}。</p>
 *
 * <p>签发参数说明：
 * <ul>
 *     <li>{@code request.difficulty()} 控制单子题前导零位数 {@code bits}；</li>
 *     <li>{@code request.attributes().get("count")} 可选覆写子题数量 {@code count}。</li>
 * </ul>
 */
public final class BatchPowCaptchaProvider implements CaptchaProvider {

    public static final String PROVIDER_ID = "batch-pow";
    public static final String TOKEN_PREFIX = "bpow1";

    private static final int NONCE_BYTES = 16;
    private static final int MAX_ID_LENGTH = 768;
    private static final int MAX_SINGLE_PROOF_LENGTH = 16;

    private final BatchPowConfig config;
    private final StatelessTokenCodec codec;
    private final CaptchaReplayGuard replayGuard;
    private final SecureRandom random = new SecureRandom();

    public BatchPowCaptchaProvider(BatchPowConfig config) {
        this(config, CaptchaReplayGuard.NOOP);
    }

    public BatchPowCaptchaProvider(BatchPowConfig config, CaptchaReplayGuard replayGuard) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.codec = new StatelessTokenCodec(config.secret(), config.derivationDomain());
        this.replayGuard = replayGuard == null ? CaptchaReplayGuard.NOOP : replayGuard;
    }

    @Override
    public String id() {
        return PROVIDER_ID;
    }

    @Override
    public String displayName() {
        return "Batch Proof-of-Work";
    }

    @Override
    public CaptchaChallenge issue(CaptchaIssueRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        long issuedAt = request.issuedAtEpochSeconds() != null
                ? request.issuedAtEpochSeconds()
                : Instant.now().getEpochSecond();
        int ttl = clampTtl(request.ttlSeconds() != null ? request.ttlSeconds() : config.defaultTtlSeconds());
        int bits = clampBits(request.difficulty() != null ? request.difficulty() : config.defaultBitsPerChallenge());
        int count = clampCount(extractInt(request.attributes(), "count", config.defaultSubChallenges()));
        String scope = hasText(request.scope()) ? request.scope().trim() : "";
        String ctxHash = codec.computeContextDigest(request.attributes(), config.contextBindingKeys());

        byte[] salt = new byte[NONCE_BYTES];
        random.nextBytes(salt);

        String payload = TOKEN_PREFIX + "." + scope + "." + issuedAt + "." + ttl + "." + count + "." + bits
                + "." + ctxHash + "." + StatelessTokenCodec.encodeBase64Url(salt);
        String id = payload + "." + codec.sign(payload);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("algorithm", "SHA-256-BATCH");
        metadata.put("count", count);
        metadata.put("bitsPerChallenge", bits);
        metadata.put("separator", ",");

        return new CaptchaChallenge(
                PROVIDER_ID,
                id,
                scope.isEmpty() ? null : scope,
                bits,
                issuedAt + ttl,
                metadata);
    }

    @Override
    public CaptchaVerifyResult verify(CaptchaVerifyRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        TokenParts parts = parse(request.challengeId());
        if (parts == null) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的批量安全校验挑战");
        }
        if (hasText(request.expectedScope()) && !request.expectedScope().trim().equals(parts.scope())) {
            return CaptchaVerifyResult.fail("SCOPE_MISMATCH", "安全校验场景不匹配");
        }
        if (!parts.contextHash().isEmpty()) {
            String actualCtx = codec.computeContextDigest(request.attributes(), config.contextBindingKeys());
            if (!StatelessTokenCodec.constantTimeEquals(parts.contextHash(), actualCtx)) {
                return CaptchaVerifyResult.fail("CONTEXT_MISMATCH", "校验上下文不匹配");
            }
        }
        long now = Instant.now().getEpochSecond();
        if (parts.issuedAt() > now + config.maxClockSkewSeconds() || now > parts.expiresAt()) {
            return CaptchaVerifyResult.fail("EXPIRED", "安全校验已过期，请重新提交");
        }
        if (!verifyAllProofs(request.challengeId(), request.response(), parts.count(), parts.bits())) {
            return CaptchaVerifyResult.fail("INVALID_PROOF", "批量工作量证明未通过");
        }
        if (request.markUsed()) {
            long remaining = parts.expiresAt() - now;
            if (remaining > 0 && !replayGuard.markOnce(request.challengeId(), remaining)) {
                return CaptchaVerifyResult.fail("REPLAYED", "安全校验已失效，请重新提交");
            }
        }
        return CaptchaVerifyResult.ok(
                parts.scope().isEmpty() ? null : parts.scope(),
                parts.bits(),
                parts.expiresAt());
    }

    private boolean verifyAllProofs(String challengeId, String response, int count, int bits) {
        if (response == null || response.isEmpty()) {
            return false;
        }
        String[] proofs = response.split(",", -1);
        if (proofs.length != count) {
            return false;
        }
        for (int i = 0; i < count; i++) {
            String proof = proofs[i].trim();
            if (proof.isEmpty() || proof.length() > MAX_SINGLE_PROOF_LENGTH || !isDigits(proof)) {
                return false;
            }
            byte[] digest = StatelessTokenCodec.sha256(
                    (challengeId + ":" + i + ":" + proof).getBytes(StandardCharsets.UTF_8));
            if (!PowCaptchaProvider.hasLeadingZeroBits(digest, bits)) {
                return false;
            }
        }
        return true;
    }

    private TokenParts parse(String id) {
        if (id == null || id.isEmpty() || id.length() > MAX_ID_LENGTH) {
            return null;
        }
        String[] parts = id.split("\\.", -1);
        if (parts.length != 9 || !TOKEN_PREFIX.equals(parts[0])) {
            return null;
        }
        String payload = String.join(".", parts[0], parts[1], parts[2], parts[3], parts[4], parts[5], parts[6], parts[7]);
        if (!codec.verifySignature(payload, parts[8])) {
            return null;
        }
        try {
            long issuedAt = Long.parseLong(parts[2]);
            int ttl = Integer.parseInt(parts[3]);
            int count = Integer.parseInt(parts[4]);
            int bits = Integer.parseInt(parts[5]);
            if (issuedAt <= 0
                    || ttl < config.minTtlSeconds() || ttl > config.maxTtlSeconds()
                    || count < config.minSubChallenges() || count > config.maxSubChallenges()
                    || bits < config.minBitsPerChallenge() || bits > config.maxBitsPerChallenge()) {
                return null;
            }
            byte[] salt = StatelessTokenCodec.decodeBase64Url(parts[7]);
            if (salt == null || salt.length != NONCE_BYTES) {
                return null;
            }
            return new TokenParts(parts[1], issuedAt, count, bits, parts[6], issuedAt + ttl);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    private int clampTtl(int value) {
        return Math.max(config.minTtlSeconds(), Math.min(config.maxTtlSeconds(), value));
    }

    private int clampBits(int value) {
        return Math.max(config.minBitsPerChallenge(), Math.min(config.maxBitsPerChallenge(), value));
    }

    private int clampCount(int value) {
        return Math.max(config.minSubChallenges(), Math.min(config.maxSubChallenges(), value));
    }

    private static int extractInt(Map<String, Object> attrs, String key, int defaultValue) {
        if (attrs == null || !attrs.containsKey(key) || attrs.get(key) == null) {
            return defaultValue;
        }
        Object val = attrs.get(key);
        if (val instanceof Number n) {
            return n.intValue();
        }
        try {
            return Integer.parseInt(val.toString().trim());
        } catch (NumberFormatException e) {
            return defaultValue;
        }
    }

    private static boolean isDigits(String s) {
        for (int i = 0; i < s.length(); i++) {
            char c = s.charAt(i);
            if (c < '0' || c > '9') {
                return false;
            }
        }
        return true;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private record TokenParts(
            String scope,
            long issuedAt,
            int count,
            int bits,
            String contextHash,
            long expiresAt) {
    }
}
