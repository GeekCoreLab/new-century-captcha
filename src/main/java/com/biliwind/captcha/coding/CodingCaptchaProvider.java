package com.biliwind.captcha.coding;

import com.biliwind.captcha.core.CaptchaContextKeys;
import com.biliwind.captcha.core.StatelessTokenCodec;
import com.biliwind.captcha.pow.PowCaptchaProvider;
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
 * Coding 人机验证提供者（两阶段：代码找错抄写 + 风险自适应多子题 PoW 二次验证）。
 *
 * <p>完整验证流程：
 * <ol>
 *     <li><b>阶段 1（签发代码题）</b>：调用 {@link #issue(CaptchaIssueRequest)}，后端微秒级生成一段
 *         主流编程语言的典型 Hello World 程序并在其中一行注入明确拼写错误，返回 {@code code1.<encrypted>} 挑战；</li>
 *     <li><b>阶段 1（抄写校验 + 机器人行为判定 + 下发二次 PoW）</b>：客户端提交有拼写错误的该行所有字符
 *         （不严格要求前导空格数量），并在 {@code attributes} 中携带下发、首字输入、尾字输入、提交四个时间戳。
 *         服务端校验内容正确后，基于时间戳与服务端壁钟分析是否为机器人，并按风险等级（LOW / MEDIUM / HIGH / EXTREME）
 *         签发对应难度的多子题 PoW 二次验证挑战（{@code cpow1.<signed>}），通过
 *         {@link CaptchaVerifyResult#nextChallenge()} 返回；</li>
 *     <li><b>阶段 2（多子题 PoW 二次验证）</b>：客户端完成所有子题计算
 *         （{@code SHA-256(challengeId + ":" + i + ":" + nonce_i)} 满足 {@code bits} 位前导零），
 *         将逗号分隔的 nonce 列表提交至同一个 {@link #verify(CaptchaVerifyRequest)} 接口完成最终验证。</li>
 * </ol>
 */
public final class CodingCaptchaProvider implements CaptchaProvider {

    public static final String PROVIDER_ID = "coding";
    public static final String TOKEN_PREFIX = "code1";
    public static final String SECONDARY_POW_TOKEN_PREFIX = "cpow1";

    private static final int MAX_CODING_TOKEN_LENGTH = 2048;
    private static final int MAX_POW_TOKEN_LENGTH = 1024;
    private static final int NONCE_BYTES = 16;
    private static final int MAX_SINGLE_PROOF_LENGTH = 16;

    private final CodingConfig config;
    private final StatelessTokenCodec codingCodec;
    private final StatelessTokenCodec powCodec;
    private final CodingProgramGenerator generator;
    private final TypingBehaviorAnalyzer typingAnalyzer;
    private final CaptchaReplayGuard replayGuard;
    private final SecureRandom random = new SecureRandom();

    public CodingCaptchaProvider(CodingConfig config) {
        this(config, CaptchaReplayGuard.NOOP);
    }

    public CodingCaptchaProvider(CodingConfig config, CaptchaReplayGuard replayGuard) {
        this(config, replayGuard, new CodingProgramGenerator());
    }

    public CodingCaptchaProvider(
            CodingConfig config,
            CaptchaReplayGuard replayGuard,
            CodingProgramGenerator generator) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.codingCodec = new StatelessTokenCodec(config.secret(), config.derivationDomain());
        this.powCodec = new StatelessTokenCodec(config.secret(), config.powDerivationDomain());
        this.replayGuard = replayGuard == null ? CaptchaReplayGuard.NOOP : replayGuard;
        this.generator = Objects.requireNonNull(generator, "generator must not be null");
        this.typingAnalyzer = new TypingBehaviorAnalyzer(config.typingBehaviorConfig());
    }

    @Override
    public String id() {
        return PROVIDER_ID;
    }

    @Override
    public String displayName() {
        return "Coding Typo + Adaptive Batch PoW Captcha";
    }

    @Override
    public CaptchaChallenge issue(CaptchaIssueRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        long nowMillis = request.issuedAtEpochSeconds() != null
                ? request.issuedAtEpochSeconds() * 1000L
                : Instant.now().toEpochMilli();
        long issuedAtSec = nowMillis / 1000L;
        int ttl = clampTtl(request.ttlSeconds() != null ? request.ttlSeconds() : config.defaultTtlSeconds());
        int difficulty = request.difficulty() != null ? Math.max(1, Math.min(5, request.difficulty())) : 2;
        String scope = hasText(request.scope()) ? request.scope().trim() : "";
        String ctxHash = codingCodec.computeContextDigest(request.attributes(), config.contextBindingKeys());

        CodingLanguage requestedLang = resolveRequestedLanguage(request.attributes());
        GeneratedCodeChallenge generated = requestedLang != null
                ? generator.generate(requestedLang)
                : generator.generate(config.allowedLanguages());

        String normalizedExpectedLine = normalizeLine(generated.typoLine(), config.ignoreTrailingWhitespace());
        String encodedExpectedLine = StatelessTokenCodec.encodeBase64Url(
                normalizedExpectedLine.getBytes(StandardCharsets.UTF_8));

        String payload = encodeScope(scope) + "|" + nowMillis + "|" + ttl + "|" + difficulty
                + "|" + generated.language().id()
                + "|" + generated.typoLineNumber()
                + "|" + encodedExpectedLine
                + "|" + ctxHash;
        String id = codingCodec.sealEncrypted(TOKEN_PREFIX, payload);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("stage", "CODING");
        metadata.put("language", generated.language().id());
        metadata.put("languageDisplayName", generated.language().displayName());
        metadata.put("code", generated.code());
        metadata.put("lines", generated.lines());
        metadata.put("lineCount", generated.lines().size());
        metadata.put("issuedAtMillis", nowMillis);
        metadata.put("ignoreLeadingWhitespace", true);
        metadata.put("prompt", "请找出存在拼写错误的代码行，并完整抄写该行所有字符（不严格要求前导空格数量）");

        return new CaptchaChallenge(
                PROVIDER_ID,
                id,
                scope.isEmpty() ? null : scope,
                difficulty,
                issuedAtSec + ttl,
                metadata);
    }

    @Override
    public CaptchaVerifyResult verify(CaptchaVerifyRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        String cid = request.challengeId();
        if (cid != null && cid.startsWith(SECONDARY_POW_TOKEN_PREFIX + ".")) {
            return verifySecondaryPow(request);
        }
        return verifyCodingStage(request);
    }

    /**
     * 便捷构建阶段 1 校验请求（包含抄写行与四类输入时间戳）。
     */
    public static CaptchaVerifyRequest verifyRequest(
            String challengeId,
            String answerLine,
            String expectedScope,
            Long issuedAtMs,
            long firstInputAtMs,
            long lastInputAtMs,
            long submittedAtMs) {
        return verifyRequest(
                challengeId, answerLine, expectedScope,
                issuedAtMs, firstInputAtMs, lastInputAtMs, submittedAtMs, Map.of());
    }

    /**
     * 便捷构建阶段 1 校验请求（支持附加上下文绑定属性）。
     */
    public static CaptchaVerifyRequest verifyRequest(
            String challengeId,
            String answerLine,
            String expectedScope,
            Long issuedAtMs,
            long firstInputAtMs,
            long lastInputAtMs,
            long submittedAtMs,
            Map<String, Object> extraAttributes) {
        Map<String, Object> attrs = new LinkedHashMap<>();
        if (extraAttributes != null) {
            attrs.putAll(extraAttributes);
        }
        if (issuedAtMs != null) {
            attrs.put(CaptchaContextKeys.CODING_ISSUED_AT_MS, issuedAtMs);
        }
        attrs.put(CaptchaContextKeys.CODING_FIRST_INPUT_AT_MS, firstInputAtMs);
        attrs.put(CaptchaContextKeys.CODING_LAST_INPUT_AT_MS, lastInputAtMs);
        attrs.put(CaptchaContextKeys.CODING_SUBMITTED_AT_MS, submittedAtMs);
        return new CaptchaVerifyRequest(challengeId, answerLine, expectedScope, true, attrs);
    }

    private CaptchaVerifyResult verifyCodingStage(CaptchaVerifyRequest request) {
        String plain = codingCodec.openEncrypted(TOKEN_PREFIX, request.challengeId(), MAX_CODING_TOKEN_LENGTH);
        if (plain == null || !canonicalEncoding(request.challengeId().substring(TOKEN_PREFIX.length() + 1))) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的 Coding 验证挑战");
        }
        String[] parts = plain.split("\\|", -1);
        if (parts.length != 8) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的 Coding 验证挑战");
        }

        String scope = decodeScope(parts[0]);
        if (scope == null) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的 Coding 验证场景");
        }
        long issuedAtMillis;
        int ttl;
        int difficulty;
        String languageId = parts[4];
        int typoLineNumber;
        byte[] expectedBytes = StatelessTokenCodec.decodeBase64Url(parts[6]);
        String ctxHash = parts[7];
        if (expectedBytes == null) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的 Coding 验证挑战");
        }
        String expectedNormalizedLine = new String(expectedBytes, StandardCharsets.UTF_8);

        try {
            issuedAtMillis = Long.parseLong(parts[1]);
            ttl = Integer.parseInt(parts[2]);
            difficulty = Integer.parseInt(parts[3]);
            typoLineNumber = Integer.parseInt(parts[5]);
        } catch (NumberFormatException e) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的 Coding 验证挑战");
        }

        if (hasText(request.expectedScope()) && !request.expectedScope().trim().equals(scope)) {
            return CaptchaVerifyResult.fail("SCOPE_MISMATCH", "验证码场景不匹配");
        }
        if (!ctxHash.isEmpty()) {
            String actualCtx = codingCodec.computeContextDigest(request.attributes(), config.contextBindingKeys());
            if (!StatelessTokenCodec.constantTimeEquals(ctxHash, actualCtx)) {
                return CaptchaVerifyResult.fail("CONTEXT_MISMATCH", "校验上下文不匹配");
            }
        }

        long nowMillis = Instant.now().toEpochMilli();
        long expiresAtSec = (issuedAtMillis / 1000L) + ttl;
        if (issuedAtMillis > nowMillis + config.maxClockSkewSeconds() * 1000L
                || nowMillis >= expiresAtSec * 1000L) {
            return CaptchaVerifyResult.fail("EXPIRED", "Coding 验证已过期，请刷新重试");
        }

        String submittedLine = normalizeSubmittedLine(request.response(), config.ignoreTrailingWhitespace());
        if (submittedLine == null
                || !StatelessTokenCodec.constantTimeEquals(expectedNormalizedLine, submittedLine)) {
            return CaptchaVerifyResult.fail("WRONG_ANSWER", "抄写内容与拼写错误行不一致，请重试");
        }

        // 防止阶段 1 令牌被重放用来刷取二次 PoW
        if (request.markUsed()) {
            long remaining = expiresAtSec - (nowMillis / 1000L);
            if (!replayGuard.markOnce(request.challengeId(), remaining)) {
                return CaptchaVerifyResult.fail("REPLAYED", "Coding 验证已失效，请刷新重试");
            }
        }

        // 基于下发/首字/尾字/提交时间戳 + 服务端壁钟进行机器人行为判定
        Long clientIssuedAtMs = extractLong(request.attributes(), CaptchaContextKeys.CODING_ISSUED_AT_MS);
        Long firstInputAtMs = extractLong(request.attributes(), CaptchaContextKeys.CODING_FIRST_INPUT_AT_MS);
        Long lastInputAtMs = extractLong(request.attributes(), CaptchaContextKeys.CODING_LAST_INPUT_AT_MS);
        Long submittedAtMs = extractLong(request.attributes(), CaptchaContextKeys.CODING_SUBMITTED_AT_MS);

        TypingAnalysisResult analysis = typingAnalyzer.analyze(
                issuedAtMillis,
                clientIssuedAtMs,
                firstInputAtMs,
                lastInputAtMs,
                submittedAtMs,
                nowMillis,
                expectedNormalizedLine.length());

        CodingConfig.PowTier tier = config.powTierFor(analysis.riskLevel());
        CaptchaChallenge secondaryPow = issueSecondaryPow(
                scope,
                nowMillis / 1000L,
                tier,
                analysis,
                request.attributes());

        Map<String, Object> resultMeta = new LinkedHashMap<>();
        resultMeta.put("stage", "SECONDARY_POW_REQUIRED");
        resultMeta.put("language", languageId);
        resultMeta.put("typoLineNumber", typoLineNumber);
        resultMeta.put("botDetected", analysis.botDetected());
        resultMeta.put("botRiskScore", analysis.riskScore());
        resultMeta.put("riskLevel", analysis.riskLevel().name());
        resultMeta.put("reasons", analysis.reasons());
        resultMeta.put("reactionMs", analysis.reactionMs());
        resultMeta.put("typingMs", analysis.typingMs());
        resultMeta.put("submitDelayMs", analysis.submitDelayMs());
        resultMeta.put("serverElapsedMs", analysis.serverElapsedMs());
        resultMeta.put("msPerChar", analysis.msPerChar());
        resultMeta.put("secondaryPowCount", tier.subChallenges());
        resultMeta.put("secondaryPowBits", tier.bitsPerChallenge());
        resultMeta.put("codingDifficulty", difficulty);

        String msg = analysis.botDetected()
                ? "检测到疑似机器人输入特征，请完成高难度多子题 PoW 二次验证"
                : "代码验证通过，请完成多子题 PoW 二次验证";

        return CaptchaVerifyResult.requireSecondary(
                "SECONDARY_POW_REQUIRED",
                msg,
                scope.isEmpty() ? null : scope,
                tier.bitsPerChallenge(),
                secondaryPow.expiresAt(),
                secondaryPow,
                resultMeta);
    }

    private CaptchaChallenge issueSecondaryPow(
            String scope,
            long issuedAtSec,
            CodingConfig.PowTier tier,
            TypingAnalysisResult analysis,
            Map<String, Object> attributes) {
        int ttl = config.secondaryPowTtlSeconds();
        int count = tier.subChallenges();
        int bits = tier.bitsPerChallenge();
        int riskScore = analysis.riskScore();
        int botFlag = analysis.botDetected() ? 1 : 0;
        String ctxHash = powCodec.computeContextDigest(attributes, config.contextBindingKeys());

        byte[] salt = new byte[NONCE_BYTES];
        random.nextBytes(salt);

        String payload = SECONDARY_POW_TOKEN_PREFIX
                + "." + encodeScope(scope)
                + "." + issuedAtSec
                + "." + ttl
                + "." + count
                + "." + bits
                + "." + riskScore
                + "." + botFlag
                + "." + ctxHash
                + "." + StatelessTokenCodec.encodeBase64Url(salt);
        String id = payload + "." + powCodec.sign(payload);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("stage", "SECONDARY_POW");
        metadata.put("algorithm", "SHA-256-BATCH");
        metadata.put("count", count);
        metadata.put("bitsPerChallenge", bits);
        metadata.put("separator", ",");
        metadata.put("botDetected", analysis.botDetected());
        metadata.put("botRiskScore", riskScore);
        metadata.put("riskLevel", analysis.riskLevel().name());
        metadata.put("reasons", analysis.reasons());

        return new CaptchaChallenge(
                PROVIDER_ID,
                id,
                scope.isEmpty() ? null : scope,
                bits,
                issuedAtSec + ttl,
                metadata);
    }

    private CaptchaVerifyResult verifySecondaryPow(CaptchaVerifyRequest request) {
        SecondaryPowParts parts = parseSecondaryPow(request.challengeId());
        if (parts == null) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的二次 PoW 验证挑战");
        }
        if (hasText(request.expectedScope()) && !request.expectedScope().trim().equals(parts.scope())) {
            return CaptchaVerifyResult.fail("SCOPE_MISMATCH", "安全校验场景不匹配");
        }
        if (!parts.contextHash().isEmpty()) {
            String actualCtx = powCodec.computeContextDigest(request.attributes(), config.contextBindingKeys());
            if (!StatelessTokenCodec.constantTimeEquals(parts.contextHash(), actualCtx)) {
                return CaptchaVerifyResult.fail("CONTEXT_MISMATCH", "校验上下文不匹配");
            }
        }
        long now = Instant.now().getEpochSecond();
        if (parts.issuedAt() > now + config.maxClockSkewSeconds() || now >= parts.expiresAt()) {
            return CaptchaVerifyResult.fail("EXPIRED", "二次 PoW 验证已过期，请重新验证");
        }
        if (!verifyAllBatchProofs(request.challengeId(), request.response(), parts.count(), parts.bits())) {
            return CaptchaVerifyResult.fail("INVALID_PROOF", "多子题 PoW 二次验证未通过");
        }
        if (request.markUsed()) {
            long remaining = parts.expiresAt() - now;
            if (!replayGuard.markOnce(request.challengeId(), remaining)) {
                return CaptchaVerifyResult.fail("REPLAYED", "二次 PoW 验证已失效，请重新验证");
            }
        }

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("stage", "COMPLETED");
        metadata.put("count", parts.count());
        metadata.put("bitsPerChallenge", parts.bits());
        metadata.put("botRiskScore", parts.riskScore());
        metadata.put("botDetected", parts.botDetected());

        return CaptchaVerifyResult.ok(
                parts.scope().isEmpty() ? null : parts.scope(),
                parts.bits(),
                parts.expiresAt(),
                metadata);
    }

    private SecondaryPowParts parseSecondaryPow(String id) {
        if (id == null || id.isEmpty() || id.length() > MAX_POW_TOKEN_LENGTH) {
            return null;
        }
        String[] parts = id.split("\\.", -1);
        if (parts.length != 11 || !SECONDARY_POW_TOKEN_PREFIX.equals(parts[0])) {
            return null;
        }
        String payload = String.join(".",
                parts[0], parts[1], parts[2], parts[3], parts[4],
                parts[5], parts[6], parts[7], parts[8], parts[9]);
        if (!canonicalEncoding(parts[10]) || !powCodec.verifySignature(payload, parts[10])) {
            return null;
        }
        try {
            long issuedAt = Long.parseLong(parts[2]);
            int ttl = Integer.parseInt(parts[3]);
            int count = Integer.parseInt(parts[4]);
            int bits = Integer.parseInt(parts[5]);
            int riskScore = Integer.parseInt(parts[6]);
            int botFlag = Integer.parseInt(parts[7]);
            if (issuedAt <= 0 || ttl < 10 || ttl > 3600
                    || count < 1 || count > 128
                    || bits < 1 || bits > 24
                    || riskScore < 0 || riskScore > 100
                    || (botFlag != 0 && botFlag != 1)) {
                return null;
            }
            byte[] salt = StatelessTokenCodec.decodeBase64Url(parts[9]);
            String scope = decodeScope(parts[1]);
            if (scope == null || salt == null || salt.length != NONCE_BYTES) {
                return null;
            }
            return new SecondaryPowParts(
                    scope, issuedAt, count, bits, riskScore, botFlag == 1, parts[8], issuedAt + ttl);
        } catch (NumberFormatException e) {
            return null;
        }
    }

    // 防重放存储以完整令牌为键，仅接受签发时使用的无填充 Base64URL 表示。
    private static boolean canonicalEncoding(String value) {
        byte[] decoded = StatelessTokenCodec.decodeBase64Url(value);
        return decoded != null && StatelessTokenCodec.encodeBase64Url(decoded).equals(value);
    }

    private static boolean verifyAllBatchProofs(String challengeId, String response, int count, int bits) {
        if (response == null || response.isEmpty() || response.length() > count * (MAX_SINGLE_PROOF_LENGTH + 1)) {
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

    /**
     * 规范化目标代码行：剥离前导空白（不严格要求前导空格数量），可选剥离尾部空白。
     */
    static String normalizeLine(String line, boolean ignoreTrailingWhitespace) {
        String stripped = line.stripLeading();
        return ignoreTrailingWhitespace ? stripped.stripTrailing() : stripped;
    }

    /**
     * 规范化用户提交的单行代码：剥离末尾换行符、剥离前导空白，拒绝包含多行内容的提交。
     */
    static String normalizeSubmittedLine(String raw, boolean ignoreTrailingWhitespace) {
        if (raw == null || raw.length() > 2048) {
            return null;
        }
        int end = raw.length();
        while (end > 0 && (raw.charAt(end - 1) == '\n' || raw.charAt(end - 1) == '\r')) {
            end--;
        }
        String s = raw.substring(0, end);
        if (s.indexOf('\n') >= 0 || s.indexOf('\r') >= 0) {
            return null;
        }
        String normalized = normalizeLine(s, ignoreTrailingWhitespace);
        return normalized.isEmpty() ? null : normalized;
    }

    private CodingLanguage resolveRequestedLanguage(Map<String, Object> attributes) {
        if (attributes == null) {
            return null;
        }
        Object raw = attributes.get(CaptchaContextKeys.CODING_LANGUAGE);
        if (raw == null) {
            return null;
        }
        CodingLanguage requested = raw instanceof CodingLanguage lang
                ? lang : CodingLanguage.fromId(raw.toString()).orElse(null);
        return requested != null && config.allowedLanguages().contains(requested) ? requested : null;
    }

    private static Long extractLong(Map<String, Object> attrs, String key) {
        if (attrs == null || !attrs.containsKey(key) || attrs.get(key) == null) {
            return null;
        }
        Object val = attrs.get(key);
        if (val instanceof Number n) {
            return n.longValue();
        }
        try {
            return Long.parseLong(val.toString().trim());
        } catch (NumberFormatException e) {
            return null;
        }
    }

    // 两阶段分别以 | 和 . 为分隔符，统一编码以支持任意业务场景名。
    private static String encodeScope(String scope) {
        byte[] bytes = scope.getBytes(StandardCharsets.UTF_8);
        if (bytes.length > 512) {
            throw new IllegalArgumentException("Coding scope exceeds 512 UTF-8 bytes");
        }
        return StatelessTokenCodec.encodeBase64Url(bytes);
    }

    private static String decodeScope(String encoded) {
        if (encoded.isEmpty()) {
            return "";
        }
        byte[] bytes = StatelessTokenCodec.decodeBase64Url(encoded);
        return bytes == null ? null : new String(bytes, StandardCharsets.UTF_8);
    }

    private int clampTtl(int ttl) {
        return Math.max(config.minTtlSeconds(), Math.min(config.maxTtlSeconds(), ttl));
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

    private record SecondaryPowParts(
            String scope,
            long issuedAt,
            int count,
            int bits,
            int riskScore,
            boolean botDetected,
            String contextHash,
            long expiresAt) {
    }
}
