package com.biliwind.captcha.rotate;

import com.biliwind.captcha.behavior.TrajectoryAnalysisResult;
import com.biliwind.captcha.behavior.TrajectoryAnalyzer;
import com.biliwind.captcha.behavior.TrajectoryPoint;
import com.biliwind.captcha.core.StatelessTokenCodec;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaProvider;
import com.biliwind.captcha.spi.CaptchaReplayGuard;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;

import java.security.SecureRandom;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * 无状态纯 SVG 图形旋转对齐验证码。
 *
 * <p>服务端生成一个具有明确“正上方”语义的纯 SVG 矢量徽标，并顺时针预旋转 {@code initialAngle}（45°~315°）；
 * 客户端拖动滑块将其顺时针旋转回正（即提交 {@code angle = (360 - initialAngle) % 360}），
 * 服务端使用圆周角距离 {@code min(|a-b|, 360-|a-b|)} 校验并在需要时叠加轨迹分析。</p>
 *
 * <p>客户端响应格式支持：{@code 120}、{@code angle=120} 或 {@code angle=120;track=0,0,0|...}。</p>
 */
public final class SvgRotateCaptchaProvider implements CaptchaProvider {

    public static final String PROVIDER_ID = "svg-rotate";
    public static final String TOKEN_PREFIX = "srot1";

    private static final int MAX_TOKEN_LENGTH = 1024;

    private final SvgRotateConfig config;
    private final StatelessTokenCodec codec;
    private final TrajectoryAnalyzer trajectoryAnalyzer;
    private final CaptchaReplayGuard replayGuard;
    private final SecureRandom random = new SecureRandom();

    public SvgRotateCaptchaProvider(SvgRotateConfig config) {
        this(config, CaptchaReplayGuard.NOOP);
    }

    public SvgRotateCaptchaProvider(SvgRotateConfig config, CaptchaReplayGuard replayGuard) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.codec = new StatelessTokenCodec(config.secret(), config.derivationDomain());
        this.trajectoryAnalyzer = new TrajectoryAnalyzer(config.trajectoryConfig());
        this.replayGuard = replayGuard == null ? CaptchaReplayGuard.NOOP : replayGuard;
    }

    @Override
    public String id() {
        return PROVIDER_ID;
    }

    @Override
    public String displayName() {
        return "SVG Rotate Alignment";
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
        String ctxHash = codec.computeContextDigest(request.attributes(), config.contextBindingKeys());

        int initialAngle = 45 + random.nextInt(271); // [45, 315]
        int expectedAngle = (360 - initialAngle) % 360;
        String svg = renderRotatedSvg(initialAngle);

        String payload = scope + "|" + nowMillis + "|" + ttl + "|" + difficulty + "|" + expectedAngle + "|" + ctxHash;
        String id = codec.sealEncrypted(TOKEN_PREFIX, payload);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("svg", svg);
        metadata.put("size", config.size());
        metadata.put("requireTrajectory", config.requireTrajectory());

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
        String plain = codec.openEncrypted(TOKEN_PREFIX, request.challengeId(), MAX_TOKEN_LENGTH);
        if (plain == null) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的旋转验证码");
        }
        String[] parts = plain.split("\\|", -1);
        if (parts.length != 6) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的旋转验证码");
        }
        String scope = parts[0];
        long issuedAtMillis;
        int ttl;
        int difficulty;
        int expectedAngle;
        String ctxHash = parts[5];
        try {
            issuedAtMillis = Long.parseLong(parts[1]);
            ttl = Integer.parseInt(parts[2]);
            difficulty = Integer.parseInt(parts[3]);
            expectedAngle = Integer.parseInt(parts[4]);
        } catch (NumberFormatException e) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的旋转验证码");
        }

        if (hasText(request.expectedScope()) && !request.expectedScope().trim().equals(scope)) {
            return CaptchaVerifyResult.fail("SCOPE_MISMATCH", "旋转验证场景不匹配");
        }
        if (!ctxHash.isEmpty()) {
            String actualCtx = codec.computeContextDigest(request.attributes(), config.contextBindingKeys());
            if (!StatelessTokenCodec.constantTimeEquals(ctxHash, actualCtx)) {
                return CaptchaVerifyResult.fail("CONTEXT_MISMATCH", "校验上下文不匹配");
            }
        }

        long nowMillis = Instant.now().toEpochMilli();
        long expiresAtSec = (issuedAtMillis / 1000L) + ttl;
        if (issuedAtMillis > nowMillis + config.maxClockSkewSeconds() * 1000L
                || nowMillis > expiresAtSec * 1000L) {
            return CaptchaVerifyResult.fail("EXPIRED", "旋转验证已过期，请刷新重试");
        }
        if (config.minSolveMillis() > 0 && (nowMillis - issuedAtMillis) < config.minSolveMillis()) {
            return CaptchaVerifyResult.fail("TOO_FAST", "操作过快，请重试");
        }

        RotateSubmission submission = parseSubmission(request.response());
        if (submission == null) {
            return CaptchaVerifyResult.fail("INVALID_RESPONSE", "旋转响应格式无效");
        }
        double dist = circularAngleDistance(submission.angle(), expectedAngle);
        int effectiveTolerance = Math.max(3, config.toleranceDegrees() - Math.max(0, difficulty - 3) * 2);
        if (dist > effectiveTolerance) {
            return CaptchaVerifyResult.fail("ANGLE_MISMATCH", "角度未对齐，请重试");
        }

        if (config.requireTrajectory() || !submission.track().isEmpty()) {
            TrajectoryAnalysisResult analysis = trajectoryAnalyzer.analyze(submission.track());
            if (!analysis.human()) {
                return CaptchaVerifyResult.fail("BOT_TRAJECTORY_" + analysis.reasonCode(),
                        "检测到异常旋转轨迹，请重试");
            }
        }

        if (request.markUsed()) {
            long remaining = expiresAtSec - (nowMillis / 1000L);
            if (remaining > 0 && !replayGuard.markOnce(request.challengeId(), remaining)) {
                return CaptchaVerifyResult.fail("REPLAYED", "旋转验证已失效，请刷新重试");
            }
        }
        return CaptchaVerifyResult.ok(scope.isEmpty() ? null : scope, difficulty, expiresAtSec);
    }

    public static double circularAngleDistance(double a, double b) {
        double normA = ((a % 360.0) + 360.0) % 360.0;
        double normB = ((b % 360.0) + 360.0) % 360.0;
        double diff = Math.abs(normA - normB);
        return Math.min(diff, 360.0 - diff);
    }

    private RotateSubmission parseSubmission(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String trimmed = raw.trim();
        if (!trimmed.contains("=") && !trimmed.contains(";")) {
            try {
                return new RotateSubmission(Double.parseDouble(trimmed), List.of());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        Double angle = null;
        List<TrajectoryPoint> track = List.of();
        for (String token : trimmed.split(";")) {
            int idx = token.indexOf('=');
            if (idx <= 0) {
                continue;
            }
            String k = token.substring(0, idx).trim();
            String v = token.substring(idx + 1).trim();
            if ("angle".equalsIgnoreCase(k) || "a".equalsIgnoreCase(k)) {
                try {
                    angle = Double.parseDouble(v);
                } catch (NumberFormatException e) {
                    return null;
                }
            } else if ("track".equalsIgnoreCase(k)) {
                track = TrajectoryAnalyzer.parseCompact(v);
            }
        }
        if (angle == null || !Double.isFinite(angle)) {
            return null;
        }
        return new RotateSubmission(angle, track);
    }

    private String renderRotatedSvg(int initialAngle) {
        int s = config.size();
        int c = s / 2;
        int r = (int) (s * 0.44);
        return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"" + s + "\" height=\"" + s
                + "\" viewBox=\"0 0 " + s + " " + s + "\">"
                + "<circle cx=\"" + c + "\" cy=\"" + c + "\" r=\"" + r + "\" fill=\"#0f172a\" stroke=\"#38bdf8\" stroke-width=\"3\"/>"
                + "<g transform=\"rotate(" + initialAngle + " " + c + " " + c + ")\">"
                + "<polygon points=\"" + c + "," + (c - r + 14) + " " + (c + 18) + "," + (c + 12)
                + " " + c + "," + (c + 2) + " " + (c - 18) + "," + (c + 12) + "\" fill=\"#38bdf8\"/>"
                + "<rect x=\"" + (c - 5) + "\" y=\"" + (c + 10) + "\" width=\"10\" height=\"" + (r / 2)
                + "\" rx=\"4\" fill=\"#e2e8f0\"/>"
                + "<circle cx=\"" + c + "\" cy=\"" + c + "\" r=\"6\" fill=\"#f43f5e\"/>"
                + "</g></svg>";
    }

    private int clampTtl(int ttl) {
        return Math.max(config.minTtlSeconds(), Math.min(config.maxTtlSeconds(), ttl));
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private record RotateSubmission(double angle, List<TrajectoryPoint> track) {
    }
}
