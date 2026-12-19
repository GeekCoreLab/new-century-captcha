package com.biliwind.captcha.slider;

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
import java.time.Clock;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * 无状态纯 SVG 滑动拼图验证码（位置容差 + 行为轨迹分析）。
 *
 * <p>客户端响应格式支持：
 * <ul>
 *     <li>含轨迹（推荐，{@code requireTrajectory = true} 时必填）：
 *         {@code x=142;track=0,0,0|15,1,38|42,2,82|...}</li>
 *     <li>仅位置（{@code requireTrajectory = false} 时允许）：{@code 142} 或 {@code x=142}</li>
 * </ul>
 */
public final class SvgSliderCaptchaProvider implements CaptchaProvider {

    public static final String PROVIDER_ID = "svg-slider";
    public static final String TOKEN_PREFIX = "sslider1";

    private static final int MAX_TOKEN_LENGTH = 1024;
    private static final String[] BG_GRADIENTS = {
            "#0f172a,#1e3a8a",
            "#134e4a,#0f766e",
            "#312e81,#4f46e5",
            "#3f1d38,#9d174d"
    };

    private final SvgSliderConfig config;
    private final StatelessTokenCodec codec;
    private final TrajectoryAnalyzer trajectoryAnalyzer;
    private final CaptchaReplayGuard replayGuard;
    private final Clock clock;
    private final SecureRandom random = new SecureRandom();

    public SvgSliderCaptchaProvider(SvgSliderConfig config) {
        this(config, CaptchaReplayGuard.NOOP);
    }

    public SvgSliderCaptchaProvider(SvgSliderConfig config, CaptchaReplayGuard replayGuard) {
        this(config, replayGuard, Clock.systemUTC());
    }

    public SvgSliderCaptchaProvider(SvgSliderConfig config, CaptchaReplayGuard replayGuard, Clock clock) {
        this.clock = Objects.requireNonNull(clock);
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
        return "SVG Slider Puzzle";
    }

    @Override
    public CaptchaChallenge issue(CaptchaIssueRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        long nowMillis = request.issuedAtEpochSeconds() != null
                ? request.issuedAtEpochSeconds() * 1000L
                : clock.millis();
        long issuedAtSec = nowMillis / 1000L;
        int ttl = clampTtl(request.ttlSeconds() != null ? request.ttlSeconds() : config.defaultTtlSeconds());
        int difficulty = request.difficulty() != null ? Math.max(1, Math.min(5, request.difficulty())) : 2;
        String scope = hasText(request.scope()) ? request.scope().trim() : "";
        String ctxHash = codec.computeContextDigest(request.attributes(), config.contextBindingKeys());

        int piece = config.pieceSize();
        int minX = piece + 24;
        int maxX = config.width() - piece - 16;
        int targetX = minX + random.nextInt(Math.max(1, maxX - minX + 1));
        int minY = 12;
        int maxY = config.height() - piece - 12;
        int targetY = minY + random.nextInt(Math.max(1, maxY - minY + 1));

        String[] colors = BG_GRADIENTS[random.nextInt(BG_GRADIENTS.length)].split(",");
        int waveSeed = random.nextInt(1000);
        String bgSvg = renderBackgroundSvg(targetX, targetY, piece, colors[0], colors[1], waveSeed);
        String pieceSvg = renderPieceSvg(piece, colors[0], colors[1]);

        String payload = scope + "|" + nowMillis + "|" + ttl + "|" + difficulty + "|" + targetX + "|" + targetY + "|" + ctxHash;
        String id = codec.sealEncrypted(TOKEN_PREFIX, payload);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("backgroundSvg", bgSvg);
        metadata.put("pieceSvg", pieceSvg);
        metadata.put("width", config.width());
        metadata.put("height", config.height());
        metadata.put("pieceSize", piece);
        metadata.put("y", targetY);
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
        return verify(request, false);
    }

    /** 严格模式要求从原点出发的相对坐标轨迹，并核对终点、采样顺序和服务端实际耗时。 */
    public CaptchaVerifyResult verifyStrict(CaptchaVerifyRequest request) {
        return verify(request, true);
    }

    private CaptchaVerifyResult verify(CaptchaVerifyRequest request, boolean strict) {
        Objects.requireNonNull(request, "request must not be null");
        String plain = codec.openEncrypted(TOKEN_PREFIX, request.challengeId(), MAX_TOKEN_LENGTH);
        if (plain == null) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的滑块验证码");
        }
        String[] parts = plain.split("\\|", -1);
        if (parts.length != 7) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的滑块验证码");
        }
        String scope = parts[0];
        long issuedAtMillis;
        int ttl;
        int difficulty;
        int targetX;
        String ctxHash = parts[6];
        try {
            issuedAtMillis = Long.parseLong(parts[1]);
            ttl = Integer.parseInt(parts[2]);
            difficulty = Integer.parseInt(parts[3]);
            targetX = Integer.parseInt(parts[4]);
        } catch (NumberFormatException e) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的滑块验证码");
        }

        if (hasText(request.expectedScope()) && !request.expectedScope().trim().equals(scope)) {
            return CaptchaVerifyResult.fail("SCOPE_MISMATCH", "滑块验证场景不匹配");
        }
        if (!ctxHash.isEmpty()) {
            String actualCtx = codec.computeContextDigest(request.attributes(), config.contextBindingKeys());
            if (!StatelessTokenCodec.constantTimeEquals(ctxHash, actualCtx)) {
                return CaptchaVerifyResult.fail("CONTEXT_MISMATCH", "校验上下文不匹配");
            }
        }

        long nowMillis = clock.millis();
        long expiresAtSec = (issuedAtMillis / 1000L) + ttl;
        if (issuedAtMillis > nowMillis + config.maxClockSkewSeconds() * 1000L
                || nowMillis >= expiresAtSec * 1000L) {
            return CaptchaVerifyResult.fail("EXPIRED", "滑块验证已过期，请刷新重试");
        }
        if (config.minSolveMillis() > 0 && (nowMillis - issuedAtMillis) < config.minSolveMillis()) {
            return CaptchaVerifyResult.fail("TOO_FAST", "操作过快，请重试");
        }

        if (strict && (request.response() == null || request.response().length() > 32768)) {
            return CaptchaVerifyResult.fail("INVALID_RESPONSE", "滑块响应格式无效");
        }
        SliderSubmission submission = parseSubmission(request.response());
        if (submission == null || !Double.isFinite(submission.x())) {
            return CaptchaVerifyResult.fail("INVALID_RESPONSE", "滑块响应格式无效");
        }
        int effectiveTolerance = Math.max(2, config.tolerancePx() - Math.max(0, difficulty - 3));
        if (Math.abs(submission.x() - targetX) > effectiveTolerance) {
            return CaptchaVerifyResult.fail("POSITION_MISMATCH", "拼图位置未对齐，请重试");
        }

        if (strict && !consistentTrack(submission, nowMillis - issuedAtMillis)) {
            return CaptchaVerifyResult.fail("INCONSISTENT_TRAJECTORY", "轨迹与提交位置或服务端耗时不符");
        }
        Map<String, Object> metadata = Map.of();
        if (strict || config.requireTrajectory() || !submission.track().isEmpty()) {
            TrajectoryAnalysisResult analysis = trajectoryAnalyzer.analyze(submission.track());
            if (!analysis.human()) {
                return CaptchaVerifyResult.fail("BOT_TRAJECTORY_" + analysis.reasonCode(),
                        "检测到异常滑动轨迹，请重试");
            }
            if (strict) {
                metadata = Map.of("trajectoryScore", analysis.score());
            }
        }

        if (request.markUsed()) {
            long remaining = expiresAtSec - (nowMillis / 1000L);
            if (remaining > 0 && !replayGuard.markOnce(request.challengeId(), remaining)) {
                return CaptchaVerifyResult.fail("REPLAYED", "滑块验证已失效，请刷新重试");
            }
        }
        return CaptchaVerifyResult.ok(scope.isEmpty() ? null : scope, difficulty, expiresAtSec, metadata);
    }

    private boolean consistentTrack(SliderSubmission submission, long elapsedMillis) {
        List<TrajectoryPoint> points = submission.track();
        if (points.isEmpty() || points.size() > 1024 || points.getFirst().tMillis() != 0
                || points.getFirst().x() != 0 || points.getFirst().y() != 0
                || Math.abs(points.getLast().x() - submission.x()) > 1
                || points.getLast().tMillis() > elapsedMillis) {
            return false;
        }
        long previous = -1;
        for (TrajectoryPoint point : points) {
            if (point.tMillis() <= previous || Math.abs(point.x()) > config.width()
                    || Math.abs(point.y()) > config.height()) {
                return false;
            }
            previous = point.tMillis();
        }
        return true;
    }

    private SliderSubmission parseSubmission(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        String trimmed = raw.trim();
        if (!trimmed.contains("=") && !trimmed.contains(";")) {
            try {
                return new SliderSubmission(Double.parseDouble(trimmed), List.of());
            } catch (NumberFormatException e) {
                return null;
            }
        }
        Double x = null;
        List<TrajectoryPoint> track = List.of();
        for (String token : trimmed.split(";")) {
            int idx = token.indexOf('=');
            if (idx <= 0) {
                continue;
            }
            String k = token.substring(0, idx).trim();
            String v = token.substring(idx + 1).trim();
            if ("x".equalsIgnoreCase(k)) {
                try {
                    x = Double.parseDouble(v);
                } catch (NumberFormatException e) {
                    return null;
                }
            } else if ("track".equalsIgnoreCase(k)) {
                track = TrajectoryAnalyzer.parseCompact(v);
            }
        }
        if (x == null || !Double.isFinite(x)) {
            return null;
        }
        return new SliderSubmission(x, track);
    }

    private String renderBackgroundSvg(int targetX, int targetY, int piece, String c1, String c2, int seed) {
        int w = config.width();
        int h = config.height();
        int notch = piece / 4;
        String holePath = jigsawPath(targetX, targetY, piece, notch);
        int waveY = (h / 2) + (seed % 25) - 12;
        return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"" + w + "\" height=\"" + h
                + "\" viewBox=\"0 0 " + w + " " + h + "\">"
                + "<defs><linearGradient id=\"bg\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\">"
                + "<stop offset=\"0%\" stop-color=\"" + c1 + "\"/>"
                + "<stop offset=\"100%\" stop-color=\"" + c2 + "\"/>"
                + "</linearGradient></defs>"
                + "<rect width=\"100%\" height=\"100%\" rx=\"8\" fill=\"url(#bg)\"/>"
                + "<path d=\"M0 " + waveY + " Q " + (w / 4) + " " + (waveY - 35) + ", " + (w / 2) + " " + waveY
                + " T " + w + " " + waveY + " L " + w + " " + h + " L 0 " + h + " Z\" fill=\"#ffffff\" fill-opacity=\"0.12\"/>"
                + "<circle cx=\"" + (40 + (seed % 80)) + "\" cy=\"" + (35 + (seed % 40)) + "\" r=\"28\" fill=\"#ffffff\" fill-opacity=\"0.08\"/>"
                + "<path d=\"" + holePath + "\" fill=\"#000000\" fill-opacity=\"0.55\" stroke=\"#ffffff\" stroke-opacity=\"0.75\" stroke-width=\"1.5\"/>"
                + "</svg>";
    }

    private String renderPieceSvg(int piece, String c1, String c2) {
        int notch = piece / 4;
        int canvas = piece + notch * 2;
        String piecePath = jigsawPath(notch, notch, piece, notch);
        return "<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"" + canvas + "\" height=\"" + canvas
                + "\" viewBox=\"0 0 " + canvas + " " + canvas + "\">"
                + "<defs><linearGradient id=\"pg\" x1=\"0\" y1=\"0\" x2=\"1\" y2=\"1\">"
                + "<stop offset=\"0%\" stop-color=\"" + c2 + "\"/>"
                + "<stop offset=\"100%\" stop-color=\"" + c1 + "\"/>"
                + "</linearGradient></defs>"
                + "<path d=\"" + piecePath + "\" fill=\"url(#pg)\" stroke=\"#ffffff\" stroke-width=\"2\"/>"
                + "</svg>";
    }

    private static String jigsawPath(int x, int y, int s, int r) {
        int mid = s / 2;
        return "M" + x + " " + y
                + " H" + (x + mid - r)
                + " A" + r + " " + r + " 0 0 1 " + (x + mid + r) + " " + y
                + " H" + (x + s)
                + " V" + (y + mid - r)
                + " A" + r + " " + r + " 0 0 1 " + (x + s) + " " + (y + mid + r)
                + " V" + (y + s)
                + " H" + x
                + " Z";
    }

    private int clampTtl(int ttl) {
        return Math.max(config.minTtlSeconds(), Math.min(config.maxTtlSeconds(), ttl));
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private record SliderSubmission(double x, List<TrajectoryPoint> track) {
    }
}
