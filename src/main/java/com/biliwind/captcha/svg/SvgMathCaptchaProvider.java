package com.biliwind.captcha.svg;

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
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;

/**
 * 无状态纯 SVG 算术验证码提供者。
 *
 * <p>正确答案通过 AES-256-GCM 密文封装在 {@code challengeId} 中，服务端完全无状态；
 * 图像直接生成矢量 SVG 字符串及 {@code data:image/svg+xml;base64,...}，不依赖 AWT 或系统字体。</p>
 *
 * <p>难度级别 {@code difficulty}：
 * <ul>
 *     <li>1：个位数加减法（非负结果）；</li>
 *     <li>2：两位数加减法或个位数乘法；</li>
 *     <li>3+：含乘法及更强干扰曲线/噪点。</li>
 * </ul>
 */
public final class SvgMathCaptchaProvider implements CaptchaProvider {

    public static final String PROVIDER_ID = "svg-math";
    public static final String TOKEN_PREFIX = "smath1";

    private static final int MAX_TOKEN_LENGTH = 1024;
    private static final String[] PALETTE = {"#1e293b", "#0f766e", "#1d4ed8", "#7c2d12", "#6d28d9"};

    private final SvgMathConfig config;
    private final StatelessTokenCodec codec;
    private final CaptchaReplayGuard replayGuard;
    private final SecureRandom random = new SecureRandom();

    public SvgMathCaptchaProvider(SvgMathConfig config) {
        this(config, CaptchaReplayGuard.NOOP);
    }

    public SvgMathCaptchaProvider(SvgMathConfig config, CaptchaReplayGuard replayGuard) {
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
        return "SVG Math Captcha";
    }

    @Override
    public CaptchaChallenge issue(CaptchaIssueRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        long nowMillis = request.issuedAtEpochSeconds() != null
                ? request.issuedAtEpochSeconds() * 1000L
                : Instant.now().toEpochMilli();
        long issuedAtSec = nowMillis / 1000L;
        int ttl = clampTtl(request.ttlSeconds() != null ? request.ttlSeconds() : config.defaultTtlSeconds());
        int difficulty = clampDifficulty(request.difficulty() != null ? request.difficulty() : config.defaultDifficulty());
        String scope = hasText(request.scope()) ? request.scope().trim() : "";
        String ctxHash = codec.computeContextDigest(request.attributes(), config.contextBindingKeys());

        MathExpr expr = generateExpression(difficulty);
        String svg = renderSvg(expr.text(), difficulty);

        String payload = scope + "|" + nowMillis + "|" + ttl + "|" + difficulty + "|" + expr.answer() + "|" + ctxHash;
        String id = codec.sealEncrypted(TOKEN_PREFIX, payload);

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("svg", svg);
        metadata.put("imageDataUri", "data:image/svg+xml;base64,"
                + Base64.getEncoder().encodeToString(svg.getBytes(StandardCharsets.UTF_8)));
        metadata.put("width", config.width());
        metadata.put("height", config.height());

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
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的图形验证码");
        }
        String[] parts = plain.split("\\|", -1);
        if (parts.length != 6) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的图形验证码");
        }
        String scope = parts[0];
        long issuedAtMillis;
        int ttl;
        int difficulty;
        String expectedAnswer = parts[4];
        String ctxHash = parts[5];
        try {
            issuedAtMillis = Long.parseLong(parts[1]);
            ttl = Integer.parseInt(parts[2]);
            difficulty = Integer.parseInt(parts[3]);
        } catch (NumberFormatException e) {
            return CaptchaVerifyResult.fail("INVALID_CHALLENGE", "无效的图形验证码");
        }

        if (hasText(request.expectedScope()) && !request.expectedScope().trim().equals(scope)) {
            return CaptchaVerifyResult.fail("SCOPE_MISMATCH", "验证码场景不匹配");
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
            return CaptchaVerifyResult.fail("EXPIRED", "验证码已过期，请刷新重试");
        }
        if (config.minSolveMillis() > 0 && (nowMillis - issuedAtMillis) < config.minSolveMillis()) {
            return CaptchaVerifyResult.fail("TOO_FAST", "操作过快，请重试");
        }

        String submitted = request.response() == null ? "" : request.response().trim();
        if (!StatelessTokenCodec.constantTimeEquals(expectedAnswer, submitted)) {
            return CaptchaVerifyResult.fail("WRONG_ANSWER", "计算结果不正确，请重试");
        }

        if (request.markUsed()) {
            long remaining = expiresAtSec - (nowMillis / 1000L);
            if (remaining > 0 && !replayGuard.markOnce(request.challengeId(), remaining)) {
                return CaptchaVerifyResult.fail("REPLAYED", "验证码已失效，请刷新重试");
            }
        }
        return CaptchaVerifyResult.ok(scope.isEmpty() ? null : scope, difficulty, expiresAtSec);
    }

    private MathExpr generateExpression(int difficulty) {
        if (difficulty <= 1) {
            int a = 1 + random.nextInt(9);
            int b = 1 + random.nextInt(9);
            if (random.nextBoolean()) {
                return new MathExpr(a + " + " + b + " = ?", Integer.toString(a + b));
            }
            int hi = Math.max(a, b);
            int lo = Math.min(a, b);
            return new MathExpr(hi + " - " + lo + " = ?", Integer.toString(hi - lo));
        }
        if (difficulty == 2) {
            int op = random.nextInt(3);
            if (op == 0) {
                int a = 10 + random.nextInt(30);
                int b = 1 + random.nextInt(19);
                return new MathExpr(a + " + " + b + " = ?", Integer.toString(a + b));
            } else if (op == 1) {
                int a = 15 + random.nextInt(35);
                int b = 1 + random.nextInt(14);
                return new MathExpr(a + " - " + b + " = ?", Integer.toString(a - b));
            } else {
                int a = 2 + random.nextInt(8);
                int b = 2 + random.nextInt(8);
                return new MathExpr(a + " × " + b + " = ?", Integer.toString(a * b));
            }
        }
        int a = 3 + random.nextInt(9);
        int b = 2 + random.nextInt(8);
        int c = 1 + random.nextInt(9);
        return new MathExpr(a + " × " + b + " + " + c + " = ?", Integer.toString(a * b + c));
    }

    private String renderSvg(String expression, int difficulty) {
        int w = config.width();
        int h = config.height();
        StringBuilder svg = new StringBuilder(1024);
        svg.append("<svg xmlns=\"http://www.w3.org/2000/svg\" width=\"").append(w)
                .append("\" height=\"").append(h).append("\" viewBox=\"0 0 ").append(w).append(' ').append(h).append("\">");
        svg.append("<rect width=\"100%\" height=\"100%\" rx=\"8\" fill=\"#f8fafc\"/>");

        int lines = 2 + Math.min(5, difficulty);
        for (int i = 0; i < lines; i++) {
            int x1 = random.nextInt(w / 4);
            int y1 = random.nextInt(h);
            int cx = w / 4 + random.nextInt(w / 2);
            int cy = random.nextInt(h);
            int x2 = (w * 3) / 4 + random.nextInt(w / 4);
            int y2 = random.nextInt(h);
            String color = PALETTE[random.nextInt(PALETTE.length)];
            svg.append("<path d=\"M").append(x1).append(' ').append(y1)
                    .append(" Q").append(cx).append(' ').append(cy)
                    .append(' ').append(x2).append(' ').append(y2)
                    .append("\" fill=\"none\" stroke=\"").append(color)
                    .append("\" stroke-opacity=\"0.25\" stroke-width=\"1.5\"/>");
        }

        int dots = 8 + difficulty * 6;
        for (int i = 0; i < dots; i++) {
            int cx = 4 + random.nextInt(Math.max(1, w - 8));
            int cy = 4 + random.nextInt(Math.max(1, h - 8));
            String color = PALETTE[random.nextInt(PALETTE.length)];
            svg.append("<circle cx=\"").append(cx).append("\" cy=\"").append(cy)
                    .append("\" r=\"1.3\" fill=\"").append(color).append("\" fill-opacity=\"0.35\"/>");
        }

        int len = expression.length();
        double step = (w - 24.0) / Math.max(1, len);
        int baseY = (int) (h * 0.65);
        for (int i = 0; i < len; i++) {
            char ch = expression.charAt(i);
            if (ch == ' ') {
                continue;
            }
            int x = (int) Math.round(12 + i * step + step * 0.2);
            int y = baseY + random.nextInt(9) - 4;
            int rot = random.nextInt(25) - 12;
            String color = PALETTE[random.nextInt(PALETTE.length)];
            svg.append("<text x=\"").append(x).append("\" y=\"").append(y)
                    .append("\" fill=\"").append(color)
                    .append("\" font-family=\"monospace,sans-serif\" font-size=\"22\" font-weight=\"700\"")
                    .append(" transform=\"rotate(").append(rot).append(' ').append(x).append(' ').append(y).append(")\">")
                    .append(escapeXml(ch))
                    .append("</text>");
        }
        svg.append("</svg>");
        return svg.toString();
    }

    private static String escapeXml(char c) {
        return switch (c) {
            case '&' -> "&amp;";
            case '<' -> "&lt;";
            case '>' -> "&gt;";
            default -> String.valueOf(c);
        };
    }

    private int clampTtl(int ttl) {
        return Math.max(config.minTtlSeconds(), Math.min(config.maxTtlSeconds(), ttl));
    }

    private static int clampDifficulty(int d) {
        return Math.max(1, Math.min(5, d));
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }

    private record MathExpr(String text, String answer) {
    }
}
