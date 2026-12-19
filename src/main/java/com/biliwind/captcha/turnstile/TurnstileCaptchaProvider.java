package com.biliwind.captcha.turnstile;

import com.biliwind.captcha.core.CaptchaContextKeys;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaProvider;
import com.biliwind.captcha.spi.CaptchaReplayGuard;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;
import com.biliwind.captcha.verification.UserVerification;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Cloudflare Turnstile 适配器（纯 JDK 21 {@link HttpClient} 实现，零外部依赖）。
 *
 * <p>{@link #issue(CaptchaIssueRequest)} 下发前端渲染组件所需的 {@code siteKey} 与 {@code action}；
 * {@link #verify(CaptchaVerifyRequest)} 调用 Cloudflare {@code siteverify} 接口校验令牌，
 * 并校对 {@code action}（对应 {@code expectedScope}）及可选的 {@code hostname}。</p>
 */
public final class TurnstileCaptchaProvider implements CaptchaProvider {

    public static final String PROVIDER_ID = "turnstile";
    public static final String TOKEN_PREFIX = "ts1";

    private static final Pattern SUCCESS_PATTERN = Pattern.compile("\"success\"\\s*:\\s*(true|false)");
    private static final Pattern ACTION_PATTERN = Pattern.compile("\"action\"\\s*:\\s*\"([^\"]*)\"");
    private static final Pattern HOSTNAME_PATTERN = Pattern.compile("\"hostname\"\\s*:\\s*\"([^\"]*)\"");
    private static final Pattern CDATA_PATTERN = Pattern.compile("\"cdata\"\\s*:\\s*\"([^\"]*)\"");

    private final TurnstileConfig config;
    private final TurnstileHttpClient httpClient;
    private final CaptchaReplayGuard replayGuard;

    public TurnstileCaptchaProvider(TurnstileConfig config) {
        this(config, defaultHttpClient(), CaptchaReplayGuard.NOOP);
    }

    public TurnstileCaptchaProvider(TurnstileConfig config, CaptchaReplayGuard replayGuard) {
        this(config, defaultHttpClient(), replayGuard);
    }

    public TurnstileCaptchaProvider(
            TurnstileConfig config,
            TurnstileHttpClient httpClient,
            CaptchaReplayGuard replayGuard) {
        this.config = Objects.requireNonNull(config, "config must not be null");
        this.httpClient = httpClient == null ? defaultHttpClient() : httpClient;
        this.replayGuard = replayGuard == null ? CaptchaReplayGuard.NOOP : replayGuard;
    }

    @Override
    public String id() {
        return PROVIDER_ID;
    }

    @Override
    public String displayName() {
        return "Cloudflare Turnstile";
    }

    @Override
    public CaptchaChallenge issue(CaptchaIssueRequest request) {
        Objects.requireNonNull(request, "request must not be null");
        long issuedAt = request.issuedAtEpochSeconds() != null
                ? request.issuedAtEpochSeconds()
                : Instant.now().getEpochSecond();
        int ttl = request.ttlSeconds() != null && request.ttlSeconds() > 0
                ? request.ttlSeconds()
                : config.defaultTtlSeconds();
        String scope = hasText(request.scope()) ? request.scope().trim() : null;
        String id = TOKEN_PREFIX + "." + UUID.randomUUID();

        Map<String, Object> metadata = new LinkedHashMap<>();
        metadata.put("siteKey", config.siteKey());
        if (scope != null) {
            metadata.put("action", scope);
        }

        return new CaptchaChallenge(
                PROVIDER_ID,
                id,
                scope,
                request.difficulty() != null ? request.difficulty() : 1,
                issuedAt + ttl,
                metadata);
    }

    @Override
    public CaptchaVerifyResult verify(CaptchaVerifyRequest request) {
        return verify(request, null);
    }

    /** 二次验证专用，客户端设置 action=human_verification，并将本次 challenge 作为 cData。 */
    public UserVerification asUserVerification() {
        if (!hasText(config.expectedHostname())) {
            throw new IllegalStateException("Turnstile step-up requires an expected hostname");
        }
        return (session, scope, operation, challenge, token) -> hasText(challenge)
                && token != null && token.length() <= 2048
                && verify(CaptchaVerifyRequest.of(challenge, token, "human_verification"), challenge).valid();
    }

    private CaptchaVerifyResult verify(CaptchaVerifyRequest request, String expectedData) {
        Objects.requireNonNull(request, "request must not be null");
        if (!hasText(request.response())) {
            return CaptchaVerifyResult.fail("MISSING_TOKEN", "缺少 Turnstile 验证令牌");
        }
        String token = request.response().trim();

        Map<String, String> form = new LinkedHashMap<>();
        form.put("secret", config.secretKey());
        form.put("response", token);
        Object clientIp = request.attributes().get(CaptchaContextKeys.CLIENT_IP);
        if (clientIp != null && hasText(clientIp.toString())) {
            form.put("remoteip", clientIp.toString().trim());
        }

        String body;
        try {
            body = httpClient.postForm(config.verifyEndpoint(), form, config.timeout());
        } catch (Exception e) {
            return CaptchaVerifyResult.fail("UPSTREAM_ERROR", "Turnstile 校验请求失败: " + e.getMessage());
        }

        if (body == null || body.isBlank()) {
            return CaptchaVerifyResult.fail("UPSTREAM_ERROR", "Turnstile 返回空响应");
        }

        Matcher successMatcher = SUCCESS_PATTERN.matcher(body);
        if (!successMatcher.find() || !"true".equals(successMatcher.group(1))) {
            return CaptchaVerifyResult.fail("TURNSTILE_REJECTED", "Turnstile 人机校验未通过");
        }

        String action = extractString(ACTION_PATTERN, body);
        if (expectedData != null && (!expectedData.equals(extractString(CDATA_PATTERN, body))
                || !request.expectedScope().equals(action))) {
            return CaptchaVerifyResult.fail("CONTEXT_MISMATCH", "Turnstile 二次验证上下文不匹配");
        }
        if (hasText(request.expectedScope()) && hasText(action)
                && !request.expectedScope().trim().equals(action)) {
            return CaptchaVerifyResult.fail("SCOPE_MISMATCH", "Turnstile action 与场景不匹配");
        }

        if (hasText(config.expectedHostname())) {
            String hostname = extractString(HOSTNAME_PATTERN, body);
            if (!config.expectedHostname().trim().equalsIgnoreCase(hostname)) {
                return CaptchaVerifyResult.fail("HOSTNAME_MISMATCH", "Turnstile hostname 不匹配");
            }
        }

        if (request.markUsed() && !replayGuard.markOnce("turnstile:" + token, config.defaultTtlSeconds())) {
            return CaptchaVerifyResult.fail("REPLAYED", "Turnstile 令牌已被使用");
        }

        long expiresAt = Instant.now().getEpochSecond() + config.defaultTtlSeconds();
        return CaptchaVerifyResult.ok(
                hasText(action) ? action : request.expectedScope(),
                1,
                expiresAt);
    }

    private static TurnstileHttpClient defaultHttpClient() {
        HttpClient client = HttpClient.newBuilder()
                .connectTimeout(Duration.ofSeconds(5))
                .build();
        return (endpoint, formFields, timeout) -> {
            StringBuilder encoded = new StringBuilder();
            for (Map.Entry<String, String> entry : formFields.entrySet()) {
                if (encoded.length() > 0) {
                    encoded.append('&');
                }
                encoded.append(URLEncoder.encode(entry.getKey(), StandardCharsets.UTF_8))
                        .append('=')
                        .append(URLEncoder.encode(entry.getValue(), StandardCharsets.UTF_8));
            }
            HttpRequest httpRequest = HttpRequest.newBuilder(URI.create(endpoint))
                    .timeout(timeout)
                    .header("Content-Type", "application/x-www-form-urlencoded")
                    .POST(HttpRequest.BodyPublishers.ofString(encoded.toString(), StandardCharsets.UTF_8))
                    .build();
            HttpResponse<String> response = client.send(httpRequest, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new IllegalStateException("HTTP " + response.statusCode());
            }
            return response.body();
        };
    }

    private static String extractString(Pattern pattern, String text) {
        Matcher m = pattern.matcher(text);
        return m.find() ? m.group(1) : null;
    }

    private static boolean hasText(String value) {
        return value != null && !value.isBlank();
    }
}
