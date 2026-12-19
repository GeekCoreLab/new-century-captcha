package org.geekcorelab.demo;

import com.biliwind.captcha.adaptive.AdaptiveCaptchaProvider;
import com.biliwind.captcha.coding.CodingCaptchaProvider;
import com.biliwind.captcha.coding.CodingConfig;
import com.biliwind.captcha.coding.CodingLanguage;
import com.biliwind.captcha.core.InMemoryReplayGuard;
import com.biliwind.captcha.pow.*;
import com.biliwind.captcha.rotate.SvgRotateCaptchaProvider;
import com.biliwind.captcha.rotate.SvgRotateConfig;
import com.biliwind.captcha.slider.SvgSliderCaptchaProvider;
import com.biliwind.captcha.slider.SvgSliderConfig;
import com.biliwind.captcha.spi.*;
import com.biliwind.captcha.svg.SvgMathCaptchaProvider;
import com.biliwind.captcha.svg.SvgMathConfig;
import com.biliwind.captcha.turnstile.TurnstileCaptchaProvider;
import com.biliwind.captcha.turnstile.TurnstileConfig;
import com.biliwind.captcha.verification.*;
import jakarta.inject.Singleton;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.MediaType;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.*;

import static com.biliwind.captcha.core.CaptchaContextKeys.*;

/** 仅供本地调试。策略由浏览器选择，签发后保存在服务端，提交答案时不可修改。 */
@Path("/api")
@Singleton
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
public class Playground {
    private static final String AGENT = "demo-agent";
    private final KeyPair agent;
    private final String secret;
    private final InMemoryReplayGuard guard = new InMemoryReplayGuard(4096);
    private final Map<String, Trial> pending = new HashMap<>();
    private final TurnstileCaptchaProvider turnstile;
    private final String siteKey = System.getenv("TURNSTILE_SITE_KEY");

    public Playground() throws GeneralSecurityException {
        agent = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] bytes = new byte[32];
        new SecureRandom().nextBytes(bytes);
        secret = Base64.getUrlEncoder().encodeToString(bytes);
        String key = System.getenv("TURNSTILE_SECRET");
        String host = System.getenv("TURNSTILE_HOSTNAME");
        turnstile = siteKey != null && key != null && host != null
                ? new TurnstileCaptchaProvider(TurnstileConfig.builder(siteKey, key).expectedHostname(host).build(), guard)
                : null;
    }

    public record Settings(String mode, String scope, int ttl, int difficulty, int risk, int threshold,
                           boolean allowAutomation, int tolerance, boolean trajectory, int count, String language) {}
    public record Answer(String id, String response, boolean agent, Long received, Long first, Long last, Long submitted) {}
    private record Trial(CaptchaProvider provider, Map<String, Object> context, CaptchaChallenge challenge) {}

    @GET
    @Path("config")
    public Map<String, Object> config() {
        return Map.of("languages", Arrays.stream(CodingLanguage.values())
                .map(lang -> Map.of("id", lang.id(), "name", lang.displayName())).toList(),
                "siteKey", turnstile == null ? "" : siteKey);
    }

    @POST
    @Path("issue")
    public CaptchaChallenge issue(Settings settings) {
        if (settings == null || settings.mode == null || settings.scope == null
                || !settings.scope.matches("[A-Za-z0-9_-]{1,40}")) {
            throw new BadRequestException();
        }
        int risk = range(settings.risk, 0, 100);
        int ttl = range(settings.ttl, 60, 600);
        boolean pow = settings.mode.equals("pow") || settings.mode.equals("batch-pow");
        int difficulty = pow ? range(settings.difficulty, 6, 16) : range(settings.difficulty, 1, 5);
        Map<String, Object> context = Map.of(SESSION_ID, UUID.randomUUID().toString(),
                OPERATION_ID, "playground/" + settings.scope, RISK_SCORE, risk,
                AUTOMATION_POLICY, settings.allowAutomation ? AutomationPolicy.ALLOW_VERIFIED : AutomationPolicy.HUMAN_ONLY);
        CaptchaProvider provider = createProvider(settings);
        CaptchaChallenge challenge = provider.issue(new CaptchaIssueRequest(settings.scope, difficulty, ttl, null, context));
        remember(new Trial(provider, context, challenge));
        return challenge;
    }

    private CaptchaProvider createProvider(Settings s) {
        return switch (s.mode) {
            case "human-verification" -> {
                var builder = HumanVerificationProvider.builder(secret, guard)
                        .trustAutomation(AGENT, agent.getPublic(), "export")
                        .stepUpAt(range(s.threshold, 0, 100));
                if (turnstile != null) builder.userVerification(turnstile.asUserVerification());
                yield builder.build();
            }
            case "svg-math" -> new SvgMathCaptchaProvider(SvgMathConfig.builder(secret).contextBindingKeys(SESSION_ID).build(), guard);
            case "svg-slider" -> new SvgSliderCaptchaProvider(SvgSliderConfig.builder(secret)
                    .requireTrajectory(s.trajectory).tolerancePx(range(s.tolerance, 2, 20)).contextBindingKeys(SESSION_ID).build(), guard);
            case "svg-rotate" -> new SvgRotateCaptchaProvider(SvgRotateConfig.builder(secret)
                    .toleranceDegrees(range(s.tolerance, 3, 30)).contextBindingKeys(SESSION_ID).build(), guard);
            case "pow" -> new PowCaptchaProvider(PowConfig.builder(secret).difficultyBounds(6, 16, 10).build(), guard);
            case "batch-pow" -> new BatchPowCaptchaProvider(BatchPowConfig.builder(secret)
                    .subChallengeBounds(2, 12, range(s.count, 2, 12)).contextBindingKeys(SESSION_ID).build(), guard);
            case "coding" -> {
                var builder = CodingConfig.builder(secret).contextBindingKeys(SESSION_ID)
                        .secondaryPowTtlSeconds(s.ttl)
                        .lowRiskPow(2, 6).mediumRiskPow(3, 7).highRiskPow(4, 8).extremeRiskPow(6, 9);
                if (s.language != null && !s.language.isBlank()) {
                    builder.allowedLanguages(CodingLanguage.fromId(s.language).orElseThrow(BadRequestException::new));
                }
                yield new CodingCaptchaProvider(builder.build(), guard);
            }
            case "adaptive" -> AdaptiveCaptchaProvider.builder()
                    .register(new SvgMathCaptchaProvider(SvgMathConfig.builder(secret).build(), guard))
                    .register(new SvgRotateCaptchaProvider(SvgRotateConfig.builder(secret).build(), guard))
                    .register(new SvgSliderCaptchaProvider(SvgSliderConfig.builder(secret).build(), guard))
                    .whenRiskAtMost(30, "svg-math").whenRiskAtMost(70, "svg-rotate")
                    .fallbackProvider("svg-slider").build();
            default -> throw new BadRequestException();
        };
    }

    @POST
    @Path("verify")
    public CaptchaVerifyResult verify(Answer answer) throws GeneralSecurityException {
        if (answer == null || answer.id == null || answer.id.length() > 2048
                || (answer.response != null && answer.response.length() > 32768)) throw new BadRequestException();
        Trial trial;
        synchronized (pending) {
            trial = pending.remove(answer.id);
        }
        if (trial == null) return CaptchaVerifyResult.fail("NOT_PENDING", "题目不存在或已提交，请重新出题");
        CaptchaChallenge challenge = trial.challenge;
        if (challenge.expiresAt() <= Instant.now().getEpochSecond()) {
            return CaptchaVerifyResult.fail("EXPIRED", "题目已过期，请重新出题");
        }
        String response = answer.response;
        Map<String, Object> attrs = new HashMap<>(trial.context);
        if (answer.agent) {
            // 独立演示身份，仅为本进程签发的首阶段题目签名，绝不返回私钥或签名。
            if (!"SLIDER".equals(challenge.metadata().get("stage"))) throw new BadRequestException();
            response = AutomationProof.sign(AGENT, agent.getPrivate(), challenge.scope(),
                    (String) attrs.get(OPERATION_ID), challenge.id());
        }
        if ("CODING".equals(challenge.metadata().get("stage"))) {
            if (answer.received != null) attrs.put(CODING_ISSUED_AT_MS, answer.received);
            if (answer.first != null) attrs.put(CODING_FIRST_INPUT_AT_MS, answer.first);
            if (answer.last != null) attrs.put(CODING_LAST_INPUT_AT_MS, answer.last);
            if (answer.submitted != null) attrs.put(CODING_SUBMITTED_AT_MS, answer.submitted);
        }
        CaptchaVerifyResult result = trial.provider.verify(new CaptchaVerifyRequest(
                challenge.id(), response, challenge.scope(), true, attrs));
        if (result.requiresSecondaryChallenge()) {
            remember(new Trial(trial.provider, trial.context, result.nextChallenge()));
        }
        return result;
    }

    private void remember(Trial trial) {
        synchronized (pending) {
            long now = Instant.now().getEpochSecond();
            pending.values().removeIf(t -> t.challenge.expiresAt() <= now);
            if (pending.size() >= 512) throw new ServiceUnavailableException();
            pending.put(trial.challenge.id(), trial);
        }
    }

    private static int range(int value, int min, int max) {
        if (value < min || value > max) throw new BadRequestException();
        return value;
    }
}
