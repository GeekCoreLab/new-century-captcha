import com.biliwind.captcha.NewCenturyCaptcha;
import com.biliwind.captcha.core.CaptchaContextKeys;
import com.biliwind.captcha.core.InMemoryReplayGuard;
import com.biliwind.captcha.spi.CaptchaChallenge;
import com.biliwind.captcha.spi.CaptchaIssueRequest;
import com.biliwind.captcha.spi.CaptchaVerifyRequest;
import com.biliwind.captcha.spi.CaptchaVerifyResult;
import com.biliwind.captcha.verification.AutomationPolicy;
import com.biliwind.captcha.verification.AutomationProof;
import com.biliwind.captcha.verification.HumanVerificationProvider;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.HashMap;
import java.util.Map;

/** 单进程展示调用方和自动化程序的交互。实际部署时两方分别管理各自的密钥。 */
public class VerifiedAutomation {
    public static void main(String[] args) throws Exception {
        KeyPair agent = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        byte[] random = new byte[32];
        new SecureRandom().nextBytes(random);
        String secret = Base64.getUrlEncoder().encodeToString(random);
        var provider = HumanVerificationProvider.builder(secret, new InMemoryReplayGuard(1_000))
                .trustAutomation("report-reader", agent.getPublic(), "export")
                .build();
        var engine = NewCenturyCaptcha.builder().register(provider).build();
        String operation = "reports.example.org/tenant/123/report/42";
        Map<String, Object> context = Map.of(
                CaptchaContextKeys.SESSION_ID, "demo-session",
                CaptchaContextKeys.OPERATION_ID, operation,
                CaptchaContextKeys.RISK_SCORE, 20);

        for (AutomationPolicy policy : AutomationPolicy.values()) {
            CaptchaChallenge challenge = engine.issue(new CaptchaIssueRequest("export", 2, 120, null, context));

            // 仅这一步在程序端执行，程序自行确认场景和操作，私钥不传给服务端。
            String proof = AutomationProof.sign("report-reader", agent.getPrivate(), "export", operation, challenge.id());

            // 服务端根据当前业务规则设置策略，每次调用可不同。
            var attributes = new HashMap<>(context);
            attributes.put(CaptchaContextKeys.AUTOMATION_POLICY, policy);
            CaptchaVerifyRequest request = new CaptchaVerifyRequest(challenge.id(), proof, "export", true, attributes);
            CaptchaVerifyResult result = engine.verify(request);
            System.out.printf("%s  actor=%s  valid=%s  reason=%s%n", policy, result.metadata().get("actor"),
                    result.valid(), result.reasonCode());
            System.out.println("再次提交  " + engine.verify(request).reasonCode());
        }
    }
}
