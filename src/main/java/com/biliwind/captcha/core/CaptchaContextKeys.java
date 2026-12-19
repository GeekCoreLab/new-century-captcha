package com.biliwind.captcha.core;

/**
 * 标准请求属性键名常量，用于上下文绑定、前置验证门禁与自适应风控。
 */
public final class CaptchaContextKeys {

    /** 客户端 IP（用于上下文绑定或第三方校验传递 remoteip）。 */
    public static final String CLIENT_IP = "clientIp";

    /** 客户端 User-Agent（用于上下文绑定）。 */
    public static final String USER_AGENT = "userAgent";

    /** 会话标识（用于上下文绑定）。 */
    public static final String SESSION_ID = "sessionId";

    /** 服务端确定的具体业务操作标识，包含目标资源或请求摘要。 */
    public static final String OPERATION_ID = "operationId";

    /** 仅由服务端设置的 com.biliwind.captcha.verification.AutomationPolicy 枚举值。 */
    public static final String AUTOMATION_POLICY = "automationPolicy";

    /** 风控风险分（0~100 的数值，用于自适应验证路由）。 */
    public static final String RISK_SCORE = "riskScore";

    /** 前置节点验证（如签发交互式验证码前的 PoW 门禁）提交的挑战 ID。 */
    public static final String GATE_CHALLENGE_ID = "gateChallengeId";

    /** 前置节点验证提交的证明/响应。 */
    public static final String GATE_RESPONSE = "gateResponse";

    /** 自适应验证校验时显式指定的底层提供者 ID（可选，未传时自动识别）。 */
    public static final String TARGET_PROVIDER_ID = "targetProviderId";

    /** Coding 验证签发时可选指定编程语言 ID（如 {@code java}、{@code python}、{@code go}）。 */
    public static final String CODING_LANGUAGE = "codingLanguage";

    /** Coding 验证下发时间戳（毫秒，客户端收到题目时的本地时间戳，可选，服务端仍以密文内下发时间为准防伪造）。 */
    public static final String CODING_ISSUED_AT_MS = "issuedAtMs";

    /** Coding 验证首字输入时间戳（毫秒）。 */
    public static final String CODING_FIRST_INPUT_AT_MS = "firstInputAtMs";

    /** Coding 验证尾字输入时间戳（毫秒）。 */
    public static final String CODING_LAST_INPUT_AT_MS = "lastInputAtMs";

    /** Coding 验证提交时间戳（毫秒）。 */
    public static final String CODING_SUBMITTED_AT_MS = "submittedAtMs";

    private CaptchaContextKeys() {
    }
}
