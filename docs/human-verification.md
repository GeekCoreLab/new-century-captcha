# 人机验证与自动化授权

在需要区分操作者的接口上固定使用 `human-verification`。业务只接收客户端的挑战 ID 和响应，自己确定会话、操作、风险、允许的程序以及是否放行。只在最终 `result.valid()` 为真且业务鉴权通过后执行该次操作。

## 怎样理解结果

| 服务端结果 | 含义 | 调用方处理 |
| --- | --- | --- |
| `LIKELY_HUMAN` | 交互证据符合规则，必要时也通过了二次验证 | 检查 `valid()` 和业务权限。可从 `stepUpPassed` 查看是否通过二次验证 |
| `VERIFIED_AUTOMATION` | 已验证登记程序的私钥签名 | 仍须检查 `valid()`。禁止自动化时也能识别其身份，`automationId` 可用于审计和配额 |
| `SUSPECTED_AUTOMATION` | 时间、运动轨迹或终点存在异常 | 拒绝本次操作，允许重新验证，避免直接封号 |
| `UNKNOWN` | 证明不足、无效、已过期、已用过或尚待验证 | 仅当 `requiresSecondaryChallenge()` 为真时继续下一阶段，否则拒绝 |

分类来自 `result.metadata().get("actor")`。任何远端交互都存在模拟、转交他人代做或已授权密钥被滥用的可能。滑块和时间统计只能给出风险判断。签名能确认对应私钥参与了本次请求，程序是否合法由登记和业务授权决定。未主动签名的程序仍可能尝试交互通道。PoW、User-Agent 和自报身份均不能单独证明是人或可信程序。

## 服务端接入

下面使用 JDK 21。启动时构造单例。服务端密钥使用至少 32 字节安全随机数的 Base64 编码，独立保存。程序仅登记 Ed25519 公钥。

```java
var turnstile = new TurnstileCaptchaProvider(
        TurnstileConfig.builder(siteKey, turnstileSecret).expectedHostname("app.example.org").build());
var provider = HumanVerificationProvider.builder(serverSecret, replayGuard)
        .trustAutomation("report-reader", reportReaderPublicKey, "export")
        .stepUpAt(70)
        .userVerification(turnstile.asUserVerification())
        .build();
var engine = NewCenturyCaptcha.builder().register(provider).build();
```

按接口固定 `scope`。用服务端认证会话标识绑定访问者，匿名访问可使用随机会话。根据目标服务、租户、资源、方法和关键参数生成稳定且唯一的 `operationId`，必要时使用规范化请求的摘要。签发与提交时分别按实际操作构造上下文。不要把客户端传入的属性表直接合并进来。

```java
Map<String, Object> context = Map.of(
        CaptchaContextKeys.SESSION_ID, sessionId,
        CaptchaContextKeys.OPERATION_ID, operationId,
        CaptchaContextKeys.RISK_SCORE, serverRiskScore); // Integer，0 到 100
CaptchaChallenge challenge = engine.issue(new CaptchaIssueRequest("export", 2, 120, null, context));

// 收到响应后重新计算上下文，尤其是当下的风险分和程序放行策略。
var attributes = new HashMap<>(currentServerContext);
attributes.put(CaptchaContextKeys.AUTOMATION_POLICY, allowAutomationForThisCall
        ? AutomationPolicy.ALLOW_VERIFIED : AutomationPolicy.HUMAN_ONLY);
var request = new CaptchaVerifyRequest(challengeId, response, "export", true, attributes);
CaptchaVerifyResult result = engine.verify(request);
if (result.requiresSecondaryChallenge()) {
    // 仅返回 result.nextChallenge()，让客户端用新 ID 再次提交到同一接口。
} else if (result.valid()) {
    // 检查当前主体的业务权限并幂等执行已绑定的操作。
} else {
    // 拒绝本次操作。对外给出通用提示，详细原因留在服务端。
}
```

省略策略时默认拒绝程序。只有枚举 `AutomationPolicy.ALLOW_VERIFIED` 开启放行，字符串和布尔值无效。所有分支都要求 `markUsed=true`，挑战匹配当前上下文后先原子消费，再校验响应。答错、超时或远程校验失败需重新取题。二次挑战沿用最初的过期时间。

## 交互通道

1. 客户端按 `metadata.stage=SLIDER` 渲染 `backgroundSvg` 和 `pieceSvg`。以背景原始像素为单位，拼图主体左上角从 `(0, y)` 开始。拼图 SVG 四边留有 `floor(pieceSize / 4)` 的边距，渲染图像时需要减去该偏移。缩放后按背景原始宽高换算指针位移。
2. 按下时记录 `0,0,0`，移动和松开时记录相对指针位移与相对毫秒数，合并同一毫秒的事件。提交 `x=<水平位移>;track=0,0,0|<dx>,<dy>,<ms>|...`。末点横坐标与提交位置最多相差 1 像素。服务端限制响应为 32768 个字符，最多 1024 个点，同时检查服务端实际耗时、位置、单调时间、速度变化、微调等特征。
3. 默认轨迹得分低于 60 或一致性检查失败时拒绝。得分 60 到 79，或签发和校验两次风险分的较大值达到 `stepUpAt`（默认 70），都需要独立验证。风险分由业务根据请求频率、历史失败、会话可信度等信号计算。阈值是初始规则，得分不代表概率。敏感场景可设 `stepUpAt(0)` 强制二次验证。
4. 进入 `USER_VERIFICATION` 阶段时，以新的挑战 ID 和证明提交，不再提交滑块或程序签名。未配置验证器、验证异常或过期均无法通过。Turnstile 使用相同站点的公开 site key，客户端将 `nextChallenge.metadata.challenge` 原样用作 `cData`。服务端对照动作、域名和挑战标识。示例使用已加载的 Turnstile 组件。

```js
turnstile.render(container, {
    sitekey: publicSiteKey,
    action: "human_verification",
    cData: nextChallenge.metadata.challenge,
    callback: token => submit(nextChallenge.id, token)
})
```

也可实现 `UserVerification` 接入已有的 WebAuthn 服务。将收到的 Base64URL 挑战解码为字节，交由可信服务验证本次断言、凭据所属用户、来源、RP ID、签名、用户在场和用户验证标志。禁止直接信任前端的成功标记。拖动交互对部分用户有障碍，应在业务层提供独立、同等强度的无障碍验证途径。

## 程序通道

运行仓库中的 [Java 示例](../examples/VerifiedAutomation.java) 可查看同一已登记程序在两种策略下的结果。

```sh
mvn package
java -cp target/classes examples/VerifiedAutomation.java
```

程序向同一接口取题，独立确认目标服务、场景和操作后直接签名，无需拖动。私钥由程序持有，服务端仅保存公钥、唯一密钥 ID 和允许的场景。校验时必须同时满足密钥已登记、签名有效、场景精确匹配且本次调用明确允许。自动化通道独立于交互风险阈值，对高风险操作要禁用程序时，业务端在本次调用设置 `HUMAN_ONLY`。

```java
String response = AutomationProof.sign("report-reader", privateKey, "export", operationId, challenge.id());
```

跨语言接入时使用 Ed25519 签名以下 UTF-8 字节。`b64` 为无填充 Base64URL，字符串先编码为 UTF-8。密钥 ID 仅允许 1 到 64 位英文字母、数字、下划线或连字符。挑战 ID 保持原样。

```text
new-century-captcha/automation/v1.<keyId>.<b64(scope)>.<b64(operationId)>.<challengeId>
```

响应格式为 `auto1.<keyId>.<b64(signature)>`。不要将签名能力开放给不受信任的调用方。定期轮换密钥，撤销时从登记表移除对应 ID 并在所有实例更新验证器。按程序身份执行独立配额与业务鉴权。

## 上线检查

- 单进程可使用 `new InMemoryReplayGuard(100_000)`，容量满时拒绝新验证，重启会丢失记录。生产多实例应共享原子防重放存储，例如按传入 TTL 执行 Redis `SET key 1 NX EX ttl`，只有首次写入成功才返回真。禁止空实现和存储故障放行。各节点同步时间并为时钟偏差留出存储余量。
- 通过 HTTPS 传输。按会话、来源和程序身份限制取题及提交频率。拒绝客户端选择验证器或弱化策略，避免其它低强度验证结果被用于受保护操作。
- 仅记录必要的结果类别、原因、耗时、二次验证率与业务滥用反馈。不要记录原始轨迹、会话令牌、签名或私钥。先用真实流量分设备测量误拒率、漏放率与完成率，再调整阈值。单元测试仅覆盖功能行为。
