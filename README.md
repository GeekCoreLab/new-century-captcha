# 新世纪验证码 (`new-century-captcha`)

可插拔的纯 Java 21 人机验证核心库（**零外部运行时依赖**），通过 `CaptchaProvider` 与 `CaptchaInterceptor` SPI 支持自由扩展多种验证器与生命周期节点自定义校验。

需要区分真人与已授权程序时，请使用 [人机验证与自动化授权](docs/human-verification.md)。交互结果表示风险判断，登记程序通过 Ed25519 签名确认身份。服务端默认拒绝自动化，只有本次校验设置 `CaptchaContextKeys.AUTOMATION_POLICY` 为 `AutomationPolicy.ALLOW_VERIFIED` 且登记场景匹配时才放行。参见[可运行示例](examples/VerifiedAutomation.java)。

## 内置验证器与核心能力

| Provider ID | 实现类 | 特点 |
| :--- | :--- | :--- |
| `human-verification` | `HumanVerificationProvider` | 严格滑块轨迹、风险分级、独立二次验证、按场景授权签名程序、强制一次性消费 |
| `pow` | `PowCaptchaProvider` | 无状态 HMAC-SHA256 单题工作量证明（PoW） |
| `batch-pow` | `BatchPowCaptchaProvider` | 批量子题 PoW（降低耗时方差、支持进度条与上下文绑定） |
| `svg-math` | `SvgMathCaptchaProvider` | 纯 SVG 矢量算术验证码（零 AWT/字体依赖、AES-GCM 无状态令牌、最小耗时校验） |
| `svg-slider` | `SvgSliderCaptchaProvider` | 纯 SVG 滑动拼图验证码（位置容差 + `TrajectoryAnalyzer` 行为轨迹分析） |
| `svg-rotate` | `SvgRotateCaptchaProvider` | 纯 SVG 图形旋转对齐验证码（圆周角容差 + 可选轨迹分析） |
| `coding` | `CodingCaptchaProvider` | 多语言 Hello World 拼写纠错抄写验证（容忍前导空格 + 下发/首字/尾字/提交时间戳机器人判定 + 风险自适应多子题 PoW 二次验证） |
| `turnstile` | `TurnstileCaptchaProvider` | Cloudflare Turnstile 适配器（基于 JDK 21 `HttpClient`，零依赖） |
| `adaptive` | `AdaptiveCaptchaProvider` | 自适应风控组合验证器（按 `riskScore` 动态路由签发并自动识别校验） |

此外还内置：
- **通用无状态加解密底座**（`StatelessTokenCodec`）：HMAC-SHA256 签名 + AES-256-GCM 密文载荷 + 上下文指纹绑定（IP/UA/Session 防代打）。
- **行为轨迹分析算法**（`TrajectoryAnalyzer`）：检测速度变异系数、Y 轴微抖动方差、机械等间隔采样、末端减速与回拉微调特征。
- **生命周期节点自定义验证**（`CaptchaInterceptor` & `PrerequisiteCaptchaInterceptor`）：支持在 `beforeIssue` / `afterIssue` / `beforeVerify` / `afterVerify` 节点挂载自定义校验，例如**配置请求交互式验证码前必须先完成一次 PoW**。

## Maven 坐标

```xml
<dependency>
    <groupId>org.geekcorelab</groupId>
    <artifactId>new-century-captcha</artifactId>
    <version>0.2.0</version>
</dependency>
```

## 在浏览器中测试

[Quarkus 验证实验室](examples/quarkus/README.md) 支持 8 种模式，可调整难度、有效期、风险分和程序放行策略，提交后查看服务端判定。使用 JDK 21 和 Maven 3.9，在仓库根目录运行以下命令。

```sh
cd examples/quarkus
mvn clean verify
java -jar target/quarkus-app/quarkus-run.jar
```

打开 [http://127.0.0.1:8097/](http://127.0.0.1:8097/)。示例允许网页控制测试策略，仅供本机调试。

## 快速上手

### 1. 基础 PoW 验证

```java
PowCaptchaProvider pow = new PowCaptchaProvider(
        PowConfig.builder("your-32-plus-char-secret-key").build(),
        (challengeId, remainingSeconds) -> true // 可选接入 Redis 防重放
);

NewCenturyCaptcha captcha = NewCenturyCaptcha.builder()
        .register(pow)
        .defaultProvider(PowCaptchaProvider.PROVIDER_ID)
        .build();

CaptchaChallenge challenge = captcha.issue(CaptchaIssueRequest.of("login", 14, 300));
CaptchaVerifyResult result = captcha.verify(CaptchaVerifyRequest.of(challenge.id(), proof, "login"));
```

### 2. 配置节点门禁：请求交互式验证码前必须先通过一次 PoW

```java
PowCaptchaProvider pow = new PowCaptchaProvider(PowConfig.builder(secret).build(), replayGuard);
SvgSliderCaptchaProvider slider = new SvgSliderCaptchaProvider(SvgSliderConfig.builder(secret).build(), replayGuard);

NewCenturyCaptcha captcha = NewCenturyCaptcha.builder()
        .register(pow)
        .register(slider)
        // 签发 svg-slider 前必须先完成一次难度 12 的 PoW（也可使用 requireBeforeIssueWhen 按风控条件触发）
        .requireBeforeIssue(SvgSliderCaptchaProvider.PROVIDER_ID, PowCaptchaProvider.PROVIDER_ID, 12, 120)
        .build();

// 1) 未携带前置 PoW 证明时，tryIssue 返回 allowed=false 并附带 requiredChallenge（前置 PoW 挑战）
CaptchaIssueResult step1 = captcha.tryIssue(SvgSliderCaptchaProvider.PROVIDER_ID, CaptchaIssueRequest.of("login", 2, 180));
CaptchaChallenge requiredPow = step1.requiredChallenge();

// 2) 客户端解出 requiredPow 后，通过 attributes 提交 gateChallengeId 与 gateResponse 换取新的滑块验证码
CaptchaIssueResult step2 = captcha.tryIssue(
        SvgSliderCaptchaProvider.PROVIDER_ID,
        new CaptchaIssueRequest("login", 2, 180, null, Map.of(
                CaptchaContextKeys.GATE_CHALLENGE_ID, requiredPow.id(),
                CaptchaContextKeys.GATE_RESPONSE, powProof)));
CaptchaChallenge sliderChallenge = step2.challenge();
```

### 3. Coding 验证模式（代码抄写与分级 PoW）

输入节奏只用于评估风险和调整计算量。即使被判为高风险，完成 PoW 后仍会返回 `valid=true`，因此不能把结果当作真人身份证明。生产环境请启用防重放存储、绑定会话并限制每题尝试次数，避免逐行猜答。语言偏好仅在允许列表内生效，场景名最多 512 个 UTF-8 字节。

```java
CodingCaptchaProvider coding = new CodingCaptchaProvider(
        CodingConfig.builder(secret)
                .lowRiskPow(4, 8)       // 正常人类：轻量多子题 PoW
                .mediumRiskPow(12, 12)  // 可疑行为：中等难度多子题 PoW
                .highRiskPow(24, 14)    // 疑似机器人：高难度多子题 PoW
                .extremeRiskPow(36, 16) // 明显机器人/时间戳异常：极高难度多子题 PoW
                .build(),
        replayGuard);

// 1) 签发带拼写错误的 Hello World 程序（支持 12 种主流语言）
CaptchaChallenge codeChallenge = coding.issue(CaptchaIssueRequest.of("login", 2, 300));
String code = (String) codeChallenge.metadata().get("code");

// 2) 阶段 1 校验：提交错行内容（不严格要求前导空格数量）+ 下发/首字/尾字/提交时间戳
CaptchaVerifyResult stage1 = coding.verify(CodingCaptchaProvider.verifyRequest(
        codeChallenge.id(),
        userTypedLine,
        "login",
        issuedAtMs, firstInputAtMs, lastInputAtMs, submittedAtMs));
if (!stage1.requiresSecondaryChallenge()) {
    return; // 答案错误或挑战失效，拒绝本次请求
}
CaptchaChallenge secondaryPow = stage1.nextChallenge();

// 3) 阶段 2 校验：客户端完成多子题 PoW 后提交至同一 verify 接口
CaptchaVerifyResult finalResult = coding.verify(
        CaptchaVerifyRequest.of(secondaryPow.id(), batchPowProof, "login"));
```

### 4. 自适应风控策略

```java
AdaptiveCaptchaProvider adaptive = AdaptiveCaptchaProvider.builder()
        .register(batchPow)
        .register(slider)
        .register(rotate)
        .whenRiskAtMost(30, BatchPowCaptchaProvider.PROVIDER_ID)
        .whenRiskAtMost(70, SvgSliderCaptchaProvider.PROVIDER_ID)
        .fallbackProvider(SvgRotateCaptchaProvider.PROVIDER_ID)
        .build();
```

## 自动发布

- **GitHub Packages**：推送至 `main` 分支或发布 `v*` 标签时自动触发 `.github/workflows/publish-github-packages.yml`。
- **Maven Central**：推送 `v*` 标签（如 `v0.2.0`）、发布 GitHub Release 或手动触发 `.github/workflows/publish-maven-central.yml` 自动签名并发布到 Sonatype Central Portal。
