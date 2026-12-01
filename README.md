# 新世纪验证码 (`new-century-captcha`)

可插拔的纯 Java 21 人机验证核心库（零外部运行时依赖），通过 `CaptchaProvider` SPI 支持自由扩展多种人机验证实现，内置无状态 HMAC-SHA256 工作量证明（PoW）验证器 `PowCaptchaProvider`。

## Maven 坐标

```xml
<dependency>
    <groupId>org.geekcorelab</groupId>
    <artifactId>new-century-captcha</artifactId>
    <version>0.1.0</version>
</dependency>
```

## 快速上手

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

## 自动发布

- **GitHub Packages**：推送至 `main` 分支或发布 `v*` 标签时自动触发 `.github/workflows/publish-github-packages.yml`。
- **Maven Central**：推送 `v*` 标签（如 `v0.1.0`）、发布 GitHub Release 或手动触发 `.github/workflows/publish-maven-central.yml` 自动签名并发布到 Sonatype Central Portal。
