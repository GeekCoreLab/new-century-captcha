# 新世纪验证码 (`new-century-captcha`)

可插拔的纯 Java 21 人机验证核心库（零外部运行时依赖），通过 `CaptchaProvider` SPI 支持自由扩展多种人机验证实现，内置无状态 HMAC-SHA256 工作量证明（PoW）验证器 `PowCaptchaProvider`。

## Maven 坐标

```xml
<dependency>
    <groupId>com.biliwind</groupId>
    <artifactId>new-century-captcha</artifactId>
    <version>0.1.0-SNAPSHOT</version>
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

## 扩展自定义验证器

实现 `com.biliwind.captcha.spi.CaptchaProvider` 并调用 `NewCenturyCaptcha.builder().register(myProvider)`（或通过 `META-INF/services/com.biliwind.captcha.spi.CaptchaProvider` 使用 `ServiceLoader` 自动发现）。
