package com.biliwind.captcha.verification;

/**
 * 独立用户验证的服务端适配器。仅在当前用户对本次 challenge 的证明通过完整校验后返回 true。
 * 例如接入业务已有的 WebAuthn 服务，校验签名、来源、RP ID、凭据归属、UP 和 UV。
 */
@FunctionalInterface
public interface UserVerification {
    boolean verify(String sessionId, String scope, String operationId, String challenge, String assertion);
}
