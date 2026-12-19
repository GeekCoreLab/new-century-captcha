package com.biliwind.captcha.verification;

import com.biliwind.captcha.core.StatelessTokenCodec;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.Signature;
import java.util.regex.Pattern;

/** 登记程序的 Ed25519 挑战响应。签名端应独立确认业务场景和操作，私钥仅保存在程序侧。 */
public final class AutomationProof {
    static final String PREFIX = "auto1.";
    private static final Pattern KEY_ID = Pattern.compile("[A-Za-z0-9_-]{1,64}");

    private AutomationProof() {
    }

    public static String sign(String keyId, PrivateKey key, String scope, String operationId, String challengeId)
            throws GeneralSecurityException {
        checkKeyId(keyId);
        Signature signer = Signature.getInstance("Ed25519");
        signer.initSign(key);
        signer.update(message(keyId, scope, operationId, challengeId));
        return PREFIX + keyId + "." + StatelessTokenCodec.encodeBase64Url(signer.sign());
    }

    static void checkKeyId(String keyId) {
        if (keyId == null || !KEY_ID.matcher(keyId).matches()) {
            throw new IllegalArgumentException("Invalid automation key ID");
        }
    }

    static boolean verify(String keyId, PublicKey key, String scope, String operationId, String challengeId,
                          String encodedSignature) {
        if (encodedSignature.length() != 86) {
            return false;
        }
        byte[] signature = StatelessTokenCodec.decodeBase64Url(encodedSignature);
        if (signature == null || !StatelessTokenCodec.encodeBase64Url(signature).equals(encodedSignature)) {
            return false;
        }
        try {
            Signature verifier = Signature.getInstance("Ed25519");
            verifier.initVerify(key);
            verifier.update(message(keyId, scope, operationId, challengeId));
            return verifier.verify(signature);
        } catch (GeneralSecurityException ex) {
            return false;
        }
    }

    private static byte[] message(String keyId, String scope, String operationId, String challengeId) {
        return ("new-century-captcha/automation/v1." + keyId + "." + encode(scope) + "." + encode(operationId)
                + "." + challengeId).getBytes(StandardCharsets.UTF_8);
    }

    static String encode(String value) {
        return StatelessTokenCodec.encodeBase64Url(value.getBytes(StandardCharsets.UTF_8));
    }
}
