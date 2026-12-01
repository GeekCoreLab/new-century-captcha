package com.biliwind.captcha.core;

import javax.crypto.Cipher;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.Objects;

/**
 * 通用无状态令牌编解码器（纯 JDK 21 实现，零外部依赖）。
 *
 * <p>支持：
 * <ul>
 *     <li>基于主密钥与域分离派生独立的 HMAC-SHA256 签名密钥与 AES-256-GCM 加密密钥；</li>
 *     <li>将任意明文载荷以 AES-256-GCM（前缀作为 AAD）加密封装为 URL-safe 无状态令牌；</li>
 *     <li>计算上下文指纹摘要（如 IP/UA/Session 绑定），防止跨端盗用与打码代打。</li>
 * </ul>
 */
public final class StatelessTokenCodec {

    private static final int GCM_IV_BYTES = 12;
    private static final int GCM_TAG_BITS = 128;
    private static final int CONTEXT_HASH_BYTES = 12;

    private final byte[] signingKey;
    private final SecretKeySpec aesKey;
    private final SecureRandom random = new SecureRandom();

    public StatelessTokenCodec(String secret, String domain) {
        if (secret == null || secret.isEmpty()) {
            throw new IllegalArgumentException("secret must not be empty");
        }
        if (domain == null || domain.isBlank()) {
            throw new IllegalArgumentException("domain must not be blank");
        }
        byte[] master = secret.getBytes(StandardCharsets.UTF_8);
        this.signingKey = hmacSha256(master, (domain + ":sign").getBytes(StandardCharsets.UTF_8));
        byte[] encKey = hmacSha256(master, (domain + ":enc").getBytes(StandardCharsets.UTF_8));
        this.aesKey = new SecretKeySpec(encKey, "AES");
    }

    /**
     * 使用 AES-256-GCM 封装无状态密文令牌，格式：{@code <prefix>.<base64url(iv || ciphertext || tag)>}。
     */
    public String sealEncrypted(String prefix, String plaintext) {
        Objects.requireNonNull(prefix, "prefix must not be null");
        Objects.requireNonNull(plaintext, "plaintext must not be null");
        byte[] iv = new byte[GCM_IV_BYTES];
        random.nextBytes(iv);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.ENCRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(prefix.getBytes(StandardCharsets.UTF_8));
            byte[] cipherBytes = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));
            byte[] combined = new byte[iv.length + cipherBytes.length];
            System.arraycopy(iv, 0, combined, 0, iv.length);
            System.arraycopy(cipherBytes, 0, combined, iv.length, cipherBytes.length);
            return prefix + "." + encodeBase64Url(combined);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to seal encrypted captcha token", e);
        }
    }

    /**
     * 解密并认证无状态令牌，校验失败时返回 {@code null}。
     */
    public String openEncrypted(String expectedPrefix, String token, int maxTokenLength) {
        if (expectedPrefix == null || token == null || token.isEmpty() || token.length() > maxTokenLength) {
            return null;
        }
        String head = expectedPrefix + ".";
        if (!token.startsWith(head)) {
            return null;
        }
        byte[] combined = decodeBase64Url(token.substring(head.length()));
        if (combined == null || combined.length <= GCM_IV_BYTES + 16) {
            return null;
        }
        byte[] iv = Arrays.copyOfRange(combined, 0, GCM_IV_BYTES);
        byte[] cipherBytes = Arrays.copyOfRange(combined, GCM_IV_BYTES, combined.length);
        try {
            Cipher cipher = Cipher.getInstance("AES/GCM/NoPadding");
            cipher.init(Cipher.DECRYPT_MODE, aesKey, new GCMParameterSpec(GCM_TAG_BITS, iv));
            cipher.updateAAD(expectedPrefix.getBytes(StandardCharsets.UTF_8));
            byte[] plain = cipher.doFinal(cipherBytes);
            return new String(plain, StandardCharsets.UTF_8);
        } catch (Exception e) {
            return null;
        }
    }

    /**
     * 使用派生签名密钥对载荷做 HMAC-SHA256 签名并 Base64URL 编码。
     */
    public String sign(String payload) {
        return encodeBase64Url(hmacSha256(signingKey, payload.getBytes(StandardCharsets.UTF_8)));
    }

    /**
     * 常量时间校验 HMAC-SHA256 签名。
     */
    public boolean verifySignature(String payload, String signatureBase64Url) {
        byte[] provided = decodeBase64Url(signatureBase64Url);
        if (provided == null || provided.length != 32) {
            return false;
        }
        byte[] expected = hmacSha256(signingKey, payload.getBytes(StandardCharsets.UTF_8));
        return MessageDigest.isEqual(provided, expected);
    }

    /**
     * 基于指定绑定键集合计算请求上下文指纹摘要（未配置绑定键时返回空串）。
     */
    public String computeContextDigest(Map<String, Object> attributes, List<String> bindingKeys) {
        if (bindingKeys == null || bindingKeys.isEmpty()) {
            return "";
        }
        StringBuilder sb = new StringBuilder();
        for (String key : bindingKeys) {
            Object val = attributes == null ? null : attributes.get(key);
            sb.append(key).append('=').append(val == null ? "" : String.valueOf(val).trim()).append('\n');
        }
        byte[] mac = hmacSha256(signingKey, sb.toString().getBytes(StandardCharsets.UTF_8));
        return encodeBase64Url(Arrays.copyOf(mac, CONTEXT_HASH_BYTES));
    }

    /**
     * 常量时间比对上下文指纹。
     */
    public static boolean constantTimeEquals(String a, String b) {
        if (a == null || b == null) {
            return a == null && b == null;
        }
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8));
    }

    public static byte[] hmacSha256(byte[] key, byte[] data) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(data);
        } catch (Exception e) {
            throw new IllegalStateException("Unable to compute HMAC-SHA256", e);
        }
    }

    public static byte[] sha256(byte[] data) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(data);
        } catch (Exception e) {
            throw new IllegalStateException("Unable to compute SHA-256", e);
        }
    }

    public static String encodeBase64Url(byte[] value) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(value);
    }

    public static byte[] decodeBase64Url(String value) {
        if (value == null || value.isEmpty()) {
            return null;
        }
        try {
            return Base64.getUrlDecoder().decode(value);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }
}
