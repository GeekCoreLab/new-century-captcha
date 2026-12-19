package com.biliwind.captcha.verification;

/** 仅供业务服务端在校验时选择。缺省或无法识别的值均按 HUMAN_ONLY 处理。 */
public enum AutomationPolicy {
    HUMAN_ONLY,
    ALLOW_VERIFIED
}
