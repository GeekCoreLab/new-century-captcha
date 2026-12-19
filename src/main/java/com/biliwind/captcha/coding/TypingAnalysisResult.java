package com.biliwind.captcha.coding;

import java.util.List;

/**
 * 基于下发/首字输入/尾字输入/提交时间戳的机器人行为分析结果。
 *
 * @param botDetected     是否判定为机器人（{@code riskScore >= botRiskThreshold}）
 * @param riskScore       综合风险分（0~100，越高越可能是机器人）
 * @param riskLevel       风险等级（LOW / MEDIUM / HIGH / EXTREME）
 * @param reactionMs      阅读与反应耗时（首字输入时间 - 下发时间）
 * @param typingMs        输入耗时（尾字输入时间 - 首字输入时间）
 * @param submitDelayMs   输入完成到点击提交的停顿耗时（提交时间 - 尾字输入时间）
 * @param serverElapsedMs 服务端真实壁钟耗时（服务端收到校验时间 - 服务端下发时间）
 * @param msPerChar       单字符平均输入耗时（毫秒/字符）
 * @param reasons         触发的风险特征列表
 */
public record TypingAnalysisResult(
        boolean botDetected,
        int riskScore,
        RiskLevel riskLevel,
        long reactionMs,
        long typingMs,
        long submitDelayMs,
        long serverElapsedMs,
        double msPerChar,
        List<String> reasons) {

    public enum RiskLevel {
        LOW,
        MEDIUM,
        HIGH,
        EXTREME
    }

    public TypingAnalysisResult {
        reasons = reasons == null ? List.of() : List.copyOf(reasons);
    }
}
