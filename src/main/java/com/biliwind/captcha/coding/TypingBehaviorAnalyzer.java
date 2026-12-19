package com.biliwind.captcha.coding;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * 基于四类时间戳（下发、首字输入、尾字输入、提交）及服务端壁钟的机器人判定分析器。
 *
 * <p>核心检测维度：
 * <ul>
 *     <li>时间因果顺序校验（下发 &lt;= 首字 &lt;= 尾字 &lt;= 提交）；</li>
 *     <li>客户端耗时与服务端真实壁钟对比（防止客户端伪造慢速时间戳）；</li>
 *     <li>阅读反应时长（找错行并开始输入的最短人类反应时间）；</li>
 *     <li>字符输入速率与总输入时长（识别直接粘贴/脚本瞬间填充/超人打字速度）；</li>
 *     <li>尾字输入到提交之间的停顿间隔（识别脚本无缝触发 submit）。</li>
 * </ul>
 */
public final class TypingBehaviorAnalyzer {

    private final TypingBehaviorConfig config;

    public TypingBehaviorAnalyzer() {
        this(TypingBehaviorConfig.defaults());
    }

    public TypingBehaviorAnalyzer(TypingBehaviorConfig config) {
        this.config = Objects.requireNonNull(config, "config must not be null");
    }

    public TypingAnalysisResult analyze(
            long serverIssuedAtMs,
            Long clientIssuedAtMs,
            Long firstInputAtMs,
            Long lastInputAtMs,
            Long submittedAtMs,
            long serverReceivedAtMs,
            int expectedCharCount) {
        long serverElapsedMs = Math.max(0L, serverReceivedAtMs - serverIssuedAtMs);
        List<String> reasons = new ArrayList<>();

        if (firstInputAtMs == null || lastInputAtMs == null || submittedAtMs == null) {
            reasons.add("MISSING_TIMESTAMPS");
            return buildResult(90, 0L, 0L, 0L, serverElapsedMs, 0.0, reasons);
        }

        long effectiveIssuedAtMs = clientIssuedAtMs != null ? clientIssuedAtMs : serverIssuedAtMs;
        if (effectiveIssuedAtMs < 0 || firstInputAtMs < 0 || lastInputAtMs < 0 || submittedAtMs < 0) {
            reasons.add("INVALID_TIMESTAMPS");
            return buildResult(100, 0L, 0L, 0L, serverElapsedMs, 0.0, reasons);
        }
        long reactionMs = firstInputAtMs - effectiveIssuedAtMs;
        long typingMs = lastInputAtMs - firstInputAtMs;
        long submitDelayMs = submittedAtMs - lastInputAtMs;
        long clientTotalMs = submittedAtMs - effectiveIssuedAtMs;

        int charIntervals = Math.max(1, expectedCharCount - 1);
        double msPerChar = typingMs > 0 ? (double) typingMs / charIntervals : 0.0;

        int risk = 0;

        // 1. 时间因果顺序异常检测
        if (reactionMs < 0 || typingMs < 0 || submitDelayMs < 0) {
            risk += 75;
            reasons.add("TIMESTAMP_DISORDER");
        }

        // 2. 防客户端伪造耗时：客户端宣称总耗时显著超过服务端真实壁钟耗时
        if (clientTotalMs > serverElapsedMs + config.maxDurationDriftMs()) {
            risk += 65;
            reasons.add("TIMESTAMP_FORGED");
        }

        // 若未提供客户端下发时间，直接校验提交时间是否超前服务端时钟
        if (clientIssuedAtMs == null && submittedAtMs > serverReceivedAtMs + config.maxClockSkewMs()) {
            risk += 45;
            reasons.add("FUTURE_TIMESTAMP");
        }

        // 3. 服务端真实总耗时过短（无法被客户端伪造）
        if (serverElapsedMs < 400L) {
            risk += 65;
            reasons.add("SERVER_ELAPSED_INSTANT");
        } else if (serverElapsedMs < config.minServerElapsedMs()) {
            risk += 40;
            reasons.add("SERVER_ELAPSED_TOO_FAST");
        }

        // 4. 阅读与定位错行反应时间检测
        if (reactionMs >= 0) {
            if (reactionMs < config.instantReactionMs()) {
                risk += 45;
                reasons.add("REACTION_INSTANT");
            } else if (reactionMs < config.minHumanReactionMs()) {
                risk += 25;
                reasons.add("REACTION_TOO_FAST");
            }
        }

        // 5. 输入耗时与单字速率检测（识别粘贴、脚本填值、超人手速）
        if (typingMs >= 0 && expectedCharCount > 1) {
            if (typingMs == 0 || typingMs < config.minTypingMs()) {
                risk += 50;
                reasons.add("TYPING_INSTANT_OR_PASTE");
            } else if (msPerChar < config.botMsPerCharThreshold()) {
                risk += 45;
                reasons.add("TYPING_SPEED_BOT");
            } else if (msPerChar < config.suspiciousMsPerCharThreshold()) {
                risk += 20;
                reasons.add("TYPING_SPEED_SUSPICIOUS");
            }
        }

        // 6. 尾字输入至提交停顿检测
        if (submitDelayMs >= 0) {
            if (submitDelayMs < config.minHumanSubmitDelayMs()) {
                risk += 25;
                reasons.add("SUBMIT_DELAY_INSTANT");
            } else if (submitDelayMs < config.suspiciousSubmitDelayMs()) {
                risk += 10;
                reasons.add("SUBMIT_DELAY_FAST");
            }
        }

        return buildResult(risk, reactionMs, typingMs, submitDelayMs, serverElapsedMs, msPerChar, reasons);
    }

    private TypingAnalysisResult buildResult(
            int rawRisk,
            long reactionMs,
            long typingMs,
            long submitDelayMs,
            long serverElapsedMs,
            double msPerChar,
            List<String> reasons) {
        int clampedRisk = Math.max(0, Math.min(100, rawRisk));
        TypingAnalysisResult.RiskLevel level;
        if (clampedRisk >= 85) {
            level = TypingAnalysisResult.RiskLevel.EXTREME;
        } else if (clampedRisk >= 60) {
            level = TypingAnalysisResult.RiskLevel.HIGH;
        } else if (clampedRisk >= 30) {
            level = TypingAnalysisResult.RiskLevel.MEDIUM;
        } else {
            level = TypingAnalysisResult.RiskLevel.LOW;
        }
        boolean botDetected = clampedRisk >= config.botRiskThreshold();
        return new TypingAnalysisResult(
                botDetected,
                clampedRisk,
                level,
                reactionMs,
                typingMs,
                submitDelayMs,
                serverElapsedMs,
                msPerChar,
                reasons);
    }
}
