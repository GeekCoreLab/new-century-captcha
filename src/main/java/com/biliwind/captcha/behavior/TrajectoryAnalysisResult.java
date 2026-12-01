package com.biliwind.captcha.behavior;

import java.util.List;

/**
 * 行为轨迹分析结果。
 *
 * @param human      是否判定为人类操作
 * @param score      人类行为综合得分（0 ~ 100）
 * @param reasonCode 主结果码（如 {@code OK}、{@code TOO_FAST}、{@code CONSTANT_VELOCITY}、{@code ZERO_Y_JITTER} 等）
 * @param flags      命中的异常或加分特征标记
 */
public record TrajectoryAnalysisResult(
        boolean human,
        int score,
        String reasonCode,
        List<String> flags) {

    public TrajectoryAnalysisResult {
        flags = flags == null ? List.of() : List.copyOf(flags);
    }
}
