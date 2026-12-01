package com.biliwind.captcha.behavior;

import java.util.ArrayList;
import java.util.List;
import java.util.Objects;

/**
 * 纯数学统计的行为轨迹分析算法（用于滑块、旋转等拖动交互验证码防脚本）。
 *
 * <p>核心检测维度：
 * <ul>
 *     <li>采样点数与总耗时分布（拦截瞬移、超快脚本与异常超时）；</li>
 *     <li>时间单调性与采样间隔抖动（拦截机械固定步长定时注入）；</li>
 *     <li>速度变异系数（CV）与加减速特征（拦截匀速直线拖动）；</li>
 *     <li>Y 轴微抖动方差（拦截水平坐标严格为 0 的自动化拖拽）；</li>
 *     <li>终点附近减速 / 轻微回拉微调加分特征。</li>
 * </ul>
 */
public final class TrajectoryAnalyzer {

    private final TrajectoryConfig config;

    public TrajectoryAnalyzer() {
        this(TrajectoryConfig.DEFAULT);
    }

    public TrajectoryAnalyzer(TrajectoryConfig config) {
        this.config = Objects.requireNonNull(config, "config must not be null");
    }

    /**
     * 解析紧凑字符串格式的轨迹：{@code x0,y0,t0|x1,y1,t1|...}。
     */
    public static List<TrajectoryPoint> parseCompact(String raw) {
        if (raw == null || raw.isBlank()) {
            return List.of();
        }
        String[] segments = raw.split("\\|");
        List<TrajectoryPoint> points = new ArrayList<>(segments.length);
        for (String seg : segments) {
            String trimmed = seg.trim();
            if (trimmed.isEmpty()) {
                continue;
            }
            String[] fields = trimmed.split(",");
            if (fields.length != 3) {
                return List.of();
            }
            try {
                double x = Double.parseDouble(fields[0].trim());
                double y = Double.parseDouble(fields[1].trim());
                long t = Long.parseLong(fields[2].trim());
                if (!Double.isFinite(x) || !Double.isFinite(y)) {
                    return List.of();
                }
                points.add(new TrajectoryPoint(x, y, t));
            } catch (NumberFormatException e) {
                return List.of();
            }
        }
        return points;
    }

    public TrajectoryAnalysisResult analyze(List<TrajectoryPoint> points) {
        List<String> flags = new ArrayList<>();
        if (points == null || points.size() < config.minPoints()) {
            return new TrajectoryAnalysisResult(false, 0, "TOO_FEW_POINTS", List.of("TOO_FEW_POINTS"));
        }

        long firstT = points.get(0).tMillis();
        long lastT = points.get(points.size() - 1).tMillis();
        long duration = lastT - firstT;
        if (duration < config.minDurationMs()) {
            return new TrajectoryAnalysisResult(false, 5, "TOO_FAST", List.of("TOO_FAST"));
        }
        if (duration > config.maxDurationMs()) {
            return new TrajectoryAnalysisResult(false, 10, "TOO_SLOW", List.of("TOO_SLOW"));
        }

        List<Double> velocities = new ArrayList<>();
        List<Double> dtList = new ArrayList<>();
        double ySum = 0.0;
        for (TrajectoryPoint p : points) {
            ySum += p.y();
        }
        double yMean = ySum / points.size();
        double yVarSum = 0.0;
        for (TrajectoryPoint p : points) {
            double dy = p.y() - yMean;
            yVarSum += dy * dy;
        }
        double yVariance = yVarSum / points.size();

        boolean hasOvershootCorrection = false;
        double maxX = points.get(0).x();
        for (int i = 1; i < points.size(); i++) {
            TrajectoryPoint prev = points.get(i - 1);
            TrajectoryPoint curr = points.get(i);
            long dt = curr.tMillis() - prev.tMillis();
            if (dt < 0) {
                return new TrajectoryAnalysisResult(false, 0, "NON_MONOTONIC_TIME", List.of("NON_MONOTONIC_TIME"));
            }
            if (dt > 0) {
                double dx = curr.x() - prev.x();
                double dy = curr.y() - prev.y();
                double speed = Math.hypot(dx, dy) / dt;
                velocities.add(speed);
                dtList.add((double) dt);
            }
            if (curr.x() > maxX) {
                maxX = curr.x();
            } else if (curr.x() < maxX - 1.0) {
                hasOvershootCorrection = true;
            }
        }

        if (velocities.size() < 3) {
            return new TrajectoryAnalysisResult(false, 10, "INSUFFICIENT_MOTION", List.of("INSUFFICIENT_MOTION"));
        }

        int score = 100;
        String primaryReason = "OK";

        // 1. Y 轴微抖动检测
        if (yVariance < config.minYVariance()) {
            score -= 35;
            flags.add("LOW_Y_JITTER");
            primaryReason = "LOW_Y_JITTER";
        }

        // 2. 速度变异系数（检测匀速直线脚本）
        double velocityCv = coefficientOfVariation(velocities);
        if (velocityCv < config.minVelocityCv()) {
            score -= 40;
            flags.add("CONSTANT_VELOCITY");
            if ("OK".equals(primaryReason)) {
                primaryReason = "CONSTANT_VELOCITY";
            }
        }

        // 3. 采样时间间隔变异系数（检测机械等间隔定时器）
        double dtCv = coefficientOfVariation(dtList);
        if (dtCv < 0.03 && dtList.size() >= 6) {
            score -= 20;
            flags.add("UNIFORM_TIME_INTERVAL");
            if ("OK".equals(primaryReason)) {
                primaryReason = "UNIFORM_TIME_INTERVAL";
            }
        }

        // 4. 末端减速特征检测（人类接近目标通常减速）
        double peakVelocity = velocities.stream().mapToDouble(Double::doubleValue).max().orElse(0.0);
        double endVelocity = velocities.get(velocities.size() - 1);
        if (peakVelocity > 0 && endVelocity < peakVelocity * 0.7) {
            score = Math.min(100, score + 5);
            flags.add("END_DECELERATION");
        }

        // 5. 轻微回拉微调加分
        if (hasOvershootCorrection) {
            score = Math.min(100, score + 5);
            flags.add("OVERSHOOT_CORRECTION");
        }

        score = Math.max(0, Math.min(100, score));
        boolean human = score >= config.minPassScore();
        return new TrajectoryAnalysisResult(human, score, human ? "OK" : primaryReason, flags);
    }

    private static double coefficientOfVariation(List<Double> values) {
        if (values.isEmpty()) {
            return 0.0;
        }
        double mean = 0.0;
        for (double v : values) {
            mean += v;
        }
        mean /= values.size();
        if (mean <= 1e-9) {
            return 0.0;
        }
        double var = 0.0;
        for (double v : values) {
            double d = v - mean;
            var += d * d;
        }
        double std = Math.sqrt(var / values.size());
        return std / mean;
    }
}
