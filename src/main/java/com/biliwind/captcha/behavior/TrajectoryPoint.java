package com.biliwind.captcha.behavior;

/**
 * 单个行为轨迹采样点（水平坐标 x、垂直坐标 y、相对时间戳 tMillis）。
 */
public record TrajectoryPoint(double x, double y, long tMillis) {
}
