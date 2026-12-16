package com.ace.envsimulator.model;

public final class DetectionResult {
    public final String id;
    public final String category;
    public final String title;
    public final DetectionStatus status;
    public final String summary;
    public final String evidence;
    public final String rule;
    public final long durationMs;

    public DetectionResult(String id, String category, String title, DetectionStatus status,
                           String summary, String evidence, String rule, long durationMs) {
        this.id = id;
        this.category = category;
        this.title = title;
        this.status = status;
        this.summary = nonBlank(summary, "该项没有返回摘要，无法判断");
        this.evidence = nonBlank(evidence, "该项没有返回原始反馈，无法判断");
        this.rule = nonBlank(rule, "无可用规则");
        this.durationMs = durationMs;
    }

    private static String nonBlank(String value, String fallback) {
        return value == null || value.trim().isEmpty() ? fallback : value;
    }
}
