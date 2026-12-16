package com.ace.envsimulator.model;

public enum DetectionStatus {
    PASS("通过"), SUSPICIOUS("可疑"), RISK("风险"),
    RESTRICTED("受限"), UNAVAILABLE("未提供"), UNSUPPORTED("不兼容"), FAILED("失败");

    public final String label;

    DetectionStatus(String label) { this.label = label; }

    public boolean incomplete() {
        return this == RESTRICTED || this == UNAVAILABLE || this == UNSUPPORTED || this == FAILED;
    }
}
