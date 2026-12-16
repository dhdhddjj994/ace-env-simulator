package com.ace.envsimulator.detection.checks;

import com.ace.envsimulator.model.DetectionStatus;
import com.ace.envsimulator.detection.DetectionCheck;
import com.ace.envsimulator.model.DetectionResult;

abstract class BaseCheck implements DetectionCheck {
    private final String id;
    private final String title;
    final String category;

    BaseCheck(String id, String category, String title) {
        this.id = id; this.category = category; this.title = title;
    }

    @Override public String id() { return id; }
    @Override public String title() { return title; }

    final DetectionResult result(long start, DetectionStatus status, String summary, String evidence, String rule) {
        return new DetectionResult(id, category, title, status, summary, evidence, rule,
                (System.nanoTime() - start) / 1_000_000L);
    }
    final DetectionResult pass(long start, String summary, String evidence, String rule) {
        return result(start, DetectionStatus.PASS, summary, evidence, rule);
    }
    final DetectionResult suspicious(long start, String summary, String evidence, String rule) {
        return result(start, DetectionStatus.SUSPICIOUS, summary, evidence, rule);
    }
    final DetectionResult risk(long start, String summary, String evidence, String rule) {
        return result(start, DetectionStatus.RISK, summary, evidence, rule);
    }
    final DetectionResult restricted(long start, String summary, String evidence, String rule) {
        return result(start, DetectionStatus.RESTRICTED, summary, evidence, rule);
    }
    final DetectionResult unavailable(long start, String summary, String evidence, String rule) {
        return result(start, DetectionStatus.UNAVAILABLE, summary, evidence, rule);
    }
    final DetectionResult unsupported(long start, String summary, String evidence, String rule) {
        return result(start, DetectionStatus.UNSUPPORTED, summary, evidence, rule);
    }
    final DetectionResult failed(long start, String summary, String evidence, String rule) {
        return result(start, DetectionStatus.FAILED, summary, evidence, rule);
    }
}
