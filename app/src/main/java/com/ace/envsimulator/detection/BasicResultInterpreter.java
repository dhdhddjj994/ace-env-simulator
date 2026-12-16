package com.ace.envsimulator.detection;

import com.ace.envsimulator.model.DetectionResult;
import com.ace.envsimulator.model.DetectionStatus;
import java.util.List;

/** One row per check. Derived verdicts never enter the list, filters or denominators. */
public final class BasicResultInterpreter {
    private BasicResultInterpreter() {}

    public static final class Counts {
        public final int pass, incomplete, suspicious, risk;

        private Counts(int pass, int incomplete, int suspicious, int risk) {
            this.pass = pass;
            this.incomplete = incomplete;
            this.suspicious = suspicious;
            this.risk = risk;
        }

        public int total() { return pass + incomplete + suspicious + risk; }

        public DetectionStatus status() {
            if (risk > 0) return DetectionStatus.RISK;
            if (suspicious > 0) return DetectionStatus.SUSPICIOUS;
            if (incomplete > 0 || total() == 0) return DetectionStatus.UNAVAILABLE;
            return DetectionStatus.PASS;
        }

        public String describe() {
            return "通过 " + pass + " · 未完成 " + incomplete + " · 可疑 " + suspicious + " · 风险 " + risk;
        }
    }

    public static Counts count(List<DetectionResult> rows) { return count(rows, false); }

    private static Counts count(List<DetectionResult> rows, boolean rootOnly) {
        int pass = 0, incomplete = 0, suspicious = 0, risk = 0;
        for (DetectionResult row : rows) {
            if (rootOnly && !isRootCheck(row.id)) continue;
            switch (row.status) {
                case PASS: pass++; break;
                case RESTRICTED: case UNAVAILABLE: case UNSUPPORTED: case FAILED: incomplete++; break;
                case SUSPICIOUS: suspicious++; break;
                case RISK: risk++; break;
            }
        }
        return new Counts(pass, incomplete, suspicious, risk);
    }

    // Only checks in this namespace report root-specific observations.
    public static boolean isRootCheck(String id) {
        return id.startsWith("root.") || id.equals("persona.vendor.root");
    }

    public static Counts rootCounts(List<DetectionResult> rows) { return count(rows, true); }

    public static String rootCoverage(List<DetectionResult> rows) {
        Counts root = rootCounts(rows);
        return "Root 检查 · 已完成 " + (root.total() - root.incomplete) + "/" + root.total() + " 项";
    }

    public static String rootVerdict(List<DetectionResult> rows) {
        Counts root = rootCounts(rows);
        if (root.total() == 0 || root.total() == root.incomplete) return "Root 检测缺少可用数据";
        if (root.risk > 0) return "发现 Root 相关证据，需核实";
        if (root.suspicious > 0) return "发现 Root 相关线索，尚未确认";
        return root.incomplete > 0 ? "未发现明确 Root 证据（受限）" : "可见范围内未发现 Root 证据";
    }
}
