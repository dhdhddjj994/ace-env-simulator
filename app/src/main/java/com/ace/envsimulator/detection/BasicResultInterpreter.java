package com.ace.envsimulator.detection;

import com.ace.envsimulator.model.DetectionResult;
import com.ace.envsimulator.model.DetectionStatus;
import java.util.List;

/** One row per check. Derived verdicts never enter the list, filters or denominators. */
public final class BasicResultInterpreter {
    private BasicResultInterpreter() {}

    public static final class Counts {
        public final int pass, unknown, suspicious, risk;

        private Counts(int pass, int unknown, int suspicious, int risk) {
            this.pass = pass;
            this.unknown = unknown;
            this.suspicious = suspicious;
            this.risk = risk;
        }

        public int total() { return pass + unknown + suspicious + risk; }

        public DetectionStatus status() {
            if (risk > 0) return DetectionStatus.RISK;
            if (suspicious > 0) return DetectionStatus.SUSPICIOUS;
            if (unknown > 0 || total() == 0) return DetectionStatus.UNKNOWN;
            return DetectionStatus.PASS;
        }

        public String describe() {
            return "通过 " + pass + " · 未知 " + unknown + " · 可疑 " + suspicious + " · 风险 " + risk;
        }
    }

    public static Counts count(List<DetectionResult> rows) { return count(rows, false); }

    private static Counts count(List<DetectionResult> rows, boolean rootOnly) {
        int pass = 0, unknown = 0, suspicious = 0, risk = 0;
        for (DetectionResult row : rows) {
            if (rootOnly && !isRootCheck(row.id)) continue;
            switch (row.status) {
                case PASS: pass++; break;
                case UNKNOWN: unknown++; break;
                case SUSPICIOUS: suspicious++; break;
                case RISK: risk++; break;
            }
        }
        return new Counts(pass, unknown, suspicious, risk);
    }

    // Debug builds, unlock state and missing external configuration do not establish root.
    private static boolean isRootCheck(String id) {
        switch (id) {
            case "root.slot.0": case "root.slot.1": case "root.slot.2":
            case "root.slot.10": case "root.slot.12": case "root.slot.13":
            case "java.root": case "persona.vendor.root": return true;
            default: return false;
        }
    }

    public static String rootVerdict(List<DetectionResult> rows) {
        Counts root = count(rows, true);
        if (root.total() == 0 || root.total() == root.unknown) return "Root 检测缺少可用数据";
        if (root.risk > 0) return "发现 Root 相关证据，需核实";
        if (root.suspicious > 0) return "发现 Root 相关线索，尚未确认";
        return root.unknown > 0 ? "未发现明确 Root 证据，部分项目未知" : "可见范围内未发现 Root 证据";
    }
}
