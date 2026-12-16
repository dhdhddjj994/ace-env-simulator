package com.ace.envsimulator.detection;

import com.ace.envsimulator.model.DetectionResult;
import com.ace.envsimulator.model.DetectionStatus;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/** Main-thread state. A refresh replaces only its own rows, never the full scan. */
public final class ScanSession {
    private final Map<String, DetectionResult> latest = new LinkedHashMap<>();
    private final List<String> changes = new ArrayList<>();
    private String full = "";
    private String refresh = "";
    private int rounds;

    public void accept(List<DetectionResult> rows, boolean partial, String time) {
        if (!partial) {
            latest.clear();
            changes.clear();
            full = time;
            refresh = "";
            rounds = 0;
        } else {
            refresh = time;
            rounds++;
        }
        for (DetectionResult row : rows) {
            DetectionResult old = latest.put(row.id, row);
            if (old != null && old.status != row.status) {
                changes.add(time + " " + row.title + " " + old.status.label + " → " + row.status.label);
                if (changes.size() > 50) changes.remove(0);
            }
        }
    }

    public List<DetectionResult> rows() { return new ArrayList<>(latest.values()); }
    public String stage() {
        return "全检 " + full + (rounds == 0 ? " · 点击结果查看依据" : " · 复查 " + refresh + " × " + rounds);
    }

    public String report() {
        List<DetectionResult> rows = rows();
        StringBuilder out = new StringBuilder(stage()).append('\n')
                .append(BasicResultInterpreter.rootVerdict(rows)).append('\n')
                .append("独立检查 ").append(rows.size()).append(" 项 · ")
                .append(BasicResultInterpreter.count(rows).describe()).append('\n');
        for (DetectionStatus status : DetectionStatus.values()) {
            if (!status.incomplete()) continue;
            int count = 0;
            for (DetectionResult row : rows) if (row.status == status) count++;
            out.append(status.label).append(' ').append(count).append("  ");
        }
        out.append("\n仅覆盖普通应用可见范围。未完成的检查不计作风险或通过。")
                .append("\n复查只更新文件、进程、本应用环境、调试、ADB 和 SELinux 相关结果。");
        int i = 0;
        for (DetectionResult row : rows) {
            out.append("\n\n[").append(++i).append('/').append(rows.size()).append("] ")
                    .append(row.status.label).append(" | ").append(row.category).append(" | ").append(row.title)
                    .append("\n结论：").append(row.summary).append("\n证据：\n").append(row.evidence)
                    .append("\n规则：").append(row.rule).append("\n耗时：").append(row.durationMs).append(" ms");
        }
        if (!changes.isEmpty()) {
            out.append("\n\n复查状态变化（最多保留最近 50 条）\n");
            for (String change : changes) out.append(change).append('\n');
        }
        return out.toString();
    }
}
