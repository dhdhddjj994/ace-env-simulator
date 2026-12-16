package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;

public final class SystemMountCheck extends BaseCheck {
    public SystemMountCheck() { super("system.mounts", "系统策略", "系统分区挂载选项"); }

    private static final String RULE = "仅查看应用可见的系统挂载点。挂载选项 rw 不代表应用拥有写入权限。";

    @Override public DetectionResult run(Context context) {
        return evaluate(System.nanoTime(), CheckSupport.readText("/proc/self/mountinfo", 2 * 1024 * 1024));
    }

    DetectionResult evaluate(long start, String table) {
        StringBuilder evidence = new StringBuilder();
        boolean writable = false;
        for (String line : table.split("\n")) {
            // mountinfo fields 5 and 6 are the path and per-mount flags. Ignore superblock flags.
            int separator = line.indexOf(" - ");
            if (separator < 0) continue;
            String[] fields = line.substring(0, separator).split(" +", 7);
            if (fields.length < 6) continue;
            String path = fields[4];
            if (!path.equals("/system") && !path.equals("/vendor") && !path.equals("/product")
                    && !path.equals("/system_ext") && !path.equals("/odm")) continue;
            String flags = "," + fields[5] + ",";
            boolean rw = flags.contains(",rw,");
            if (rw == flags.contains(",ro,")) continue;
            writable |= rw;
            evidence.append(path).append(rw ? " rw\n" : " ro\n");
        }
        if (evidence.length() == 0)
            return unavailable(start, "没有可判读的独立系统挂载点", "挂载表受限或分区布局不同", RULE);
        if (writable) return suspicious(start, "系统挂载点包含读写选项", evidence.toString(), RULE);
        return pass(start, "已识别的系统挂载点均为只读", evidence.toString(), RULE);
    }
}
