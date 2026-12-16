package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;
import com.ace.envsimulator.detection.CheckSupport;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

public final class RootProcessCheck extends BaseCheck {
    public RootProcessCheck() { super("root.process", "Root 线索", "可见进程名称"); }

    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        List<String> values = new java.util.ArrayList<>(CheckSupport.readableProcCmdlines());
        values.removeAll(java.util.Collections.singleton(context.getPackageName()));
        return evaluate(start, values);
    }

    DetectionResult evaluate(long start, List<String> values) {
        String rule = "仅核对普通应用可读取的进程名。进程同名不能证明持有 Root。";
        Set<String> hits = new LinkedHashSet<>();
        for (String name : values) {
            String base = name.substring(name.lastIndexOf('/') + 1);
            if (base.equals("su") || base.equals("magiskd") || base.equals("daemonsu")) hits.add(base);
        }
        String data = "可读的其他进程数=" + values.size() + "\n精确匹配=" + hits;
        if (values.isEmpty()) return restricted(start, "当前应用看不到其他进程名", data, rule);
        if (!hits.isEmpty()) return suspicious(start, "读到 su 或管理服务同名进程", data, rule);
        return pass(start, "可读的 " + values.size() + " 个进程名未匹配", data, rule);
    }
}
