package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;
import android.content.pm.ApplicationInfo;
import android.content.pm.PackageManager;

public final class VisibleLabelCheck extends BaseCheck {
    public VisibleLabelCheck() { super("apps.labels", "可见应用", "名称中的零宽字符"); }

    private static final String RULE = "仅检查已可见的显示名称。排除常见连字和表情连接符。字符本身不能证明漏洞或 Root。";

    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        PackageManager pm = context.getPackageManager();
        int count = 0, hits = 0, errors = 0;
        StringBuilder names = new StringBuilder();
        for (ApplicationInfo app : pm.getInstalledApplications(0)) {
            if (Thread.currentThread().isInterrupted()) break;
            try {
                CharSequence label = app.loadLabel(pm);
                if (label == null) { errors++; continue; }
                count++;
                if (containsInvisible(label.toString())) {
                    hits++;
                    if (hits <= 10) names.append('\n').append(app.packageName);
                }
            } catch (RuntimeException ignored) { errors++; }
        }
        String data = "可读名称=" + count + "\n含指定字符=" + hits + "\n无法读取=" + errors
                + "\n检查 U+200B、U+FEFF、U+2060。最多列出十个命中包名。" + names;
        if (count == 0) return unavailable(start, "没有可供检查的应用名称", data, RULE);
        if (hits > 0) return suspicious(start, hits + " 个可见名称含零宽字符，需人工核实", data, RULE);
        return pass(start, "已读名称中未见指定字符", data, RULE);
    }

    static boolean containsInvisible(String label) {
        return label.indexOf('\u200b') >= 0 || label.indexOf('\ufeff') >= 0 || label.indexOf('\u2060') >= 0;
    }
}
