package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;
import com.ace.envsimulator.detection.CheckSupport;

public final class SelfContextCheck extends BaseCheck {
    public SelfContextCheck() { super("self.selinux", "系统策略", "本应用 SELinux 安全域"); }

    @Override public DetectionResult run(Context context) {
        String rule = "安全域只反映本应用身份，无法据此判断全局强制模式。";
        long start = System.nanoTime();
        String raw = CheckSupport.readText("/proc/self/attr/current", 4096).trim();
        if (raw.isEmpty()) return unavailable(start, "未读到本进程安全上下文", "/proc/self/attr/current 无可用值", rule);
        String[] fields = raw.split(":", 4);
        if (fields.length < 4) return unsupported(start, "安全上下文格式不兼容", "字段数=" + fields.length, rule);
        String domain = fields[2];
        if (domain.equals("su") || domain.equals("magisk") || domain.equals("kernelsu"))
            return suspicious(start, "本应用运行在非常规安全域", "domain=" + domain, rule);
        return pass(start, "已读取本应用安全域", "domain=" + domain, rule);
    }
}
