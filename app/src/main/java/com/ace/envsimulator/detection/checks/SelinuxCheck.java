package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;

public final class SelinuxCheck extends BaseCheck {
    public SelinuxCheck() { super("selinux", "系统策略", "SELinux 强制状态"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        String enforce = CheckSupport.readText("/sys/fs/selinux/enforce", 32).trim();
        String command = CheckSupport.command(1200, "getenforce").stdout.trim();
        return evaluate(start, enforce, command);
    }

    DetectionResult evaluate(long start, String enforce, String command) {
        String evidence = "/sys/fs/selinux/enforce=" + value(enforce) + "\ngetenforce=" + value(command);
        boolean disabled = "Permissive".equalsIgnoreCase(command) || "Disabled".equalsIgnoreCase(command);
        if (("1".equals(enforce) && disabled) || ("0".equals(enforce) && "Enforcing".equalsIgnoreCase(command)))
            return suspicious(start, "两种 SELinux 读数矛盾", evidence, "同一状态的读数不一致，需重新确认");
        if ("0".equals(enforce) || disabled)
            return risk(start, "SELinux 未处于 Enforcing", evidence, "enforce==0、Permissive 或 Disabled");
        if ("1".equals(enforce) || "Enforcing".equalsIgnoreCase(command))
            return pass(start, "SELinux 处于 Enforcing", evidence, "enforce==1 或 getenforce==Enforcing");
        return unknown(start, "SELinux 状态不可确定", evidence, "未知值单独展示");
    }
    private String value(String v) { return v.isEmpty() ? "<empty>" : v; }
}
