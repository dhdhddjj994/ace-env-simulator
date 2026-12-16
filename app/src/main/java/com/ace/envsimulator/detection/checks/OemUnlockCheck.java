package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;

public final class OemUnlockCheck extends BaseCheck {
    public OemUnlockCheck() { super("oem.unlock", "启动可信度", "OEM 解锁许可"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        String allowed = CheckSupport.getProp("sys.oem_unlock_allowed");
        String evidence = "sys.oem_unlock_allowed=" + (allowed.isEmpty() ? "<empty>" : allowed);
        if (!"0".equals(allowed) && !"1".equals(allowed)) return unavailable(start, "系统未提供标准 OEM 解锁标志", evidence,
                "属性缺失或取值无法识别");
        if ("1".equals(allowed)) return suspicious(start, "系统允许 OEM 解锁", evidence,
                "解锁许可仅反映设置，实际状态另行检查");
        return pass(start, "系统未开放 OEM 解锁许可", evidence, "sys.oem_unlock_allowed==0");
    }
}
