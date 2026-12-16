package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;

public final class BootloaderCheck extends BaseCheck {
    public BootloaderCheck() { super("bootloader.lock", "启动可信度", "Bootloader 锁状态"); }

    @Override public DetectionResult run(Context context) {
        return evaluate(System.nanoTime(), CheckSupport.getProp("ro.boot.flash.locked"),
                CheckSupport.getProp("ro.boot.vbmeta.device_state"), CheckSupport.getProp("ro.boot.verifiedbootstate"));
    }

    DetectionResult evaluate(long start, String flash, String vbmeta, String state) {
        String evidence = "ro.boot.flash.locked=" + flash + "\nro.boot.vbmeta.device_state=" + vbmeta
                + "\nro.boot.verifiedbootstate=" + state;
        String rule = "比对锁属性与启动颜色。矛盾时需复核，解锁本身不能证明 Root。";
        boolean locked = "1".equals(flash) || "locked".equalsIgnoreCase(vbmeta);
        boolean unlocked = "0".equals(flash) || "unlocked".equalsIgnoreCase(vbmeta);
        if ((locked && unlocked) || (locked && "orange".equalsIgnoreCase(state))
                || (unlocked && ("green".equalsIgnoreCase(state) || "yellow".equalsIgnoreCase(state))))
            return suspicious(start, "启动锁信息相互矛盾", evidence, rule);
        if (unlocked) return risk(start, "启动锁属性显示已解锁", evidence, rule);
        if ("1".equals(flash) && "locked".equalsIgnoreCase(vbmeta))
            return pass(start, "两个启动锁属性均显示锁定", evidence, rule);
        return unavailable(start, "未读到完整的标准锁属性，请参照启动颜色", evidence, rule);
    }
}
