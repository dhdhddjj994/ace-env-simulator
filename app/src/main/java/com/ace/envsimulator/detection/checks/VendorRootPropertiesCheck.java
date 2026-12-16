package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;

public final class VendorRootPropertiesCheck extends BaseCheck {
    public VendorRootPropertiesCheck() { super("persona.vendor.root", "设备画像", "厂商 Root 启动属性"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        String boot = CheckSupport.getProp("ro.boot.bootisroot");
        String device = CheckSupport.getProp("ro.boot.deviceisroot");
        String evidence = "ro.boot.bootisroot=" + value(boot) + "\nro.boot.deviceisroot=" + value(device);
        if ("1".equals(boot) || "1".equals(device) || "true".equalsIgnoreCase(boot) || "true".equalsIgnoreCase(device))
            return risk(start, "厂商启动属性明确标记 Root", evidence,
                    "bootisroot/deviceisroot 任一为 1 或 true");
        if (!("0".equals(boot) || "false".equalsIgnoreCase(boot)
                || "0".equals(device) || "false".equalsIgnoreCase(device)))
            return unknown(start, "未读到可识别的厂商 Root 标志", evidence, "可选厂商属性缺失时无法判断");
        return pass(start, "厂商启动属性未标记 Root", evidence,
                "至少一项为 0/false，未读到阳性标志");
    }
    private String value(String value) { return value.isEmpty() ? "<empty>" : value; }
}
