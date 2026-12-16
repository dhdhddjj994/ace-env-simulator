package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.os.Build;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;

public final class FingerprintConsistencyCheck extends BaseCheck {
    public FingerprintConsistencyCheck() { super("fingerprint.consistency", "设备画像", "系统指纹输入观察"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        Map<String, String> values = new LinkedHashMap<>();
        values.put("ro.build.fingerprint", CheckSupport.getProp("ro.build.fingerprint"));
        values.put("ro.system.build.fingerprint", CheckSupport.getProp("ro.system.build.fingerprint"));
        values.put("ro.vendor.build.fingerprint", CheckSupport.getProp("ro.vendor.build.fingerprint"));
        values.put("ro.odm.build.fingerprint", CheckSupport.getProp("ro.odm.build.fingerprint"));
        values.put("ro.bootimage.build.fingerprint", CheckSupport.getProp("ro.bootimage.build.fingerprint"));
        boolean generic = false;
        StringBuilder evidence = new StringBuilder();
        for (Map.Entry<String, String> entry : values.entrySet()) {
            String value = entry.getValue();
            String lower = value.toLowerCase(Locale.US);
            if (lower.contains("test-keys") ||
                    ("ro.build.fingerprint".equals(entry.getKey()) && lower.startsWith("generic/"))) generic = true;
            evidence.append(entry.getKey()).append('=').append(value.isEmpty() ? "<empty>" : value).append('\n');
        }
        evidence.append("Build.FINGERPRINT=").append(Build.FINGERPRINT);
        String rule = "只比对主系统指纹和 Build.FINGERPRINT，不要求不同分区的指纹或版本相同。";
        String system = values.get("ro.build.fingerprint");
        if (generic) return suspicious(start, "主指纹为通用构建或存在测试签名", evidence.toString(), rule);
        if (system.isEmpty() || Build.UNKNOWN.equalsIgnoreCase(system) || Build.FINGERPRINT == null
                || Build.UNKNOWN.equalsIgnoreCase(Build.FINGERPRINT))
            return unavailable(start, "缺少主系统指纹", evidence.toString(), rule);
        if (!system.equals(Build.FINGERPRINT))
            return suspicious(start, "主系统指纹与应用读取的值不一致", evidence.toString(), rule);
        return pass(start, "主系统指纹的两个读数一致", evidence.toString(), rule);
    }
}
