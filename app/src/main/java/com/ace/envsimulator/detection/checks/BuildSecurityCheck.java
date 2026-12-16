package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.os.Build;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;

public final class BuildSecurityCheck extends BaseCheck {
    public BuildSecurityCheck() { super("build.security", "系统策略", "系统构建与安全属性"); }

    @Override public DetectionResult run(Context context) {
        return evaluate(System.nanoTime(), CheckSupport.getProp("ro.secure"), Build.TYPE,
                java.util.Arrays.toString(Build.SUPPORTED_ABIS), CheckSupport.getProp("ro.debuggable"), Build.TAGS);
    }

    DetectionResult evaluate(long start, String secure, String type, String abis, String debug, String tags) {
        String evidence = "ro.secure=" + display(secure) + "\nro.debuggable=" + display(debug)
                + "\nBuild.TYPE=" + type + "\nBuild.TAGS=" + tags + "\nBuild.SUPPORTED_ABIS=" + abis;
        String rule = "对照 AOSP user 构建。调试或测试签名仅为构建线索。普通应用可见的系统属性受访问策略限制。空值无法区分未定义和不可见。";
        if ("0".equals(secure) || "false".equalsIgnoreCase(secure) || "1".equals(debug)
                || "true".equalsIgnoreCase(debug) || "eng".equals(type) || "userdebug".equals(type)
                || (tags != null && tags.contains("test-keys")))
            return suspicious(start, "工程构建、调试配置或测试签名", evidence, rule);
        if (secure.isEmpty() || debug.isEmpty())
            return unavailable(start, "构建类型为 " + type + "，当前应用未读到完整安全属性", evidence, rule);
        if (!("1".equals(secure) || "true".equalsIgnoreCase(secure)) ||
                !("0".equals(debug) || "false".equalsIgnoreCase(debug)) || !"user".equals(type))
            return unsupported(start, "构建属性格式与当前规则不兼容", evidence, rule);
        return pass(start, "系统构建与常规 user 配置相符", evidence, rule);
    }

    private static String display(String value) { return value.isEmpty() ? "<无返回>" : value; }
}
