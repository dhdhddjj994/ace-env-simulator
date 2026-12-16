package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.os.Build;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;

public final class BuildSecurityCheck extends BaseCheck {
    public BuildSecurityCheck() { super("build.security", "系统策略", "系统构建与安全属性"); }

    @Override public DetectionResult run(Context context) {
        return evaluate(System.nanoTime(), CheckSupport.getProp("ro.secure"), Build.TYPE,
                java.util.Arrays.toString(Build.SUPPORTED_ABIS));
    }

    DetectionResult evaluate(long start, String secure, String type, String abis) {
        String evidence = "ro.secure=" + secure + "\nBuild.TYPE=" + type + "\nBuild.SUPPORTED_ABIS=" + abis;
        String rule = "AOSP 常规 user 构建默认 ro.secure=1。工程构建或属性偏离只作提示，架构仅供参考。";
        if ("0".equals(secure) || "eng".equals(type) || "userdebug".equals(type))
            return suspicious(start, "检测到工程构建或调试属性", evidence, rule);
        if (!"1".equals(secure) || !"user".equals(type))
            return unknown(start, "缺少可识别的构建类型或安全属性", evidence, rule);
        return pass(start, "系统构建与常规 user 配置相符", evidence, rule);
    }
}
