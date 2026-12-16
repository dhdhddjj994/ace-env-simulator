package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;

public final class DeveloperOptionsCheck extends BaseCheck {
    public DeveloperOptionsCheck() { super("developer.options", "开发环境", "开发者选项"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        int value = CheckSupport.globalSetting(context, "development_settings_enabled");
        return evaluate(start, value);
    }

    DetectionResult evaluate(long start, int value) {
        String rule = "Android 对第三方应用可能固定返回 0，无法用该值证明已关闭开发者选项。";
        String evidence = "development_settings_enabled=" + value;
        if (value == 1) return suspicious(start, "系统报告开发者选项已启用", evidence, rule);
        return unknown(start, "第三方应用无法确认开发者选项是否关闭", evidence, rule);
    }
}
