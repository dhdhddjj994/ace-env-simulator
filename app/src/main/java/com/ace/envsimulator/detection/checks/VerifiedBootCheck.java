package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.detection.CheckSupport;
import java.util.Locale;
import com.ace.envsimulator.model.DetectionResult;

public final class VerifiedBootCheck extends BaseCheck {
    public VerifiedBootCheck() { super("verified.boot", "启动可信度", "Verified Boot 状态"); }

    @Override public DetectionResult run(Context context) {
        return evaluate(System.nanoTime(), CheckSupport.getProp("ro.boot.verifiedbootstate"),
                CheckSupport.getProp("ro.boot.veritymode"));
    }

    DetectionResult evaluate(long start, String state, String verity) {
        String evidence = "ro.boot.verifiedbootstate=" + state + "\nro.boot.veritymode=" + verity;
        String rule = "按 Android 启动状态解释，veritymode 仅供参考。启动状态不能证明 Root。";
        switch (state.toLowerCase(Locale.ROOT)) {
            case "green": return pass(start, "启动验证通过，使用设备内置信任根", evidence, rule);
            case "yellow": return suspicious(start, "启动锁已锁定，使用自定义信任根", evidence, rule);
            case "orange": return risk(start, "启动状态报告设备已解锁", evidence, rule);
            default: return unknown(start, "启动状态缺失或不符合标准取值", evidence, rule);
        }
    }
}
