package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;

public final class PreloadCheck extends BaseCheck {
    public PreloadCheck() { super("self.preload", "本应用", "预加载环境变量"); }

    @Override public DetectionResult run(Context context) {
        return evaluate(System.nanoTime(), System.getenv("LD_PRELOAD"));
    }

    DetectionResult evaluate(long start, String preload) {
        String rule = "只读本进程环境。预加载可有正常用途，不记录库名或完整路径。";
        if (preload == null || preload.trim().isEmpty())
            return pass(start, "当前进程未设置预加载库", "LD_PRELOAD 为空", rule);
        return suspicious(start, "当前进程设置了预加载库", "LD_PRELOAD 非空", rule);
    }
}
