package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.system.Os;
import com.ace.envsimulator.model.DetectionResult;

public final class ProcessUidCheck extends BaseCheck {
    public ProcessUidCheck() { super("root.uid", "Root 线索", "本应用的进程身份"); }

    @Override public DetectionResult run(Context context) {
        return evaluate(System.nanoTime(), Os.getuid(), Os.geteuid());
    }

    DetectionResult evaluate(long start, int real, int effective) {
        String data = "UID=" + real + "\nEUID=" + effective;
        String rule = "只判断本应用当前的 Linux 身份。普通 UID 不排除设备上另有 Root 服务。";
        if (effective == 0) return risk(start, "本应用以有效 UID 0 运行", data, rule);
        if (real == 0) return suspicious(start, "实际 UID 为 0，当前有效 UID 非 0", data, rule);
        if (real < 0 || effective < 0) return unsupported(start, "无法判读进程 UID", data, rule);
        return pass(start, "当前实际和有效 UID 均非 0", data, rule);
    }
}
