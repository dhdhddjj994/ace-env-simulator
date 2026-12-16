package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.content.pm.ApplicationInfo;
import android.os.Debug;
import com.ace.envsimulator.model.DetectionResult;

public final class AppDebugCheck extends BaseCheck {
    public AppDebugCheck() { super("self.debug", "应用自检", "本应用调试状态"); }

    @Override public DetectionResult run(Context context) {
        return evaluate(System.nanoTime(), Debug.isDebuggerConnected(), Debug.waitingForDebugger(),
                (context.getApplicationInfo().flags & ApplicationInfo.FLAG_DEBUGGABLE) != 0);
    }

    DetectionResult evaluate(long start, boolean connected, boolean waiting, boolean debuggable) {
        String evidence = "isDebuggerConnected=" + connected + "\nwaitingForDebugger=" + waiting
                + "\nFLAG_DEBUGGABLE=" + debuggable;
        String rule = "只检查本应用当前的 Android 调试状态。可调试构建本身不会触发告警。";
        if (connected) return suspicious(start, "本应用已连接调试器", evidence, rule);
        if (waiting) return suspicious(start, "本应用正在等待调试器", evidence, rule);
        return pass(start, "本应用未连接或等待调试器", evidence, rule);
    }
}
