package com.ace.envsimulator.detection;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;
import com.ace.envsimulator.model.DetectionStatus;
import java.util.ArrayList;
import java.util.List;

public final class SequentialDetectionRunner {
    public interface Listener {
        void onProgress(int completed, int total, DetectionResult result);
    }

    public List<DetectionResult> run(Context context, List<DetectionCheck> checks, Listener listener) {
        List<DetectionResult> results = new ArrayList<>();
        for (int i = 0; i < checks.size(); i++) {
            if (Thread.currentThread().isInterrupted()) break;
            DetectionCheck check = checks.get(i);
            DetectionResult result;
            long start = System.nanoTime();
            try {
                result = check.run(context);
            } catch (Exception | LinkageError error) {
                if (error instanceof InterruptedException) {
                    Thread.currentThread().interrupt();
                    break;
                }
                DetectionStatus state = error instanceof SecurityException ? DetectionStatus.RESTRICTED
                        : (error instanceof UnsupportedOperationException || error instanceof LinkageError)
                        ? DetectionStatus.UNSUPPORTED : DetectionStatus.FAILED;
                result = new DetectionResult(check.id(), "执行状态", check.title(), state,
                        state == DetectionStatus.RESTRICTED ? "系统拒绝访问" :
                        state == DetectionStatus.UNSUPPORTED ? "当前系统缺少所需接口" : "本项读取失败",
                        error.getClass().getSimpleName() + " " + error.getMessage(),
                        "检查未完成，不计作设备异常", (System.nanoTime() - start) / 1_000_000L);
            }
            results.add(result);
            if (listener != null) listener.onProgress(i + 1, checks.size(), result);
        }
        return results;
    }
}
