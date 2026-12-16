package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;

public final class SystemMountCheck extends BaseCheck {
    private static final String RULE = "只看挂载点自身的 ro/rw 选项。未见独立 /system 时参考根分区。"
            + "rw 不保证本应用有写权限，未执行写入测试。";
    private final MountSnapshot mounts;

    public SystemMountCheck() { this(new MountSnapshot()); }

    public SystemMountCheck(MountSnapshot mounts) {
        super("system.mounts", "系统策略", "系统分区挂载选项");
        this.mounts = mounts;
    }

    @Override public DetectionResult run(Context context) throws Exception {
        return evaluate(System.nanoTime(), mounts.read());
    }

    DetectionResult evaluate(long start, String text) {
        return evaluate(start, MountSnapshot.parse(text));
    }

    private DetectionResult evaluate(long start, MountSnapshot.Table t) {
        String data = t.summary() + "\n" + String.join("\n", t.options);
        if (t.options.isEmpty()) return unavailable(start, "没有可判读的系统分区挂载点", data, RULE);
        if (t.writable) return suspicious(start, "系统挂载点包含读写选项", data, RULE);
        if (t.malformed > 0) return unsupported(start, "部分挂载记录格式无法判读", data, RULE);
        return pass(start, "已识别的系统挂载点均为只读", data, RULE);
    }
}
