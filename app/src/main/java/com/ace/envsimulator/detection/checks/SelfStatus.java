package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.os.Build;
import com.ace.envsimulator.model.DetectionResult;

/** One immutable /proc observation per catalog. The next foreground scan gets a fresh instance. */
public final class SelfStatus {
    private String text;

    private String read() throws Exception {
        if (text == null) text = ProcReader.read("/proc/self/status", 64 * 1024);
        return text;
    }

    private static String field(String text, String key) {
        String value = null;
        for (String line : text.split("\n")) {
            if (!line.startsWith(key + ":")) continue;
            if (value != null) return "<重复>";
            value = line.substring(key.length() + 1).trim();
        }
        return value;
    }

    public final class Capabilities extends BaseCheck {
        public Capabilities() { super("self.capabilities", "应用沙箱", "Linux 进程能力"); }

        @Override public DetectionResult run(Context context) throws Exception {
            return evaluate(System.nanoTime(), read());
        }

        DetectionResult evaluate(long start, String text) {
            String rule = "普通应用通常没有有效或许可的 Linux 能力。CapBnd 仅为能力上限，不参与判断。"
                    + "非零能力需要核实，不能据此确认 Root。";
            String effective = field(text, "CapEff");
            String permitted = field(text, "CapPrm");
            String data = "CapEff=" + effective + "\nCapPrm=" + permitted;
            boolean missing = false, malformed = false;
            for (String value : new String[]{effective, permitted}) {
                if (value == null) missing = true;
                else if (!value.matches("[0-9a-fA-F]{1,16}")) malformed = true;
                else if (!value.matches("0+"))
                    return suspicious(start, "本应用存在非零进程能力掩码", data, rule);
            }
            if (malformed) return unsupported(start, "进程能力掩码格式异常", data, rule);
            if (missing) return unavailable(start, "缺少进程能力字段", data, rule);
            return pass(start, "有效和许可能力掩码均为零", data, rule);
        }
    }

    public final class Seccomp extends BaseCheck {
        public Seccomp() { super("self.seccomp", "应用沙箱", "系统调用过滤状态"); }

        @Override public DetectionResult run(Context context) throws Exception {
            return evaluate(System.nanoTime(), read(), Build.VERSION.SDK_INT);
        }

        DetectionResult evaluate(long start, String text, int api) {
            String rule = "Android 8 起应用通常启用 seccomp-bpf。这里只读取本应用主线程的模式，"
                    + "不测试被过滤的系统调用，也不判断过滤规则是否完整。";
            String mode = field(text, "Seccomp");
            String data = "API=" + api + "\nSeccomp=" + mode;
            if (mode == null) return unavailable(start, "内核未提供过滤状态", data, rule);
            switch (mode) {
                case "2": return pass(start, "已启用 seccomp 过滤器", data, rule);
                case "1": return pass(start, "处于 seccomp 严格模式", data, rule);
                case "0":
                    if (api < 26) return unsupported(start, "旧版系统不适用 Android 8 过滤基线", data, rule);
                    return suspicious(start, "本应用未启用系统调用过滤", data, rule);
                default: return unsupported(start, "无法判读过滤模式", data, rule);
            }
        }
    }
}
