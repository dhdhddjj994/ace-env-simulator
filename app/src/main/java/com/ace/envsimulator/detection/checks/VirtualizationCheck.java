package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.os.Build;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import com.ace.envsimulator.model.DetectionResult;

public final class VirtualizationCheck extends BaseCheck {
    public VirtualizationCheck() { super("virtualization.dex", "虚拟化", "虚拟化文件与系统构建特征"); }

    private static final String[] PATHS = {"/sys/class/misc/vhost", "/sys/class/misc/qemu",
            "/system/lib/vbox", "/system/lib/ko", "/system/bin/qemud", "/system/bin/qemu-props",
            "/sys/bus/virtio", "/sys/class/misc/vbox"};

    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        List<String> visible = new ArrayList<>();
        for (String path : PATHS) if (new File(path).exists()) visible.add(path);
        String build = Build.FINGERPRINT + " " + Build.MODEL + " " + Build.MANUFACTURER + " " +
                Build.BRAND + " " + Build.DEVICE + " " + Build.PRODUCT + " " + Build.HARDWARE;
        return evaluate(start, visible, build);
    }

    DetectionResult evaluate(long start, List<String> paths, String build) {
        String lower = build.toLowerCase(Locale.ROOT);
        List<String> markers = new ArrayList<>();
        for (String marker : new String[]{"goldfish", "genymotion", "vbox", "android_x86", "emulator", "ranchu", "sdk_gphone"}) {
            if (lower.contains(marker)) markers.add(marker);
        }
        List<String> specific = new ArrayList<>();
        for (String path : paths) {
            if (path.contains("qemu") || path.contains("vbox")) specific.add(path);
        }
        String evidence = "可见节点=" + paths + "\n构建线索=" + markers + "\nBuild=" + build;
        String rule = "VirtIO 总线、vhost 和通用目录仅作记录。特定文件或构建线索单独出现时需复核。";
        if (!specific.isEmpty() || !markers.isEmpty())
            return suspicious(start, "发现虚拟化线索，无法据此确认模拟器或 Root", evidence, rule);
        if (build.trim().isEmpty()) return unavailable(start, "系统构建信息不可读", evidence, rule);
        return pass(start, paths.isEmpty() ? "未发现特定虚拟化线索" : "仅发现通用节点，未发现特定虚拟化线索", evidence, rule);
    }
}
