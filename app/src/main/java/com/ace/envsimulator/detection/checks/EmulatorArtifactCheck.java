package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;
import java.io.File;
import java.util.ArrayList;
import java.util.List;

public final class EmulatorArtifactCheck extends BaseCheck {
    public EmulatorArtifactCheck() { super("emulator.artifacts", "虚拟化", "Titan、VPhone、Nox 与 BlueStacks"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        String[] paths = {"/init.titan.rc", "/ueventd.titan.rc", "/egl/libEGL_titan.so",
                "/hw/gralloc.titan.so", "/hw/audio.primary.titan.so", "/hw/audio.primary.titan_legacy.so",
                "/hw/camera.titan.so", "/hw/camera.titan.jpeg.so", "/hw/fingerprint.titan.so",
                "/hw/gatekeeper.titan.so", "/hw/sensors.titan.so", "/hw/vibrator.titan.so",
                "/hw/vulkan.titan.so", "/hw/gps.titan.so", "/dev/vphone_pipe", "/system/bin/qemud"};
        List<String> hits = new ArrayList<>();
        for (String path : paths) if (new File(path).exists()) hits.add(path);
        if (!hits.isEmpty()) return suspicious(start, "发现模拟器或虚拟手机制品", String.join("\n", hits),
                "Titan/VPhone/Nox/BlueStacks 原生短路探针");
        return pass(start, "未发现可见的模拟器特定文件", "已检查路径=" + String.join(", ", paths),
                "只检查可见的固定节点，不能据此确认物理设备身份");
    }
}
