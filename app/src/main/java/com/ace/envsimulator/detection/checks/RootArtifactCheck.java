package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;
import com.ace.envsimulator.detection.CheckSupport;
import java.io.File;
import java.util.List;
import java.util.ArrayList;

public final class RootArtifactCheck extends BaseCheck {
    public RootArtifactCheck() { super("root.artifacts", "Root 线索", "管理器和公开文件"); }

    private static final String[] PACKAGES = {"com.topjohnwu.magisk", "me.weishu.kernelsu",
            "com.rifsxd.ksunext", "me.bmax.apatch"};
    private static final String[] FILES = {"/system/app/Superuser.apk", "/system/app/SuperSU.apk",
            "/system/etc/init.d/99SuperSUDaemon", "/dev/com.koushikdutta.superuser.daemon",
            "/system/zygisk_magic", "/system/lib/libzygisk_loader.so", "/system/lib64/libzygisk_loader.so",
            "/system/lib/libzygisk_injector.so", "/system/lib64/libzygisk_injector.so",
            "/system/bin/conbb", "/system/xbin/cufsd", "/system/xbin/cufsm", "/system/xbin/cufae", "/system/xbin/cufa"};

    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        List<String> visible = CheckSupport.visiblePackages(context);
        List<String> hits = new ArrayList<>();
        for (String pkg : PACKAGES) if (visible.contains(pkg)) hits.add(pkg);
        for (String path : FILES) if (new File(path).exists()) hits.add(path);
        String rule = "仅检查已声明的包和可见文件。安装管理器不能证明已获得 Root。";
        String data = "包名规则=" + PACKAGES.length + " 文件路径=" + FILES.length + "\n可见命中=" + hits;
        if (!hits.isEmpty()) return suspicious(start, "可见 Root 管理器或工具文件", data, rule);
        if (visible.isEmpty()) return restricted(start, "未能读取应用列表", data, rule);
        return pass(start, "未发现可见的管理器或工具文件", data, rule);
    }
}
