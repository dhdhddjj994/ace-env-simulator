package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;
import com.ace.envsimulator.detection.CheckSupport;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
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
        int denied = 0, errors = 0;
        for (String path : FILES) {
            try {
                Os.lstat(path);
                hits.add(path);
            } catch (ErrnoException e) {
                if (e.errno == OsConstants.EACCES || e.errno == OsConstants.EPERM) denied++;
                else if (e.errno != OsConstants.ENOENT && e.errno != OsConstants.ENOTDIR) errors++;
            }
        }
        return evaluate(start, hits, visible.size(), denied, errors);
    }

    DetectionResult evaluate(long start, List<String> hits, int packages, int denied, int errors) {
        String rule = "仅检查已声明的包和可见文件。安装管理器不能证明已获得 Root。";
        String data = "包名规则=" + PACKAGES.length + " 文件路径=" + FILES.length + "\n可见命中=" + hits
                + "\n可见包数=" + packages + " 受限路径=" + denied + " 读取失败=" + errors;
        if (!hits.isEmpty()) return suspicious(start, "可见 Root 管理器或工具文件", data, rule);
        if (errors > 0) return failed(start, "工具文件元数据读取失败", data, rule);
        if (packages == 0 || denied > 0) return restricted(start, "应用列表或部分工具路径受限", data, rule);
        return pass(start, "未发现可见的管理器或工具文件", data, rule);
    }
}
