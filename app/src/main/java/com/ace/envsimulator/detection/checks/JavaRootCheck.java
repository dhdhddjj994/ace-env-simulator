package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.os.Build;
import java.io.File;
import java.util.ArrayList;
import java.util.List;
import com.ace.envsimulator.model.DetectionResult;

public final class JavaRootCheck extends BaseCheck {
    public JavaRootCheck() { super("java.root", "Java 设备画像", "Java Root 与 test-keys"); }

    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        String[] paths = {"/system/bin/su", "/system/xbin/su", "/sbin/su", "/system/sd/xbin/su",
                "/system/bin/failsafe/su", "/data/local/xbin/su", "/data/local/bin/su", "/data/local/su",
                "/su/bin/su", "/system/app/Superuser.apk", "/system/app/SuperSU.apk",
                "/system/etc/init.d/99SuperSUDaemon", "/system/xbin/daemonsu",
                "/dev/com.koushikdutta.superuser.daemon", "/system/bin/conbb", "/system/xbin/cufsd",
                "/system/xbin/cufsm", "/system/xbin/cufae", "/system/xbin/cufa"};
        List<String> hits = new ArrayList<>();
        for (String path : paths) if (new File(path).exists()) hits.add(path);
        boolean testKeys = Build.TAGS != null && Build.TAGS.contains("test-keys");
        String evidence = "Build.TAGS=" + Build.TAGS + "\n命中路径=" + (hits.isEmpty() ? "无" : String.join(", ", hits));
        for (String path : hits) {
            if (path.endsWith("/su") || path.endsWith("/daemonsu"))
                return risk(start, "发现 su 相关文件，未执行提权", evidence, "固定路径存在，不验证是否可执行");
        }
        if (!hits.isEmpty()) return suspicious(start, "发现相关工具文件，无法确认权限", evidence, "工具可见不能证明已授权");
        if (testKeys) return suspicious(start, "系统使用测试签名", evidence, "测试签名属于构建线索，不能确认 Root");
        if (Build.TAGS == null || Build.TAGS.trim().isEmpty() || Build.UNKNOWN.equals(Build.TAGS))
            return unknown(start, "构建标签不可用", evidence, "未发现可见文件，缺少签名标签");
        return pass(start, "未发现可见文件或测试签名", evidence, "检查 19 个路径和 Build.TAGS");
    }
}
