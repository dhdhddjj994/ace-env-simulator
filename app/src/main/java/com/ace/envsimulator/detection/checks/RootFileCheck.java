package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import java.io.File;
import java.util.LinkedHashSet;
import java.util.Set;

public final class RootFileCheck extends BaseCheck {
    public RootFileCheck() { super("root.files", "Root 线索", "su 文件、属主与符号链接"); }

    private static final String[] DIRS = {"/data/local", "/data/local/bin", "/data/local/xbin",
            "/sbin", "/su/bin", "/system/bin", "/system/bin/.ext", "/system/bin/failsafe",
            "/system/sd/xbin", "/system/usr/we-need-root", "/system/xbin", "/system_ext/bin",
            "/cache", "/data", "/dev"};
    private static final String RULE = "检查常用位置及 PATH。仅查询元数据，不会执行 su 或请求提权。";

    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        Set<String> candidates = new LinkedHashSet<>();
        for (String dir : DIRS) candidates.add(dir + "/su");
        String path = System.getenv("PATH");
        if (path != null) for (String dir : path.split(":")) {
            if (dir.startsWith("/")) candidates.add(new File(dir, "su").getPath());
        }
        candidates.add("/system/xbin/daemonsu");
        StringBuilder evidence = new StringBuilder();
        boolean high = false;
        int found = 0, denied = 0, absent = 0, errors = 0;
        for (String name : candidates) {
            try {
                StructStat node = Os.lstat(name);
                found++;
                String target = "";
                evidence.append(name).append(" lstat.uid=").append(node.st_uid);
                if (OsConstants.S_ISLNK(node.st_mode)) {
                    target = Os.readlink(name);
                    evidence.append(" -> ").append(target);
                }
                StructStat file = Os.stat(name);
                boolean regular = OsConstants.S_ISREG(file.st_mode);
                boolean suid = (file.st_mode & OsConstants.S_ISUID) != 0;
                evidence.append(" uid=").append(file.st_uid).append(" mode=")
                        .append(Integer.toOctalString(file.st_mode & 07777)).append(" SUID=").append(suid);
                boolean executable = regular && Os.access(name, OsConstants.X_OK);
                evidence.append(" executable=").append(executable).append('\n');
                high |= strong(regular, executable, file.st_uid, suid, target);
            } catch (ErrnoException e) {
                if (e.errno == OsConstants.EACCES || e.errno == OsConstants.EPERM) denied++;
                else if (e.errno == OsConstants.ENOENT || e.errno == OsConstants.ENOTDIR) absent++;
                else errors++;
                evidence.append(name).append("  ").append(Os.strerror(e.errno)).append('\n');
            }
        }
        String detail = "候选路径=" + candidates.size() + " 可见=" + found + " 受限=" + denied
                + " 路径缺失=" + absent + " 读取失败=" + errors + "\n" + evidence;
        return evaluate(start, high, found, denied, errors, detail);
    }

    DetectionResult evaluate(long start, boolean high, int found, int denied, int errors, String detail) {
        if (high) return risk(start, "可执行的 su 文件存在特权标记或相关链接", detail, RULE);
        if (found > 0) return suspicious(start, "发现同名文件或链接，权限尚未证实", detail, RULE);
        if (errors > 0) return failed(start, "有 " + errors + " 处文件信息读取失败", detail, RULE);
        if (denied > 0) return restricted(start, "可见路径未发现 su，受限 " + denied + " 处", detail, RULE);
        return pass(start, "所查路径未发现 su", detail, RULE);
    }

    static boolean strong(boolean regular, boolean executable, int uid, boolean suid, String link) {
        boolean related = link.startsWith("/data/adb/") && !link.contains("/../") && !link.endsWith("/..");
        return regular && executable && ((uid == 0 && suid) || related);
    }
}
