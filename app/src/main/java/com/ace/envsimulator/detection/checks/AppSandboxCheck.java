package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.system.ErrnoException;
import android.system.Os;
import android.system.OsConstants;
import android.system.StructStat;
import com.ace.envsimulator.model.DetectionResult;

public final class AppSandboxCheck extends BaseCheck {
    private static final String RULE = "核对本应用登记 UID、有效 UID 与内部数据目录属主。仅检查目录元数据，"
            + "不列出文件。厂商隔离策略或虚拟空间也可能影响结果。";

    public AppSandboxCheck() { super("self.data", "应用沙箱", "数据目录归属与权限"); }

    @Override public DetectionResult run(Context context) throws ErrnoException {
        long start = System.nanoTime();
        try {
            StructStat dir = Os.stat(context.getDataDir().getAbsolutePath());
            if (!OsConstants.S_ISDIR(dir.st_mode))
                return unsupported(start, "系统返回的数据路径不是目录", "stat: !S_ISDIR", RULE);
            return evaluate(start, context.getApplicationInfo().uid, Os.geteuid(), dir.st_uid, dir.st_mode);
        } catch (ErrnoException e) {
            if (e.errno == OsConstants.EACCES || e.errno == OsConstants.EPERM)
                return restricted(start, "无法读取本应用数据目录属性", "stat errno=" + e.errno, RULE);
            if (e.errno == OsConstants.ENOENT)
                return unavailable(start, "本应用数据目录暂不可见", "stat ENOENT", RULE);
            throw e;
        }
    }

    DetectionResult evaluate(long start, int app, int effective, int owner, int mode) {
        String data = "ApplicationInfo.uid=" + app + "\nEUID=" + effective + "\nst_uid=" + owner
                + "\nmode=" + Integer.toOctalString(mode & 07777);
        if (app != effective || owner != app)
            return suspicious(start, "本应用、进程与数据目录的 UID 不一致", data, RULE);
        if ((mode & 0002) != 0)
            return suspicious(start, "目录对其他用户设有写权限位，实际访问仍受系统策略约束", data, RULE);
        return pass(start, "UID 与目录属主一致，未向其他用户开放写权限位", data, RULE);
    }
}
