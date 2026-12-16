package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.system.Os;
import android.system.ErrnoException;
import android.system.OsConstants;
import com.ace.envsimulator.model.DetectionResult;

public final class VirtPipeCheck extends BaseCheck {
    public VirtPipeCheck() { super("persona.virtpipe", "虚拟化", "安全虚拟管道节点"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        String path = "/dev/virtpipe-sec";
        String rule = "仅记录可见虚拟管道标记，不能推断 Root。";
        try {
            Os.lstat(path);
            return suspicious(start, "可见虚拟管道节点", path, rule);
        } catch (ErrnoException e) {
            String data = path + " " + Os.strerror(e.errno);
            if (e.errno == OsConstants.ENOENT) return pass(start, "未见该虚拟管道节点", data, rule);
            if (e.errno == OsConstants.EACCES || e.errno == OsConstants.EPERM)
                return restricted(start, "系统拒绝查询节点", data, rule);
            return failed(start, "未能读取节点元数据", data, rule);
        }
    }
}
