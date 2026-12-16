package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.system.Os;
import android.system.ErrnoException;
import android.system.OsConstants;
import com.ace.envsimulator.model.DetectionResult;

public final class BootPartitionCheck extends BaseCheck {
    public BootPartitionCheck() { super("persona.boot.partition", "启动可信度", "Boot 分区节点可见性"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        String[] paths = {"/dev/block/by-name/boot", "/dev/block/by-name/boot_a", "/dev/block/by-name/boot_b"};
        StringBuilder evidence = new StringBuilder();
        int visible = 0, denied = 0;
        for (String path : paths) {
            try {
                Os.lstat(path);
                evidence.append(path).append(" 可见\n");
                visible++;
            } catch (ErrnoException e) {
                if (e.errno == OsConstants.EACCES || e.errno == OsConstants.EPERM) denied++;
                evidence.append(path).append(" ").append(Os.strerror(e.errno)).append('\n');
            }
        }
        String rule = "只查询节点元数据，不读取分区。未找到标准节点不能证明设备异常。";
        if (visible > 0) return pass(start, "存在可见的 Boot 分区节点", evidence.toString(), rule);
        if (denied > 0) return restricted(start, "系统拒绝访问 Boot 分区路径", evidence.toString(), rule);
        return unavailable(start, "未读到标准 Boot 节点，设备路径可能不同", evidence.toString(), rule);
    }
}
