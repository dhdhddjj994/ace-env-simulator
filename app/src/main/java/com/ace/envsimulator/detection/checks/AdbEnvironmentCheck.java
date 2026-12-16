package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;

public final class AdbEnvironmentCheck extends BaseCheck {
    public AdbEnvironmentCheck() { super("adb.environment", "开发环境", "ADB 与 adbd 状态"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        int adb = CheckSupport.globalSetting(context, "adb_enabled");
        String service = CheckSupport.getProp("init.svc.adbd");
        String tcp = CheckSupport.getProp("service.adb.tcp.port");
        return evaluate(start, adb, service, tcp);
    }

    DetectionResult evaluate(long start, int adb, String service, String tcp) {
        String evidence = "adb_enabled=" + adb + "\ninit.svc.adbd=" + value(service) + "\nservice.adb.tcp.port=" + value(tcp);
        String rule = "第三方应用读取 adb_enabled 可能固定得到 0。端口配置不能证明存在调试连接。";
        if (adb == 1 || "running".equals(service))
            return suspicious(start, "读到 ADB 启用设置或 adbd 运行状态", evidence, rule);
        if ("stopped".equals(service)) return pass(start, "adbd 服务报告已停止", evidence, rule);
        return restricted(start, "系统未公开 adbd 状态，开关值可能受限", evidence, rule);
    }
    private String value(String v) { return v.isEmpty() ? "<empty>" : v; }
}
