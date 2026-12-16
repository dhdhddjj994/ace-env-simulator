package com.ace.envsimulator.detection.checks;

import android.content.Context;

import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.detection.DetectionCheck;
import com.ace.envsimulator.detection.NativeProbe;
import com.ace.envsimulator.model.DetectionResult;

import java.io.File;
import java.util.ArrayList;
import java.util.List;

public final class RootProbeChecks {
    private static final String CATEGORY = "ACE Root 客户端环境槽";

    private RootProbeChecks() {}

    public static List<DetectionCheck> create() {
        List<DetectionCheck> checks = new ArrayList<>();
        checks.add(simple(0, "PATH 中的 su", RootProbeChecks::pathSu));
        checks.add(simple(1, "固定目录中的 su", RootProbeChecks::fixedSu));
        checks.add(simple(2, "Root 管理器与制品", RootProbeChecks::rootArtifacts));
        checks.add(simple(3, "动态扩展 Root 路径", RootProbeChecks::dynamicRootPaths));
        checks.add(simple(5, "ro.debuggable 属性", RootProbeChecks::debuggable));
        checks.add(simple(10, "Zygisk 加载器制品", RootProbeChecks::zygiskFiles));
        checks.add(simple(12, "APatch 内核页驻留探针", c -> nativeResult(12, "ap_ker")));
        checks.add(simple(13, "KernelSU 魔数页驻留探针", c -> nativeResult(13, "ksu_mtp")));
        return checks;
    }

    private interface ProbeBody { ProbeValue run(Context context) throws Exception; }

    private static DetectionCheck simple(int slot, String title, ProbeBody body) {
        return new DetectionCheck() {
            @Override public String id() { return "root.slot." + slot; }
            @Override public String title() { return "槽 " + slot + " · " + title; }

            @Override public DetectionResult run(Context context) throws Exception {
                long start = System.nanoTime();
                ProbeValue value = body.run(context);
                long elapsed = (System.nanoTime() - start) / 1_000_000L;
                String rule = "本地 Root 环境检查 " + slot + "，仅覆盖当前应用的可见范围";
                if (value.state == State.WEAK) {
                    return DetectionResult.suspicious(id(), CATEGORY, title(), value.summary, value.evidence,
                            rule, 0, elapsed);
                }
                if (value.state == State.HIT) {
                    return DetectionResult.risk(id(), CATEGORY, title(), value.summary, value.evidence, rule, 0, elapsed);
                }
                if (value.state == State.UNKNOWN) {
                    return DetectionResult.unknown(id(), CATEGORY, title(), value.summary, value.evidence, rule, elapsed);
                }
                return DetectionResult.pass(id(), CATEGORY, title(), value.summary, value.evidence, rule, 0, elapsed);
            }
        };
    }

    private static ProbeValue pathSu(Context context) {
        String path = System.getenv("PATH");
        if (path == null || path.isEmpty()) return unknown("PATH 不可读", "ACE 对 PATH 按冒号逐项扫描；本次没有取得值");
        List<String> hits = new ArrayList<>();
        for (String dir : path.split(":")) {
            File target = new File(dir, "su");
            if (exists(target.getAbsolutePath())) hits.add(target.getAbsolutePath());
        }
        return hits.isEmpty() ? safe("PATH 中没有可见的 su", "PATH=" + path)
                : hit("PATH 中发现 su", String.join("\n", hits));
    }

    private static ProbeValue fixedSu(Context context) {
        String[] dirs = {"/data/local", "/data/local/bin", "/data/local/xbin", "/sbin", "/su/bin",
                "/system/bin", "/system/bin/.ext", "/system/bin/failsafe", "/system/sd/xbin",
                "/system/usr/we-need-root", "/system/xbin", "/cache", "/data", "/dev"};
        List<String> hits = new ArrayList<>();
        for (String dir : dirs) {
            File target = new File(dir, "su");
            if (exists(target.getAbsolutePath())) hits.add(target.getAbsolutePath());
        }
        return hits.isEmpty() ? safe("14 个固定目录均未发现可见 su", "已逐项检查：" + String.join(", ", dirs))
                : hit("固定目录发现 su", String.join("\n", hits));
    }

    private static ProbeValue rootArtifacts(Context context) {
        String[] paths = {"/data/data/com.topjohnwu.magisk", "/data/adb/magisk", "/data/adb/modules",
                "/data/adb/ksu", "/data/adb/ksud", "/data/adb/ap", "/data/adb/apd",
                "/data/data/com.noshufou.android.su", "/data/data/com.noshufou.android.su.elite",
                "/data/data/eu.chainfire.supersu", "/data/data/com.koushikdutta.superuser",
                "/data/data/com.thirdparty.superuser", "/data/data/com.yellowes.su",
                "/data/data/com.kingroot.kinguser", "/data/data/com.kingo.root",
                "/data/data/com.smedialink.oneclickroot", "/data/data/com.zhiqupk.root.global",
                "/data/data/com.alephzain.framaroot", "/data/data/com.zachspong.temprootremovejb",
                "/data/data/com.ramdroid.appquarantine", "/system/app/Superuser.apk",
                "/system/etc/init.d/99SuperSUDaemon", "/dev/com.koushikdutta.superuser.daemon",
                "/system/xbin/daemonsu", "/data/data/me.weishu.kernelsu",
                "/data/data/com.rifsxd.ksunext", "/data/data/me.bmax.apatch"};
        List<String> hits = new ArrayList<>();
        for (String path : paths) if (exists(path)) hits.add(path);
        String[] packages = {"com.topjohnwu.magisk", "me.weishu.kernelsu", "com.rifsxd.ksunext", "me.bmax.apatch"};
        List<String> visible = com.ace.envsimulator.detection.CheckSupport.visiblePackages(context);
        for (String rule : packages) if (visible.contains(rule)) hits.add("package:" + rule);
        if (!hits.isEmpty()) return weak("发现 Root 管理器或相关路径，未验证权限", String.join("\n", hits));
        if (visible.isEmpty()) return unknown("应用列表不可用", "未读取到可见包");
        return safe("可见范围内未发现 Root 管理器或相关路径", "已执行全部 " + paths.length +
                " 个路径和 " + packages.length + " 个包名；普通 UID 对 /data/adb 和其他包私有目录可能不可见");
    }

    private static ProbeValue dynamicRootPaths(Context context) {
        return unknown("动态规则尚未取得", "探针要求运行时配置 root_ext_cnt/root_path_%d；静态样本不含下发值");
    }

    private static ProbeValue debuggable(Context context) {
        String value = CheckSupport.getProp("ro.debuggable");
        if ("1".equals(value)) return weak("系统允许调试，不能据此确认 Root", "ro.debuggable=1");
        if ("0".equals(value)) return safe("系统未标记为可调试构建", "ro.debuggable=0");
        return unknown("调试属性缺失或格式未知", "ro.debuggable=" + value);
    }

    private static ProbeValue zygiskFiles(Context context) {
        String[] paths = {"/system/zygisk_magic", "/system/lib/libzygisk_loader.so",
                "/system/lib64/libzygisk_loader.so", "/system/lib/libzygisk_injector.so",
                "/system/lib64/libzygisk_injector.so"};
        List<String> hits = new ArrayList<>();
        for (String path : paths) if (exists(path)) hits.add(path);
        return hits.isEmpty() ? safe("5 个加载器制品均未命中", String.join(", ", paths))
                : hit("发现 Zygisk 加载器制品", String.join("\n", hits));
    }

    private static ProbeValue nativeResult(int id, String label) {
        String raw = NativeProbe.run(id);
        String[] parts = raw.split("\\|", 2);
        String evidence = parts.length > 1 ? parts[1] : raw;
        if (raw.startsWith("HIT|")) return weak("发现需交叉验证的原生信号 " + label, evidence);
        if (raw.startsWith("SAFE|")) return safe("未命中 " + label, evidence);
        return unknown("原生探针未得到确定结果", evidence);
    }

    private static boolean exists(String path) {
        int nativeValue = NativeProbe.pathExists(path);
        return nativeValue >= 0 ? nativeValue == 1 : new File(path).exists();
    }

    private enum State { SAFE, UNKNOWN, WEAK, HIT }
    private static final class ProbeValue {
        final State state; final String summary; final String evidence;
        ProbeValue(State state, String summary, String evidence) {
            this.state = state; this.summary = summary; this.evidence = evidence;
        }
    }
    private static ProbeValue safe(String s, String e) { return new ProbeValue(State.SAFE, s, e); }
    private static ProbeValue unknown(String s, String e) { return new ProbeValue(State.UNKNOWN, s, e); }
    private static ProbeValue weak(String s, String e) { return new ProbeValue(State.WEAK, s, e); }
    private static ProbeValue hit(String s, String e) { return new ProbeValue(State.HIT, s, e); }
}
