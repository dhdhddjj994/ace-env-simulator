package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.regex.Pattern;

/** Compact, per-scan view of the current namespace. Never export raw paths or mount options. */
public final class MountSnapshot {
    private static final List<String> SYSTEM = Arrays.asList("/system", "/vendor", "/product", "/system_ext", "/odm");
    private static final Pattern SPACES = Pattern.compile(" +");
    private static final Pattern NUMBER = Pattern.compile("[0-9]+");
    private static final Pattern DEVICE = Pattern.compile("[0-9]+:[0-9]+");
    private static final Pattern MODULE = Pattern.compile("/(?:data/)?adb/modules/[^/]+/.+");
    private Table table;

    Table read() throws Exception {
        if (table == null) table = parse(ProcReader.read("/proc/self/mountinfo", 2 * 1024 * 1024));
        return table;
    }

    static final class Table {
        final List<String> options = new ArrayList<>();
        int lines, malformed, systemNodes, modules, overlays, fuse, sdcardfs;
        boolean writable;

        String summary() {
            return "mountinfo 有效记录=" + lines + " 无法解析=" + malformed + "\n系统挂载记录=" + systemNodes;
        }
    }

    static Table parse(String text) {
        Table out = new Table();
        String rootFlags = null;
        boolean hasSystem = false;
        for (String line : text.split("\n")) {
            if (line.isEmpty()) continue;
            int split = line.indexOf(" - ");
            if (split < 0) { out.malformed++; continue; }
            String[] fields = SPACES.split(line.substring(0, split), 7);
            String[] fs = SPACES.split(line.substring(split + 3), 3);
            if (fields.length < 6 || fs.length < 3 || !fields[3].startsWith("/") || !fields[4].startsWith("/")
                    || !NUMBER.matcher(fields[0]).matches() || !NUMBER.matcher(fields[1]).matches()
                    || !DEVICE.matcher(fields[2]).matches() || fs[0].isEmpty() || fs[2].isEmpty()) {
                out.malformed++;
                continue;
            }
            String flags = "," + fields[5] + ",";
            boolean rw = flags.contains(",rw,");
            if (rw == flags.contains(",ro,")) { out.malformed++; continue; }
            out.lines++;
            String point = fields[4], type = fs[0];
            if (point.equals("/storage") || point.startsWith("/storage/")) {
                if (type.equals("fuse") || type.startsWith("fuse.")) out.fuse++;
                if (type.equals("sdcardfs")) out.sdcardfs++;
            }
            boolean root = point.equals("/") && (type.equals("ext4") || type.equals("erofs")
                    || type.equals("f2fs") || type.equals("overlay"));
            boolean top = SYSTEM.contains(point);
            if (!root && !top && !inSystem(point)) continue;
            out.systemNodes++;
            if (type.equals("overlay")) out.overlays++;
            // Field 4 is filesystem-relative. A /data filesystem can expose /adb/modules/...
            if (MODULE.matcher(fields[3]).matches()) out.modules++;
            if (root) {
                rootFlags = rw ? "rw" : "ro";
            } else if (top) {
                if (point.equals("/system")) hasSystem = true;
                out.writable |= rw;
                out.options.add(point + (rw ? " rw" : " ro"));
            }
        }
        if (!hasSystem && rootFlags != null) {
            out.options.add("/ " + rootFlags + "（未见独立 /system）");
            out.writable |= rootFlags.equals("rw");
        }
        return out;
    }

    private static boolean inSystem(String point) {
        for (String path : SYSTEM) if (point.startsWith(path + "/")) return true;
        return false;
    }

    public final class Modules extends BaseCheck {
        public Modules() { super("root.mounts", "Root 线索", "系统挂载中的模块路径"); }

        @Override public DetectionResult run(Context context) throws Exception {
            return evaluate(System.nanoTime(), read());
        }

        DetectionResult evaluate(long start, Table t) {
            String rule = "只核对系统挂载的来源根字段与 adb/modules/<模块>/… 路径结构。"
                    + "不访问模块目录，不推断模块名称或是否生效。";
            String data = t.summary() + "\n匹配的来源根=" + t.modules;
            if (t.modules > 0) return suspicious(start, "系统挂载来源含模块目录结构", data, rule);
            if (t.systemNodes == 0) return unavailable(start, "缺少可判读的系统挂载", data, rule);
            if (t.malformed > 0) return unsupported(start, "部分挂载记录格式无法判读", data, rule);
            return pass(start, "可见的系统挂载未匹配模块目录", data, rule);
        }
    }

    public final class Overlay extends BaseCheck {
        public Overlay() { super("system.overlay", "系统策略", "系统路径的 OverlayFS"); }

        @Override public DetectionResult run(Context context) throws Exception {
            return evaluate(System.nanoTime(), read());
        }

        DetectionResult evaluate(long start, Table t) {
            String rule = "只检查系统路径的文件系统类型。工程镜像和 adb remount 也可能使用 OverlayFS，"
                    + "不据此判断 Root。";
            String data = t.summary() + "\nOverlayFS 记录=" + t.overlays;
            if (t.overlays > 0) return suspicious(start, "系统路径可见 OverlayFS 覆盖挂载", data, rule);
            if (t.systemNodes == 0) return unavailable(start, "缺少可判读的系统挂载", data, rule);
            if (t.malformed > 0) return unsupported(start, "部分挂载记录格式无法判读", data, rule);
            return pass(start, "系统路径未见 OverlayFS 覆盖挂载", data, rule);
        }
    }
}
