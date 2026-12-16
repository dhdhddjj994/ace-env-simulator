package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.os.Build;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;

public final class BootHistoryCheck extends BaseCheck {
    public BootHistoryCheck() { super("persona.boot.history", "设备画像", "内核、构建时间与启动原因"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        String date = CheckSupport.getProp("ro.build.date.utc");
        String evidence = "ro.build.type=" + CheckSupport.getProp("ro.build.type") +
                "\nro.build.date.utc=" + date +
                "\nro.bootimage.build.date.utc=" + CheckSupport.getProp("ro.bootimage.build.date.utc") +
                "\nro.boot.bootreason=" + CheckSupport.getProp("ro.boot.bootreason") +
                "\nro.boot.boot_devices=" + CheckSupport.getProp("ro.boot.boot_devices") +
                "\n/proc/version=" + CheckSupport.readText("/proc/version", 4096).trim() +
                "\nBuild.TIME=" + Build.TIME;
        String rule = "只比对同一构建时间的秒值与毫秒值。启动原因与内核版本仅供参考。";
        if (!date.matches("[1-9][0-9]{0,11}") || Build.TIME <= 0)
            return unavailable(start, "无法核对构建时间", evidence, rule);
        if (Long.parseLong(date) != Build.TIME / 1000)
            return suspicious(start, "构建时间的两个读数不一致", evidence, rule);
        return pass(start, "构建时间读数一致", evidence, rule);
    }
}
