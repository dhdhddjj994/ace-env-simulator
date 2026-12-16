package com.ace.envsimulator.detection.checks;

import android.content.Context;
import com.ace.envsimulator.model.DetectionResult;
import android.os.Build;
import java.text.ParsePosition;
import java.text.SimpleDateFormat;
import java.util.Locale;

public final class PatchLevelCheck extends BaseCheck {
    public PatchLevelCheck() { super("build.patch", "系统安全", "Android 安全补丁日期"); }

    static final String REFERENCE = "2026-12-05";
    private static final String RULE = "对照 Android 2026 年 12 月公告第二档补丁日期。较早的日期不能证明存在某项漏洞或已 Root。";

    @Override public DetectionResult run(Context context) {
        return evaluate(System.nanoTime(), Build.VERSION.SECURITY_PATCH);
    }

    DetectionResult evaluate(long start, String date) {
        String data = "Build.VERSION.SECURITY_PATCH=" + date + "\n内置对照日期=" + REFERENCE
                + "\nhttps://source.android.com/docs/security/bulletin/2026/2026-12-01";
        if (date == null || date.isEmpty() || "unknown".equals(date))
            return unavailable(start, "系统未提供补丁日期", data, RULE);
        SimpleDateFormat parser = new SimpleDateFormat("yyyy-MM-dd", Locale.ROOT);
        parser.setLenient(false);
        if (!date.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}") || parser.parse(date, new ParsePosition(0)) == null)
            return unsupported(start, "补丁日期格式不兼容", data, RULE);
        if (date.compareTo(REFERENCE) < 0)
            return suspicious(start, "补丁日期 " + date + " 早于 " + REFERENCE, data, RULE);
        return pass(start, "补丁日期已达到内置对照日期", data, RULE);
    }
}
