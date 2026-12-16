package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.content.pm.PackageInfo;
import android.content.pm.PackageManager;
import android.content.pm.Signature;
import android.os.Build;
import com.ace.envsimulator.detection.CheckSupport;
import com.ace.envsimulator.model.DetectionResult;
import java.util.Collections;
import java.util.Set;
import java.util.TreeSet;

public final class AppSignerCheck extends BaseCheck {
    public AppSignerCheck() { super("self.signers", "应用自检", "安装记录与 APK 签名"); }

    @Override public DetectionResult run(Context context) throws PackageManager.NameNotFoundException {
        long start = System.nanoTime();
        PackageManager pm = context.getPackageManager();
        int flags = Build.VERSION.SDK_INT >= 28 ? PackageManager.GET_SIGNING_CERTIFICATES : PackageManager.GET_SIGNATURES;
        PackageInfo installed = pm.getPackageInfo(context.getPackageName(), flags);
        PackageInfo archive = pm.getPackageArchiveInfo(context.getApplicationInfo().sourceDir, flags);
        return evaluate(start, digests(installed), digests(archive));
    }

    private static Set<String> digests(PackageInfo info) {
        if (info == null) return Collections.emptySet();
        Signature[] signatures;
        if (Build.VERSION.SDK_INT >= 28) {
            if (info.signingInfo == null) return Collections.emptySet();
            signatures = info.signingInfo.getApkContentsSigners();
        } else {
            signatures = info.signatures;
        }
        Set<String> result = new TreeSet<>();
        if (signatures != null) for (Signature signature : signatures) {
            if (signature == null) return Collections.emptySet();
            String digest = CheckSupport.sha256(signature.toByteArray());
            if (digest.length() != 64) return Collections.emptySet();
            result.add(digest);
        }
        return result;
    }

    DetectionResult evaluate(long start, Set<String> installed, Set<String> archive) {
        String rule = "比较系统安装记录与基础 APK 的当前签名证书 SHA-256 集合，忽略顺序和历史轮换。"
                + "两个读数均来自包管理器，未绑定发布者证书，不能证明发行来源。";
        String data = "安装记录=" + installed + "\nAPK=" + archive;
        if (installed.isEmpty() || archive.isEmpty())
            return unavailable(start, "未读到完整签名信息", data, rule);
        if (!installed.equals(archive))
            return suspicious(start, "安装记录与 APK 签名不一致，更新完成后请复查", data, rule);
        return pass(start, "安装记录与基础 APK 的签名一致", data, rule);
    }
}
