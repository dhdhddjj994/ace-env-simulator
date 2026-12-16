package com.ace.envsimulator.detection.checks;

import android.content.Context;
import java.io.IOException;
import java.io.InputStream;
import java.util.Enumeration;
import java.util.zip.CRC32;
import java.util.zip.ZipEntry;
import java.util.zip.ZipFile;
import com.ace.envsimulator.model.DetectionResult;

public final class AppDexCheck extends BaseCheck {
    public AppDexCheck() { super("self.dex", "应用自检", "本应用 DEX 文件校验"); }

    private static final String RULE = "核对基础 APK 的 DEX 内容和 ZIP 目录 CRC32。仅检查文件一致性，不验证签名或运行时内存。";
    private static final long LIMIT = 128L * 1024 * 1024;

    @Override public DetectionResult run(Context context) {
        return verify(context.getApplicationInfo().sourceDir);
    }

    DetectionResult verify(String apk) {
        long start = System.nanoTime();
        StringBuilder evidence = new StringBuilder();
        boolean mainDex = false;
        long bytes = 0;
        byte[] buffer = new byte[32768];
        try (ZipFile file = new ZipFile(apk)) {
            Enumeration<? extends ZipEntry> entries = file.entries();
            while (entries.hasMoreElements()) {
                ZipEntry entry = entries.nextElement();
                String name = entry.getName();
                if (!name.startsWith("classes") || !name.matches("classes[0-9]*\\.dex")) continue;
                mainDex |= name.equals("classes.dex");
                if (entry.getCrc() < 0 || entry.getSize() <= 0 || entry.getSize() > LIMIT - bytes)
                    return unknown(start, "DEX 元数据缺失、为空或超过读取上限", name, RULE);
                CRC32 crc = new CRC32();
                try (InputStream in = file.getInputStream(entry)) {
                    for (int n; (n = in.read(buffer)) != -1; ) {
                        bytes += n;
                        if (bytes > LIMIT || Thread.currentThread().isInterrupted())
                            return unknown(start, "未完成文件校验", name, RULE);
                        crc.update(buffer, 0, n);
                    }
                }
                evidence.append(name).append(" 目录=").append(Long.toHexString(entry.getCrc()))
                        .append(" 计算=").append(Long.toHexString(crc.getValue())).append('\n');
                if (entry.getCrc() != crc.getValue())
                    return risk(start, "本应用 DEX 校验值与 ZIP 目录不符", evidence.toString(), RULE);
            }
        } catch (IOException | SecurityException error) {
            return unknown(start, "本应用 APK 读取不完整", error.getClass().getSimpleName(), RULE);
        }
        if (!mainDex) return unknown(start, "未找到主 DEX 文件", "classes.dex 不可用", RULE);
        return pass(start, "本应用 DEX 校验值与 ZIP 目录一致", evidence.toString(), RULE);
    }
}
