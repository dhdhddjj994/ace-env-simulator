package com.ace.envsimulator.report;

import android.content.Context;
import android.content.Intent;
import android.net.Uri;
import androidx.core.content.FileProvider;
import com.ace.envsimulator.BuildConfig;
import com.ace.envsimulator.detection.CheckSupport;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.Locale;

public final class ReportRepository {
    private ReportRepository() {}

    public static File write(Context context, String body) throws IOException {
        File directory = new File(context.getFilesDir(), "reports");
        if (!directory.isDirectory() && !directory.mkdirs()) throw new IOException("无法创建报告目录");
        Date now = new Date();
        String stamp = new SimpleDateFormat("yyyyMMdd_HHmmss_SSS", Locale.ROOT).format(now);
        File file = new File(directory, "环境自检_" + stamp + ".txt");
        String header = "ACE 环境自检 v" + BuildConfig.VERSION_NAME + "\n" + CheckSupport.deviceLine()
                + "\n报告生成时间 " + now + "\n";
        try (FileOutputStream out = new FileOutputStream(file)) {
            out.write((header + body).getBytes(StandardCharsets.UTF_8));
        }
        return file;
    }

    public static void share(Context context, File file) {
        Uri uri = FileProvider.getUriForFile(context, context.getPackageName() + ".files", file);
        Intent send = new Intent(Intent.ACTION_SEND).setType("text/plain")
                .putExtra(Intent.EXTRA_STREAM, uri).addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION);
        context.startActivity(Intent.createChooser(send, "分享前请检查报告中的设备和应用信息"));
    }
}
