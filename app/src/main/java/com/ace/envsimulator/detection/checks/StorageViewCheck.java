package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.os.Environment;
import android.os.storage.StorageManager;
import com.ace.envsimulator.model.DetectionResult;

public final class StorageViewCheck extends BaseCheck {
    private final MountSnapshot mounts;
    private static final String RULE = "核对两次主存储状态读数。两者可能来自同一系统服务，插拔或切换用户期间可能变化。"
            + "FUSE 是 Android 的正常存储机制。挂载可见性与目录访问受限均无法识别 FuseHide 或证明 Root。";

    public StorageViewCheck(MountSnapshot mounts) {
        super("storage.primary", "存储隔离", "主存储状态与 FUSE 可见性");
        this.mounts = mounts;
    }

    @Override public DetectionResult run(Context context) throws Exception {
        long start = System.nanoTime();
        StorageManager manager = context.getSystemService(StorageManager.class);
        if (manager == null) return unavailable(start, "系统未提供存储服务", "StorageManager=null", RULE);
        return evaluate(start, Environment.getExternalStorageState(),
                manager.getPrimaryStorageVolume().getState(), mounts.read());
    }

    DetectionResult evaluate(long start, String env, String volume, MountSnapshot.Table t) {
        String data = "Environment=" + env + "\nStorageVolume=" + volume + "\n/storage 下可见挂载："
                + (t.lines == 0 ? "无可用挂载表" : "FUSE=" + t.fuse + "，SDCardFS=" + t.sdcardfs)
                + "\n不遍历共享目录或其他应用目录。";
        if (!mounted(env) || !mounted(volume))
            return unavailable(start, "主存储未就绪或正在切换，可稍后复查", data, RULE);
        if (!env.equals(volume))
            return suspicious(start, "两次读到的主存储读写状态不同，请复查", data, RULE);
        return pass(start, "主存储状态一致" + (t.fuse > 0 ? "，可见 FUSE 挂载" : ""), data, RULE);
    }

    private static boolean mounted(String state) {
        return Environment.MEDIA_MOUNTED.equals(state) || Environment.MEDIA_MOUNTED_READ_ONLY.equals(state);
    }
}
