package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.media.MediaDrm;
import android.media.UnsupportedSchemeException;
import com.ace.envsimulator.model.DetectionResult;
import java.util.UUID;

public final class MediaDrmIdentityCheck extends BaseCheck {
    private static final UUID WIDEVINE = new UUID(0xedef8ba979d64aceL, 0xa3c827dcd51d21edL);
    public MediaDrmIdentityCheck() { super("mediadrm.identity", "设备身份", "Widevine 接口可读性"); }
    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        MediaDrm drm = null;
        try {
            drm = new MediaDrm(WIDEVINE);
            byte[] id = drm.getPropertyByteArray(MediaDrm.PROPERTY_DEVICE_UNIQUE_ID);
            String rule = "只检查属性可读性，报告不保存设备标识或哈希。";
            if (id == null || id.length == 0) return unavailable(start, "接口未返回数据", "length=0", rule);
            return pass(start, "Widevine 属性可读", "length=" + id.length, rule);
        } catch (UnsupportedSchemeException e) {
            return unsupported(start, "设备不支持 Widevine 方案", "UnsupportedSchemeException", "仅说明 DRM 不兼容");
        } finally {
            if (drm != null) drm.release();
        }
    }
}
