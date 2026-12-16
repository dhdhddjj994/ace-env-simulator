package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.os.Build;
import android.security.keystore.KeyInfo;
import android.security.keystore.KeyProperties;
import com.ace.envsimulator.model.DetectionResult;
import java.security.Key;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.spec.InvalidKeySpecException;

public final class KeyProtectionCheck extends BaseCheck {
    private static final String RULE = "读取本应用已生成密钥的保护级别。软件实现可见于模拟器和旧设备。"
            + "该读数不能替代远端证明，也不参与 Root 判断。";
    public KeyProtectionCheck() { super("keystore.level", "设备证书", "密钥保护级别"); }

    @Override public DetectionResult run(Context context) throws Exception {
        long start = System.nanoTime();
        KeyStore store = KeyStore.getInstance("AndroidKeyStore");
        store.load(null);
        Key key = store.getKey(KeystoreAttestationCheck.ALIAS, null);
        if (!(key instanceof PrivateKey))
            return unavailable(start, "暂无可检查的密钥，请参阅证书链结果", "无可用私钥句柄", RULE);
        try {
            KeyFactory factory = KeyFactory.getInstance(key.getAlgorithm(), "AndroidKeyStore");
            KeyInfo info = factory.getKeySpec(key, KeyInfo.class);
            if (Build.VERSION.SDK_INT >= 31) return evaluate(start, info.getSecurityLevel());
            boolean secure = info.isInsideSecureHardware();
            String data = "KeyInfo.isInsideSecureHardware=" + secure;
            return secure ? pass(start, "密钥由安全硬件保护，类型未细分", data, RULE)
                    : suspicious(start, "密钥由软件保护", data, RULE);
        } catch (InvalidKeySpecException e) {
            return unsupported(start, "系统不支持读取密钥信息", "InvalidKeySpecException", RULE);
        }
    }

    DetectionResult evaluate(long start, int level) {
        String data = "KeyInfo 保护级别=" + level;
        switch (level) {
            case KeyProperties.SECURITY_LEVEL_STRONGBOX: return pass(start, "密钥由 StrongBox 保护", data, RULE);
            case KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT: return pass(start, "密钥由可信执行环境 (TEE) 保护", data, RULE);
            case KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE: return pass(start, "密钥由安全硬件保护，类型未细分", data, RULE);
            case KeyProperties.SECURITY_LEVEL_SOFTWARE: return suspicious(start, "密钥由软件保护", data, RULE);
            case KeyProperties.SECURITY_LEVEL_UNKNOWN: return unavailable(start, "系统未报告保护级别", data, RULE);
            default: return unsupported(start, "本版无法识别该保护级别", data, RULE);
        }
    }
}
