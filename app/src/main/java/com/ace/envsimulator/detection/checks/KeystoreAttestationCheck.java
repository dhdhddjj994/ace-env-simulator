package com.ace.envsimulator.detection.checks;

import android.content.Context;
import android.os.Build;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import com.ace.envsimulator.model.DetectionResult;
import java.security.KeyPairGenerator;
import java.security.KeyStore;
import java.security.SecureRandom;
import java.security.cert.Certificate;
import java.security.cert.X509Certificate;
import java.security.SignatureException;

public final class KeystoreAttestationCheck extends BaseCheck {
    static final String ALIAS = "ANO_KEYSTORE_ALIAS_03_23";
    private static final String ATTESTATION_OID = "1.3.6.1.4.1.11129.2.1.17";
    private static final String RULE = "只检查 Android 证明扩展是否存在及相邻证书签名。复用本应用的密钥，"
            + "未验证信任根、吊销、时效或新鲜挑战，无法证明硬件可信。";
    public KeystoreAttestationCheck() { super("keystore.attestation", "设备证书", "证明扩展与证书链签名"); }

    @Override public DetectionResult run(Context context) {
        long start = System.nanoTime();
        try {
            byte[] challenge = new byte[64];
            if (Build.VERSION.SDK_INT >= 26) SecureRandom.getInstanceStrong().nextBytes(challenge);
            else SecureRandom.getInstance("SHA1PRNG").nextBytes(challenge);
            KeyStore store = KeyStore.getInstance("AndroidKeyStore");
            store.load(null);
            Certificate[] chain = store.getCertificateChain(ALIAS);
            if (chain == null || chain.length == 0) {
                KeyGenParameterSpec spec = new KeyGenParameterSpec.Builder(ALIAS, KeyProperties.PURPOSE_SIGN)
                        .setSignaturePaddings(KeyProperties.SIGNATURE_PADDING_RSA_PKCS1)
                        .setDigests(KeyProperties.DIGEST_SHA256, KeyProperties.DIGEST_SHA1)
                        .setAttestationChallenge(challenge)
                        .setKeySize(2048)
                        .build();
                KeyPairGenerator generator = KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_RSA, "AndroidKeyStore");
                generator.initialize(spec);
                generator.generateKeyPair();
                chain = store.getCertificateChain(ALIAS);
            }
            if (chain == null || chain.length == 0) return unavailable(start, "未取得本应用 UID 的证明证书链", "alias=" + ALIAS,
                    "RSA-2048/PKCS1/SHA-256+SHA-1/64-byte challenge");
            return verify(start, chain);
        } catch (java.security.NoSuchAlgorithmException | java.security.NoSuchProviderException e) {
            return unsupported(start, "当前系统未提供所需密钥算法或服务", e.getClass().getSimpleName(), "只检查 AndroidKeyStore 能力");
        } catch (SecurityException e) {
            return restricted(start, "系统不允许当前应用使用密钥服务", e.getClass().getSimpleName(), "授权受限");
        } catch (Exception e) {
            if (Build.VERSION.SDK_INT >= 33) {
                DetectionResult reason = serviceReason(start, e);
                if (reason != null) return reason;
            }
            StringBuilder errors = new StringBuilder();
            Throwable cause = e;
            for (int i = 0; i < 4 && cause != null; i++, cause = cause.getCause()) {
                errors.append(cause.getClass().getSimpleName()).append(" ").append(cause.getMessage()).append('\n');
            }
            return failed(start, "密钥服务未能生成或读取证书链", errors.toString(),
                    "证书供应、服务状态或设备能力都可能影响结果，不能直接认定厂商不兼容");
        }
    }

    DetectionResult verify(long start, Certificate[] chain) throws java.security.GeneralSecurityException {
        String data = "证书数量=" + chain.length;
        if (chain.length < 2) return unavailable(start, "缺少可供核对的上级证书", data, RULE);
        if (chain.length > 16) return unsupported(start, "证书链超过本地核验上限", data, RULE);
        boolean extension = false;
        for (int i = chain.length - 1; i >= 0; i--) {
            if (!(chain[i] instanceof X509Certificate))
                return unsupported(start, "证书格式不兼容", data, RULE);
            X509Certificate current = (X509Certificate) chain[i];
            extension |= current.getExtensionValue(ATTESTATION_OID) != null;
            if (i == chain.length - 1) continue;
            X509Certificate issuer = (X509Certificate) chain[i + 1];
            if (!current.getIssuerX500Principal().equals(issuer.getSubjectX500Principal()))
                return suspicious(start, "相邻证书的签发者名称不一致", data + "\n位置=" + i, RULE);
            try {
                current.verify(issuer.getPublicKey());
            } catch (SignatureException e) {
                return suspicious(start, "证书签名未通过上级公钥核验", data + "\n位置=" + i, RULE);
            }
        }
        data += "\n已核验相邻签名=" + (chain.length - 1) + "\n含证明扩展=" + extension;
        if (!extension) return unavailable(start, "证书链未提供 Android 证明扩展", data, RULE);
        return pass(start, "存在证明扩展，相邻证书签名匹配", data, RULE);
    }

    @androidx.annotation.RequiresApi(33)
    private DetectionResult serviceReason(long start, Throwable error) {
        for (int i = 0; i < 5 && error != null; i++, error = error.getCause()) {
            if (!(error instanceof android.security.KeyStoreException)) continue;
            android.security.KeyStoreException cause = (android.security.KeyStoreException) error;
            int code = cause.getNumericErrorCode();
            int policy = cause.getRetryPolicy();
            String data = "AndroidKeyStore error=" + code + "\nretryPolicy=" + policy;
            String rule = "按系统密钥服务返回的错误和重试策略解释，不推断 Root。";
            if (policy == android.security.KeyStoreException.RETRY_WHEN_CONNECTIVITY_AVAILABLE)
                return unavailable(start, "系统密钥服务等待联网，可在网络恢复后重试", data, rule);
            if (policy == android.security.KeyStoreException.RETRY_AFTER_NEXT_REBOOT)
                return unavailable(start, "密钥服务建议设备下次重启后再试", data, rule);
            if (code == android.security.KeyStoreException.ERROR_ATTESTATION_KEYS_UNAVAILABLE)
                return unavailable(start, "系统暂无可用的证明密钥", data, rule);
            if (cause.isTransientFailure()) return failed(start, "密钥服务暂时出错，可稍后复查", data, rule);
        }
        return null;
    }
}
