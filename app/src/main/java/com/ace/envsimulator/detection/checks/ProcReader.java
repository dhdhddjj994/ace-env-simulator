package com.ace.envsimulator.detection.checks;

import android.system.ErrnoException;
import android.system.OsConstants;
import com.ace.envsimulator.detection.CheckSupport;
import java.io.FileInputStream;
import java.io.FileNotFoundException;
import java.nio.charset.StandardCharsets;

/** Preserve permission failures and size errors instead of treating them as empty observations. */
final class ProcReader {
    private ProcReader() {}

    static String read(String path, int limit) throws Exception {
        try (FileInputStream in = new FileInputStream(path)) {
            return new String(CheckSupport.readBytes(in, limit), StandardCharsets.UTF_8);
        } catch (FileNotFoundException e) {
            if (e.getCause() instanceof ErrnoException) {
                int errno = ((ErrnoException) e.getCause()).errno;
                if (errno == OsConstants.EACCES || errno == OsConstants.EPERM)
                    throw new SecurityException(path + " 访问受限", e);
                if (errno == OsConstants.ENOENT) return "";
            }
            throw e;
        }
    }
}
