package com.ace.envsimulator.detection.checks;

import static com.ace.envsimulator.model.DetectionStatus.*;
import static org.junit.Assert.*;
import com.ace.envsimulator.detection.BasicDetectionCatalog;
import com.ace.envsimulator.detection.ScanSession;
import com.ace.envsimulator.detection.BasicResultInterpreter;
import com.ace.envsimulator.detection.DetectionCheck;
import com.ace.envsimulator.detection.SequentialDetectionRunner;
import com.ace.envsimulator.model.DetectionResult;
import java.io.File;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.Rule;
import org.junit.Test;
import org.junit.rules.TemporaryFolder;

public class EnvironmentChecksTest {
    @Rule public TemporaryFolder folder = new TemporaryFolder();
    private final long start = System.nanoTime();

    @Test public void stockPhoneWithVirtioOnly() {
        DetectionResult vm = new VirtualizationCheck().evaluate(start,
                Collections.singletonList("/sys/bus/virtio"), "Redmi user/release-keys");
        assertEquals(PASS, vm.status);
        assertTrue(vm.evidence.contains("/sys/bus/virtio"));
    }

    @Test public void api37GoogleEmulatorHasIndependentBuildMarkers() {
        DetectionResult vm = new VirtualizationCheck().evaluate(start,
                Collections.singletonList("/sys/bus/virtio"), "google/sdk_gphone64_x86_64/emu64xa:17/user/release-keys");
        assertEquals(SUSPICIOUS, vm.status);
        assertTrue(vm.evidence.contains("构建线索=[sdk_gphone]"));
        assertTrue(BasicResultInterpreter.rootVerdict(Collections.singletonList(vm)).contains("缺少"));
    }

    @Test public void specificEmulatorClueDoesNotProveRoot() {
        DetectionResult vm = new VirtualizationCheck().evaluate(start,
                Arrays.asList("/sys/bus/virtio", "/system/bin/qemud"), "generic");
        assertEquals(SUSPICIOUS, vm.status);
        assertEquals(SUSPICIOUS, new VirtualizationCheck().evaluate(start, Collections.emptyList(), "ranchu").status);
    }

    @Test public void standardVerifiedBootColorsAndUnrecognizedInput() {
        VerifiedBootCheck check = new VerifiedBootCheck();
        assertEquals(PASS, check.evaluate(start, "green", "enforcing").status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "yellow", "restart").status);
        assertEquals(RISK, check.evaluate(start, "orange", "").status);
        assertEquals(UNAVAILABLE, check.evaluate(start, "", "").status);
        assertEquals(UNSUPPORTED, check.evaluate(start, "invalid", "eio").status);
    }

    @Test public void lockDisagreementAndMissingProperties() {
        BootloaderCheck check = new BootloaderCheck();
        assertEquals(PASS, check.evaluate(start, "1", "locked", "green").status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "1", "unlocked", "orange").status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "1", "locked", "orange").status);
        assertEquals(UNAVAILABLE, check.evaluate(start, "", "locked", "").status);
        assertEquals(UNAVAILABLE, check.evaluate(start, "invalid", "other", "").status);
        assertEquals(RISK, check.evaluate(start, "0", "unlocked", "orange").status);
    }

    @Test public void appSettingsMayBeRedacted() {
        assertEquals(RESTRICTED, new DeveloperOptionsCheck().evaluate(start, 0).status);
        AdbEnvironmentCheck adb = new AdbEnvironmentCheck();
        assertEquals(RESTRICTED, adb.evaluate(start, 0, "", "").status);
        assertEquals(RESTRICTED, adb.evaluate(start, -1, "", "5555").status);
        assertEquals(PASS, adb.evaluate(start, 0, "stopped", "").status);
        assertEquals(SUSPICIOUS, adb.evaluate(start, 0, "running", "").status);
    }

    @Test public void selinuxPermissionDeniedAndConflict() {
        SelinuxCheck check = new SelinuxCheck();
        assertEquals(RESTRICTED, check.evaluate(start, "", "getenforce: Permission denied").status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "1", "Permissive").status);
        assertEquals(RISK, check.evaluate(start, "", "Permissive").status);
        assertEquals(PASS, check.evaluate(start, "1", "").status);
    }

    @Test public void debuggerCapabilityAndConnectionAreIndependent() {
        AppDebugCheck check = new AppDebugCheck();
        assertEquals(PASS, check.evaluate(start, false, false, true).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, true, false, true).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, false, true, false).status);
    }

    @Test public void buildFlagsDoNotImplyRoot() {
        BuildSecurityCheck check = new BuildSecurityCheck();
        assertEquals(PASS, check.evaluate(start, "1", "user", "[x86_64]", "0", "release-keys").status);
        assertEquals(UNAVAILABLE, check.evaluate(start, "", "user", "[]", "0", "release-keys").status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "0", "eng", "[]", "0", "release-keys").status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "1", "userdebug", "[]", "0", "release-keys").status);
    }

    @Test public void mountOptionsAreSeparateFromSuperblockOptions() {
        SystemMountCheck check = new SystemMountCheck();
        String ro = "42 1 253:0 / /system ro,seclabel shared:1 - ext4 /dev/dm-1 rw\n";
        String rw = "43 1 253:1 / /product rw,nodev - ext4 /dev/dm-2 ro\n";
        assertEquals(PASS, check.evaluate(start, ro).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, ro + rw).status);
        assertEquals(UNAVAILABLE, check.evaluate(start, rw.replace("/product", "/data")).status);
        assertEquals(UNAVAILABLE, check.evaluate(start, "malformed").status);
    }

    @Test public void aggregateNeverMixesEnvironmentAndRoot() {
        DetectionResult pass = new DetectionResult("root.files", "root", "su", PASS, "ok", "x", "x", 0);
        DetectionResult unknown = new DetectionResult("persona.vendor.root", "r", "vendor", UNAVAILABLE, "?", "x", "x", 0);
        DetectionResult env = new VerifiedBootCheck().evaluate(start, "orange", "");
        DetectionResult clue = new BuildSecurityCheck().evaluate(start, "0", "eng", "[]", "0", "release-keys");
        List<DetectionResult> rows = Arrays.asList(pass, env, clue, unknown);
        BasicResultInterpreter.Counts counts = BasicResultInterpreter.count(rows);
        assertEquals(4, counts.total());
        assertEquals(1, counts.pass);
        assertEquals(1, counts.incomplete);
        assertEquals(1, counts.risk);
        assertEquals(1, counts.suspicious);
        assertTrue(unknown.status.incomplete());
        assertTrue(BasicResultInterpreter.rootVerdict(rows).startsWith("未发现明确 Root"));
        assertEquals(4, rows.size());
        assertEquals(UNAVAILABLE, BasicResultInterpreter.count(Collections.emptyList()).status());
        assertTrue(BasicResultInterpreter.rootVerdict(Collections.singletonList(unknown)).contains("缺少"));
        DetectionResult su = new DetectionResult("root.files", "root", "su", RISK, "hit", "x", "x", 0);
        assertTrue(BasicResultInterpreter.rootVerdict(Arrays.asList(env, su)).startsWith("发现 Root"));
    }

    @Test public void everyCatalogEntryIsUnique() {
        Set<String> ids = new HashSet<>();
        for (DetectionCheck check : BasicDetectionCatalog.create()) {
            assertTrue(check.id(), ids.add(check.id()));
            assertFalse(check.id().endsWith(".summary"));
        }
        assertEquals(40, ids.size());
        List<DetectionCheck> refresh = BasicDetectionCatalog.refresh();
        assertEquals(15, refresh.size());
        for (DetectionCheck check : refresh) assertTrue(ids.contains(check.id()));
    }

    @Test public void exceptionsAreClassifiedAndDoNotShortCircuit() {
        DetectionCheck failure = new BaseCheck("failed", "test", "test") {
            @Override public DetectionResult run(android.content.Context ignored) {
                throw new SecurityException("denied");
            }
        };
        List<DetectionResult> rows = new SequentialDetectionRunner().run(null,
                Arrays.asList(failure, new BaseCheck("unsupported", "test", "test") {
                    @Override public DetectionResult run(android.content.Context ignored) {
                        throw new UnsupportedOperationException();
                    }
                }), null);
        assertEquals(2, rows.size());
        assertEquals(2, BasicResultInterpreter.count(rows).incomplete);
        assertEquals(RESTRICTED, rows.get(0).status);
        assertEquals(UNSUPPORTED, rows.get(1).status);
    }

    @Test public void crcCoversSecondaryDexAndSkipsAssets() throws Exception {
        File apk = folder.newFile("sample.apk");
        try (ZipOutputStream zip = new ZipOutputStream(Files.newOutputStream(apk.toPath()))) {
            for (String name : new String[]{"classes.dex", "classes2.dex", "assets/data"}) {
                zip.putNextEntry(new ZipEntry(name));
                zip.write(new byte[]{1, 2, 3});
                zip.closeEntry();
            }
        }
        AppDexCheck check = new AppDexCheck();
        DetectionResult valid = check.verify(apk.getPath());
        assertEquals(PASS, valid.status);
        assertTrue(valid.evidence.contains("classes2.dex"));
        assertFalse(valid.evidence.contains("assets/data"));
        // Corrupt the second central-directory CRC without touching the compressed data.
        byte[] data = Files.readAllBytes(apk.toPath());
        int entries = 0;
        for (int i = 0; i + 16 < data.length; i++) {
            if (data[i] == 'P' && data[i + 1] == 'K' && data[i + 2] == 1 && data[i + 3] == 2 && ++entries == 2) {
                data[i + 16] ^= 1;
                break;
            }
        }
        Files.write(apk.toPath(), data);
        assertEquals(RISK, check.verify(apk.getPath()).status);
        assertEquals(FAILED, check.verify(folder.newFile("empty.apk").getPath()).status);
    }

    @Test public void suRequiresMoreThanAnOwnerOrAnExecutableBit() {
        assertFalse(RootFileCheck.strong(true, true, 0, false, ""));
        assertFalse(RootFileCheck.strong(false, true, 0, true, ""));
        assertFalse(RootFileCheck.strong(true, false, 0, true, ""));
        assertTrue(RootFileCheck.strong(true, true, 0, true, ""));
        assertTrue(RootFileCheck.strong(true, true, 10, false, "/data/adb/example"));
        assertFalse(RootFileCheck.strong(true, true, 10, false, "/data/adbackup/example"));
    }

    @Test public void exactProcessNamesOnly() {
        RootProcessCheck check = new RootProcessCheck();
        assertEquals(PASS, check.evaluate(start, Arrays.asList("sushi", "su-helper", "com.example.su")).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, Arrays.asList("/system/bin/su", "magiskd")).status);
        assertEquals(RESTRICTED, check.evaluate(start, Collections.emptyList()).status);
    }

    @Test public void preloadPathsAreNotDisclosed() {
        PreloadCheck check = new PreloadCheck();
        assertEquals(PASS, check.evaluate(start, null).status);
        DetectionResult hit = check.evaluate(start, "/private/secret.so");
        assertEquals(SUSPICIOUS, hit.status);
        assertFalse(hit.evidence.contains("secret"));
    }

    @Test public void invisibleLabelsDoNotFlagJoiningEmoji() {
        assertFalse(VisibleLabelCheck.containsInvisible("hello"));
        assertFalse(VisibleLabelCheck.containsInvisible("👩‍💻"));
        assertFalse(VisibleLabelCheck.containsInvisible("a\u200cb"));
        assertTrue(VisibleLabelCheck.containsInvisible("a\u200bb"));
        assertTrue(VisibleLabelCheck.containsInvisible("\ufeffa"));
        assertTrue(VisibleLabelCheck.containsInvisible("a\u2060"));
    }

    @Test public void patchDatesAreValidatedBeforeComparison() {
        PatchLevelCheck check = new PatchLevelCheck();
        assertEquals(UNAVAILABLE, check.evaluate(start, "").status);
        assertEquals(UNSUPPORTED, check.evaluate(start, "2026-02-29").status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "2026-12-01").status);
        assertEquals(PASS, check.evaluate(start, "2026-12-05").status);
        assertEquals(PASS, check.evaluate(start, "2027-01-01").status);
    }

    @Test public void buildFlagsAcceptBooleanAndNumericFormats() {
        BuildSecurityCheck check = new BuildSecurityCheck();
        assertEquals(SUSPICIOUS, check.evaluate(start, "", "user", "[]", "true", "release-keys").status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "1", "user", "[]", "1", "release-keys").status);
        assertEquals(PASS, check.evaluate(start, "true", "user", "[]", "false", "release-keys").status);
    }

    @Test public void refreshRetainsStaticRowsAndDoesNotDoubleCount() {
        ScanSession session = new ScanSession();
        DetectionResult clear = new RootProcessCheck().evaluate(start, Arrays.asList("com.example"));
        DetectionResult hit = new RootProcessCheck().evaluate(start, Arrays.asList("su"));
        DetectionResult patch = new PatchLevelCheck().evaluate(start, "2026-12-05");
        session.accept(Arrays.asList(clear, patch), false, "10:00");
        session.accept(Collections.singletonList(hit), true, "10:01");
        session.accept(Collections.singletonList(hit), true, "10:02");
        assertEquals(2, session.rows().size());
        assertEquals(1, BasicResultInterpreter.count(session.rows()).suspicious);
        assertEquals(1, session.report().split("→", -1).length - 1);
        session.accept(Collections.singletonList(clear), false, "11:00");
        assertFalse(session.report().contains("→"));
        assertEquals(1, session.rows().size());
    }
}
