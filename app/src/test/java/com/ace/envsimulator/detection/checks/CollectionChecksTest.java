package com.ace.envsimulator.detection.checks;

import static com.ace.envsimulator.model.DetectionStatus.*;
import static org.junit.Assert.*;

import com.ace.envsimulator.detection.BasicDetectionCatalog;
import com.ace.envsimulator.detection.BasicResultInterpreter;
import com.ace.envsimulator.detection.DetectionCheck;
import com.ace.envsimulator.detection.ScanSession;
import com.ace.envsimulator.model.DetectionResult;
import java.io.ByteArrayInputStream;
import java.io.InputStream;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import org.junit.Test;

public class CollectionChecksTest {
    private final long start = System.nanoTime();
    private final MountSnapshot mounts = new MountSnapshot();
    private final MountSnapshot.Modules modules = mounts.new Modules();
    private final MountSnapshot.Overlay overlay = mounts.new Overlay();
    private static final String SYSTEM = "20 1 8:1 / /system ro shared:1 - ext4 /dev/dm-1 rw\n";
    private static final String FUSE = "21 1 0:1 / /storage/emulated rw - fuse /dev/fuse rw\n";

    @Test public void effectiveUidZeroIsDistinctFromOrdinaryOrDroppedPrivileges() {
        ProcessUidCheck check = new ProcessUidCheck();
        assertEquals(RISK, check.evaluate(start, 10001, 0).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, 0, 10001).status);
        assertEquals(PASS, check.evaluate(start, 1010001, 1010001).status);
        assertEquals(UNSUPPORTED, check.evaluate(start, -1, -1).status);
    }

    @Test public void sandboxUsesFullUserIdAndOnlyOtherWriteBit() {
        AppSandboxCheck check = new AppSandboxCheck();
        assertEquals(PASS, check.evaluate(start, 1010001, 1010001, 1010001, 040771).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, 1010001, 1010001, 10001, 0700).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, 10001, 10002, 10001, 0700).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, 10001, 10001, 10001, 0702).status);
    }

    @Test public void partialSuScanWithoutAnyHitIsInconclusive() {
        RootFileCheck check = new RootFileCheck();
        assertEquals(RESTRICTED, check.evaluate(start, false, 0, 1, 0, "partial").status);
        assertEquals(FAILED, check.evaluate(start, false, 0, 0, 1, "error").status);
        assertEquals(SUSPICIOUS, check.evaluate(start, false, 1, 1, 0, "hit").status);
        assertEquals(RISK, check.evaluate(start, true, 1, 1, 0, "strong").status);
        assertFalse(RootFileCheck.strong(true, true, 10, false, "/data/adb/../local/su"));
    }

    @Test public void artifactDenialsAreNotPassesOrEvidence() {
        RootArtifactCheck check = new RootArtifactCheck();
        List<String> none = Collections.emptyList();
        assertEquals(PASS, check.evaluate(start, none, 1, 0, 0).status);
        assertEquals(RESTRICTED, check.evaluate(start, none, 30, 1, 0).status);
        assertEquals(RESTRICTED, check.evaluate(start, none, 0, 0, 0).status);
        assertEquals(FAILED, check.evaluate(start, none, 1, 0, 1).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, Collections.singletonList("hit"), 1, 1, 0).status);
    }

    @Test public void capabilityMasksAreUnsignedAndBoundingMaskIsNotEffective() {
        SelfStatus.Capabilities check = new SelfStatus().new Capabilities();
        String clean = "CapEff:\t0000000000000000\nCapPrm: 0\nCapBnd: ffffffffffffffff\n";
        assertEquals(PASS, check.evaluate(start, clean).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "CapEff: 8000000000000000\nCapPrm: 0").status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "CapPrm: 01").status);
        assertEquals(UNAVAILABLE, check.evaluate(start, "CapEff: 0").status);
        assertEquals(UNSUPPORTED, check.evaluate(start, "CapEff: -1\nCapPrm: 0").status);
        assertEquals(UNSUPPORTED, check.evaluate(start, clean + "CapEff: 0").status);
    }

    @Test public void seccompChecksModeAndApiNotFilterCount() {
        SelfStatus.Seccomp check = new SelfStatus().new Seccomp();
        assertEquals(PASS, check.evaluate(start, "Seccomp:\t2\nSeccomp_filters: 1", 37).status);
        assertEquals(PASS, check.evaluate(start, "Seccomp: 1", 26).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "Seccomp: 0", 26).status);
        assertEquals(UNSUPPORTED, check.evaluate(start, "Seccomp: 0", 25).status);
        assertEquals(UNSUPPORTED, check.evaluate(start, "Seccomp: 3", 37).status);
        assertEquals(UNAVAILABLE, check.evaluate(start, "Seccomp_filters: 1", 37).status);
    }

    @Test public void moduleRootMustMatchSourceFieldAndDestinationBoundary() {
        String bind = "23 1 8:2 /adb/modules/privateid/system/lib/a.so /vendor/lib/a.so ro - ext4 /dev/dm-2 rw\n";
        DetectionResult hit = modules.evaluate(start, MountSnapshot.parse(SYSTEM + bind));
        assertEquals(SUSPICIOUS, hit.status);
        assertFalse(hit.evidence.contains("privateid"));
        assertEquals(SUSPICIOUS, modules.evaluate(start, MountSnapshot.parse(bind.replace("/adb/", "/data/adb/"))).status);
        for (String unrelated : Arrays.asList(bind.replace("/vendor/", "/vendor_other/"),
                bind.replace("/adb/", "/other/adb/"), bind.replace("/modules/", "/modules_old/"),
                SYSTEM.replace("/dev/dm-1", "/adb/modules/example/file"))) {
            assertEquals(PASS, modules.evaluate(start, MountSnapshot.parse(SYSTEM + unrelated)).status);
        }
    }

    @Test public void overlayIsEnvironmentalAndNeverMatchesAnOptionOrStorage() {
        MountSnapshot.Table t = MountSnapshot.parse(SYSTEM.replace("ext4", "overlay") + FUSE);
        assertEquals(SUSPICIOUS, overlay.evaluate(start, t).status);
        assertEquals(PASS, modules.evaluate(start, t).status);
        assertEquals(PASS, overlay.evaluate(start, MountSnapshot.parse(
                SYSTEM.replace("shared:1", "overlay") + FUSE.replace("fuse", "overlay"))).status);
        assertEquals(UNAVAILABLE, overlay.evaluate(start, MountSnapshot.parse(FUSE)).status);
    }

    @Test public void rootPartitionFallbackAndTruncatedRows() {
        SystemMountCheck check = new SystemMountCheck();
        String root = "30 1 8:3 / / rw - ext4 /dev/dm-0 ro\n";
        assertEquals(SUSPICIOUS, check.evaluate(start, root).status);
        assertEquals(PASS, check.evaluate(start, root + SYSTEM).status);
        assertEquals(PASS, check.evaluate(start, root.replace("rw - ext4", "ro - erofs")).status);
        assertEquals(UNAVAILABLE, check.evaluate(start, root.replace("ext4", "tmpfs")).status);
        MountSnapshot.Table broken = MountSnapshot.parse(SYSTEM + "40 1 8:5 / /system ro - overlay");
        assertEquals(UNSUPPORTED, modules.evaluate(start, broken).status);
        assertEquals(UNSUPPORTED, overlay.evaluate(start, broken).status);
        assertEquals(UNAVAILABLE, modules.evaluate(start, MountSnapshot.parse("")).status);
    }

    @Test public void storageMayUseFuseOrOtherBackendsWithoutRoot() {
        StorageViewCheck check = new StorageViewCheck(mounts);
        MountSnapshot.Table t = MountSnapshot.parse(FUSE);
        assertEquals(1, t.fuse);
        assertEquals(PASS, check.evaluate(start, "mounted", "mounted", t).status);
        assertEquals(PASS, check.evaluate(start, "mounted_ro", "mounted_ro", MountSnapshot.parse(SYSTEM)).status);
        assertEquals(UNAVAILABLE, check.evaluate(start, "unmounted", "mounted", t).status);
        assertEquals(UNAVAILABLE, check.evaluate(start, null, null, t).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, "mounted", "mounted_ro", t).status);
    }

    @Test public void signersAreSetsAndMissingIsInconclusive() {
        AppSignerCheck check = new AppSignerCheck();
        Set<String> signers = new HashSet<>(Arrays.asList("a", "b"));
        assertEquals(PASS, check.evaluate(start, signers, new HashSet<>(Arrays.asList("b", "a"))).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, signers, Collections.singleton("a")).status);
        assertEquals(UNAVAILABLE, check.evaluate(start, signers, Collections.emptySet()).status);
    }

    @Test public void keyLevelDoesNotClaimAttestation() {
        KeyProtectionCheck check = new KeyProtectionCheck();
        for (int level : new int[]{1, 2, -1}) assertEquals(PASS, check.evaluate(start, level).status);
        assertEquals(SUSPICIOUS, check.evaluate(start, 0).status);
        assertEquals(UNAVAILABLE, check.evaluate(start, -2).status);
        assertEquals(UNSUPPORTED, check.evaluate(start, 3).status);
    }

    @Test public void localSignatureCheckRejectsDamagedLeafAndShortChains() throws Exception {
        // Synthetic test CA and leaf. Only the extension identifier is relevant, no device data or private keys.
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        Certificate[] chain;
        try (InputStream in = getClass().getResourceAsStream("/test-chain.pem")) {
            assertNotNull(in);
            chain = factory.generateCertificates(in).toArray(new Certificate[0]);
        }
        KeystoreAttestationCheck check = new KeystoreAttestationCheck();
        assertEquals(2, chain.length);
        assertEquals(PASS, check.verify(start, chain).status);
        assertEquals(UNAVAILABLE, check.verify(start, new Certificate[]{chain[0]}).status);
        assertEquals(SUSPICIOUS, check.verify(start, new Certificate[]{chain[1], chain[0]}).status);
        byte[] broken = chain[0].getEncoded();
        broken[broken.length - 1] ^= 1;
        chain[0] = factory.generateCertificate(new ByteArrayInputStream(broken));
        assertEquals(SUSPICIOUS, check.verify(start, chain).status);
    }

    @Test public void reportSeparatesRootScopeFromAllFindingsAndRefresh() {
        DetectionResult uid = new ProcessUidCheck().evaluate(start, 10001, 10001);
        DetectionResult unknown = modules.evaluate(start, MountSnapshot.parse(""));
        DetectionResult overlayHit = overlay.evaluate(start, MountSnapshot.parse(SYSTEM.replace("ext4", "overlay")));
        DetectionResult storage = new StorageViewCheck(mounts).evaluate(start, "mounted", "mounted_ro", MountSnapshot.parse(FUSE));
        ScanSession session = new ScanSession();
        session.accept(Arrays.asList(uid, unknown, overlayHit, storage), false, "10:00");
        assertEquals(2, BasicResultInterpreter.rootCounts(session.rows()).total());
        assertEquals(UNAVAILABLE, BasicResultInterpreter.rootCounts(session.rows()).status());
        assertEquals(2, BasicResultInterpreter.count(session.rows()).suspicious);
        assertTrue(session.report().contains("已完成 1/2 项"));
        assertTrue(session.report().contains("编号：root.mounts · Root 依据"));
        assertFalse(session.report().contains("storage.primary · Root 依据"));
        session.accept(Collections.singletonList(modules.evaluate(start, MountSnapshot.parse(SYSTEM))), true, "10:01");
        assertEquals(4, session.rows().size());
        assertEquals(PASS, BasicResultInterpreter.rootCounts(session.rows()).status());
        assertTrue(session.report().contains("已完成 2/2 项"));
    }

    @Test public void catalogRootScopeAndWatchSelection() {
        Set<String> ids = new HashSet<>(), dynamic = new HashSet<>();
        for (DetectionCheck check : BasicDetectionCatalog.create())
            if (BasicResultInterpreter.isRootCheck(check.id())) ids.add(check.id());
        assertEquals(new HashSet<>(Arrays.asList("root.uid", "root.files", "root.mounts", "root.artifacts",
                "root.process", "persona.vendor.root")), ids);
        for (DetectionCheck check : BasicDetectionCatalog.refresh()) assertTrue(dynamic.add(check.id()));
        assertTrue(dynamic.containsAll(Arrays.asList("root.mounts", "system.mounts", "system.overlay",
                "storage.primary", "self.capabilities", "self.seccomp", "self.data", "root.uid")));
        assertFalse(dynamic.contains("keystore.level"));
        assertFalse(dynamic.contains("self.signers"));
    }
}
