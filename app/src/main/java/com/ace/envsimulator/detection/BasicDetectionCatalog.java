package com.ace.envsimulator.detection;

import com.ace.envsimulator.detection.checks.*;
import java.util.ArrayList;
import java.util.List;

public final class BasicDetectionCatalog {
    private BasicDetectionCatalog() {}

    public static List<DetectionCheck> create() {
        List<DetectionCheck> checks = new ArrayList<>();
        MountSnapshot mounts = new MountSnapshot();
        SelfStatus status = new SelfStatus();
        checks.add(new ProcessUidCheck());
        checks.add(new RootFileCheck());
        checks.add(mounts.new Modules());
        checks.add(new RootArtifactCheck());
        checks.add(new RootProcessCheck());
        checks.add(new VendorRootPropertiesCheck());
        checks.add(new BootloaderCheck());
        checks.add(new VerifiedBootCheck());
        checks.add(new OemUnlockCheck());
        checks.add(new PatchLevelCheck());
        checks.add(new BuildSecurityCheck());
        checks.add(new FingerprintConsistencyCheck());
        checks.add(new BootHistoryCheck());
        checks.add(new BootPartitionCheck());
        checks.add(new SystemMountCheck(mounts));
        checks.add(mounts.new Overlay());
        checks.add(new StorageViewCheck(mounts));
        checks.add(new SelinuxCheck());
        checks.add(new SelfContextCheck());
        checks.add(new AppSandboxCheck());
        checks.add(status.new Capabilities());
        checks.add(status.new Seccomp());
        checks.add(new DeveloperOptionsCheck());
        checks.add(new AdbEnvironmentCheck());
        checks.add(new PreloadCheck());
        checks.add(new AppDebugCheck());
        checks.add(new AppDexCheck());
        checks.add(new AppSignerCheck());
        checks.add(new CloudDeviceCheck());
        checks.add(new EmulatorArtifactCheck());
        checks.add(new VirtualizationCheck());
        checks.add(new VirtPipeCheck());
        checks.add(new FrameworkEnvironmentCheck());
        checks.add(new DualAppEnvironmentCheck());
        checks.add(new VisibleLabelCheck());
        checks.add(new RiskPackageProcessCheck());
        checks.add(new TargetAppIdentityCheck());
        checks.add(new KeystoreAttestationCheck());
        checks.add(new KeyProtectionCheck());
        checks.add(new MediaDrmIdentityCheck());
        return checks;
    }

    public static List<DetectionCheck> refresh() {
        List<DetectionCheck> checks = new ArrayList<>();
        for (DetectionCheck check : create()) {
            switch (check.id()) {
                case "root.uid": case "root.mounts": case "system.mounts": case "system.overlay":
                case "storage.primary": case "self.capabilities": case "self.seccomp": case "self.data":
                case "root.files": case "root.process": case "self.preload":
                case "self.debug": case "self.selinux": case "adb.environment": case "selinux":
                    checks.add(check);
                    break;
            }
        }
        return checks;
    }
}
