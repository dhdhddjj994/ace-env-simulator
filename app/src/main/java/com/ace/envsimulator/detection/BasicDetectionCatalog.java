package com.ace.envsimulator.detection;

import com.ace.envsimulator.detection.checks.*;
import java.util.ArrayList;
import java.util.List;

public final class BasicDetectionCatalog {
    private BasicDetectionCatalog() {}

    public static List<DetectionCheck> create() {
        List<DetectionCheck> checks = new ArrayList<>();
        checks.add(new RootFileCheck());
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
        checks.add(new SystemMountCheck());
        checks.add(new SelinuxCheck());
        checks.add(new SelfContextCheck());
        checks.add(new DeveloperOptionsCheck());
        checks.add(new AdbEnvironmentCheck());
        checks.add(new PreloadCheck());
        checks.add(new AppDebugCheck());
        checks.add(new AppDexCheck());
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
        checks.add(new MediaDrmIdentityCheck());
        return checks;
    }

    public static List<DetectionCheck> refresh() {
        List<DetectionCheck> checks = new ArrayList<>();
        for (DetectionCheck check : create()) {
            switch (check.id()) {
                case "root.files": case "root.process": case "self.preload":
                case "self.debug": case "self.selinux": case "adb.environment": case "selinux":
                    checks.add(check);
                    break;
            }
        }
        return checks;
    }
}
