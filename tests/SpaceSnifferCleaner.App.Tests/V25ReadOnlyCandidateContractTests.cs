using System.IO;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;
using Xunit.Abstractions;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V25ReadOnlyCandidateContractTests(ITestOutputHelper log)
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;
    private const DeletionMode Permanent = DeletionMode.PermanentDelete;

    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));

    private static async Task<ScanReport> ScanAsync(ScanEnvironmentContext env) => await new LocalScanCoordinator(
        spaceSnifferRunner: new MockSpaceSnifferRunner(),
        softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
        commandRunner: new MockCommandRunner(),
        externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null))
        .ScanAsync(env);

    private static ScanCandidateItem[] BuildFullActionMatrix(SyntheticWorkspaceFixture fx, ScanEnvironmentContext env, string cacheDir, string wuDir, string doDir) =>
    [
        new("m-recycle", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cacheDir, null, 4096, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache", IsRebuildable: true),
        new("m-bin", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.RecycleBin,
            RiskTier.L2_SystemOrConfirm, "RecycleBin", "Recycle Bin", Path.Combine(fx.SystemDriveRoot, "$Recycle.Bin"), null, 4096, false, true, true, false, false, "Rule", "Confirm", "doubao-recycle-bin"),
        new("m-wu", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.WindowsUpdateDownload,
            RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "WU Download", wuDir, null, 4096, false, true, true, true, false, "Rule", "Confirm", "admin-wu-download"),
        new("m-do", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.DeliveryOptimization,
            RiskTier.L2_SystemOrConfirm, "DeliveryOptimization", "DO Cache", doDir, null, 4096, false, true, true, true, false, "Rule", "Confirm", "admin-do-cache"),
        new("m-vss", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.VssShadowStorage,
            RiskTier.L2_SystemOrConfirm, "SystemRestore", "VSS Oldest", fx.SystemDriveRoot, null, 1024L * 1024L, false, true, true, true, false, "Rule", "Confirm", "doubao-vss-shadow-storage"),
        new("m-dism", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.DismComponentStore,
            RiskTier.L2_SystemOrConfirm, "ComponentStore", "DISM", Path.Combine(env.WindowsRoot, "WinSxS"), null, 2048L * 1024L, false, true, true, true, false, "Rule", "Confirm", "doubao-dism-component-store")
    ];

    private static async Task AssertFullReadOnlyRejectionAndPositiveControlsAsync(
        SyntheticWorkspaceFixture fx,
        CleanupExecutor executor,
        MockRecycleBinService bin,
        MockCommandRunner cmd,
        MainViewModel vm)
    {
        string cacheDir = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string wuDir = Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download");
        string doDir = Path.Combine(fx.WindowsRoot, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization");
        string cacheFile = fx.CreateFile(Path.Combine(cacheDir, "f_000001"), 4096);
        fx.CreateFile(Path.Combine(wuDir, "wu.bin"), 4096);
        fx.CreateFile(Path.Combine(doDir, "do.bin"), 4096);
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true, includeDism: false, includeDuplicates: false, includeDeadFiles: false);

        // Positive controls: scan + dry-run + read-only plan review + redacted client report
        ScanReport scan = await ScanAsync(env);
        Assert.NotNull(scan.Session);
        string id = scan.Session!.Volume.CompositeId;
        vm.SelectedDrive = new DriveOption
        {
            DriveRoot = fx.SystemDriveRoot,
            DriveLetter = "C",
            VolumeLabel = "Fixture",
            DriveTypeName = "Fixed",
            TotalBytes = 100_000_000,
            FreeBytes = 50_000_000,
            VolumeId = id,
            IsSystemDrive = true
        };
        vm.LoadReportForTest(scan, env with { VolumeId = id });

        Assert.True(vm.IsReadOnlyDiagnosticBuild);
        Assert.Contains("只读诊断版", vm.WindowTitle);
        Assert.False(vm.ExecuteCleanupCommand.CanExecute(null));

        bool readOnlyReviewOpened = false;
        vm.ConfirmCleanupCallback = m =>
        {
            if (m.IsReadOnlyReview)
            {
                readOnlyReviewOpened = true;
                Assert.True(m.IsReadOnlyDiagnosticBuild);
            }
            return null;
        };
        await vm.OpenReadOnlyPlanReviewAsync();
        Assert.True(readOnlyReviewOpened);

        // UI execute guard blocks without issuing any writes or commands
        await vm.ExecuteAfterConfirmationAsync();
        Assert.Empty(bin.Requests);
        Assert.Empty(cmd.Invocations);

        string clientMd = DiagnosticReportExporter.ExportClientMarkdown(scan, null, redactPersonalInfo: true);
        Assert.Contains("磁盘空间诊断与清理简明报告", clientMd);
        Assert.DoesNotContain(fx.PrimaryUserProfile, clientMd, StringComparison.OrdinalIgnoreCase);

        // Direct CleanupExecutor rejection matrix: Recycle, Permanent, and all 5 maintenance handlers
        ScanCandidateItem[] matrix = BuildFullActionMatrix(fx, env, cacheDir, wuDir, doDir);
        foreach (ScanCandidateItem candidate in matrix)
        {
            DeletionMode mode = candidate.SpecialHandler == SpecialHandlerKind.None ? Recycle : Permanent;
            CleanupAuditReport blocked = await executor.ExecuteAsync(new CleanupExecutionRequest(
                env, [candidate], [], mode, mode, false, true, false,
                Path.Combine(fx.RootTempDir, "audit_ro")));
            Assert.Equal("BlockedReadOnlyDiagnosticBuild", Assert.Single(blocked.Items).Status);
        }

        // Permanent cache deletion also hard-blocked
        CleanupAuditReport blockedPerm = await executor.ExecuteAsync(new CleanupExecutionRequest(
            env, [matrix[0]], [], Permanent, Permanent, false, true, false,
            Path.Combine(fx.RootTempDir, "audit_ro")));
        Assert.Equal("BlockedReadOnlyDiagnosticBuild", Assert.Single(blockedPerm.Items).Status);

        // Dry-run remains allowed on read-only build
        CleanupAuditReport dryRun = await executor.ExecuteAsync(new CleanupExecutionRequest(
            env, [matrix[0]], [], Recycle, Recycle, false, false, true,
            Path.Combine(fx.RootTempDir, "audit_ro")));
        Assert.True(dryRun.IsDryRun);

        Assert.Empty(bin.Requests);
        Assert.Empty(cmd.Invocations);
        Assert.True(File.Exists(cacheFile));
    }

    [Fact]
    public async Task ExplicitReadOnlyMode_RejectsAllWritesAndAllFiveMaintenanceHandlers_WhileAllowingDiagnostics()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var bin = RecordOnly();
        var cmd = new MockCommandRunner();
        var ex = new CleanupExecutor(new PathGuard(), bin, cmd,
            specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero),
            enforceReadOnlyDiagnosticMode: true);
        var vm = new MainViewModel(cleanupExecutor: ex, spaceSnifferRunner: new MockSpaceSnifferRunner(),
            autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit_ro"),
            readOnlyDiagnosticMode: true);

        await AssertFullReadOnlyRejectionAndPositiveControlsAsync(fx, ex, bin, cmd, vm);
    }

    [Fact]
    public async Task DefaultCtor_ReadOnlyBuildPolicyContract()
    {
        bool active = ProductBuildPolicy.IsReadOnlyDiagnosticBuild;
        bool expectReadOnly = string.Equals(Environment.GetEnvironmentVariable("SSC_EXPECT_READONLY_BUILD"), "1", StringComparison.Ordinal);
        log.WriteLine($"READONLY_BUILD_ACTIVE={active} SSC_EXPECT_READONLY_BUILD={expectReadOnly}");

        if (!expectReadOnly)
        {
            return;
        }

        Assert.True(active);

        using var fx = new SyntheticWorkspaceFixture();
        var bin = RecordOnly();
        var cmd = new MockCommandRunner();
        // Default constructors (NO explicit enforceReadOnlyDiagnosticMode flag) MUST enforce compile-time read-only mode
        var ex = new CleanupExecutor(new PathGuard(), bin, cmd,
            specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));
        var vm = new MainViewModel(cleanupExecutor: ex, spaceSnifferRunner: new MockSpaceSnifferRunner(),
            autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit_ro"));

        await AssertFullReadOnlyRejectionAndPositiveControlsAsync(fx, ex, bin, cmd, vm);
    }
}
