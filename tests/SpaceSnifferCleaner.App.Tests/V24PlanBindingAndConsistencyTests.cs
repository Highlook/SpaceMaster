using System.IO;
using System.Windows.Controls;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V24PlanBindingAndConsistencyTests
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));

    private static CleanupExecutor Executor(MockRecycleBinService bin, MockCommandRunner cmd) =>
        new(new PathGuard(), bin, cmd,
            specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));

    private static async Task<ScanReport> ScanAsync(ScanEnvironmentContext env) => await new LocalScanCoordinator(
        spaceSnifferRunner: new MockSpaceSnifferRunner(),
        softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
        commandRunner: new MockCommandRunner(),
        externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null))
        .ScanAsync(env);

    [Theory]
    [InlineData("matched")]
    [InlineData("missing-item")]
    [InlineData("extra-item")]
    [InlineData("replaced-with-recycle-bin")]
    [InlineData("duplicate-item")]
    [InlineData("mutated-target-path")]
    [InlineData("mutated-volume-id")]
    [InlineData("weakened-exclusion")]
    public async Task ExecutorValidatesEveryItemAgainstApprovedPlanBeforeFirstCommand(string scenario)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string doDir = fx.EnsureDir(Path.Combine(fx.WindowsRoot, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization"));
        string rbDir = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "$RECYCLE.BIN"));
        string exDir = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "KeepProtected"));
        fx.CreateFile(Path.Combine(doDir, "do.bin"), 4096);
        fx.CreateFile(Path.Combine(rbDir, "trash.bin"), 4096);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with
        {
            ExcludedPaths = [exDir],
            VolumeId = "VOL-PLAN-1"
        };

        ScanReport report = await ScanAsync(env);
        ScanCandidateItem delivery = Assert.Single(report.CleanupCandidates, c => c.SpecialHandler == SpecialHandlerKind.DeliveryOptimization);
        ScanCandidateItem recycleBin = Assert.Single(report.CleanupCandidates, c => c.SpecialHandler == SpecialHandlerKind.RecycleBin);

        CleanupPlan plan = new CleanupPlanBuilder().BuildPlan(env, [delivery], [], Recycle, Recycle, explicitHighRiskConfirmed: true, activeVolumeId: "VOL-PLAN-1");
        Assert.True(plan.IsValid);

        ScanEnvironmentContext reqEnv = env;
        string reqVolumeId = "VOL-PLAN-1";
        IReadOnlyList<ScanCandidateItem> reqItems = scenario switch
        {
            "matched" => [delivery],
            "missing-item" => [],
            "extra-item" => [delivery, recycleBin],
            "replaced-with-recycle-bin" => [recycleBin],
            "duplicate-item" => [delivery, delivery],
            "mutated-target-path" => [delivery with { TargetPath = rbDir }],
            "mutated-volume-id" => [delivery],
            "weakened-exclusion" => [delivery],
            _ => throw new ArgumentOutOfRangeException(nameof(scenario))
        };

        if (scenario == "mutated-volume-id")
        {
            reqVolumeId = "VOL-OTHER-2";
            reqEnv = env with { VolumeId = reqVolumeId };
        }
        else if (scenario == "weakened-exclusion")
        {
            reqEnv = env with { ExcludedPaths = [] };
        }

        var cmd = new MockCommandRunner();
        var bin = RecordOnly();
        var exec = Executor(bin, cmd);
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            reqEnv, reqItems, [], Recycle, Recycle, false, true, false,
            Path.Combine(fx.RootTempDir, "audit"),
            ActiveTargetDriveRoot: fx.SystemDriveRoot,
            ActiveVolumeId: reqVolumeId,
            ApprovedPlan: plan));

        if (scenario == "matched")
        {
            Assert.Contains(cmd.Invocations, c => c.Arguments.Contains("Delete-DeliveryOptimizationCache", StringComparison.OrdinalIgnoreCase));
            Assert.Equal("Cleaned", Assert.Single(audit.Items).Status);
        }
        else
        {
            Assert.Empty(cmd.Invocations);
            Assert.Empty(bin.Requests);
            if (reqItems.Count > 0)
            {
                Assert.All(audit.Items, i => Assert.StartsWith("Blocked", i.Status, StringComparison.Ordinal));
            }
            Assert.NotEmpty(audit.RecoveryGuidance);
        }
    }

    [Fact]
    public async Task AllIrreversibleMaintenanceMixedWithOrdinaryRecycle_AreRejectedWithZeroCommands()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string cacheFile = fx.CreateFile(Path.Combine(cache, "c.bin"), 4096);
        var cacheItem = new ScanCandidateItem("cache", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cache, null, 4096, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true, includeDism: true, includeDuplicates: false, includeDeadFiles: false);
        string wuDir = fx.EnsureDir(Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download"));
        fx.CreateFile(Path.Combine(wuDir, "pkg.cab"), 4096);

        var maintItems = new ScanCandidateItem[]
        {
            new("rb", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.RecycleBin,
                RiskTier.L2_SystemOrConfirm, "RecycleBin", "RecycleBin", Path.Combine(fx.SystemDriveRoot, "$RECYCLE.BIN"), null, 4096, false, true, true, false, false, "Rule", "Confirm", CleanupRuleCatalog.RecycleBinRuleId),
            new("do", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.DeliveryOptimization,
                RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "DO", Path.Combine(fx.WindowsRoot, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization"), null, 4096, false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.DeliveryOptimizationRuleId),
            new("wu", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.WindowsUpdateDownload,
                RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "WU", wuDir, null, 4096, false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.WindowsUpdateDownloadRuleId),
            new("vss", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.VssShadowStorage,
                RiskTier.L2_SystemOrConfirm, "SystemRestore", "VSS", fx.SystemDriveRoot, null, 1024 * 1024, false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.VssShadowStorageRuleId),
            new("dism", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.DismComponentStore,
                RiskTier.L2_SystemOrConfirm, "ComponentStore", "DISM", Path.Combine(fx.WindowsRoot, "WinSxS"), null, 1024 * 1024, false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.DismComponentStoreRuleId)
        };

        foreach (ScanCandidateItem maint in maintItems)
        {
            CleanupPlan mixedPlan = new CleanupPlanBuilder().BuildPlan(env, [cacheItem, maint], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
            Assert.False(mixedPlan.IsValid, $"Mixed recycle + {maint.SpecialHandler} must be invalid.");

            var cmd = new MockCommandRunner();
            var bin = RecordOnly();
            var exec = Executor(bin, cmd);
            CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
                env, [cacheItem, maint], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit_" + maint.Id)));

            Assert.Empty(cmd.Invocations);
            Assert.Empty(bin.Requests);
            Assert.True(File.Exists(cacheFile));
            Assert.All(audit.Items, i => Assert.Equal("BlockedConflict", i.Status));
        }

        // Legal standalone control: DeliveryOptimization alone succeeds
        var cmdOk = new MockCommandRunner();
        var execOk = Executor(RecordOnly(), cmdOk);
        ScanCandidateItem doOnly = maintItems[1];
        CleanupPlan standalonePlan = new CleanupPlanBuilder().BuildPlan(env, [doOnly], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        Assert.True(standalonePlan.IsValid);
        CleanupAuditReport okAudit = await execOk.ExecuteAsync(new CleanupExecutionRequest(
            env, [doOnly], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit_ok"), ApprovedPlan: standalonePlan));
        Assert.Single(cmdOk.Invocations);
        Assert.Equal("Cleaned", Assert.Single(okAudit.Items).Status);
    }

    [Fact]
    public async Task AsyncReviewLocksSelectionAndKeepsHighRiskListAlignedWithPlan()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string wuDir = fx.EnsureDir(Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download"));
        string rbDir = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "$RECYCLE.BIN"));
        fx.CreateFile(Path.Combine(wuDir, "pkg.cab"), 2 * 1024 * 1024);
        fx.CreateFile(Path.Combine(rbDir, "trash.bin"), 4096);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        ScanReport report = await ScanAsync(env);
        var cmd = new MockCommandRunner((_, _, _, _) => new CommandExecutionResult(0, "STATE : 1  STOPPED", "", false));
        var exec = Executor(RecordOnly(), cmd);

        bool selectionRejectedDuringBuild = false;
        bool highRiskHasBin = false;
        bool planHasBin = false;
        Exception? error = null;

        var thread = new Thread(() =>
        {
            var dispatcher = System.Windows.Threading.Dispatcher.CurrentDispatcher;
            SynchronizationContext.SetSynchronizationContext(new System.Windows.Threading.DispatcherSynchronizationContext(dispatcher));
            var frame = new System.Windows.Threading.DispatcherFrame();
            async Task Run()
            {
                try
                {
                    var vm = new MainViewModel(cleanupExecutor: exec, spaceSnifferRunner: new MockSpaceSnifferRunner(),
                        autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit"));
                    string id = report.Session!.Volume.CompositeId;
                    vm.SelectedDrive = new DriveOption
                    {
                        DriveRoot = fx.SystemDriveRoot, DriveLetter = "C", VolumeLabel = "Fixture",
                        DriveTypeName = "Fixed", TotalBytes = 100000000, FreeBytes = 50000000, VolumeId = id, IsSystemDrive = true
                    };
                    vm.LoadReportForTest(report, env with { VolumeId = id });
                    vm.DeselectAll();
                    CandidateRowViewModel wuRow = Assert.Single(vm.CleanupCandidates, r => r.Item.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload);
                    CandidateRowViewModel rbRow = Assert.Single(vm.CleanupCandidates, r => r.Item.SpecialHandler == SpecialHandlerKind.RecycleBin);
                    wuRow.IsSelected = true;

                    vm.ConfirmCleanupCallback = m =>
                    {
                        if (m.IsReadOnlyReview)
                        {
                            m.ProceedsToExecution = true;
                            return m;
                        }

                        var dlg = new ConfirmationDialog(new ConfirmationDialogModel
                        {
                            TargetDriveRoot = m.TargetDriveRoot, SelectedCount = m.SelectedCount, EstimatedReclaimBytes = m.EstimatedReclaimBytes,
                            HighRiskItems = m.HighRiskItems, ElevationRequiredItems = m.ElevationRequiredItems, IsProcessElevated = true,
                            IsReadOnlyReview = m.IsReadOnlyReview, Plan = m.Plan, PreviewPolicyPlan = m.PreviewPolicyPlan,
                            VolumeLabel = m.VolumeLabel, ScanTimestampUtc = m.ScanTimestampUtc
                        });
                        highRiskHasBin = ((ListBox)dlg.FindName("HighRiskListBox")).Items.Cast<string>().Any(s => s.Contains("回收站"));
                        planHasBin = m.Plan!.Items.Any(i => i.SpecialHandler == SpecialHandlerKind.RecycleBin);
                        dlg.Close();
                        return null;
                    };

                    Task reviewTask = vm.OpenReadOnlyPlanReviewAsync();
                    rbRow.IsSelected = true;
                    selectionRejectedDuringBuild = !rbRow.IsSelected;
                    await reviewTask;
                }
                catch (Exception ex) { error = ex; }
                finally { frame.Continue = false; }
            }
            _ = Run();
            System.Windows.Threading.Dispatcher.PushFrame(frame);
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        thread.Join();
        if (error != null) throw error;

        Assert.True(selectionRejectedDuringBuild);
        Assert.False(highRiskHasBin);
        Assert.False(planHasBin);
        Assert.DoesNotContain(cmd.Invocations, c => c.Arguments.Contains("Clear-RecycleBin", StringComparison.OrdinalIgnoreCase));
    }
}
