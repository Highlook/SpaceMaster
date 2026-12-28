using System.IO;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V24ServiceVssCancelAndUiTests
{
    private const int MiB = 1024 * 1024;
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));

    private static async Task<ScanReport> ScanAsync(ScanEnvironmentContext env) => await new LocalScanCoordinator(
        spaceSnifferRunner: new MockSpaceSnifferRunner(),
        softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
        commandRunner: new MockCommandRunner(),
        externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null))
        .ScanAsync(env);

    [Fact]
    public async Task WindowsUpdateService_NormalStopStartPendingThenRunning_ConfirmsRestorationWithNoWarning()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string wuDir = fx.EnsureDir(Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download"));
        string file = fx.CreateFile(Path.Combine(wuDir, "patch.cab"), 4096);
        var wu = new ScanCandidateItem("wu", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.WindowsUpdateDownload,
            RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "WU", wuDir, null, 4096, false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.WindowsUpdateDownloadRuleId);
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true);
        CleanupPlan plan = new CleanupPlanBuilder().BuildPlan(env, [wu], [], Recycle, Recycle, explicitHighRiskConfirmed: true);

        int queryCount = 0;
        int startCount = 0;
        var cmd = new MockCommandRunner((_, args, _, _) =>
        {
            if (args.StartsWith("query", StringComparison.OrdinalIgnoreCase))
            {
                queryCount++;
                if (queryCount == 1) return new CommandExecutionResult(0, "STATE : 4  RUNNING", "", false);
                if (startCount == 0) return new CommandExecutionResult(0, "STATE : 1  STOPPED", "", false);
                return new CommandExecutionResult(0, "STATE : 4  RUNNING", "", false);
            }
            if (args.StartsWith("stop", StringComparison.OrdinalIgnoreCase))
                return new CommandExecutionResult(0, "STATE : 3  STOP_PENDING", "", false);
            if (args.StartsWith("start", StringComparison.OrdinalIgnoreCase))
            {
                startCount++;
                return new CommandExecutionResult(0, "STATE : 2  START_PENDING", "", false);
            }
            throw new InvalidOperationException($"Unexpected command: {args}");
        });

        var exec = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd, new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [wu], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan));

        Assert.False(File.Exists(file));
        Assert.Equal(1, startCount);
        Assert.Equal(3, queryCount);
        Assert.Equal("Cleaned", Assert.Single(audit.Items).Status);
        Assert.DoesNotContain(audit.RecoveryGuidance, g => g.Contains("警告", StringComparison.Ordinal));
    }

    [Fact]
    public async Task VssUnknownAfterSize_ReportsUnknownInAuditAndDoesNotInflatePermanentBytes()
    {
        using var fx = new SyntheticWorkspaceFixture();
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true);
        var vss = new ScanCandidateItem("vss", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.VssShadowStorage,
            RiskTier.L2_SystemOrConfirm, "SystemRestore", "Oldest", fx.SystemDriveRoot, null, 1024L * MiB, false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.VssShadowStorageRuleId);

        var cmd = new MockCommandRunner((_, args, _, _) =>
            args.StartsWith("list ", StringComparison.OrdinalIgnoreCase)
                ? new CommandExecutionResult(5, "", "access denied", false)
                : new CommandExecutionResult(0, "", "", false));

        CleanupPlan vssPlan = new CleanupPlanBuilder().BuildPlan(env, [vss], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        var exec = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd, new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [vss], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: vssPlan));

        CleanupExecutionItemResult item = Assert.Single(audit.Items);
        Assert.True(item.IsAfterBytesUnknown);
        Assert.True(item.IsReclaimedBytesUnknown);
        Assert.Equal(0L, audit.ActualPermanentDeletedBytes);
        Assert.Equal("CleanedAfterQueryUnknown", item.Status);
        Assert.Contains("未知", File.ReadAllText(audit.MarkdownReportPath!));
    }

    [Fact]
    public async Task MultiFileCancel_PreservesCompletedRecycleAndMarksRemainingItemNotStarted()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheA = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string cacheB = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default", "Cache");
        string a1 = fx.CreateFile(Path.Combine(cacheA, "a1.txt"), 1024);
        fx.CreateFile(Path.Combine(cacheA, "a2.txt"), 2048);
        fx.CreateFile(Path.Combine(cacheB, "b1.txt"), 4096);

        var itemA = new ScanCandidateItem("a", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome", cacheA, null, 3072, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var itemB = new ScanCandidateItem("b", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Edge", cacheB, null, 4096, true, false, true, false, false, "Rule", "Ready", "browser-edge-cache");

        using var cts = new CancellationTokenSource();
        var bin = new MockRecycleBinService((paths, _) =>
        {
            string p = Assert.Single(paths);
            if (p.Equals(a1, StringComparison.OrdinalIgnoreCase))
            {
                cts.Cancel();
            }
            return new RecycleOperationResult(true, 0, 1, 0, [], "ok");
        });

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        var builder = new CleanupPlanBuilder();
        var preview = builder.BuildPlan(env, [itemA, itemB], [], Recycle, Recycle, false);
        var approved = builder.ApplyConfirmedPolicyToFrozenPlan(preview, env, [itemA, itemB], [], Recycle, Recycle, false, false);
        var exec = new CleanupExecutor(new PathGuard(), bin, new MockCommandRunner());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [itemA, itemB], [], Recycle, Recycle, false, false, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: approved), cancellationToken: cts.Token));

        CleanupAuditReport audit = Assert.IsType<CleanupAuditReport>(exec.LastAuditReport);
        Assert.True(audit.WasCancelled);
        Assert.Equal(1024L, audit.ActualRecycledBytes);
        Assert.Equal(1, audit.TotalDeletedFiles);
        Assert.Equal(1, audit.TotalNotStartedItems);
        Assert.Equal("PartialCancelled", audit.Items.Single(i => i.ItemId == "a").Status);
        Assert.Equal("NotStarted", audit.Items.Single(i => i.ItemId == "b").Status);
    }

    [Fact]
    public void LongPathSkipRecord_SurvivesMultiplePolicyRecalculations()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        fx.CreateLongPathFile(cache, targetTotalLength: 320, sizeBytes: 4096);
        fx.CreateFile(Path.Combine(cache, "ok.bin"), 1024);

        var item = new ScanCandidateItem("c", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome", cache, null, 5120, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        var builder = new CleanupPlanBuilder();

        CleanupPlan p1 = builder.BuildPlan(env, [item], [], Recycle, Recycle, false);
        CleanupPlan p2 = builder.ApplyConfirmedPolicyToFrozenPlan(p1, env, [item], [], Recycle, Recycle, false, false);
        CleanupPlan p3 = builder.ApplyConfirmedPolicyToFrozenPlan(p2, env, [item], [], DeletionMode.PermanentDelete, Recycle, false, true);
        CleanupPlan p4 = builder.ApplyConfirmedPolicyToFrozenPlan(p3, env, [item], [], Recycle, Recycle, false, false);

        Assert.Equal(1, p1.TotalSkippedLongPathFiles);
        Assert.Equal(1, p2.TotalSkippedLongPathFiles);
        Assert.Equal(1, p3.TotalSkippedLongPathFiles); // Never silently promotes long-path skip to permanent delete
        Assert.Equal(1, p4.TotalSkippedLongPathFiles);
        Assert.Single(Assert.Single(p4.Items).SkippedLongPathEntries!);
    }

    [Fact]
    public async Task MainViewModel_ShowsDeduplicationDisclaimerBeforeReview_AndHonestStatusAfterRestoreWarning()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string wuDir = fx.EnsureDir(Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download"));
        fx.CreateFile(Path.Combine(wuDir, "pkg.cab"), 4096);
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        ScanReport report = await ScanAsync(env);

        int q = 0;
        var cmd = new MockCommandRunner((_, args, _, _) =>
        {
            if (args.StartsWith("query", StringComparison.OrdinalIgnoreCase))
                return (++q == 1)
                    ? new CommandExecutionResult(0, "STATE : 4  RUNNING", "", false)
                    : new CommandExecutionResult(0, "STATE : 1  STOPPED", "", false);
            if (args.StartsWith("stop", StringComparison.OrdinalIgnoreCase))
                return new CommandExecutionResult(0, "STATE : 3  STOP_PENDING", "", false);
            return new CommandExecutionResult(5, "", "access denied", false);
        });

        var exec = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd, new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));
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
        var wuRow = Assert.Single(vm.CleanupCandidates, r => r.Item.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload);
        wuRow.IsSelected = true;

        Assert.Contains("待去重估算", vm.SelectedSummaryText);
        Assert.DoesNotContain("拟回收 ", vm.SelectedSummaryText);

        vm.ConfirmCleanupCallback = m =>
        {
            if (m.IsReadOnlyReview) { m.ProceedsToExecution = true; return m; }
            m.ExplicitHighRiskConfirmed = true;
            return m;
        };

        await vm.OpenReadOnlyPlanReviewAsync();
        Assert.DoesNotContain("清理完成", vm.StatusMessage);
        Assert.Contains("告警", vm.StatusMessage);

        vm.AuditFilterStatus = "跳过/锁定";
        Assert.Contains(vm.AuditItemResults, r => r.Status.Contains("RestoreWarning", StringComparison.OrdinalIgnoreCase));
    }
}
