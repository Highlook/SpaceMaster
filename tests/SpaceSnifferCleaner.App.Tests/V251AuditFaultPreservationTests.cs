using System.IO;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V251AuditFaultPreservationTests
{
    private const long MiB = 1024L * 1024L;
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;
    private const DeletionMode Permanent = DeletionMode.PermanentDelete;

    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));

    private static CleanupExecutor Executor(MockRecycleBinService bin, MockCommandRunner cmd) =>
        new(new PathGuard(), bin, cmd,
            specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));

    private static ScanCandidateItem CacheItem(string cache, long bytes) => new(
        "cache-fault", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
        RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cache, null, bytes, true, false, true, false, false,
        "Rule", "Ready", "browser-chrome-cache");

    [Fact]
    public async Task PreflightUnwritableAuditDir_BlocksBeforeDeletingAndReplacesStaleLastReport()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string file = fx.CreateFile(Path.Combine(cacheDir, "f_000001"), 4096);
        var env = fx.CreateEnvironment(isElevated: false);
        var item = CacheItem(cacheDir, 4096);
        var builder = new CleanupPlanBuilder();
        var preview = builder.BuildPlan(env, [item], [], Recycle, Recycle, false);
        var approved = builder.ApplyConfirmedPolicyToFrozenPlan(preview, env, [item], [], Permanent, Recycle, false, true);

        var ex = Executor(RecordOnly(), new MockCommandRunner());
        CleanupAuditReport prevDryRun = await ex.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle, false, false, true, Path.Combine(fx.RootTempDir, "ok_audit")));
        Assert.True(prevDryRun.IsDryRun);

        string blockedPath = fx.CreateFile(Path.Combine(fx.RootTempDir, "audit_file_blocker"), 16);
        CleanupAuditReport res = await ex.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Permanent, Recycle, false, false, false, blockedPath,
            ApprovedPlan: approved, PermanentDeleteVerifiedRebuildableOnly: true));

        Assert.True(File.Exists(file));
        Assert.NotNull(ex.LastAuditReport);
        Assert.False(ReferenceEquals(prevDryRun, ex.LastAuditReport));
        Assert.True(res.AuditPersistenceFailed);
        Assert.False(string.IsNullOrWhiteSpace(res.AuditPersistenceError));
        Assert.Equal("BlockedAuditDestinationUnavailable", Assert.Single(res.Items).Status);
    }

    [Fact]
    public void AuditReportWriter_FileBlocker_ReportsRealReasonNotCollision()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string blockedPath = fx.CreateFile(Path.Combine(fx.RootTempDir, "not_a_dir"), 16);
        var writer = new AuditReportWriter();
        var dummy = new CleanupAuditReport(
            DateTime.UtcNow, fx.SystemDriveRoot, true, false, Recycle, Recycle, 100, 50, 50, 0, 0, 0, 0, 0, 0,
            [], [], null, null);

        var ex = Assert.Throws<IOException>(() => writer.Write(dummy, blockedPath));
        Assert.DoesNotContain("多次碰撞", ex.Message);
        Assert.Contains("普通文件占用", ex.Message);
    }

    [Fact]
    public async Task MidBatchIoError_PreservesFirstRecycleAndMarksSecondItemNotStarted()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheA = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string cacheB = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default", "Cache");
        fx.CreateFile(Path.Combine(cacheA, "a.txt"), 1024);
        fx.CreateFile(Path.Combine(cacheA, "b.txt"), 1024);
        fx.CreateFile(Path.Combine(cacheB, "c.txt"), 2048);

        int calls = 0;
        var bin = new MockRecycleBinService((paths, _) =>
        {
            calls++;
            if (calls == 2) throw new IOException("Simulated disk I/O error");
            return new RecycleOperationResult(true, 0, paths.Count, 0, [], "ok");
        });

        var env = fx.CreateEnvironment(isElevated: false);
        var itemA = CacheItem(cacheA, 2048) with { Id = "a" };
        var itemB = CacheItem(cacheB, 2048) with { Id = "b", RuleId = "browser-edge-cache", DisplayName = "Edge Cache" };
        var builder = new CleanupPlanBuilder();
        var preview = builder.BuildPlan(env, [itemA, itemB], [], Recycle, Recycle, false);
        var approved = builder.ApplyConfirmedPolicyToFrozenPlan(preview, env, [itemA, itemB], [], Recycle, Recycle, false, false);

        var ex = Executor(bin, new MockCommandRunner());
        await Assert.ThrowsAsync<IOException>(() => ex.ExecuteAsync(new CleanupExecutionRequest(
            env, [itemA, itemB], [], Recycle, Recycle, false, false, false,
            Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: approved)));

        CleanupAuditReport report = Assert.IsType<CleanupAuditReport>(ex.LastAuditReport);
        Assert.Equal(1024L, report.ActualRecycledBytes);
        Assert.Equal(1, report.TotalNotStartedItems);
        Assert.Contains(report.Items, i => i.ItemId == "a" && i.Status == "PartialFailed" && i.FileDetails?.Count == 1);
        Assert.Contains(report.Items, i => i.ItemId == "b" && i.Status == "NotStarted");
    }

    [Fact]
    public async Task DismPostQueryIoError_PreservesCompletedDeleteAsUnknown()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var env = fx.CreateEnvironment(isElevated: true, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        var dismItem = new ScanCandidateItem("dism-io", TargetOrigin.CatalogRule, TargetKind.SpecialHandler,
            SpecialHandlerKind.DismComponentStore, RiskTier.L2_SystemOrConfirm, "ComponentStore", "DISM",
            Path.Combine(env.WindowsRoot, "WinSxS"), null, 2048L * MiB, false, true, true, true, false,
            "Rule", "Confirm", "doubao-dism-component-store");
        var cmd = new MockCommandRunner((_, args, _, _) =>
        {
            if (args.Contains("/StartComponentCleanup", StringComparison.OrdinalIgnoreCase))
                return new CommandExecutionResult(0, "ok", "", false);
            throw new IOException("Simulated DISM post-query I/O failure");
        });

        var ex = Executor(RecordOnly(), cmd);
        var plan = new CleanupPlanBuilder().BuildPlan(env, [dismItem], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        CleanupAuditReport report = await ex.ExecuteAsync(new CleanupExecutionRequest(
            env, [dismItem], [], Recycle, Recycle, false, true, false,
            Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan));

        CleanupExecutionItemResult row = Assert.Single(report.Items);
        Assert.Equal("CleanedAfterQueryFailed", row.Status);
        Assert.True(row.IsAfterBytesUnknown);
        Assert.True(row.IsReclaimedBytesUnknown);
        Assert.Equal(0L, report.ActualPermanentDeletedBytes);
    }

    [Fact]
    public async Task MainViewModel_SaveAuditReportToDirectory_RecoversInMemoryReport()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        fx.CreateFile(Path.Combine(cacheDir, "f_000001"), 4096);
        var env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        var scan = await new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null)).ScanAsync(env);

        string blockedAuditPath = fx.CreateFile(Path.Combine(fx.RootTempDir, "blocked_audit"), 32);
        var ex = Executor(RecordOnly(), new MockCommandRunner());
        var vm = new MainViewModel(cleanupExecutor: ex, spaceSnifferRunner: new MockSpaceSnifferRunner(),
            autoRefreshDrives: false, auditOutputDirectory: blockedAuditPath);
        string volId = scan.Session!.Volume.CompositeId;
        vm.SelectedDrive = new DriveOption { DriveRoot = fx.SystemDriveRoot, DriveLetter = "C", VolumeLabel = "Fixture", DriveTypeName = "Fixed", TotalBytes = 100_000_000, FreeBytes = 50_000_000, VolumeId = volId, IsSystemDrive = true };
        vm.LoadReportForTest(scan, env with { VolumeId = volId });
        vm.DeselectAll();
        Assert.Single(vm.CleanupCandidates, r => r.Item.TargetPath.Equals(cacheDir, StringComparison.OrdinalIgnoreCase)).IsSelected = true;

        vm.ConfirmCleanupCallback = m =>
        {
            if (m.IsReadOnlyReview) { m.ProceedsToExecution = true; return m; }
            m.IsDryRun = false;
            return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync();

        Assert.NotNull(vm.LastAuditReport);
        Assert.True(vm.LastAuditReport!.AuditPersistenceFailed);
        Assert.True(vm.HasAuditRecoveryWarnings);
        Assert.Equal(6, vm.SelectedTabIndex);

        string fallbackDir = Path.Combine(fx.RootTempDir, "recovered_audit");
        (bool saved, string? err) = vm.SaveAuditReportToDirectory(fallbackDir);
        Assert.True(saved, err);
        Assert.False(vm.LastAuditReport!.AuditPersistenceFailed);
        Assert.True(File.Exists(vm.LastAuditReport.JsonReportPath));
        Assert.True(File.Exists(vm.LastAuditReport.MarkdownReportPath));
    }
}
