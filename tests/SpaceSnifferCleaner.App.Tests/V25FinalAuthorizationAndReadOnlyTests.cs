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

public sealed class V25FinalAuthorizationAndReadOnlyTests
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;
    private const DeletionMode Permanent = DeletionMode.PermanentDelete;

    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));

    private static CleanupExecutor Executor(MockRecycleBinService bin, MockCommandRunner cmd, bool readOnly = false) =>
        new(new PathGuard(), bin, cmd,
            specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero),
            enforceReadOnlyDiagnosticMode: readOnly);

    private static async Task<ScanReport> ScanAsync(ScanEnvironmentContext env) => await new LocalScanCoordinator(
        spaceSnifferRunner: new MockSpaceSnifferRunner(),
        softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
        commandRunner: new MockCommandRunner(),
        externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null))
        .ScanAsync(env);

    [Fact]
    public async Task ReorderedApprovedItems_StillMatchPlanAndExecuteLegally()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheA = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string cacheB = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default", "Cache");
        string fileA = fx.CreateFile(Path.Combine(cacheA, "f_000001"), 1024);
        string fileB = fx.CreateFile(Path.Combine(cacheB, "f_000002"), 2048);

        var itemA = new ScanCandidateItem("a", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome", cacheA, null, 1024, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var itemB = new ScanCandidateItem("b", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Edge", cacheB, null, 2048, true, false, true, false, false, "Rule", "Ready", "browser-edge-cache");

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        var builder = new CleanupPlanBuilder();
        CleanupPlan p = builder.BuildPlan(env, [itemA, itemB], [], Recycle, Recycle, false);
        CleanupPlan approved = builder.ApplyConfirmedPolicyToFrozenPlan(p, env, [itemA, itemB], [], Recycle, Recycle, false, false);

        var bin = RecordOnly();
        var cmd = new MockCommandRunner();
        CleanupAuditReport audit = await Executor(bin, cmd).ExecuteAsync(new CleanupExecutionRequest(
            env, [itemB, itemA], [], Recycle, Recycle, false, false, false,
            Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: approved));

        Assert.Equal(3072L, audit.ActualRecycledBytes);
        Assert.Contains(fileA, bin.Requests.SelectMany(r => r));
        Assert.Contains(fileB, bin.Requests.SelectMany(r => r));
        Assert.Empty(cmd.Invocations);
    }

    [Fact]
    public async Task CrossDriveRequestAgainstApprovedPlan_IsRejectedWithZeroSideEffects()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string file = fx.CreateFile(Path.Combine(cache, "f_000001"), 4096);
        var item = new ScanCandidateItem("c", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome", cache, null, 4096, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");

        ScanEnvironmentContext envC = fx.CreateEnvironment(isElevated: false) with { VolumeId = "VOL-C" };
        CleanupPlan approved = new CleanupPlanBuilder().BuildPlan(envC, [item], [], Recycle, Recycle, false, activeVolumeId: "VOL-C");

        var bin = RecordOnly();
        var cmd = new MockCommandRunner();
        CleanupAuditReport audit = await Executor(bin, cmd).ExecuteAsync(new CleanupExecutionRequest(
            envC, [item], [], Recycle, Recycle, false, false, false,
            Path.Combine(fx.RootTempDir, "audit"),
            ActiveTargetDriveRoot: fx.SecondaryDriveRoot,
            ActiveVolumeId: "VOL-D",
            ApprovedPlan: approved));

        Assert.Empty(bin.Requests);
        Assert.Empty(cmd.Invocations);
        Assert.True(File.Exists(file));
        Assert.Equal("BlockedDriveMismatch", Assert.Single(audit.Items).Status);
    }

    [Fact]
    public void ShrinkApprovedPlan_NeverEscalatesOrReAdmitsSkippedLongPath()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string shortFile = fx.CreateFile(Path.Combine(cache, "f_000001"), 1024);
        string longFile = fx.CreateLongPathFile(cache, "f_000002", 320, 4096);
        string extraExcluded = fx.EnsureDir(Path.Combine(cache, "protect_later"));
        var item = new ScanCandidateItem("c", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome", cache, null, 5120, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        var builder = new CleanupPlanBuilder();
        CleanupPlan basePlan = builder.BuildPlan(env, [item], [], Recycle, Recycle, false);
        CleanupPlan approved = builder.ApplyConfirmedPolicyToFrozenPlan(basePlan, env, [item], [], Recycle, Recycle, false, false, allowPermanentFallbackForLongPaths: false);

        // Even after adding an exclusion and calling ShrinkApprovedPlanForExecution, mode stays Recycle & long path stays skipped
        CleanupPlan shrunk = builder.ShrinkApprovedPlanForExecution(approved, env with { ExcludedPaths = [extraExcluded] }, [item], [], null);
        PlannedItemSummary s = Assert.Single(shrunk.Items);
        Assert.Equal(1, s.SkippedLongPathCount);
        Assert.Equal(DeletionMode.MoveToRecycleBin, Assert.Single(s.ExpandedFiles).EffectiveMode);
        Assert.Equal(shortFile, s.ExpandedFiles[0].CanonicalPath);
        Assert.True(File.Exists(ProtectedPathCatalog.ToLongIoPath(longFile)));
    }

    [Fact]
    public async Task ReadOnlyDiagnosticMode_BlocksAllWritesAndMaintenance_WhileAllowingScanDryRunAndReport()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string cacheFile = fx.CreateFile(Path.Combine(cache, "f_000001"), 4096);
        string doDir = fx.EnsureDir(Path.Combine(fx.WindowsRoot, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization"));
        fx.CreateFile(Path.Combine(doDir, "do.bin"), 4096);
        string rbDir = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "$RECYCLE.BIN"));
        fx.CreateFile(Path.Combine(rbDir, "trash.bin"), 4096);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true, includeDism: true, includeDuplicates: false, includeDeadFiles: false);
        ScanReport report = await ScanAsync(env);
        ScanCandidateItem cacheItem = Assert.Single(report.CleanupCandidates, c => c.TargetPath.Equals(cache, StringComparison.OrdinalIgnoreCase));
        ScanCandidateItem doItem = Assert.Single(report.CleanupCandidates, c => c.SpecialHandler == SpecialHandlerKind.DeliveryOptimization);
        ScanCandidateItem rbItem = Assert.Single(report.CleanupCandidates, c => c.SpecialHandler == SpecialHandlerKind.RecycleBin);

        var bin = RecordOnly();
        var cmd = new MockCommandRunner();
        var exec = Executor(bin, cmd, readOnly: true);

        // 1. Direct executor call blocks live Recycle, Permanent, and Maintenance with ZERO commands/writes
        foreach (var (target, mode) in new[] { (cacheItem, Recycle), (cacheItem, Permanent), (doItem, Permanent), (rbItem, Permanent) })
        {
            CleanupAuditReport blocked = await exec.ExecuteAsync(new CleanupExecutionRequest(
                env, [target], [], mode, mode, false, true, IsDryRun: false, Path.Combine(fx.RootTempDir, "ro_audit")));
            Assert.Equal("BlockedReadOnlyDiagnosticBuild", Assert.Single(blocked.Items).Status);
            Assert.Empty(bin.Requests);
            Assert.Empty(cmd.Invocations);
            Assert.True(File.Exists(cacheFile));
        }

        // 2. Dry-Run simulation STILL works cleanly in read-only diagnostic mode!
        CleanupAuditReport dryRun = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [cacheItem], [], Recycle, Recycle, false, false, IsDryRun: true, Path.Combine(fx.RootTempDir, "ro_dry")));
        Assert.Equal("DryRun", Assert.Single(dryRun.Items).Status);
        Assert.Empty(bin.Requests);
        Assert.Empty(cmd.Invocations);

        // 3. UI ViewModel & ConfirmationDialog enforce read-only mode
        var vm = new MainViewModel(cleanupExecutor: exec, spaceSnifferRunner: new MockSpaceSnifferRunner(),
            autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "ro_vm"), readOnlyDiagnosticMode: true);
        string volId = report.Session!.Volume.CompositeId;
        vm.SelectedDrive = new DriveOption
        {
            DriveRoot = fx.SystemDriveRoot, DriveLetter = "C", VolumeLabel = "Fixture",
            DriveTypeName = "Fixed", TotalBytes = 100000000, FreeBytes = 50000000, VolumeId = volId, IsSystemDrive = true
        };
        vm.LoadReportForTest(report, env with { VolumeId = volId });
        vm.DeselectAll();
        CandidateRowViewModel cacheRow = Assert.Single(vm.CleanupCandidates, r => r.Item.TargetPath.Equals(cache, StringComparison.OrdinalIgnoreCase));
        cacheRow.IsSelected = true;
        Assert.True(vm.IsReadOnlyDiagnosticBuild);
        Assert.Contains("只读诊断版", vm.WindowTitle);
        Assert.False(vm.ExecuteCleanupCommand.CanExecute(null));

        bool callbackCalled = false;
        bool confirmDisabled = false;
        Exception? uiErr = null;
        vm.ConfirmCleanupCallback = m =>
        {
            callbackCalled = true;
            var t = new Thread(() =>
            {
                try
                {
                    var d = new ConfirmationDialog(m);
                    confirmDisabled = !((Button)d.FindName("ConfirmButton")).IsEnabled;
                    d.Close();
                }
                catch (Exception ex) { uiErr = ex; }
            });
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
            t.Join();
            m.ProceedsToExecution = true; // Simulate forced caller bypass
            return m;
        };

        await vm.OpenReadOnlyPlanReviewAsync();
        string afterReviewStatus = vm.StatusMessage;
        await vm.ExecuteAfterConfirmationAsync();
        if (uiErr != null) throw uiErr;

        Assert.True(callbackCalled, $"Callback not called. CanSubmit={vm.CanSubmitPlan}, HasValidReport={vm.HasValidReport}, HasAnySelected={vm.HasAnySelected}, Selected={vm.SelectionStore.GetUniqueSelectedCandidates(vm.CleanupCandidates.Select(r => r.Item).ToArray()).Count}, AfterReviewStatus={afterReviewStatus}");
        Assert.True(confirmDisabled, $"ConfirmButton was NOT disabled! AfterReviewStatus={afterReviewStatus}");
        Assert.Empty(bin.Requests);
        Assert.Empty(cmd.Invocations);
        Assert.True(File.Exists(cacheFile));

        // 4. Redacted client diagnostic report export still works
        string clientMd = DiagnosticReportExporter.ExportClientMarkdown(report, dryRun, redactPersonalInfo: true);
        Assert.Contains("诊断", clientMd);
    }
}
