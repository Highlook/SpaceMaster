using System.IO;
using System.Text.Json;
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

public sealed class ExecutionBoundaryComprehensiveTests
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));

    private static async Task<ScanReport> ScanAsync(ScanEnvironmentContext env, ICommandRunner? cmd = null) =>
        await new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: cmd ?? new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null)).ScanAsync(env);

    [Fact]
    public async Task AllSixSpecialHandlers_DefaultUnselected_RequireExplicitConfirm_DiscloseInDialog_AndNeverSayRecycle()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string wuDir = Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download");
        string doDir = Path.Combine(fx.WindowsRoot, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization");
        string rbDir = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "$RECYCLE.BIN"));
        string winOldDir = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "Windows.old"));
        fx.CreateFile(Path.Combine(wuDir, "wu.bin"), 4096);
        fx.CreateFile(Path.Combine(doDir, "do.bin"), 4096);
        fx.CreateFile(Path.Combine(rbDir, "rb.bin"), 4096);
        fx.CreateFile(Path.Combine(winOldDir, "old.bin"), 4096);

        var vssCmd = new MockCommandRunner((_, args, _, _) =>
            args.Contains("list shadowstorage", StringComparison.OrdinalIgnoreCase)
                ? new CommandExecutionResult(0, "Used Shadow Copy Storage space: 1.5 GB (5%)", "", false)
                : new CommandExecutionResult(0, "", "", false));
        var envAdmin = fx.CreateEnvironment(isElevated: true, includeDism: true);
        ScanReport reportAdmin = await ScanAsync(envAdmin, vssCmd);

        var expectedKinds = new[]
        {
            SpecialHandlerKind.WindowsUpdateDownload,
            SpecialHandlerKind.DeliveryOptimization,
            SpecialHandlerKind.RecycleBin,
            SpecialHandlerKind.WindowsOld,
            SpecialHandlerKind.VssShadowStorage,
            SpecialHandlerKind.DismComponentStore
        };

        foreach (SpecialHandlerKind kind in expectedKinds)
        {
            ScanCandidateItem item = Assert.Single(reportAdmin.CleanupCandidates, c => c.SpecialHandler == kind);
            Assert.False(item.IsSelectedByDefault, $"{kind} must NOT be selected by default");
            Assert.True(item.RequiresExplicitSelection, $"{kind} must require explicit selection");
            Assert.False(item.IsRebuildable, $"{kind} must NOT be marked rebuildable");

            // Standard user must have 0 executable bytes for elevation-required handlers
            if (item.RequiresElevation)
            {
                ScanEnvironmentContext envStd = fx.CreateEnvironment(isElevated: false, includeDism: true);
                CleanupPlan stdPlan = new CleanupPlanBuilder().BuildPlan(envStd, [item], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
                Assert.Equal(0L, stdPlan.ExecutableUniqueBytes);
                Assert.Equal(PlannedItemDisposition.ElevationRequired, stdPlan.Items[0].Disposition);
            }

            // Admin plan without confirmation stays PendingConfirmation (0 executable)
            CleanupPlan unconfirmed = new CleanupPlanBuilder().BuildPlan(envAdmin, [item], [], Recycle, Recycle, explicitHighRiskConfirmed: false);
            Assert.Equal(0L, unconfirmed.ExecutableUniqueBytes);
            Assert.Equal(1, unconfirmed.PendingConfirmationCount);

            // Dialog must disclose item & NEVER display "确认移入回收站"
            Exception? uiErr = null;
            string? btnText = null;
            string[] lines = [];
            var t = new Thread(() =>
            {
                try
                {
                    var dlg = new ConfirmationDialog(new ConfirmationDialogModel
                    {
                        TargetDriveRoot = fx.SystemDriveRoot,
                        SelectedCount = 1,
                        EstimatedReclaimBytes = 0,
                        HighRiskItems = [item],
                        ElevationRequiredItems = [],
                        IsProcessElevated = true,
                        IsReadOnlyReview = false,
                        Plan = unconfirmed
                    });
                    btnText = ((Button)dlg.FindName("ConfirmButton")).Content?.ToString();
                    lines = ((ListBox)dlg.FindName("FileManifestListBox")).Items.Cast<string>().ToArray();
                    dlg.Close();
                }
                catch (Exception ex) { uiErr = ex; }
            });
            t.SetApartmentState(ApartmentState.STA);
            t.Start();
            t.Join();
            Assert.Null(uiErr);
            Assert.NotEqual("确认移入回收站", btnText);
            Assert.Contains(lines, l => l.Contains(item.TargetPath, StringComparison.OrdinalIgnoreCase));
        }
    }

    [Theory]
    [InlineData(SpecialHandlerKind.WindowsUpdateDownload)]
    [InlineData(SpecialHandlerKind.DeliveryOptimization)]
    [InlineData(SpecialHandlerKind.VssShadowStorage)]
    [InlineData(SpecialHandlerKind.DismComponentStore)]
    [InlineData(SpecialHandlerKind.RecycleBin)]
    public async Task MixedOrdinaryRecycleWithIrreversibleMaintenance_BlockedAtPlanAndExecutor_AndLegalCacheWorksAlone(SpecialHandlerKind maintKind)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string cacheFile = fx.CreateFile(Path.Combine(cache, "ok.bin"), 2048);
        string maintPath = maintKind switch
        {
            SpecialHandlerKind.WindowsUpdateDownload => Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download"),
            SpecialHandlerKind.DeliveryOptimization => Path.Combine(fx.WindowsRoot, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization"),
            SpecialHandlerKind.DismComponentStore => Path.Combine(fx.WindowsRoot, "WinSxS"),
            SpecialHandlerKind.RecycleBin => fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "$RECYCLE.BIN")),
            _ => fx.SystemDriveRoot
        };
        if (maintKind is SpecialHandlerKind.WindowsUpdateDownload or SpecialHandlerKind.DeliveryOptimization or SpecialHandlerKind.RecycleBin)
        {
            fx.CreateFile(Path.Combine(maintPath, "m.bin"), 4096);
        }

        var cacheItem = new ScanCandidateItem("cache", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cache, null, 2048, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache", IsRebuildable: true);
        var maintItem = new ScanCandidateItem("maint", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, maintKind,
            RiskTier.L2_SystemOrConfirm, "Maintenance", maintKind.ToString(), maintPath, null, 4096, false, true, true,
            maintKind != SpecialHandlerKind.RecycleBin, false, "Rule", "Confirm");

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true, includeDism: true);
        CleanupPlan plan = new CleanupPlanBuilder().BuildPlan(env, [cacheItem, maintItem], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        Assert.False(plan.IsValid);
        Assert.True(plan.HasRecycleAndEmptyConflict);

        var bin = RecordOnly();
        var cmd = new MockCommandRunner();
        var exec = new CleanupExecutor(new PathGuard(), bin, cmd, new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero));
        CleanupAuditReport mixedAudit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [cacheItem, maintItem], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "auditMix")));
        Assert.Empty(bin.Requests);
        Assert.Empty(cmd.Invocations);
        Assert.All(mixedAudit.Items, r => Assert.Equal("BlockedConflict", r.Status));

        // Removing the maintenance item allows legal ordinary cache recycle to succeed
        var okBuilder = new CleanupPlanBuilder();
        var okPreview = okBuilder.BuildPlan(env, [cacheItem], [], Recycle, Recycle, explicitHighRiskConfirmed: false);
        var okApproved = okBuilder.ApplyConfirmedPolicyToFrozenPlan(okPreview, env, [cacheItem], [], Recycle, Recycle, explicitHighRiskConfirmed: false, permanentVerifiedRebuildableOnly: false);
        CleanupAuditReport okAudit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [cacheItem], [], Recycle, Recycle, false, false, false, Path.Combine(fx.RootTempDir, "auditOk"), ApprovedPlan: okApproved));
        Assert.Contains(cacheFile, bin.Requests.SelectMany(r => r));
        Assert.Equal("Recycled", okAudit.Items[0].Status);
    }

    [Theory]
    [InlineData("stopped-ok")]
    [InlineData("running-stop-restore-ok")]
    [InlineData("query-error")]
    [InlineData("query-timeout")]
    [InlineData("query-unknown")]
    [InlineData("stop-error")]
    [InlineData("stop-timeout")]
    [InlineData("stop-incomplete")]
    [InlineData("restore-failed")]
    public async Task WuauservStateMachine_HandlesEveryBranchSafely(string scenario)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string wuDir = Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download");
        string pkg = fx.CreateFile(Path.Combine(wuDir, "pkg.cab"), 4096);
        var wuItem = new ScanCandidateItem("wu", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.WindowsUpdateDownload,
            RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "WU Download", wuDir, null, 4096, false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.WindowsUpdateDownloadRuleId);
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: true, includeDism: false);

        int queryCall = 0;
        var calls = new List<string>();
        var cmd = new MockCommandRunner((_, args, _, _) =>
        {
            calls.Add(args);
            if (args.StartsWith("query wuauserv", StringComparison.OrdinalIgnoreCase))
            {
                queryCall++;
                return scenario switch
                {
                    "stopped-ok" => new CommandExecutionResult(0, "STATE : 1  STOPPED", "", false),
                    "running-stop-restore-ok" or "restore-failed" => new CommandExecutionResult(0,
                        queryCall == 1 ? "STATE : 4  RUNNING" : "STATE : 1  STOPPED", "", false),
                    "query-error" => new CommandExecutionResult(5, "", "Access denied", false),
                    "query-timeout" => new CommandExecutionResult(-1, "", "timeout", true),
                    "query-unknown" => new CommandExecutionResult(0, "STATE : 7  PAUSED", "", false),
                    "stop-error" or "stop-timeout" => new CommandExecutionResult(0, "STATE : 4  RUNNING", "", false),
                    "stop-incomplete" => new CommandExecutionResult(0, queryCall == 1 ? "STATE : 4  RUNNING" : "STATE : 3  STOP_PENDING", "", false),
                    _ => new CommandExecutionResult(1, "", "unexpected", false)
                };
            }

            if (args.StartsWith("stop wuauserv", StringComparison.OrdinalIgnoreCase))
            {
                return scenario switch
                {
                    "stop-error" => new CommandExecutionResult(5, "", "stop denied", false),
                    "stop-timeout" => new CommandExecutionResult(-1, "", "stop timeout", true),
                    _ => new CommandExecutionResult(0, "STATE : 3  STOP_PENDING", "", false)
                };
            }

            if (args.StartsWith("start wuauserv", StringComparison.OrdinalIgnoreCase))
            {
                return scenario == "restore-failed"
                    ? new CommandExecutionResult(1056, "", "start failed", false)
                    : new CommandExecutionResult(0, "STATE : 4  RUNNING", "", false);
            }

            return new CommandExecutionResult(0, "", "", false);
        });

        var handlers = new SpecialCleanupHandlers(cmd, (_, _) => false, servicePollDelay: TimeSpan.Zero);
        var exec = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd, handlers);
        CleanupPlan plan = new CleanupPlanBuilder().BuildPlan(env, [wuItem], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [wuItem], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan));

        string status = audit.Items[0].Status;
        switch (scenario)
        {
            case "stopped-ok":
                Assert.Equal("Cleaned", status);
                Assert.False(File.Exists(pkg));
                Assert.DoesNotContain(calls, c => c.StartsWith("start wuauserv", StringComparison.OrdinalIgnoreCase));
                break;
            case "running-stop-restore-ok":
                Assert.Equal("Cleaned", status);
                Assert.False(File.Exists(pkg));
                Assert.Contains(calls, c => c.StartsWith("stop wuauserv", StringComparison.OrdinalIgnoreCase));
                Assert.Contains(calls, c => c.StartsWith("start wuauserv", StringComparison.OrdinalIgnoreCase));
                break;
            case "restore-failed":
                Assert.Equal("CleanedWithServiceRestoreWarning", status);
                Assert.False(File.Exists(pkg));
                Assert.Contains(audit.RecoveryGuidance, g => g.Contains("wuauserv", StringComparison.OrdinalIgnoreCase));
                break;
            case "query-error":
                Assert.Equal("FailedServiceQuery", status);
                Assert.True(File.Exists(pkg));
                break;
            case "query-timeout":
                Assert.Equal("FailedServiceQueryTimeout", status);
                Assert.True(File.Exists(pkg));
                break;
            case "query-unknown":
                Assert.Equal("FailedServiceStateUnknown", status);
                Assert.True(File.Exists(pkg));
                break;
            case "stop-error":
                Assert.Equal("FailedServiceStop", status);
                Assert.True(File.Exists(pkg));
                break;
            case "stop-timeout":
                Assert.Equal("FailedServiceStopTimeout", status);
                Assert.True(File.Exists(pkg));
                break;
            case "stop-incomplete":
                Assert.StartsWith("FailedServiceStopIncomplete", status, StringComparison.Ordinal);
                Assert.Contains("RestoreWarning", status, StringComparison.Ordinal);
                Assert.DoesNotContain(calls, c => c.StartsWith("start wuauserv", StringComparison.OrdinalIgnoreCase));
                Assert.True(File.Exists(pkg));
                break;
        }
    }

    [Theory]
    [InlineData(SpecialHandlerKind.DeliveryOptimization, false, "Failed")]
    [InlineData(SpecialHandlerKind.DeliveryOptimization, true, "FailedTimeout")]
    [InlineData(SpecialHandlerKind.VssShadowStorage, false, "Failed")]
    [InlineData(SpecialHandlerKind.VssShadowStorage, true, "FailedTimeout")]
    [InlineData(SpecialHandlerKind.RecycleBin, false, "Failed")]
    [InlineData(SpecialHandlerKind.RecycleBin, true, "FailedTimeout")]
    [InlineData(SpecialHandlerKind.DismComponentStore, false, "Failed")]
    [InlineData(SpecialHandlerKind.DismComponentStore, true, "FailedTimeout")]
    public async Task OtherSpecialHandlers_ReportFailedAndTimeout_WithZeroReclaimedBytes(SpecialHandlerKind kind, bool timedOut, string expectedStatus)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string target = kind switch
        {
            SpecialHandlerKind.RecycleBin => fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "$RECYCLE.BIN")),
            SpecialHandlerKind.DismComponentStore => Path.Combine(fx.WindowsRoot, "WinSxS"),
            SpecialHandlerKind.DeliveryOptimization => Path.Combine(fx.WindowsRoot, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization"),
            _ => fx.SystemDriveRoot
        };
        string ruleId = kind switch
        {
            SpecialHandlerKind.DeliveryOptimization => CleanupRuleCatalog.DeliveryOptimizationRuleId,
            SpecialHandlerKind.VssShadowStorage => CleanupRuleCatalog.VssShadowStorageRuleId,
            SpecialHandlerKind.RecycleBin => CleanupRuleCatalog.RecycleBinRuleId,
            SpecialHandlerKind.DismComponentStore => CleanupRuleCatalog.DismComponentStoreRuleId,
            _ => CleanupRuleCatalog.WindowsUpdateDownloadRuleId
        };
        var item = new ScanCandidateItem("h", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, kind,
            RiskTier.L2_SystemOrConfirm, "Maint", kind.ToString(), target, null, 8192, false, true, true,
            kind != SpecialHandlerKind.RecycleBin, false, "Rule", "Confirm", RuleId: ruleId);
        var cmd = new MockCommandRunner((_, _, _, _) => new CommandExecutionResult(timedOut ? -1 : 1, "", "err", timedOut));
        var env = fx.CreateEnvironment(isElevated: true, includeDism: true);
        var plan = new CleanupPlanBuilder().BuildPlan(env, [item], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        var handlers = new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero);
        var exec = new CleanupExecutor(new PathGuard(), RecordOnly(), cmd, handlers);
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [item], [], Recycle, Recycle,
            false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan));

        Assert.Equal(expectedStatus, audit.Items[0].Status);
        Assert.Equal(0L, audit.Items[0].ReclaimedBytes);
    }

    [Fact]
    public async Task UpdateCleanup_RuntimeLockedFileSkipped_AndStandardUserSkippedWithoutCommands()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string wuDir = Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download");
        string fOk = fx.CreateFile(Path.Combine(wuDir, "ok.cab"), 4096);
        string fLock = fx.CreateFile(Path.Combine(wuDir, "lock.cab"), 4096);
        var wuItem = new ScanCandidateItem("wu", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.WindowsUpdateDownload,
            RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "WU Download", wuDir, null, 8192, false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.WindowsUpdateDownloadRuleId);

        // Standard user: skipped without calling sc.exe
        var envStd = fx.CreateEnvironment(isElevated: false);
        var stdPlan = new CleanupPlanBuilder().BuildPlan(envStd, [wuItem], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        var cmdStd = new MockCommandRunner();
        var execStd = new CleanupExecutor(new PathGuard(), RecordOnly(), cmdStd, new SpecialCleanupHandlers(cmdStd, (_, _) => false, TimeSpan.Zero));
        CleanupAuditReport stdAudit = await execStd.ExecuteAsync(new CleanupExecutionRequest(
            envStd, [wuItem], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "auditStd"), ApprovedPlan: stdPlan));
        Assert.Equal("SkippedElevationRequired", stdAudit.Items[0].Status);
        Assert.Empty(cmdStd.Invocations);
        Assert.True(File.Exists(fOk));
        Assert.True(File.Exists(fLock));

        // Admin with file locked BETWEEN plan freeze and execution
        ScanEnvironmentContext envAdmin = fx.CreateEnvironment(isElevated: true);
        CleanupPlan plan = new CleanupPlanBuilder().BuildPlan(envAdmin, [wuItem], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        var cmdAdmin = new MockCommandRunner((_, _, _, _) => new CommandExecutionResult(0, "STATE : 1  STOPPED", "", false));
        var execAdmin = new CleanupExecutor(new PathGuard(), RecordOnly(), cmdAdmin, new SpecialCleanupHandlers(cmdAdmin, (_, _) => false, TimeSpan.Zero));
        using (fx.LockFile(fLock))
        {
            CleanupAuditReport adminAudit = await execAdmin.ExecuteAsync(new CleanupExecutionRequest(
                envAdmin, [wuItem], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "auditAdmin"), ApprovedPlan: plan));
            Assert.False(File.Exists(fOk));
            Assert.True(File.Exists(fLock));
            Assert.True(adminAudit.Items[0].SkippedLockedItems >= 1);
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MultiRuleOverlap_SafeCachePermanentAndL2DupRecycled_OrderIndependent(bool dupFirst)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string outside = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "Copies"));
        string safe = fx.CreateFile(Path.Combine(cache, "f_000001"), 4096);
        (string keep, string copy) = fx.CreateDuplicateLargeFiles(Path.Combine(outside, "keep.bin"), Path.Combine(cache, "copy.bin"), 12 * 1024 * 1024);
        File.SetLastWriteTimeUtc(keep, DateTime.UtcNow.AddDays(-3));

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false);
        ScanReport report = await ScanAsync(env);
        // Use default MockRecycleBinService so recycled file is removed from temp disk and removableSub becomes genuinely empty
        var bin = new MockRecycleBinService();
        var exec = new CleanupExecutor(new PathGuard(), bin, new MockCommandRunner());
        var vm = new MainViewModel(cleanupExecutor: exec, spaceSnifferRunner: new MockSpaceSnifferRunner(), autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit"));
        vm.SelectedDrive = new DriveOption { DriveRoot = fx.SystemDriveRoot, DriveLetter = "C", VolumeLabel = "Fixture", DriveTypeName = "Fixed", TotalBytes = 100000000, FreeBytes = 50000000, VolumeId = report.Session!.Volume.CompositeId, IsSystemDrive = true };
        vm.LoadReportForTest(report, env with { VolumeId = report.Session.Volume.CompositeId });
        vm.DeselectAll();

        CandidateRowViewModel cacheRow = vm.CleanupCandidates.Single(r => r.Item.TargetPath.Equals(cache, StringComparison.OrdinalIgnoreCase));
        DuplicateRowViewModel dupRow = vm.DuplicateEntries.Single(r => r.Entry.FullPath.Equals(copy, StringComparison.OrdinalIgnoreCase));
        if (dupFirst) { dupRow.IsSelected = true; cacheRow.IsSelected = true; }
        else { cacheRow.IsSelected = true; dupRow.IsSelected = true; }

        vm.ConfirmCleanupCallback = m =>
        {
            if (m.IsReadOnlyReview) m.ProceedsToExecution = true;
            else
            {
                m.ExplicitHighRiskConfirmed = true;
                m.ExplicitPermanentVerifiedCacheConfirmed = true;
            }
            return m;
        };

        await vm.OpenReadOnlyPlanReviewAsync();
        Assert.True(File.Exists(keep));
        Assert.False(File.Exists(safe));
        Assert.Contains(copy, bin.Requests.SelectMany(r => r));
        Assert.DoesNotContain(safe, bin.Requests.SelectMany(r => r));
        Assert.DoesNotContain(keep, bin.Requests.SelectMany(r => r));
    }

    [Fact]
    public async Task PostReviewExcludedEmptySubdir_Preserved_WhileAuthorizedFrozenEmptySubdirRemoved()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string excludedEmpty = fx.EnsureDir(Path.Combine(cache, "exclude_me"));
        string removableSub = fx.EnsureDir(Path.Combine(cache, "clean_me"));
        string f = fx.CreateFile(Path.Combine(removableSub, "cache.bin"), 4096);
        var item = new ScanCandidateItem("cache", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cache, null, 4096, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache", IsRebuildable: true);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false);
        var builder = new CleanupPlanBuilder();
        CleanupPlan preview = builder.BuildPlan(env, [item], [], Recycle, Recycle, false);
        CleanupPlan plan = builder.ApplyConfirmedPolicyToFrozenPlan(preview, env, [item], [], Recycle, Recycle, false, false);

        // Exclude the empty dir AFTER plan freeze!
        ScanEnvironmentContext latestEnv = env with { ExcludedPaths = [excludedEmpty] };
        // Use default MockRecycleBinService so recycled file is removed from temp disk and removableSub becomes genuinely empty
        var bin = new MockRecycleBinService();
        var exec = new CleanupExecutor(new PathGuard(), bin, new MockCommandRunner());
        await exec.ExecuteAsync(new CleanupExecutionRequest(
            latestEnv, [item], [], Recycle, Recycle, false, false, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan));

        Assert.Contains(f, bin.Requests.SelectMany(r => r));
        Assert.True(Directory.Exists(excludedEmpty));
        Assert.False(Directory.Exists(removableSub));
    }

    [Fact]
    public void VersionSync_AllComponentsReport253()
    {
        var vm = new MainViewModel(autoRefreshDrives: false);
        Assert.Equal("v2.5.3", vm.AppVersion);
        Assert.Equal("2.5.3", typeof(CleanupExecutor).Assembly.GetName().Version?.ToString(3));

        var report = new ScanReport(DateTime.UtcNow, @"C:\", 1000, 500, false, false, [], null, [], [], [], [], [], null, [], [], [], []);
        string json = DiagnosticReportExporter.ExportTechnicalJson(report);
        using JsonDocument doc = JsonDocument.Parse(json);
        Assert.Equal("2.5.3", doc.RootElement.GetProperty("ToolVersion").GetString());
        Assert.Equal("2.1", doc.RootElement.GetProperty("SchemaVersion").GetString());
    }
}
