using System.Text.Json;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class CleanupExecutorTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Fact]
    public async Task ExecuteAsync_PreservesContainerDirectory_RemovesSupersededDir_AndSkipsLockedFiles()
    {
        string chromeCache = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string subCache = _fx.EnsureDir(Path.Combine(chromeCache, "Code"));
        string unlocked1 = _fx.CreateFile(Path.Combine(chromeCache, "data_0"), 4096);
        string unlocked2 = _fx.CreateFile(Path.Combine(subCache, "f_000002"), 2048, readOnly: true);
        string locked = Path.Combine(chromeCache, "in_use.lock");
        _fx.CreateFile(locked, 1024);

        string oldWps = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Kingsoft", "WPS Office", "12.1.0.30310");
        string newWps = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Kingsoft", "WPS Office", "12.1.0.30321");
        _fx.CreateFile(Path.Combine(oldWps, "old.dll"), 4096);
        string activeWpsFile = _fx.CreateFile(Path.Combine(newWps, "active.dll"), 4096);

        var items = new List<ScanCandidateItem>
        {
            new(
                Id: "cache-1",
                Origin: TargetOrigin.CatalogRule,
                Kind: TargetKind.DirectoryContents,
                SpecialHandler: SpecialHandlerKind.None,
                Tier: RiskTier.L1_SafeCleanup,
                Category: "BrowserCache",
                DisplayName: "Chrome Cache",
                TargetPath: chromeCache,
                FilePattern: null,
                EstimatedBytes: 7168,
                IsSelectedByDefault: true,
                RequiresExplicitSelection: false,
                IsDeletable: true,
                RequiresElevation: false,
                RemoveContainerIfEmpty: false,
                Evidence: "browser-chrome-cache",
                StatusNote: "Ready",
                RuleId: "browser-chrome-cache"),
            new(
                Id: "wps-old",
                Origin: TargetOrigin.CatalogRule,
                Kind: TargetKind.SupersededDirectory,
                SpecialHandler: SpecialHandlerKind.None,
                Tier: RiskTier.L2_SystemOrConfirm,
                Category: "SupersededVersion",
                DisplayName: "Old WPS",
                TargetPath: oldWps,
                FilePattern: null,
                EstimatedBytes: 4096,
                IsSelectedByDefault: false,
                RequiresExplicitSelection: true,
                IsDeletable: true,
                RequiresElevation: false,
                RemoveContainerIfEmpty: true,
                Evidence: "Newer 12.1.0.30321 exists",
                StatusNote: "Confirm",
                RuleId: CleanupRuleCatalog.OldWpsRuleId)
        };

        string auditDir = Path.Combine(_fx.RootTempDir, "AuditLogs");
        var executor = new CleanupExecutor(
            pathGuard: new PathGuard(),
            recycleBinService: new MockRecycleBinService(),
            commandRunner: new MockCommandRunner());

        CleanupAuditReport report;
        using (FileStream _ = _fx.LockFile(locked))
        {
            var env = _fx.CreateEnvironment();
            var builder = new CleanupPlanBuilder(new PathGuard());
            var preview = builder.BuildPlan(env, items, Array.Empty<InstalledSoftwareEntry>(),
                DeletionMode.PermanentDelete, DeletionMode.PermanentDelete, explicitHighRiskConfirmed: true);
            var approved = builder.ApplyConfirmedPolicyToFrozenPlan(preview, env, items, Array.Empty<InstalledSoftwareEntry>(),
                DeletionMode.PermanentDelete, DeletionMode.PermanentDelete, explicitHighRiskConfirmed: true, permanentVerifiedRebuildableOnly: false);

            var req = new CleanupExecutionRequest(
                Environment: env,
                SelectedItems: items,
                InstalledSoftware: Array.Empty<InstalledSoftwareEntry>(),
                L1DeletionMode: DeletionMode.PermanentDelete,
                L2DeletionMode: DeletionMode.PermanentDelete,
                AllowPermanentFallbackForLongPaths: false,
                ExplicitHighRiskConfirmed: true,
                IsDryRun: false,
                AuditOutputDirectory: auditDir,
                ApprovedPlan: approved);

            report = await executor.ExecuteAsync(req);
        }

        // Container preserved, unlocked & readonly files deleted, locked file skipped cleanly
        Assert.True(Directory.Exists(chromeCache));
        Assert.False(File.Exists(unlocked1));
        Assert.False(File.Exists(unlocked2));
        Assert.True(File.Exists(locked));

        // Superseded directory removed, newer sibling untouched
        Assert.False(Directory.Exists(oldWps));
        Assert.True(File.Exists(activeWpsFile));

        Assert.Equal(3, report.TotalDeletedFiles);
        Assert.Equal(1, report.TotalSkippedItems);
        Assert.Equal(0, report.TotalBlockedItems);
        Assert.Equal(10240L, report.ActualItemReclaimedBytes);

        // Audit report JSON + Markdown written and readable
        Assert.NotNull(report.JsonReportPath);
        Assert.NotNull(report.MarkdownReportPath);
        Assert.True(File.Exists(report.JsonReportPath!));
        Assert.True(File.Exists(report.MarkdownReportPath!));

        string jsonText = File.ReadAllText(report.JsonReportPath!);
        using JsonDocument doc = JsonDocument.Parse(jsonText);
        Assert.Equal(3, doc.RootElement.GetProperty("TotalDeletedFiles").GetInt32());
        string mdText = File.ReadAllText(report.MarkdownReportPath!);
        Assert.Contains("SpaceSniffer Cleaner", mdText);
    }

    [Fact]
    public async Task ExecuteAsync_DryRun_DeletesZeroFiles_AndBlocksUnconfirmedOrProtectedItems()
    {
        string tempDir = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Temp");
        string tempFile = _fx.CreateFile(Path.Combine(tempDir, "dryrun_keep.tmp"), 2048);

        string scratchDir = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "ManualDir"));
        string manualFile = _fx.CreateFile(Path.Combine(scratchDir, "manual.dat"), 1024);

        string personalDoc = _fx.CreateFile(Path.Combine(_fx.PrimaryUserProfile, "Documents", "important.docx"), 512);

        var items = new List<ScanCandidateItem>
        {
            new("t1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
                RiskTier.L1_SafeCleanup, "Temp", "Temp", tempDir, null, 2048, true, false, true, false, false,
                "Rule", "Ready", CleanupRuleCatalog.UserTempRuleId),
            new("m1", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
                RiskTier.L2_SystemOrConfirm, "DeadFile", "Manual", manualFile, null, 1024, false, true, true, false, false,
                "Stale", "Confirm"),
            new("p1", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
                RiskTier.L0_ReadOnly, "Personal", "PersonalDoc", personalDoc, null, 512, false, true, false, false, false,
                "Personal", "ReadOnly")
        };

        var executor = new CleanupExecutor(new PathGuard(), new MockRecycleBinService(), new MockCommandRunner());
        string auditDir = Path.Combine(_fx.RootTempDir, "DryRunAudit");

        // DryRun + ExplicitHighRiskConfirmed = false -> m1 & p1 blocked, t1 simulated as DryRun, 0 deleted
        CleanupAuditReport dryReport = await executor.ExecuteAsync(new CleanupExecutionRequest(
            Environment: _fx.CreateEnvironment(),
            SelectedItems: items,
            InstalledSoftware: Array.Empty<InstalledSoftwareEntry>(),
            L1DeletionMode: DeletionMode.PermanentDelete,
            L2DeletionMode: DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths: false,
            ExplicitHighRiskConfirmed: false,
            IsDryRun: true,
            AuditOutputDirectory: auditDir));

        Assert.True(dryReport.IsDryRun);
        Assert.Equal(0, dryReport.TotalDeletedFiles);
        Assert.Equal(0L, dryReport.ActualItemReclaimedBytes);
        Assert.Equal(2, dryReport.TotalBlockedItems);
        Assert.Equal("DryRun", dryReport.Items[0].Status);
        Assert.Equal("Blocked", dryReport.Items[1].Status);
        Assert.Equal("Blocked", dryReport.Items[2].Status);

        Assert.True(File.Exists(tempFile));
        Assert.True(File.Exists(manualFile));
        Assert.True(File.Exists(personalDoc));
    }

    [Fact]
    public async Task ExecuteAsync_L2RecycleBin_HandlesNormalAndOver259CharPaths()
    {
        string scratchDir = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "RecycleCheck"));
        string shortFile = _fx.CreateFile(Path.Combine(scratchDir, "short_dead.tmp"), 2048);
        string longFile = _fx.CreateLongPathFile(scratchDir, "over_259_dead.tmp", targetTotalLength: 280, sizeBytes: 4096);
        Assert.True(longFile.Length > RecycleBinService.ShellMaxPath);

        var recycleMock = new MockRecycleBinService();
        var executor = new CleanupExecutor(new PathGuard(), recycleMock, new MockCommandRunner());

        var longItem = new ScanCandidateItem(
            "long-dead", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DeadFile", "LongDead", longFile, null, 4096,
            false, true, true, false, false, "Stale", "Confirm");

        // 1. Without AllowPermanentFallbackForLongPaths -> >259-char file is skipped, NOT deleted
        var env1 = _fx.CreateEnvironment();
        var planBuilder = new CleanupPlanBuilder(new PathGuard());
        var plan1 = planBuilder.BuildPlan(env1, [longItem], Array.Empty<InstalledSoftwareEntry>(),
            DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: true);
        CleanupAuditReport skippedReport = await executor.ExecuteAsync(new CleanupExecutionRequest(
            Environment: env1,
            SelectedItems: [longItem],
            InstalledSoftware: Array.Empty<InstalledSoftwareEntry>(),
            L1DeletionMode: DeletionMode.PermanentDelete,
            L2DeletionMode: DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths: false,
            ExplicitHighRiskConfirmed: true,
            IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "Audit1"),
            ApprovedPlan: plan1));

        Assert.Equal(0, skippedReport.TotalDeletedFiles);
        Assert.Equal(1, skippedReport.TotalSkippedItems);
        Assert.True(File.Exists(ProtectedPathCatalog.ToLongIoPath(longFile)));
        Assert.Empty(recycleMock.Requests);

        // 2. Normal short file goes through IRecycleBinService, and long file with AllowPermanentFallbackForLongPaths=true is deleted
        var shortItem = new ScanCandidateItem(
            "short-dead", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DeadFile", "ShortDead", shortFile, null, 2048,
            false, true, true, false, false, "Stale", "Confirm");

        var plan2 = planBuilder.BuildPlan(env1, [shortItem, longItem], Array.Empty<InstalledSoftwareEntry>(),
            DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: true, allowPermanentFallbackForLongPaths: true);
        CleanupAuditReport recycledAndFallbackReport = await executor.ExecuteAsync(new CleanupExecutionRequest(
            Environment: env1,
            SelectedItems: [shortItem, longItem],
            InstalledSoftware: Array.Empty<InstalledSoftwareEntry>(),
            L1DeletionMode: DeletionMode.PermanentDelete,
            L2DeletionMode: DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths: true,
            ExplicitHighRiskConfirmed: true,
            IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "Audit2"),
            ApprovedPlan: plan2));

        Assert.Single(recycleMock.Requests);
        Assert.Equal([shortFile], recycleMock.Requests[0]);
        Assert.Equal(2, recycledAndFallbackReport.TotalDeletedFiles);
        Assert.False(File.Exists(shortFile));
        Assert.False(File.Exists(ProtectedPathCatalog.ToLongIoPath(longFile)));
    }

    [Fact]
    public async Task SpecialHandlers_WuauservRestartsInFinallyOnCancellation_AndVssRecycleWindowsOldRespectInvariants()
    {
        string wuDownload = Path.Combine(_fx.WindowsRoot, "SoftwareDistribution", "Download");
        _fx.CreateFile(Path.Combine(wuDownload, "update1.cab"), 1024);

        var commands = new List<string>();
        bool stopCalled = false;
        using var cts = new CancellationTokenSource();

        var cmdRunner = new MockCommandRunner((fileName, args, _, _) =>
        {
            commands.Add($"{Path.GetFileName(fileName)} {args}");
            if (args.Equals("query wuauserv", StringComparison.OrdinalIgnoreCase))
            {
                return new CommandExecutionResult(
                    0,
                    stopCalled ? "STATE              : 1  STOPPED" : "STATE              : 4  RUNNING",
                    string.Empty,
                    false);
            }

            if (args.Equals("stop wuauserv", StringComparison.OrdinalIgnoreCase))
            {
                stopCalled = true;
                // Cancel immediately after stop wuauserv; post-cancel query confirms STOPPED so finally MUST restart wuauserv
                cts.Cancel();
                return new CommandExecutionResult(0, "STOP_PENDING", string.Empty, false);
            }

            return new CommandExecutionResult(0, string.Empty, string.Empty, false);
        });

        var wuItem = new ScanCandidateItem(
            "wu", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.WindowsUpdateDownload,
            RiskTier.L2_SystemOrConfirm, "WindowsUpdate", "WU Download", wuDownload, null, 1024,
            true, false, true, true, false, "Rule", "Ready", CleanupRuleCatalog.WindowsUpdateDownloadRuleId);

        var envWu = _fx.CreateEnvironment(isElevated: true);
        var wuPlan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(envWu, [wuItem], Array.Empty<InstalledSoftwareEntry>(),
            DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: true);
        var executor = new CleanupExecutor(new PathGuard(), new MockRecycleBinService(), cmdRunner);
        var req = new CleanupExecutionRequest(
            Environment: envWu,
            SelectedItems: [wuItem],
            InstalledSoftware: Array.Empty<InstalledSoftwareEntry>(),
            L1DeletionMode: DeletionMode.PermanentDelete,
            L2DeletionMode: DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths: false,
            ExplicitHighRiskConfirmed: true,
            IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "AuditWu"),
            ApprovedPlan: wuPlan);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => executor.ExecuteAsync(req, cancellationToken: cts.Token));

        Assert.Contains(commands, c => c.Contains("stop wuauserv", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(commands, c => c.Contains("start wuauserv", StringComparison.OrdinalIgnoreCase));

        // Drive-scoped RecycleBin + VSS /oldest (never /all) + Windows.old guided launch (no registry edit)
        var launchedCommands = new List<(string File, string Args)>();
        var runner2 = new MockCommandRunner();
        var handlers = new SpecialCleanupHandlers(runner2, (f, a) => { launchedCommands.Add((f, a)); return true; });
        var executor2 = new CleanupExecutor(new PathGuard(), new MockRecycleBinService(), runner2, handlers);

        string driveDRecycle = Path.Combine(_fx.SecondaryDriveRoot, "$RECYCLE.BIN");
        _fx.CreateFile(Path.Combine(driveDRecycle, "deleted.bin"), 512);
        string driveDWinOld = _fx.EnsureDir(Path.Combine(_fx.SecondaryDriveRoot, "Windows.old"));

        var itemsD = new List<ScanCandidateItem>
        {
            new("rb", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.RecycleBin,
                RiskTier.L2_SystemOrConfirm, "RecycleBin", "D Recycle", driveDRecycle, null, 512,
                false, true, true, false, false, "Rule", "Confirm", CleanupRuleCatalog.RecycleBinRuleId),
            new("vss", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.VssShadowStorage,
                RiskTier.L2_SystemOrConfirm, "SystemRestore", "D VSS", _fx.SecondaryDriveRoot, null, 1024,
                false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.VssShadowStorageRuleId),
            new("wold", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.WindowsOld,
                RiskTier.L2_SystemOrConfirm, "WindowsOld", "D Windows.old", driveDWinOld, null, 2048,
                false, true, true, true, false, "Rule", "Confirm", CleanupRuleCatalog.WindowsOldRuleId)
        };

        // Note: SecondaryDriveRoot has drive letter matching RootTempDir's actual drive letter (C:\...)
        char expectedDriveLetter = char.ToUpperInvariant(_fx.SecondaryDriveRoot[0]);

        var envD = _fx.CreateEnvironment(targetDriveRoot: _fx.SecondaryDriveRoot, isElevated: true);
        var planD = new CleanupPlanBuilder(new PathGuard()).BuildPlan(envD, itemsD, Array.Empty<InstalledSoftwareEntry>(),
            DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: true);
        CleanupAuditReport reportD = await executor2.ExecuteAsync(new CleanupExecutionRequest(
            Environment: envD,
            SelectedItems: itemsD,
            InstalledSoftware: Array.Empty<InstalledSoftwareEntry>(),
            L1DeletionMode: DeletionMode.PermanentDelete,
            L2DeletionMode: DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths: false,
            ExplicitHighRiskConfirmed: true,
            IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "AuditD"),
            ApprovedPlan: planD));

        Assert.Contains(runner2.Invocations, i =>
            i.Arguments.Contains($"Clear-RecycleBin -DriveLetter '{expectedDriveLetter}' -Force", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(runner2.Invocations, i =>
            i.Arguments.Contains($"delete shadows /for={expectedDriveLetter}: /oldest", StringComparison.OrdinalIgnoreCase) &&
            !i.Arguments.Contains("/all", StringComparison.OrdinalIgnoreCase));
        Assert.Contains(launchedCommands, l => l.File.Contains("cleanmgr.exe", StringComparison.OrdinalIgnoreCase));
        Assert.True(Directory.Exists(driveDWinOld)); // Windows.old never forcibly deleted
        Assert.Equal("GuidedExternalLaunch", reportD.Items[2].Status);
    }
}
