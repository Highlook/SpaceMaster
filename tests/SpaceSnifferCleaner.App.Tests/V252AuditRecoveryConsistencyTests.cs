using System.IO;
using System.Runtime.ExceptionServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

// All destructive operations are confined to newly created disposable fixture data.
// No elevation, real service control, shell launch, or real Recycle Bin calls.
public sealed class V252AuditRecoveryConsistencyTests
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    private static string Cache(SyntheticWorkspaceFixture fx) =>
        Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");

    private static string AuditDir(SyntheticWorkspaceFixture fx) =>
        Path.Combine(fx.RootTempDir, "audit");

    private static ScanEnvironmentContext Env(SyntheticWorkspaceFixture fx) =>
        fx.CreateEnvironment(isElevated: true, includeDism: false, includeDuplicates: false, includeDeadFiles: false);

    private static CleanupExecutor Executor(MockRecycleBinService bin, MockCommandRunner cmd) =>
        new(new PathGuard(), bin, cmd,
            specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => throw new InvalidOperationException("No shell"), TimeSpan.Zero));

    private static async Task<ScanReport> ScanAsync(ScanEnvironmentContext env) =>
        await new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null)).ScanAsync(env);

    private static MainViewModel LoadVm(SyntheticWorkspaceFixture fx, ScanReport report, ScanEnvironmentContext env, CleanupExecutor exec)
    {
        var vm = new MainViewModel(
            cleanupExecutor: exec,
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            autoRefreshDrives: false,
            auditOutputDirectory: AuditDir(fx));
        string volId = report.Session!.Volume.CompositeId;
        vm.SelectedDrive = new DriveOption
        {
            DriveRoot = fx.SystemDriveRoot,
            DriveLetter = "C",
            VolumeLabel = "Fixture",
            DriveTypeName = "Fixed",
            TotalBytes = 100_000_000,
            FreeBytes = 50_000_000,
            VolumeId = volId,
            IsSystemDrive = true
        };
        vm.LoadReportForTest(report, env with { VolumeId = volId });
        return vm;
    }

    private static void SelectOnly(MainViewModel vm, string targetPath)
    {
        vm.DeselectAll();
        var row = Assert.Single(vm.CleanupCandidates, r => r.Item.TargetPath.Equals(targetPath, StringComparison.OrdinalIgnoreCase));
        row.IsSelected = true;
    }

    private static void SabotageAuditDirLate(SyntheticWorkspaceFixture fx)
    {
        string audit = AuditDir(fx);
        Assert.True(Directory.Exists(audit));
        Directory.Move(audit, Path.Combine(fx.RootTempDir, "audit-moved-" + Guid.NewGuid().ToString("N")[..6]));
        File.WriteAllText(audit, "fixture-blocker");
    }

    private static async Task<(MainViewModel Vm, MockRecycleBinService Bin, MockCommandRunner Cmd, string SamplePath)>
        RunWithLateAuditFailureAsync(SyntheticWorkspaceFixture fx, int fileSize = 4096)
    {
        string cache = Cache(fx);
        string sample = fx.CreateFile(Path.Combine(cache, "receipt.txt"), fileSize);
        var bin = new MockRecycleBinService((paths, _) =>
        {
            Assert.Equal(sample, Assert.Single(paths), ignoreCase: true);
            SabotageAuditDirLate(fx);
            return new RecycleOperationResult(true, 0, 1, 0, [], "record only");
        });
        var cmd = new MockCommandRunner();
        var env = Env(fx);
        var vm = LoadVm(fx, await ScanAsync(env), env, Executor(bin, cmd));
        SelectOnly(vm, cache);
        vm.ConfirmCleanupCallback = m =>
        {
            if (m.IsReadOnlyReview) m.ProceedsToExecution = true;
            else m.IsDryRun = false;
            return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync();
        return (vm, bin, cmd, sample);
    }

    [Fact]
    public async Task RecoverySuccess_DiskJsonAndMarkdownMatchUi_ClearsCurrentError_AndPreservesHistoricalError()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var (vm, bin, cmd, sample) = await RunWithLateAuditFailureAsync(fx);

        CleanupAuditReport failed = Assert.IsType<CleanupAuditReport>(vm.LastAuditReport);
        string originalBatchId = failed.AuditBatchId!;
        Assert.True(failed.AuditPersistenceFailed);
        Assert.False(string.IsNullOrWhiteSpace(failed.AuditPersistenceError));
        Assert.True(vm.HasAuditPersistenceFailure);
        Assert.True(vm.HasAuditRecoveryWarnings);
        Assert.Contains("[审计待补存]", vm.AuditSummaryText);

        string fallback = fx.EnsureDir(Path.Combine(fx.RootTempDir, "recovered"));
        var (ok, err) = vm.SaveAuditReportToDirectory(fallback);
        Assert.True(ok, err);

        CleanupAuditReport recovered = Assert.IsType<CleanupAuditReport>(vm.LastAuditReport);
        Assert.False(recovered.AuditPersistenceFailed);
        Assert.Null(recovered.AuditPersistenceError);
        Assert.False(string.IsNullOrWhiteSpace(recovered.InitialAuditPersistenceError));
        Assert.Equal(originalBatchId, recovered.OriginalAuditBatchId);
        Assert.False(vm.HasAuditPersistenceFailure);
        Assert.False(vm.HasAuditRecoveryWarnings);
        Assert.DoesNotContain("[审计待补存]", vm.AuditSummaryText);
        Assert.DoesNotContain(AuditReportWriter.PersistenceFailureWarningPrefix, vm.AuditRecoveryGuidance);

        // Re-read JSON & Markdown from disk
        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(recovered.JsonReportPath!));
        JsonElement root = doc.RootElement;
        Assert.False(root.GetProperty("AuditPersistenceFailed").GetBoolean());
        Assert.True(root.GetProperty("AuditPersistenceError").ValueKind == JsonValueKind.Null);
        Assert.False(string.IsNullOrWhiteSpace(root.GetProperty("InitialAuditPersistenceError").GetString()));
        Assert.Equal(recovered.AuditBatchId, root.GetProperty("AuditBatchId").GetString());
        Assert.Equal(originalBatchId, root.GetProperty("OriginalAuditBatchId").GetString());
        Assert.Equal(recovered.JsonReportPath, root.GetProperty("JsonReportPath").GetString());
        Assert.Equal(recovered.MarkdownReportPath, root.GetProperty("MarkdownReportPath").GetString());
        Assert.Equal(4096L, root.GetProperty("ActualRecycledBytes").GetInt64());
        Assert.Equal(0L, root.GetProperty("ActualPermanentDeletedBytes").GetInt64());
        Assert.Equal(1, root.GetProperty("TotalDeletedFiles").GetInt32());
        Assert.Equal(0, root.GetProperty("TotalSkippedItems").GetInt32());
        Assert.False(root.GetProperty("WasCancelled").GetBoolean());
        Assert.Equal(1, root.GetProperty("Items").GetArrayLength());
        Assert.Equal(1, root.GetProperty("Items")[0].GetProperty("FileDetails").GetArrayLength());
        Assert.DoesNotContain(
            AuditReportWriter.PersistenceFailureWarningPrefix,
            string.Join("\n", root.GetProperty("RecoveryGuidance").EnumerateArray().Select(x => x.GetString())));

        string md = File.ReadAllText(recovered.MarkdownReportPath!);
        Assert.Contains(recovered.AuditBatchId!, md);
        Assert.Contains("历史首次落盘记录", md);
        Assert.DoesNotContain(AuditReportWriter.PersistenceFailureWarningPrefix, md);

        Assert.Single(bin.Requests);
        Assert.Empty(cmd.Invocations);
        Assert.True(File.Exists(sample));
    }

    [Fact]
    public async Task ConflictWithExistingMarkdownFile_PreservesOldMarkdown_AndSyncsNewBatchIdWithOrigin()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var (vm, bin, _, _) = await RunWithLateAuditFailureAsync(fx);

        string originalBatchId = vm.LastAuditReport!.AuditBatchId!;
        string fallback = fx.EnsureDir(Path.Combine(fx.RootTempDir, "recovered_md_conflict"));
        string occupiedMd = Path.Combine(fallback, $"audit_{originalBatchId}.md");
        File.WriteAllText(occupiedMd, "keep-md");

        var (ok, err) = vm.SaveAuditReportToDirectory(fallback);
        Assert.True(ok, err);
        Assert.Equal("keep-md", File.ReadAllText(occupiedMd));

        CleanupAuditReport saved = Assert.IsType<CleanupAuditReport>(vm.LastAuditReport);
        Assert.NotEqual(originalBatchId, saved.AuditBatchId);
        Assert.Equal(originalBatchId, saved.OriginalAuditBatchId);
        Assert.False(saved.AuditPersistenceFailed);

        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(saved.JsonReportPath!));
        Assert.Equal(saved.AuditBatchId, doc.RootElement.GetProperty("AuditBatchId").GetString());
        Assert.Equal(originalBatchId, doc.RootElement.GetProperty("OriginalAuditBatchId").GetString());
        Assert.False(doc.RootElement.GetProperty("AuditPersistenceFailed").GetBoolean());
        Assert.Equal(4096L, doc.RootElement.GetProperty("ActualRecycledBytes").GetInt64());

        string md = File.ReadAllText(saved.MarkdownReportPath!);
        Assert.Contains(saved.AuditBatchId!, md);
        Assert.Contains(originalBatchId, md);
        Assert.Contains("原始执行批次 ID", md);
        Assert.Single(bin.Requests);
    }

    [Fact]
    public async Task RepeatedRecovery_SameAndDifferentDirectory_SyncsBatchId_NeverReExecutes_AndPreservesAllPriorFiles()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var (vm, bin, _, _) = await RunWithLateAuditFailureAsync(fx);
        string originalBatchId = vm.LastAuditReport!.AuditBatchId!;

        string dirA = fx.EnsureDir(Path.Combine(fx.RootTempDir, "dirA"));
        string dirB = fx.EnsureDir(Path.Combine(fx.RootTempDir, "dirB"));

        Assert.True(vm.SaveAuditReportToDirectory(dirA).Succeeded);
        CleanupAuditReport first = vm.LastAuditReport!;
        string firstJsonContent = File.ReadAllText(first.JsonReportPath!);
        string firstMdContent = File.ReadAllText(first.MarkdownReportPath!);

        // Repeat into same directory (triggers collision avoidance)
        Assert.True(vm.SaveAuditReportToDirectory(dirA).Succeeded);
        CleanupAuditReport second = vm.LastAuditReport!;
        Assert.NotEqual(first.AuditBatchId, second.AuditBatchId);
        Assert.Equal(originalBatchId, second.OriginalAuditBatchId);
        Assert.Equal(firstJsonContent, File.ReadAllText(first.JsonReportPath!));
        Assert.Equal(firstMdContent, File.ReadAllText(first.MarkdownReportPath!));

        using (JsonDocument doc2 = JsonDocument.Parse(File.ReadAllText(second.JsonReportPath!)))
        {
            Assert.Equal(second.AuditBatchId, doc2.RootElement.GetProperty("AuditBatchId").GetString());
            Assert.Equal(originalBatchId, doc2.RootElement.GetProperty("OriginalAuditBatchId").GetString());
            Assert.False(doc2.RootElement.GetProperty("AuditPersistenceFailed").GetBoolean());
            Assert.Equal(4096L, doc2.RootElement.GetProperty("ActualRecycledBytes").GetInt64());
        }

        // Repeat into different directory
        Assert.True(vm.SaveAuditReportToDirectory(dirB).Succeeded);
        CleanupAuditReport third = vm.LastAuditReport!;
        Assert.Equal(originalBatchId, third.OriginalAuditBatchId);
        Assert.StartsWith(dirB, third.JsonReportPath!, StringComparison.OrdinalIgnoreCase);
        Assert.StartsWith(dirB, third.MarkdownReportPath!, StringComparison.OrdinalIgnoreCase);

        using (JsonDocument doc3 = JsonDocument.Parse(File.ReadAllText(third.JsonReportPath!)))
        {
            Assert.Equal(third.AuditBatchId, doc3.RootElement.GetProperty("AuditBatchId").GetString());
            Assert.Equal(originalBatchId, doc3.RootElement.GetProperty("OriginalAuditBatchId").GetString());
            Assert.False(doc3.RootElement.GetProperty("AuditPersistenceFailed").GetBoolean());
            Assert.Equal(4096L, doc3.RootElement.GetProperty("ActualRecycledBytes").GetInt64());
            Assert.Equal(1, doc3.RootElement.GetProperty("TotalDeletedFiles").GetInt32());
        }

        Assert.Single(bin.Requests);
    }

    [Fact]
    public async Task RecoveryFailure_ThenRetrySuccess_PreservesOriginalFactsAndActionableChineseStatus()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var (vm, bin, _, _) = await RunWithLateAuditFailureAsync(fx);
        string originalBatchId = vm.LastAuditReport!.AuditBatchId!;

        string blockedTarget = AuditDir(fx); // blocked by ordinary file
        var (failOk, failErr) = vm.SaveAuditReportToDirectory(blockedTarget);
        Assert.False(failOk);
        Assert.False(string.IsNullOrWhiteSpace(failErr));
        Assert.Equal(originalBatchId, vm.LastAuditReport!.AuditBatchId);
        Assert.True(vm.LastAuditReport.AuditPersistenceFailed);
        Assert.Equal(4096L, vm.LastAuditReport.ActualRecycledBytes);
        Assert.Contains("补存审计报告失败", vm.StatusMessage);
        Assert.Contains("切勿重复执行清理", vm.StatusMessage);

        string fallback = fx.EnsureDir(Path.Combine(fx.RootTempDir, "retry_ok"));
        string? openedPath = null;
        vm.OpenFileCallback = p => openedPath = p;

        var (ok, err) = vm.SaveAuditReportToDirectory(fallback);
        Assert.True(ok, err);
        Assert.True(vm.OpenAuditLogCommand.CanExecute(null));
        vm.OpenAuditLogCommand.Execute(null);
        Assert.Equal(vm.LastAuditReport!.MarkdownReportPath, openedPath);
        Assert.Contains("未重复执行清理", vm.StatusMessage);
        Assert.Single(bin.Requests);
    }

    [Fact]
    public async Task RecoverySuccess_PreservesRealExecutionWarnings_WhileRemovingStalePersistenceWarning()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Cache(fx);
        fx.CreateFile(Path.Combine(cache, "a.txt"), 2048);
        fx.CreateFile(Path.Combine(cache, "b.txt"), 2048);

        int calls = 0;
        var bin = new MockRecycleBinService((paths, _) =>
        {
            calls++;
            if (calls == 1)
            {
                SabotageAuditDirLate(fx);
                return new RecycleOperationResult(true, 0, 1, 0, [], "record only");
            }
            throw new IOException("Simulated mid-batch I/O fault");
        });

        var env = Env(fx);
        var vm = LoadVm(fx, await ScanAsync(env), env, Executor(bin, new MockCommandRunner()));
        SelectOnly(vm, cache);
        vm.ConfirmCleanupCallback = m =>
        {
            if (m.IsReadOnlyReview) m.ProceedsToExecution = true;
            else m.IsDryRun = false;
            return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync();

        CleanupAuditReport failed = Assert.IsType<CleanupAuditReport>(vm.LastAuditReport);
        Assert.True(failed.AuditPersistenceFailed);
        Assert.Equal(2048L, failed.ActualRecycledBytes);
        Assert.True(vm.HasAuditPersistenceFailure);
        Assert.True(vm.HasAuditRecoveryWarnings);
        Assert.Contains("清理过程发生异常", vm.AuditRecoveryGuidance);
        Assert.Contains(AuditReportWriter.PersistenceFailureWarningPrefix, vm.AuditRecoveryGuidance);

        string fallback = fx.EnsureDir(Path.Combine(fx.RootTempDir, "recovered_partial"));
        var (ok, err) = vm.SaveAuditReportToDirectory(fallback);
        Assert.True(ok, err);

        Assert.False(vm.HasAuditPersistenceFailure);
        Assert.True(vm.HasAuditRecoveryWarnings);
        Assert.Contains("清理过程发生异常", vm.AuditRecoveryGuidance);
        Assert.DoesNotContain(AuditReportWriter.PersistenceFailureWarningPrefix, vm.AuditRecoveryGuidance);

        using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(vm.LastAuditReport!.JsonReportPath!));
        Assert.False(doc.RootElement.GetProperty("AuditPersistenceFailed").GetBoolean());
        Assert.Equal(2048L, doc.RootElement.GetProperty("ActualRecycledBytes").GetInt64());
        string guidanceJoined = string.Join("\n", doc.RootElement.GetProperty("RecoveryGuidance").EnumerateArray().Select(x => x.GetString()));
        Assert.Contains("清理过程发生异常", guidanceJoined);
        Assert.DoesNotContain(AuditReportWriter.PersistenceFailureWarningPrefix, guidanceJoined);
        string md = File.ReadAllText(vm.LastAuditReport.MarkdownReportPath!);
        Assert.Contains("清理过程发生异常", md);
        Assert.DoesNotContain(AuditReportWriter.PersistenceFailureWarningPrefix, md);
    }

    [Fact]
    public void RegularWriteAndRecovery_UseUnifiedWriterContract_AndAvoidDirCollisionWithoutOrphanJson()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "unified_writer"));
        var writer = new AuditReportWriter();
        var report = new CleanupAuditReport(
            TimestampUtc: new DateTime(2026, 12, 28, 8, 0, 0, DateTimeKind.Utc),
            TargetDriveRoot: fx.SystemDriveRoot,
            IsDryRun: false,
            IsElevated: false,
            L1DeletionMode: Recycle,
            L2DeletionMode: Recycle,
            DriveTotalBytes: 100_000,
            DriveFreeBytesBefore: 40_000,
            DriveFreeBytesAfter: 44_096,
            EstimatedReclaimBytes: 4096,
            ActualItemReclaimedBytes: 4096,
            ActualDriveDeltaBytes: 4096,
            TotalDeletedFiles: 1,
            TotalSkippedItems: 2,
            TotalBlockedItems: 0,
            Items: [],
            RecoveryGuidance:
            [
                $"{AuditReportWriter.PersistenceFailureWarningPrefix}（disk full），请补存。",
                "真实安全说明：保留回收站还原指引。"
            ],
            JsonReportPath: null,
            MarkdownReportPath: null,
            ActualRecycledBytes: 4096,
            SessionId: "sess-v252",
            VolumeId: "vol-v252",
            AuditBatchId: "batch_origin_01",
            AuditPersistenceFailed: true,
            AuditPersistenceError: "disk full");

        // Block audit_batch_origin_01.md with a directory
        Directory.CreateDirectory(Path.Combine(outDir, "audit_batch_origin_01.md"));

        CleanupAuditReport persisted = writer.WriteAndFinalize(report, outDir);
        Assert.False(File.Exists(Path.Combine(outDir, "audit_batch_origin_01.json")));
        Assert.NotEqual("batch_origin_01", persisted.AuditBatchId);
        Assert.Equal("batch_origin_01", persisted.OriginalAuditBatchId);
        Assert.False(persisted.AuditPersistenceFailed);
        Assert.Null(persisted.AuditPersistenceError);
        Assert.Equal("disk full", persisted.InitialAuditPersistenceError);
        Assert.Equal(4096L, persisted.ActualRecycledBytes);
        Assert.Equal(2, persisted.TotalSkippedItems);
        Assert.Equal("sess-v252", persisted.SessionId);
        Assert.Equal("vol-v252", persisted.VolumeId);
        Assert.Single(persisted.RecoveryGuidance);
        Assert.Contains("真实安全说明", persisted.RecoveryGuidance[0]);

        // Legacy Write wrapper produces consistent non-overwriting pair
        var (json2, md2) = writer.Write(persisted, outDir);
        Assert.NotEqual(persisted.JsonReportPath, json2);
        Assert.NotEqual(persisted.MarkdownReportPath, md2);
        using JsonDocument doc2 = JsonDocument.Parse(File.ReadAllText(json2));
        Assert.Equal("batch_origin_01", doc2.RootElement.GetProperty("OriginalAuditBatchId").GetString());
        Assert.False(doc2.RootElement.GetProperty("AuditPersistenceFailed").GetBoolean());
    }

    [Fact]
    public void MainWindow_AuditRecoveryBannerAndQuickSaveButton_BindAndClearCleanly_OnStaThread()
    {
        ExceptionDispatchInfo? captured = null;
        var thread = new Thread(() =>
        {
            try
            {
                using var fx = new SyntheticWorkspaceFixture();
                var (vm, _, _, _) = RunWithLateAuditFailureAsync(fx).GetAwaiter().GetResult();

                var window = new MainWindow();
                try
                {
                    window.DataContext = vm;
                    var banner = Assert.IsType<Border>(window.FindName("AuditRecoveryBanner"));
                    var quickBtn = Assert.IsType<Button>(window.FindName("BannerSaveAuditReportButton"));

                    Assert.Equal("HasAuditRecoveryWarnings", System.Windows.Data.BindingOperations.GetBinding(banner, UIElement.VisibilityProperty)?.Path.Path);
                    Assert.Equal("HasAuditPersistenceFailure", System.Windows.Data.BindingOperations.GetBinding(quickBtn, UIElement.VisibilityProperty)?.Path.Path);
                    Assert.True(vm.HasAuditRecoveryWarnings);
                    Assert.True(vm.HasAuditPersistenceFailure);
                    Assert.False(vm.OpenAuditLogCommand.CanExecute(null));

                    string fallback = fx.EnsureDir(Path.Combine(fx.RootTempDir, "sta_recovered"));
                    Assert.True(vm.SaveAuditReportToDirectory(fallback).Succeeded);
                    Assert.False(vm.HasAuditRecoveryWarnings);
                    Assert.False(vm.HasAuditPersistenceFailure);
                    Assert.True(vm.OpenAuditLogCommand.CanExecute(null));
                }
                finally
                {
                    window.Close();
                }
            }
            catch (Exception ex)
            {
                captured = ExceptionDispatchInfo.Capture(ex);
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(30)), "STA thread timed out");
        captured?.Throw();
    }
}
