using System.IO;
using System.Runtime.ExceptionServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using SpaceSnifferCleaner.App;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V25AuditCancelAndUiControlsTests
{
    private const long MiB = 1024L * 1024L;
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

    private static MainViewModel LoadVm(SyntheticWorkspaceFixture fx, ScanReport report, ScanEnvironmentContext env, CleanupExecutor exec)
    {
        var vm = new MainViewModel(
            cleanupExecutor: exec,
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            autoRefreshDrives: false,
            auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit"));
        string id = report.Session!.Volume.CompositeId;
        vm.SelectedDrive = new DriveOption
        {
            DriveRoot = fx.SystemDriveRoot,
            DriveLetter = "C",
            VolumeLabel = "Fixture",
            DriveTypeName = "Fixed",
            TotalBytes = 100000000,
            FreeBytes = 50000000,
            VolumeId = id,
            IsSystemDrive = true
        };
        vm.LoadReportForTest(report, env with { VolumeId = id });
        return vm;
    }

    private static void SelectOnly(MainViewModel vm, string path)
    {
        vm.DeselectAll();
        var row = Assert.Single(vm.CleanupCandidates, r => r.Item.TargetPath.Equals(path, StringComparison.OrdinalIgnoreCase));
        row.IsSelected = true;
    }

    [Fact]
    public void SpaceSnifferExportParser_TryParseSizeBytes_DistinguishesExplicitZeroFromInvalid()
    {
        Assert.True(SpaceSnifferExportParser.TryParseSizeBytes("0 bytes", out long zeroBytes));
        Assert.Equal(0L, zeroBytes);
        Assert.True(SpaceSnifferExportParser.TryParseSizeBytes("0 B", out long zeroB));
        Assert.Equal(0L, zeroB);
        Assert.True(SpaceSnifferExportParser.TryParseSizeBytes("768 MB", out long mb));
        Assert.Equal(768L * MiB, mb);

        Assert.False(SpaceSnifferExportParser.TryParseSizeBytes(null, out _));
        Assert.False(SpaceSnifferExportParser.TryParseSizeBytes("", out _));
        Assert.False(SpaceSnifferExportParser.TryParseSizeBytes("not-a-size", out _));

        Assert.Equal(0L, LocalScanCoordinator.ParseVssShadowStorageUsedBytes("Used Shadow Copy Storage space: 0 bytes (0%)"));
        Assert.Null(LocalScanCoordinator.ParseVssShadowStorageUsedBytes("Access denied."));
        Assert.Equal(768L * MiB, LocalScanCoordinator.ParseVssShadowStorageUsedBytes("Used Shadow Copy Storage space: 768 MB (3%)"));
    }

    [Fact]
    public async Task AuditReportWriter_TwentyConcurrentWrites_ProduceTwentyUniquePairedFilesWithMatchingBatchIds()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        fx.CreateFile(Path.Combine(cacheDir, "f_000001"), 4096);
        var env = fx.CreateEnvironment(isElevated: false);
        var item = new ScanCandidateItem("c1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome", cacheDir, null, 4096, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache", IsRebuildable: true);

        CleanupAuditReport baseReport = await Executor(RecordOnly(), new MockCommandRunner()).ExecuteAsync(
            new CleanupExecutionRequest(env, [item], [], Recycle, Recycle, false, false, true, Path.Combine(fx.RootTempDir, "init")));

        var writer = new AuditReportWriter();
        string outDir = Path.Combine(fx.RootTempDir, "concurrent_reports");
        DateTime fixedUtc = new(2026, 12, 28, 3, 0, 0, DateTimeKind.Utc);

        (string JsonPath, string MarkdownPath)[] written = await Task.WhenAll(
            Enumerable.Range(0, 20).Select(idx => Task.Run(() =>
                writer.Write(baseReport with { TimestampUtc = fixedUtc, SessionId = $"sess-{idx:D2}" }, outDir))));

        Assert.Equal(20, written.Select(w => w.JsonPath).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.Equal(20, written.Select(w => w.MarkdownPath).Distinct(StringComparer.OrdinalIgnoreCase).Count());
        Assert.Equal(40, Directory.GetFiles(outDir).Length);

        var seenSessions = new HashSet<string>(StringComparer.Ordinal);
        foreach (var (jsonPath, mdPath) in written)
        {
            using JsonDocument doc = JsonDocument.Parse(File.ReadAllText(jsonPath));
            string? batchId = doc.RootElement.GetProperty("AuditBatchId").GetString();
            string? sessionId = doc.RootElement.GetProperty("SessionId").GetString();
            Assert.False(string.IsNullOrWhiteSpace(batchId));
            Assert.NotNull(sessionId);
            Assert.True(seenSessions.Add(sessionId!));
            string md = File.ReadAllText(mdPath);
            Assert.Contains(batchId!, md);
        }

        Assert.Equal(20, seenSessions.Count);
    }

    [Theory]
    [InlineData("after-known")]
    [InlineData("after-zero")]
    [InlineData("after-denied")]
    [InlineData("after-cancel")]
    public async Task VssPostQueryMatrix_PreservesCompletedDeleteAndAccurateUnknownSemantics(string scenario)
    {
        using var fx = new SyntheticWorkspaceFixture();
        var env = fx.CreateEnvironment(isElevated: true);
        var vss = new ScanCandidateItem("vss-oldest", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.VssShadowStorage,
            RiskTier.L2_SystemOrConfirm, "SystemRestore", "Oldest", fx.SystemDriveRoot, null, 1024L * MiB, false, true, true, true, false, "Rule", "Confirm", "doubao-vss-shadow-storage");
        using var cts = new CancellationTokenSource();
        bool deleted = false;
        var cmd = new MockCommandRunner((_, args, _, _) =>
        {
            if (args.StartsWith("delete ", StringComparison.OrdinalIgnoreCase))
            {
                deleted = true;
                return new CommandExecutionResult(0, "ok", "", false);
            }

            if (scenario == "after-cancel")
            {
                cts.Cancel();
                cts.Token.ThrowIfCancellationRequested();
            }

            return scenario switch
            {
                "after-denied" => new CommandExecutionResult(5, "", "Access denied", false),
                "after-zero" => new CommandExecutionResult(0, "Used Shadow Copy Storage space: 0 bytes (0%)", "", false),
                _ => new CommandExecutionResult(0, "Used Shadow Copy Storage space: 512 MB (2%)", "", false)
            };
        });

        var ex = Executor(RecordOnly(), cmd);
        var plan = new CleanupPlanBuilder().BuildPlan(env, [vss], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        try
        {
            await ex.ExecuteAsync(new CleanupExecutionRequest(env, [vss], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan), cancellationToken: cts.Token);
        }
        catch (OperationCanceledException) when (cts.IsCancellationRequested)
        {
        }

        Assert.True(deleted);
        CleanupAuditReport report = Assert.IsType<CleanupAuditReport>(ex.LastAuditReport);
        CleanupExecutionItemResult row = Assert.Single(report.Items);
        Assert.Equal(0, report.TotalNotStartedItems);

        switch (scenario)
        {
            case "after-known":
                Assert.False(row.IsAfterBytesUnknown);
                Assert.False(row.IsReclaimedBytesUnknown);
                Assert.Equal(512L * MiB, row.AfterBytes);
                Assert.Equal(512L * MiB, row.ReclaimedBytes);
                break;
            case "after-zero":
                Assert.False(row.IsAfterBytesUnknown);
                Assert.False(row.IsReclaimedBytesUnknown);
                Assert.Equal(0L, row.AfterBytes);
                Assert.Equal(1024L * MiB, row.ReclaimedBytes);
                break;
            case "after-denied":
                Assert.True(row.IsAfterBytesUnknown);
                Assert.True(row.IsReclaimedBytesUnknown);
                Assert.Equal(0L, report.ActualPermanentDeletedBytes);
                break;
            case "after-cancel":
                Assert.True(report.WasCancelled);
                Assert.Equal("CleanedAfterQueryCancelled", row.Status);
                Assert.True(row.IsAfterBytesUnknown);
                Assert.True(row.IsReclaimedBytesUnknown);
                Assert.Equal(0L, report.ActualPermanentDeletedBytes);
                Assert.Contains(report.RecoveryGuidance, g => g.Contains("vssadmin list shadowstorage", StringComparison.OrdinalIgnoreCase));
                break;
        }
    }

    [Fact]
    public async Task DismPostQueryCancel_RecordsUnknownReclaimAndWarning()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var env = fx.CreateEnvironment(isElevated: true);
        var dismItem = new ScanCandidateItem("dism-1", TargetOrigin.CatalogRule, TargetKind.SpecialHandler, SpecialHandlerKind.DismComponentStore,
            RiskTier.L2_SystemOrConfirm, "ComponentStore", "DISM", Path.Combine(env.WindowsRoot, "WinSxS"), null, 2048L * MiB, false, true, true, true, false, "Rule", "Confirm", "doubao-dism-component-store");
        using var cts = new CancellationTokenSource();
        bool dismRan = false;
        var cmd = new MockCommandRunner((_, args, _, _) =>
        {
            if (args.Contains("/StartComponentCleanup", StringComparison.OrdinalIgnoreCase))
            {
                dismRan = true;
                return new CommandExecutionResult(0, "The operation completed successfully.", "", false);
            }

            cts.Cancel();
            cts.Token.ThrowIfCancellationRequested();
            return new CommandExecutionResult(0, "", "", false);
        });

        var ex = Executor(RecordOnly(), cmd);
        var plan = new CleanupPlanBuilder().BuildPlan(env, [dismItem], [], Recycle, Recycle, explicitHighRiskConfirmed: true);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            ex.ExecuteAsync(new CleanupExecutionRequest(env, [dismItem], [], Recycle, Recycle, false, true, false, Path.Combine(fx.RootTempDir, "audit"), ApprovedPlan: plan), cancellationToken: cts.Token));

        Assert.True(dismRan);
        CleanupAuditReport report = Assert.IsType<CleanupAuditReport>(ex.LastAuditReport);
        CleanupExecutionItemResult row = Assert.Single(report.Items);
        Assert.Equal("CleanedAfterQueryCancelled", row.Status);
        Assert.True(row.IsAfterBytesUnknown);
        Assert.True(row.IsReclaimedBytesUnknown);
        Assert.Equal(0L, report.ActualPermanentDeletedBytes);
    }

    [Fact]
    public async Task MixedOutcome_RecordsFileDetails_MarkdownSection_AndClientReportRedactsPersonalPaths()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string receipt = fx.CreateFile(Path.Combine(cacheDir, "receipt.txt"), 1024);
        string cached = fx.CreateFile(Path.Combine(cacheDir, "f_000001"), 4096);
        var env = fx.CreateEnvironment(isElevated: false);
        var scan = await ScanAsync(env);
        var bin = RecordOnly();
        var ex = Executor(bin, new MockCommandRunner());

        var vm = LoadVm(fx, scan, env, ex);
        SelectOnly(vm, cacheDir);

        vm.ConfirmCleanupCallback = m =>
        {
            if (m.IsReadOnlyReview) { m.ProceedsToExecution = true; return m; }
            m.ExplicitPermanentVerifiedCacheConfirmed = true;
            m.IsDryRun = false;
            return m;
        };

        await vm.OpenReadOnlyPlanReviewAsync();
        CleanupAuditReport audit = Assert.IsType<CleanupAuditReport>(ex.LastAuditReport);
        CleanupExecutionItemResult itemRes = Assert.Single(audit.Items);

        Assert.Equal("MixedCleaned", itemRes.Status);
        Assert.Equal(1, itemRes.RecycledFiles);
        Assert.Equal(1024L, itemRes.RecycledBytes);
        Assert.Equal(1, itemRes.PermanentDeletedFiles);
        Assert.Equal(4096L, itemRes.PermanentDeletedBytes);
        Assert.NotNull(itemRes.FileDetails);
        Assert.Equal(2, itemRes.FileDetails!.Count);

        string md = File.ReadAllText(audit.MarkdownReportPath!);
        Assert.Contains("混合(回收+永久)", md);
        Assert.Contains("## 逐文件动作明细", md);
        Assert.Contains("[移入回收站-可还原]", md);
        Assert.Contains("[永久删除-不可恢复]", md);
        Assert.Contains("receipt.txt", md);
        Assert.Contains("f_000001", md);
        Assert.Equal(receipt, Assert.Single(Assert.Single(bin.Requests)));
        Assert.False(File.Exists(cached));

        // Client report notes mixed breakdown while redacting user profile paths
        string clientMd = DiagnosticReportExporter.ExportClientMarkdown(scan, audit, redactPersonalInfo: true);
        Assert.Contains("混合处理明细", clientMd);
        Assert.DoesNotContain(fx.PrimaryUserProfile, clientMd, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void MainWindow_AuditControls_BindFilterBannerAndChineseStatuses_OnStaThread()
    {
        ExceptionDispatchInfo? captured = null;
        var thread = new Thread(() =>
        {
            try
            {
                using var fx = new SyntheticWorkspaceFixture();
                string cacheDir = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
                fx.CreateFile(Path.Combine(cacheDir, "receipt.txt"), 1024);
                fx.CreateFile(Path.Combine(cacheDir, "f_000001"), 4096);
                var env = fx.CreateEnvironment(isElevated: false);
                var scan = ScanAsync(env).GetAwaiter().GetResult();
                var bin = RecordOnly();
                var ex = Executor(bin, new MockCommandRunner());

                var vm = LoadVm(fx, scan, env, ex);
                SelectOnly(vm, cacheDir);
                vm.ConfirmCleanupCallback = m =>
                {
                    if (m.IsReadOnlyReview) { m.ProceedsToExecution = true; return m; }
                    m.ExplicitPermanentVerifiedCacheConfirmed = true;
                    m.IsDryRun = false;
                    return m;
                };
                vm.OpenReadOnlyPlanReviewAsync().GetAwaiter().GetResult();

                var window = new MainWindow();
                try
                {
                    window.DataContext = vm;
                    var filterCombo = Assert.IsType<ComboBox>(window.FindName("AuditFilterComboBox"));
                    var recoveryBanner = Assert.IsType<Border>(window.FindName("AuditRecoveryBanner"));
                    var grid = Assert.IsType<DataGrid>(window.FindName("AuditResultsGrid"));

                    // Verify XAML binding paths, columns, and row details template on the named controls
                    Assert.Equal("AuditFilterOptions", System.Windows.Data.BindingOperations.GetBinding(filterCombo, ItemsControl.ItemsSourceProperty)?.Path.Path);
                    Assert.Equal("AuditFilterStatus", System.Windows.Data.BindingOperations.GetBinding(filterCombo, System.Windows.Controls.Primitives.Selector.SelectedItemProperty)?.Path.Path);
                    Assert.Equal("AuditItemDisplayRows", System.Windows.Data.BindingOperations.GetBinding(grid, ItemsControl.ItemsSourceProperty)?.Path.Path);
                    Assert.Equal("HasAuditRecoveryWarnings", System.Windows.Data.BindingOperations.GetBinding(recoveryBanner, UIElement.VisibilityProperty)?.Path.Path);
                    Assert.NotNull(grid.RowDetailsTemplate);
                    Assert.Equal(9, grid.Columns.Count);
                    Assert.Contains(grid.Columns, c => c.Header?.ToString() == "动作与可恢复性");
                    Assert.Contains(grid.Columns, c => c.Header?.ToString() == "释放/回收");
                    Assert.Contains(grid.Columns, c => c.Header?.ToString() == "清理后");
                    Assert.Contains("需人工恢复", vm.AuditFilterOptions);
                    Assert.Contains("跳过/失败", vm.AuditFilterOptions);

                    // Mixed row shows Chinese status and breakdown
                    AuditItemRowViewModel firstRow = Assert.Single(vm.AuditItemDisplayRows);
                    Assert.Equal("混合完成", firstRow.StatusDisplay);
                    Assert.Contains("回收 1", firstRow.ActionSummaryDisplay);
                    Assert.Contains("永久 1", firstRow.ActionSummaryDisplay);
                    Assert.True(firstRow.HasFileDetails);
                    Assert.Equal(2, firstRow.FileDetailsLines.Count);
                    Assert.False(vm.HasAuditRecoveryWarnings);

                    // Filter switching dynamically updates both legacy and display collections
                    vm.AuditFilterStatus = "已处理";
                    Assert.Single(vm.AuditItemDisplayRows);
                    Assert.Single(vm.AuditItemResults);

                    vm.AuditFilterStatus = "需人工恢复";
                    Assert.Empty(vm.AuditItemDisplayRows);
                    Assert.Empty(vm.AuditItemResults);

                    vm.AuditFilterStatus = "全部";
                    Assert.Single(vm.AuditItemDisplayRows);

                    // Legacy filter string compatibility
                    vm.AuditFilterStatus = "跳过/锁定";
                    Assert.Empty(vm.AuditItemDisplayRows);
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
        thread.Join();
        captured?.Throw();
    }
}
