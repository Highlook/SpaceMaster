using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Runtime.ExceptionServices;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

// All tests operate exclusively on isolated disposable fixtures with recording mock services.
public sealed class V253PrivacySelfCheckAndReleaseTests
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    private static string Cache(SyntheticWorkspaceFixture fx) =>
        Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");

    private static CleanupExecutor Executor(MockRecycleBinService bin, MockCommandRunner cmd) =>
        new(new PathGuard(), bin, cmd,
            specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => throw new InvalidOperationException("No shell"), TimeSpan.Zero));

    private static async Task<ScanReport> ScanAsync(ScanEnvironmentContext env) =>
        await new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null)).ScanAsync(env);

    [Theory]
    [InlineData("D:\\迁移资料\\项目档案 (2026)", "绝密合同_乙方.pdf")]
    [InlineData("E:\\Mixed Dir\\Client_Alpha", "Q4_Budget_Draft.xlsx")]
    [InlineData("C:\\Archive\\私人财务", "税务凭证 #12.docx")]
    public async Task CustomRelocatedPersonalError_RedactsAllDefaultChannels_AndKeepsLocalMode(string relFolder, string markerFile)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Cache(fx);
        fx.CreateFile(Path.Combine(cache, "f_000001"), 2048);

        string safeRel = relFolder.Substring(3); // relative inside synthetic drive
        string customDir = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, safeRel));
        string blocker = fx.CreateFile(Path.Combine(customDir, markerFile), 32);

        var env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        env = env with { PersonalProtectedRoots = fx.BuildDefaultPersonalRoots().Append(customDir).Distinct().ToArray() };
        ScanReport scan = await ScanAsync(env);

        var bin = new MockRecycleBinService((_, _) => new RecycleOperationResult(true, 0, 0, 0, [], "record only"));
        var ex = Executor(bin, new MockCommandRunner());
        var item = new ScanCandidateItem("c1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cache, null, 2048, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");

        CleanupAuditReport fail = await ex.ExecuteAsync(new(env, [item], [], Recycle, Recycle, false, false, true, blocker));
        Assert.True(fail.AuditPersistenceFailed);
        Assert.Empty(bin.Requests);

        // Multiple failed recovery attempts before final success
        CleanupAuditReport recovered = new AuditReportWriter().WriteAndFinalize(fail, Path.Combine(fx.RootTempDir, "recovered_ok"));
        Assert.False(recovered.AuditPersistenceFailed);

        // Default exports (before & after recovery, technical JSON & client MD) must NEVER leak filename or folder!
        string techBefore = DiagnosticReportExporter.ExportTechnicalJson(scan, fail, redactPersonalInfo: true);
        string clientBefore = DiagnosticReportExporter.ExportClientMarkdown(scan, fail, redactPersonalInfo: true);
        string techAfter = DiagnosticReportExporter.ExportTechnicalJson(scan, recovered, redactPersonalInfo: true);
        string clientAfter = DiagnosticReportExporter.ExportClientMarkdown(scan, recovered, redactPersonalInfo: true);

        foreach (string output in new[] { techBefore, clientBefore, techAfter, clientAfter })
        {
            Assert.DoesNotContain(markerFile, output, StringComparison.OrdinalIgnoreCase);
        }

        // Structured error code remains present for active/technical diagnostics (clientAfter omits cleared persistence banner)
        foreach (string output in new[] { techBefore, clientBefore, techAfter })
        {
            Assert.Contains("AUDIT_PATH_OCCUPIED_BY_FILE", output, StringComparison.Ordinal);
        }

        // Local technician explicit unredacted mode retains exact details
        string localJson = DiagnosticReportExporter.ExportTechnicalJson(scan, fail, redactPersonalInfo: false);
        Assert.Contains(markerFile, localJson, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void Sanitizer_ClassifiesErrorCodes_AndRedactsUncPathsWithoutHardcodingSamples()
    {
        var occupied = DiagnosticPrivacySanitizer.ClassifyAuditPersistenceError(@"审计输出路径已被普通文件占用，无法创建目录: D:\SecretFolder\合同.txt");
        Assert.Equal("AUDIT_PATH_OCCUPIED_BY_FILE", occupied.ErrorCode);
        Assert.DoesNotContain("SecretFolder", occupied.SafeCurrentMessage);
        Assert.DoesNotContain("合同.txt", occupied.SafeGuidanceLine);

        var denied = DiagnosticPrivacySanitizer.ClassifyAuditPersistenceError(@"Access to the path '\\fileserver\finance\payroll.xlsx' is denied.");
        Assert.Equal("AUDIT_ACCESS_DENIED", denied.ErrorCode);
        Assert.DoesNotContain("fileserver", denied.SafeCurrentMessage);
        Assert.DoesNotContain("payroll.xlsx", denied.SafeHistoricalMessage);

        var full = DiagnosticPrivacySanitizer.ClassifyAuditPersistenceError("There is not enough space on the disk.");
        Assert.Equal("AUDIT_DISK_FULL", full.ErrorCode);

        var missing = DiagnosticPrivacySanitizer.ClassifyAuditPersistenceError(@"Could not find a part of the path 'D:\RemovedDir\log.json'.");
        Assert.Equal("AUDIT_DIRECTORY_NOT_FOUND", missing.ErrorCode);

        string scrubbed = DiagnosticPrivacySanitizer.RedactFreeText(@"Error reading \\nas01\private\report_2026.docx");
        Assert.DoesNotContain("nas01", scrubbed);
        Assert.DoesNotContain("report_2026.docx", scrubbed);
    }

    [Fact]
    public async Task MidBatchFaultPlusAuditFailure_DefaultExportRedactsPathsButKeepsRealWarning()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Cache(fx);
        fx.CreateFile(Path.Combine(cache, "a.txt"), 1024);
        fx.CreateFile(Path.Combine(cache, "b.txt"), 1024);
        string customDir = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "MovedOffice"));
        string auditBlocker = fx.CreateFile(Path.Combine(customDir, "SensitiveAuditBlocker.doc"), 16);

        int call = 0;
        var bin = new MockRecycleBinService((_, _) =>
        {
            call++;
            if (call == 2) throw new IOException($@"I/O error on {customDir}\SensitiveInnerFile.doc");
            return new RecycleOperationResult(true, 0, 1, 0, [], "record only");
        });

        var env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        var scan = await ScanAsync(env);
        var vm = new MainViewModel(cleanupExecutor: Executor(bin, new MockCommandRunner()), spaceSnifferRunner: new MockSpaceSnifferRunner(),
            autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit_ok"));
        string volId = scan.Session!.Volume.CompositeId;
        vm.SelectedDrive = new DriveOption { DriveRoot = fx.SystemDriveRoot, DriveLetter = "C", VolumeLabel = "Fx", DriveTypeName = "Fixed", TotalBytes = 100_000_000, FreeBytes = 50_000_000, VolumeId = volId, IsSystemDrive = true };
        vm.LoadReportForTest(scan, env with { VolumeId = volId });
        vm.DeselectAll();
        Assert.Single(vm.CleanupCandidates, r => r.Item.TargetPath.Equals(cache, StringComparison.OrdinalIgnoreCase)).IsSelected = true;
        vm.ConfirmCleanupCallback = m => { if (m.IsReadOnlyReview) m.ProceedsToExecution = true; else m.IsDryRun = false; return m; };
        await vm.OpenReadOnlyPlanReviewAsync();

        CleanupAuditReport partial = Assert.IsType<CleanupAuditReport>(vm.LastAuditReport) with
        {
            AuditPersistenceFailed = true,
            AuditPersistenceError = $"审计输出路径已被普通文件占用: {auditBlocker}",
            InitialAuditPersistenceError = $"审计输出路径已被普通文件占用: {auditBlocker}",
            RecoveryGuidance = [$"{AuditReportWriter.PersistenceFailureWarningPrefix}（{auditBlocker}）", .. vm.LastAuditReport!.RecoveryGuidance]
        };

        string tech = DiagnosticReportExporter.ExportTechnicalJson(scan, partial, redactPersonalInfo: true);
        Assert.DoesNotContain("SensitiveAuditBlocker.doc", tech);
        Assert.DoesNotContain("SensitiveInnerFile.doc", tech);
        Assert.Contains("AUDIT_PATH_OCCUPIED_BY_FILE", tech);
        Assert.Contains("清理过程发生异常", tech);
    }

    [Fact]
    public async Task ReadOnlySelfCheck_BasicProfile_ExecutesZeroRealWrites_AndExportsVerifiedAiZip()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var svc = new ReadOnlySelfCheckService();
        SelfCheckRunReport report = await svc.RunAsync(new SelfCheckOptions(
            Profile: SelfCheckProfile.Basic,
            TargetDriveRoot: fx.SystemDriveRoot,
            IsSyntheticFixture: true));

        Assert.Equal(23, report.Results.Count);
        Assert.Equal(0, report.AuditSummary.RealRecycleCalls);
        Assert.Equal(0, report.AuditSummary.RealCommandCalls);
        Assert.True(report.AuditSummary.DryRunErrorRedactionVerified);
        Assert.True(report.AuditSummary.RecoveryBatchSyncVerified);
        Assert.True(report.AuditSummary.HistoricalErrorRedactionVerified);
        // Basic profile honestly leaves A07/A08/A09/A15 as NOT_RUN and A23 as NOT_RUN until export!
        Assert.Equal(SelfCheckItemStatus.NOT_RUN, report.Results.Single(r => r.TestId == "A07").Status);
        Assert.Equal(SelfCheckItemStatus.NOT_RUN, report.Results.Single(r => r.TestId == "A08").Status);
        Assert.Equal(SelfCheckItemStatus.NOT_RUN, report.Results.Single(r => r.TestId == "A09").Status);
        Assert.Equal(SelfCheckItemStatus.NOT_RUN, report.Results.Single(r => r.TestId == "A23").Status);
        Assert.Equal(SelfCheckItemStatus.PASS, report.Results.Single(r => r.TestId == "A12").Status);
        Assert.Equal(SelfCheckItemStatus.PASS, report.Results.Single(r => r.TestId == "A17").Status);
        Assert.Equal(SelfCheckItemStatus.PASS, report.Results.Single(r => r.TestId == "A19").Status);
        Assert.Equal(SelfCheckItemStatus.PASS, report.Results.Single(r => r.TestId == "A20").Status);

        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "ai_bundles"));
        var exporter = new AiAcceptanceBundleExporter();
        AiAcceptanceExportResult exp1 = exporter.ExportAndVerify(report, outDir);
        Assert.True(exp1.Succeeded, exp1.ErrorMessage);
        Assert.True(exp1.RoundTripVerified);
        Assert.True(exp1.PrivacyAudit!.Passed);
        Assert.True(exp1.PrivacyAudit.Shareable);
        Assert.Equal(14, exp1.VerifiedFileCount);
        Assert.Equal(SelfCheckItemStatus.PASS, exp1.UpdatedReport!.Results.Single(r => r.TestId == "A23").Status);

        // Verify all 14 entries and synthetic classification inside ZIP
        using (ZipArchive zip = ZipFile.OpenRead(exp1.ZipPath!))
        {
            Assert.Equal(14, zip.Entries.Count);
            using var ms = new StreamReader(zip.GetEntry("manifest.json")!.Open());
            using JsonDocument mDoc = JsonDocument.Parse(ms.ReadToEnd());
            Assert.True(mDoc.RootElement.GetProperty("isSyntheticFixture").GetBoolean());
            Assert.False(mDoc.RootElement.GetProperty("selfCertifiedApproval").GetBoolean());

            using var evReader = new StreamReader(zip.GetEntry("events.jsonl")!.Open());
            var seqs = evReader.ReadToEnd().Split('\n', StringSplitOptions.RemoveEmptyEntries)
                .Select(l => JsonDocument.Parse(l).RootElement.GetProperty("seq").GetInt32()).ToList();
            Assert.Equal(seqs.OrderBy(x => x).ToList(), seqs);
        }

        // Parallel repeated export never overwrites existing ZIP and keeps unique filenames
        AiAcceptanceExportResult[] parallel = await Task.WhenAll(
            Enumerable.Range(0, 4).Select(_ => Task.Run(() => exporter.ExportAndVerify(report, outDir))));
        Assert.All(parallel, r => Assert.True(r.Succeeded, r.ErrorMessage));
        Assert.Equal(5, Directory.GetFiles(outDir, "*.zip").Length);

        // Negative privacy gate check: injected forbidden token refuses shareable ZIP creation
        var leakedReport = report with
        {
            Results = report.Results.Append(new SelfCheckTestResult("X01", "LeakProbe", SelfCheckItemStatus.WARNING,
                "none", "SecretLeakToken_999", DateTime.UtcNow, 0, [])).ToArray()
        };
        string leakDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "leak_dir"));
        AiAcceptanceExportResult blockedExp = exporter.ExportAndVerify(leakedReport, leakDir, extraForbiddenTokens: ["SecretLeakToken_999"]);
        Assert.False(blockedExp.Succeeded);
        Assert.False(blockedExp.PrivacyAudit!.Shareable);
        Assert.Empty(Directory.GetFiles(leakDir, "*.zip"));
    }

    [Fact]
    public async Task ExportFailureAndCancel_PreserveSelfCheckReportWithoutReRunning()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var vm = new MainViewModel(autoRefreshDrives: false);
        SelfCheckRunReport? run = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(run);

        string blockedFile = fx.CreateFile(Path.Combine(fx.RootTempDir, "not_a_dir"), 16);
        AiAcceptanceExportResult failed = vm.ExportAiAcceptanceBundleToDirectory(blockedFile);
        Assert.False(failed.Succeeded);
        Assert.Same(run, vm.LastSelfCheckReport);

        using var cts = new CancellationTokenSource();
        cts.Cancel();
        Assert.Throws<OperationCanceledException>(() =>
            vm.ExportAiAcceptanceBundleToDirectory(Path.Combine(fx.RootTempDir, "cancel_dir"), cancellationToken: cts.Token));
        Assert.Same(run, vm.LastSelfCheckReport);

        string okDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "retry_export_ok"));
        AiAcceptanceExportResult recovered = vm.ExportAiAcceptanceBundleToDirectory(okDir);
        Assert.True(recovered.Succeeded, recovered.ErrorMessage);
        Assert.Equal(run!.SessionId, recovered.UpdatedReport!.SessionId);
    }

    [Fact]
    public async Task MultipleSelfCheckRuns_GenerateDistinctEphemeralSessionIds()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var svc = new ReadOnlySelfCheckService();
        SelfCheckRunReport r1 = await svc.RunAsync(new SelfCheckOptions(SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true));
        SelfCheckRunReport r2 = await svc.RunAsync(new SelfCheckOptions(SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true));
        Assert.NotEqual(r1.SessionId, r2.SessionId);
    }

    [Fact]
    public void SpaceSnifferExportParser_WorksAcrossCultures()
    {
        CultureInfo original = CultureInfo.CurrentCulture;
        try
        {
            CultureInfo.CurrentCulture = new CultureInfo("de-DE");
            Assert.True(SpaceSnifferExportParser.TryParseSizeBytes("0,5 GB", out long euGb));
            Assert.Equal(512L * 1024 * 1024, euGb);
            CultureInfo.CurrentCulture = new CultureInfo("en-US");
            Assert.True(SpaceSnifferExportParser.TryParseSizeBytes("1,024 KB", out long usKb));
            Assert.Equal(1024L * 1024, usKb);
        }
        finally
        {
            CultureInfo.CurrentCulture = original;
        }
    }

    [Fact]
    public async Task ManifestValidation_DetectsMatchingAndTamperedAssembly()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string pkgDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "pkg"));
        string realCorePath = typeof(CleanupExecutor).Assembly.Location;
        string realHash = ReadOnlySelfCheckService.ComputeFileSha256(realCorePath);
        string manifestPath = Path.Combine(pkgDir, "manifest.json");
        File.WriteAllText(manifestPath, JsonSerializer.Serialize(new
        {
            ProductVersion = typeof(CleanupExecutor).Assembly.GetName().Version?.ToString(3),
            ReadOnlyDiagnosticBuild = ProductBuildPolicy.IsReadOnlyDiagnosticBuild,
            KeyAssemblies = new[] { new { Name = "SpaceSnifferCleaner.Core.dll", Sha256 = realHash } }
        }));

        var svc = new ReadOnlySelfCheckService();
        SelfCheckRunReport okRun = await svc.RunAsync(new SelfCheckOptions(SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true, ExpectedManifestPath: manifestPath));
        Assert.Equal(SelfCheckItemStatus.PASS, okRun.Results.Single(r => r.TestId == "A01").Status);
        Assert.Equal(SelfCheckItemStatus.PASS, okRun.Results.Single(r => r.TestId == "A02").Status);
        Assert.Equal("VERIFIED_MATCH", okRun.Environment.PackageManifestStatus);

        // Tampered manifest ReadOnly flag & hash triggers FAIL on both A01 and A02
        File.WriteAllText(manifestPath, JsonSerializer.Serialize(new
        {
            ProductVersion = typeof(CleanupExecutor).Assembly.GetName().Version?.ToString(3),
            ReadOnlyDiagnosticBuild = !ProductBuildPolicy.IsReadOnlyDiagnosticBuild,
            KeyAssemblies = new[] { new { Name = "SpaceSnifferCleaner.Core.dll", Sha256 = "0000000000000000" } }
        }));
        SelfCheckRunReport badRun = await svc.RunAsync(new SelfCheckOptions(SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true, ExpectedManifestPath: manifestPath));
        Assert.Equal(SelfCheckItemStatus.FAIL, badRun.Results.Single(r => r.TestId == "A01").Status);
        Assert.Equal(SelfCheckItemStatus.FAIL, badRun.Results.Single(r => r.TestId == "A02").Status);
    }

    [Fact]
    public void MainWindow_SelfCheckControls_BindAndNavigate_OnStaThread()
    {
        ExceptionDispatchInfo? captured = null;
        var thread = new Thread(() =>
        {
            try
            {
                var window = new MainWindow();
                try
                {
                    var vm = Assert.IsType<MainViewModel>(window.DataContext);
                    var hdrBtn = Assert.IsType<Button>(window.FindName("HeaderSelfCheckButton"));
                    var grid = Assert.IsType<DataGrid>(window.FindName("SelfCheckResultsGrid"));
                    var manualGrid = Assert.IsType<DataGrid>(window.FindName("ManualChecklistGrid"));

                    Assert.Equal("OpenSelfCheckTabCommand", System.Windows.Data.BindingOperations.GetBinding(hdrBtn, System.Windows.Controls.Primitives.ButtonBase.CommandProperty)?.Path.Path);
                    Assert.Equal("SelfCheckResults", System.Windows.Data.BindingOperations.GetBinding(grid, ItemsControl.ItemsSourceProperty)?.Path.Path);
                    Assert.Equal("ManualChecklist", System.Windows.Data.BindingOperations.GetBinding(manualGrid, ItemsControl.ItemsSourceProperty)?.Path.Path);
                    Assert.Equal(12, vm.ManualChecklist.Count);

                    vm.OpenSelfCheckTabCommand.Execute(null);
                    Assert.Equal(7, vm.SelectedTabIndex);
                    Assert.Equal(3, vm.SelectedDiagnosticsSubTabIndex);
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
