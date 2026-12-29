using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Text.Json;
using System.Text.RegularExpressions;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Threading;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;
using Xunit.Abstractions;

namespace SpaceSnifferCleaner.App.Tests;

// Role E v2.5.4 comprehensive regression, adversarial edge-case, and workflow tests.
// Uses isolated disposable fixtures, random synthetic markers, and recording mocks only.
public sealed class V254RemediationAndAdversarialTests(ITestOutputHelper log)
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    private static string CacheDir(SyntheticWorkspaceFixture fx, string suffix = "Cache") =>
        fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", suffix));

    private static ScanEnvironmentContext Env(SyntheticWorkspaceFixture fx) =>
        fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);

    private static Task<ScanReport> ScanAsync(ScanEnvironmentContext env) =>
        new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null)).ScanAsync(env);

    private static DriveOption MakeDrive(string root, string letter, string volumeId) => new()
    {
        DriveRoot = root,
        DriveLetter = letter,
        VolumeLabel = "TestVol",
        DriveTypeName = "Fixed",
        TotalBytes = 100_000_000,
        FreeBytes = 40_000_000,
        VolumeId = volumeId,
        IsSystemDrive = letter.Equals("C", StringComparison.OrdinalIgnoreCase)
    };

    private static MainViewModel CreateReadOnlyVm(SyntheticWorkspaceFixture fx) =>
        new(spaceSnifferRunner: new MockSpaceSnifferRunner(),
            autoRefreshDrives: false,
            auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit"),
            readOnlyDiagnosticMode: true);

    private static ScanCandidateItem MakeCacheItem(string id, string path, long bytes = 2048) =>
        new(id, TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", $"Chrome Cache {id}", path, null, bytes,
            true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");

    private static string ReadZipEntry(string zipPath, string entryName)
    {
        using ZipArchive zip = ZipFile.OpenRead(zipPath);
        using StreamReader sr = new(zip.GetEntry(entryName)!.Open(), Encoding.UTF8);
        return sr.ReadToEnd();
    }

    private static void RunSta(Action body)
    {
        ExceptionDispatchInfo? failure = null;
        var thread = new Thread(() =>
        {
            try { body(); }
            catch (Exception ex) { failure = ExceptionDispatchInfo.Capture(ex); }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(30)), "STA thread timed out");
        failure?.Throw();
    }

    [Theory]
    [InlineData("fullwidth_cjk", @"读取失败：D:\客户（2026）\财务；记录\报告，{M}.docx")]
    [InlineData("nested_parens", @"打开目录失败 D:\Archive (2026 (Q4))\Sub (A (B))\{M} (1).xlsx")]
    [InlineData("quotes_semicolon", @"读取异常 'D:\O'Brien;Team\Drafts\{M};v2.pdf'.")]
    [InlineData("forward_slash", @"访问被拒 E:/Client (2026)/Sub\{M}.docx")]
    [InlineData("forward_unc", @"无法连接 //nas01/share (2026)/归档/{M}.docx")]
    [InlineData("json_escaped_unc", @"网络错误 \\\\filesrv\\dept (2026)\\{M}.docx")]
    [InlineData("markdown_pipe", @"| 错误 D:\Work (2026)\{M}.docx | 正常 |")]
    [InlineData("volume_guid", @"卷不可用 \\?\Volume{11111111-2222-3333-4444-555555555555}\")]
    [InlineData("email_addr", @"请联系回访 {M}.owner+tag@corp.example.invalid 处理")]
    [InlineData("sys_traversal", @"拒绝访问 C:\Windows\Temp\..\..\Users\Alice\{M}.docx")]
    public async Task Diagnostic_PrivacyStressMatrix_RedactsRandomMarkers_KeepsLocalMode(string variant, string template)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = CacheDir(fx);
        fx.CreateFile(Path.Combine(cache, "f_000001"), 2048);
        var env = Env(fx);
        var scan = await ScanAsync(env);

        string randomMarker = "Tok" + Guid.NewGuid().ToString("N")[..10];
        string payloadText = template.Replace("{M}", randomMarker, StringComparison.Ordinal);

        var bin = new MockRecycleBinService((_, _) => throw new InvalidOperationException("no recycle"));
        var cmd = new MockCommandRunner();
        var executor = new CleanupExecutor(new PathGuard(), bin, cmd,
            specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero, enforceReadOnlyDiagnosticMode: true),
            enforceReadOnlyDiagnosticMode: true);

        CleanupAuditReport dry = await executor.ExecuteAsync(new(env, [MakeCacheItem("c1", cache)], [], Recycle, Recycle, false, false, true, Path.Combine(fx.RootTempDir, "trial")));
        CleanupAuditReport sample = dry with { RecoveryGuidance = [payloadText] };

        string techJson = DiagnosticReportExporter.ExportTechnicalJson(scan, sample, redactPersonalInfo: true);
        string clientMd = DiagnosticReportExporter.ExportClientMarkdown(scan, sample, redactPersonalInfo: true);
        string explicitLocal = DiagnosticReportExporter.ExportTechnicalJson(scan, sample, redactPersonalInfo: false);

        using JsonDocument doc = JsonDocument.Parse(techJson);
        string jsonLine = doc.RootElement.GetProperty("AuditReport").GetProperty("RecoveryGuidance")[0].GetString()!;

        log.WriteLine($"variant={variant} redacted='{jsonLine}'");

        if (variant == "volume_guid")
        {
            Assert.DoesNotContain("11111111-2222-3333-4444-555555555555", jsonLine, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("11111111-2222-3333-4444-555555555555", clientMd, StringComparison.OrdinalIgnoreCase);
            Assert.Contains("11111111-2222-3333-4444-555555555555", explicitLocal, StringComparison.OrdinalIgnoreCase);
        }
        else
        {
            Assert.DoesNotContain(randomMarker, jsonLine, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain(randomMarker, clientMd, StringComparison.OrdinalIgnoreCase);
            Assert.Contains(randomMarker, explicitLocal, StringComparison.OrdinalIgnoreCase);
        }

        // Independent verifier regex (not calling sanitizer)
        Assert.DoesNotMatch(@"@[A-Za-z0-9.-]+\.[A-Za-z]{2,}", jsonLine);
        Assert.DoesNotMatch(@"Volume\{[0-9a-fA-F-]{36}\}", jsonLine);
        Assert.Empty(bin.Requests);
        Assert.Empty(cmd.Invocations);
    }

    [Fact]
    public async Task Diagnostic_ManualNotes_PreviewRejectDraftAndReExportSameSession()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "vol-c-1");
        SelfCheckRunReport? run = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(run);

        string marker = "Draft" + Guid.NewGuid().ToString("N")[..8];
        vm.ManualChecklist[0].Status = ManualCheckStatus.Normal;
        vm.ManualChecklist[0].Note = $@"观察 D:\客户（2026）\记录，{marker}.docx 及 {marker}@test.invalid";
        vm.ManualChecklist[1].Status = ManualCheckStatus.Abnormal;
        vm.ManualChecklist[1].Note = "禁止标记 " + marker;

        var preview = vm.PreviewRedactedManualChecklist();
        Assert.True(preview[0].WasRedacted);
        Assert.DoesNotContain(marker, preview[0].SanitizedNote, StringComparison.OrdinalIgnoreCase);

        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "manual_out"));
        // Reject when explicit forbidden token remains in note[1]
        AiAcceptanceExportResult blocked = vm.ExportAiAcceptanceBundleToDirectory(outDir, extraForbiddenTokens: [marker]);
        Assert.False(blocked.Succeeded);
        Assert.False(blocked.PrivacyAudit!.Shareable);
        Assert.Empty(Directory.GetFiles(outDir, "*.zip"));
        // Local draft and report must remain intact so user can fix and re-export without re-running!
        Assert.Same(run, vm.LastSelfCheckReport);
        Assert.Contains(marker, vm.ManualChecklist[1].Note);

        // User edits out forbidden token and retries export in same session
        vm.ManualChecklist[1].Note = "150% DPI 下已记录异常";
        AiAcceptanceExportResult ok = vm.ExportAiAcceptanceBundleToDirectory(outDir, extraForbiddenTokens: [marker]);
        Assert.True(ok.Succeeded, ok.ErrorMessage);
        Assert.True(ok.RoundTripVerified);
        Assert.True(ok.PrivacyAudit!.Shareable);
        Assert.False(string.IsNullOrWhiteSpace(ok.ZipSha256));

        string manualMd = ReadZipEntry(ok.ZipPath!, "manual-checklist.md");
        Assert.DoesNotContain(marker, manualMd, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("150% DPI 下已记录异常", manualMd, StringComparison.Ordinal);
        Assert.Equal(run!.SessionId, ok.UpdatedReport!.SessionId);
    }

    [Fact]
    public async Task Diagnostic_CrossCustomerAndSameDriveVolumeSwap_FullyIsolated()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "cust1-vol-a");

        SelfCheckRunReport? s1 = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(s1);
        string cust1Token = "Cust1_" + Guid.NewGuid().ToString("N")[..8];
        vm.ManualChecklist[4].Status = ManualCheckStatus.Abnormal;
        vm.ManualChecklist[4].Note = cust1Token;

        // Same drive letter C:, swapped removable/cloned volume ID!
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "cust2-vol-b");
        Assert.Null(vm.LastSelfCheckReport);
        Assert.All(vm.ManualChecklist, m =>
        {
            Assert.Equal(ManualCheckStatus.Unchecked, m.Status);
            Assert.Equal(string.Empty, m.Note);
        });
        Assert.NotEmpty(vm.SelfCheckSessionHistory);

        // Exporting before running a new self-check for customer 2 must be refused
        AiAcceptanceExportResult blockedBeforeRun = vm.ExportAiAcceptanceBundleToDirectory(Path.Combine(fx.RootTempDir, "out_before"));
        Assert.False(blockedBeforeRun.Succeeded);

        // Customer 2 runs self-check on swapped volume
        SelfCheckRunReport? s2 = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(s2);
        Assert.NotEqual(s1!.SessionId, s2!.SessionId);

        AiAcceptanceExportResult exp2 = vm.ExportAiAcceptanceBundleToDirectory(Path.Combine(fx.RootTempDir, "out_c2"));
        Assert.True(exp2.Succeeded, exp2.ErrorMessage);
        Assert.DoesNotContain(cust1Token, ReadZipEntry(exp2.ZipPath!, "manual-checklist.md"), StringComparison.OrdinalIgnoreCase);

        // Re-running self-check even on the SAME drive/volume also starts a fresh manual checklist
        vm.ManualChecklist[2].Status = ManualCheckStatus.Abnormal;
        vm.ManualChecklist[2].Note = "Run2OnlyNote";
        SelfCheckRunReport? s3 = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(s3);
        Assert.NotEqual(s2.SessionId, s3!.SessionId);
        Assert.Equal(ManualCheckStatus.Unchecked, vm.ManualChecklist[2].Status);
        Assert.Equal(string.Empty, vm.ManualChecklist[2].Note);
    }

    private sealed class TriggeringMetadataProvider(CancellationTokenSource cts, int triggerCall) : IFileMetadataProvider
    {
        private readonly WindowsFileMetadataProvider _inner = new();
        public int Calls;
        public IEnumerable<string> EnumerateDirectories(string path) => _inner.EnumerateDirectories(path);
        public IEnumerable<string> EnumerateFiles(string path) => _inner.EnumerateFiles(path);
        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            int c = Interlocked.Increment(ref Calls);
            if (c == triggerCall) cts.Cancel();
            return _inner.GetFileMetadata(path, isDirectory);
        }
    }

    [Fact]
    public void Diagnostic_LargeBatch94Items_WithLargeFileAndDeepTree_CompletesAndCancelsAtFirstOrLast()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var env = Env(fx);
        var items = new List<ScanCandidateItem>(94);

        // Build 94 legitimate Chrome profile Cache targets matching browser-chrome-cache wildcard (User Data\*\Cache)
        string userDataRoot = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data"));

        // 1. Single large file > 4 MiB full-hash threshold (5 MiB) inside Default\Cache
        string largeDir = fx.EnsureDir(Path.Combine(userDataRoot, "Default", "Cache"));
        fx.CreateFile(Path.Combine(largeDir, "f_000001"), 5 * 1024 * 1024);
        items.Add(MakeCacheItem("large-0", largeDir, 5 * 1024 * 1024));

        // 2. Deep nested directory + many small files across remaining 93 profiles
        int totalFilesExpected = 1;
        for (int i = 1; i < 94; i++)
        {
            string profileCache = fx.EnsureDir(Path.Combine(userDataRoot, $"Profile {i:00}", "Cache"));
            string fileDir = i == 1
                ? fx.EnsureDir(Path.Combine(profileCache, "a", "b", "c", "d", "e"))
                : profileCache;
            int filesHere = (i <= 5) ? 6 : 2;
            for (int f = 0; f < filesHere; f++)
            {
                fx.CreateFile(Path.Combine(fileDir, $"f_{f:000000}"), 1024);
                totalFilesExpected++;
            }
            items.Add(MakeCacheItem($"batch-{i}", profileCache, filesHere * 1024));
        }

        // A. Normal build: verify progress updates & full hashes intact
        var progressEvents = new List<int>();
        var syncProgress = new SyncProgress<(int CurrentItem, int TotalItems, int FilesProcessed, string Stage)>(p => progressEvents.Add(p.CurrentItem));
        var sw = Stopwatch.StartNew();
        CleanupPlan fullPlan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, items, [], Recycle, Recycle, false, progress: syncProgress);
        sw.Stop();
        int frozenCount = fullPlan.Items.Sum(x => x.ExpandedFiles.Count);
        log.WriteLine($"94-item full freeze: ms={sw.ElapsedMilliseconds} frozenFiles={frozenCount} progressUpdates={progressEvents.Count}");
        Assert.True(fullPlan.IsValid);
        Assert.Equal(totalFilesExpected, frozenCount);
        Assert.NotEmpty(progressEvents);
        // Verify every frozen file has both partial and full SHA-256 (including the 5 MiB verified cache file!)
        Assert.All(fullPlan.Items.SelectMany(x => x.ExpandedFiles), f =>
        {
            Assert.False(string.IsNullOrEmpty(f.PartialContentHash));
            Assert.False(string.IsNullOrEmpty(f.FullContentHash));
        });

        // B. Cancel on file #1
        using (var cts1 = new CancellationTokenSource())
        {
            var probe1 = new TriggeringMetadataProvider(cts1, triggerCall: 1);
            var sw1 = Stopwatch.StartNew();
            Assert.Throws<OperationCanceledException>(() =>
                new CleanupPlanBuilder(new PathGuard(), probe1).BuildPlan(env, items, [], Recycle, Recycle, false, cancellationToken: cts1.Token));
            sw1.Stop();
            log.WriteLine($"94-item cancel@1: ms={sw1.ElapsedMilliseconds} calls={probe1.Calls}");
            Assert.Equal(1, probe1.Calls);
        }

        // C. Cancel on the very last file
        using (var ctsLast = new CancellationTokenSource())
        {
            var probeLast = new TriggeringMetadataProvider(ctsLast, triggerCall: totalFilesExpected);
            Assert.Throws<OperationCanceledException>(() =>
                new CleanupPlanBuilder(new PathGuard(), probeLast).BuildPlan(env, items, [], Recycle, Recycle, false, cancellationToken: ctsLast.Token));
            Assert.Equal(totalFilesExpected, probeLast.Calls);
        }
    }

    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    [Fact]
    public void Diagnostic_BuildRetainedDuplicateSnapshots_PropagatesCancellationInsteadOfFakeUnverified()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string d1 = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "DupA"));
        string f1 = fx.CreateFile(Path.Combine(d1, "a.bin"), 4096);
        var grp = new DuplicateGroup(new string('a', 64), 4096, 4096, [new DuplicateFileEntry(f1, 4096, DateTime.UtcNow, false)]);

        using var cts = new CancellationTokenSource();
        var probe = new TriggeringMetadataProvider(cts, triggerCall: 1);
        Assert.Throws<OperationCanceledException>(() =>
            CleanupPlanBuilder.BuildRetainedDuplicateSnapshots([grp], null, probe, cts.Token));
    }

    [Fact]
    public async Task Diagnostic_ManifestDuplicateConflict_AndCombinedSelfCheckProfiles_Truthful()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var core = typeof(CleanupExecutor).Assembly;
        string realHash = ReadOnlySelfCheckService.ComputeFileSha256(core.Location);
        string conflictManifest = Path.Combine(fx.RootTempDir, "conflict-manifest.json");
        File.WriteAllText(conflictManifest, JsonSerializer.Serialize(new
        {
            ProductVersion = core.GetName().Version!.ToString(3),
            ReadOnlyDiagnosticBuild = ProductBuildPolicy.IsReadOnlyDiagnosticBuild,
            KeyAssemblies = new[]
            {
                new { Name = "SpaceSnifferCleaner.Core.dll", Sha256 = realHash },
                new { Name = "SpaceSnifferCleaner.Core.dll", Sha256 = new string('f', 64) }
            }
        }));

        var svc = new ReadOnlySelfCheckService();
        SelfCheckRunReport conflictRun = await svc.RunAsync(new SelfCheckOptions(
            SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true, ExpectedManifestPath: conflictManifest));
        Assert.Equal("MANIFEST_DUPLICATE_CONFLICT", conflictRun.Environment.PackageManifestStatus);
        Assert.Equal(SelfCheckItemStatus.FAIL, conflictRun.Results.Single(r => r.TestId == "A01").Status);
        Assert.Equal(SelfCheckItemStatus.FAIL, conflictRun.Results.Single(r => r.TestId == "A02").Status);

        // Combined profiles: Quick + Deep + Exhaustive preserve per-profile metrics without carry-over
        SelfCheckRunReport combined = await svc.RunAsync(new SelfCheckOptions(
            SelfCheckProfile.StandardReadOnly, fx.SystemDriveRoot, IncludeDeepScan: true, IncludeExhaustiveScan: true, IsSyntheticFixture: true));
        Assert.True(combined.ScanSummary.ScanExecuted);
        Assert.Equal("Quick+Deep+Exhaustive", combined.ScanSummary.ProfileExecuted);
        Assert.NotNull(combined.ScanSummary.ProfileScans);
        Assert.Equal(["Quick", "Deep", "Exhaustive"], combined.ScanSummary.ProfileScans!.Select(p => p.Profile).ToArray());
        Assert.All(combined.ScanSummary.ProfileScans!, p => Assert.True(p.DurationMs >= 0));
        // A10 proves both pre-cancel and mid-flight cancel
        SelfCheckTestResult a10 = combined.Results.Single(r => r.TestId == "A10");
        Assert.Equal(SelfCheckItemStatus.PASS, a10.Status);
        Assert.Contains("进行中取消=True", a10.Actual);
        Assert.Contains("midFreezeCalls=1", a10.Evidence);
    }

    [Fact]
    public async Task Diagnostic_VerifyBundleZip_RejectsExtraFileDuplicateChecksumAndTamper()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var svc = new ReadOnlySelfCheckService();
        SelfCheckRunReport report = await svc.RunAsync(new SelfCheckOptions(SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true));

        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "verify_zip"));
        var exporter = new AiAcceptanceBundleExporter();
        AiAcceptanceExportResult ok = exporter.ExportAndVerify(report, outDir);
        Assert.True(ok.Succeeded, ok.ErrorMessage);

        // Verify events.jsonl does not contain contradictory "A23 ... -> NOT_RUN"
        string eventsText = ReadZipEntry(ok.ZipPath!, "events.jsonl");
        Assert.DoesNotContain("A23 验收证据导出与重新读取校验 -> NOT_RUN", eventsText);
        Assert.Contains("ExportPreCheck", eventsText);

        // 1. Extra unapproved file outside 14-file whitelist must fail
        string extraZip = Path.Combine(fx.RootTempDir, "extra.zip");
        File.Copy(ok.ZipPath!, extraZip);
        using (ZipArchive z = ZipFile.Open(extraZip, ZipArchiveMode.Update))
        {
            var e = z.CreateEntry("rogue.txt");
            using var sw = new StreamWriter(e.Open(), Encoding.UTF8);
            sw.Write("unauthorized");
        }
        AiAcceptanceBundleExporter.VerifyBundleZip(extraZip, null, out string? extraErr);
        Assert.NotNull(extraErr);
        Assert.Contains("白名单之外", extraErr);

        // 2. Tampered entry hash must fail
        string tamperZip = Path.Combine(fx.RootTempDir, "tamper.zip");
        File.Copy(ok.ZipPath!, tamperZip);
        using (ZipArchive z = ZipFile.Open(tamperZip, ZipArchiveMode.Update))
        {
            z.GetEntry("README.md")!.Delete();
            var e = z.CreateEntry("README.md");
            using var sw = new StreamWriter(e.Open(), Encoding.UTF8);
            sw.Write("tampered content");
        }
        AiAcceptanceBundleExporter.VerifyBundleZip(tamperZip, null, out string? tamperErr);
        Assert.NotNull(tamperErr);
        Assert.Contains("SHA-256", tamperErr);

        // 3. Duplicate checksum line in checksums.sha256 must fail
        string dupCkZip = Path.Combine(fx.RootTempDir, "dupck.zip");
        File.Copy(ok.ZipPath!, dupCkZip);
        using (ZipArchive z = ZipFile.Open(dupCkZip, ZipArchiveMode.Update))
        {
            string origCk;
            using (var sr = new StreamReader(z.GetEntry("checksums.sha256")!.Open(), Encoding.UTF8)) origCk = sr.ReadToEnd();
            string firstLine = origCk.Split('\n', StringSplitOptions.RemoveEmptyEntries)[0];
            z.GetEntry("checksums.sha256")!.Delete();
            var e = z.CreateEntry("checksums.sha256");
            using var sw = new StreamWriter(e.Open(), Encoding.UTF8);
            sw.Write(origCk + firstLine + "\n");
        }
        AiAcceptanceBundleExporter.VerifyBundleZip(dupCkZip, null, out string? dupErr);
        Assert.NotNull(dupErr);
        Assert.Contains("重复条目", dupErr);
    }

    [Fact]
    public void Diagnostic_UiNavigation_ReadOnlyWording_AndLongCjkConfirmationLayout() => RunSta(() =>
    {
        // 1. Fresh MainWindow: open Self-Check -> visible -> return home -> ShowEmptyHome restored
        var win = new MainWindow();
        try
        {
            var vm = Assert.IsType<MainViewModel>(win.DataContext);
            Assert.True(vm.ShowEmptyHome);
            Assert.False(vm.ShowWorkspaceTabs);

            var hdrBtn = Assert.IsType<Button>(win.FindName("HeaderSelfCheckButton"));
            var startBtn = Assert.IsType<Button>(win.FindName("StartSelfCheckButton"));
            var backBtn = Assert.IsType<Button>(win.FindName("ReturnToHomeButton"));
            win.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);

            Assert.True(hdrBtn.Command.CanExecute(null));
            hdrBtn.Command.Execute(null);
            win.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);
            Assert.True(vm.ShowWorkspaceTabs);
            Assert.False(vm.ShowEmptyHome);
            Assert.True(startBtn.IsEnabled);

            Assert.True(backBtn.Command.CanExecute(null));
            backBtn.Command.Execute(null);
            win.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);
            Assert.True(vm.ShowEmptyHome);
            Assert.False(vm.ShowWorkspaceTabs);
        }
        finally
        {
            win.Close();
        }

        // 2. Read-only vs internal wording
        var roVm = new MainViewModel(autoRefreshDrives: false, readOnlyDiagnosticMode: true);
        var intVm = new MainViewModel(autoRefreshDrives: false, readOnlyDiagnosticMode: false);
        Assert.Contains("只读诊断候选版", roVm.HomeSafetyNoticeText);
        Assert.Contains("仅只读估算", roVm.ImmediateRankingHeading);
        Assert.Contains("移至回收站", intVm.HomeSafetyNoticeText);

        // 3. Long mixed CJK + English volume label in ConfirmationDialog + safe keyboard defaults
        var dlg = new ConfirmationDialog(new ConfirmationDialogModel
        {
            TargetDriveRoot = @"C:\",
            VolumeLabel = "Customer_Workstation_System_Volume_2026_工作站系统盘",
            SelectedCount = 1,
            EstimatedReclaimBytes = 13,
            HighRiskItems = [],
            ElevationRequiredItems = [],
            IsProcessElevated = false,
            IsReadOnlyReview = true,
            IsReadOnlyDiagnosticBuild = true
        });
        try
        {
            var target = Assert.IsType<TextBlock>(dlg.FindName("TargetDriveText"));
            var size = Assert.IsType<TextBlock>(dlg.FindName("ExecutableSizeText"));
            var cancelBtn = Assert.IsType<Button>(dlg.FindName("CancelButton"));
            var confirmBtn = Assert.IsType<Button>(dlg.FindName("ConfirmButton"));

            Assert.Equal(TextWrapping.Wrap, target.TextWrapping);
            Assert.Equal(target.Text, target.ToolTip);
            Assert.Equal("13 B", size.Text);
            Assert.True(cancelBtn.IsCancel);
            Assert.False(confirmBtn.IsDefault);
            Assert.False(confirmBtn.IsEnabled);
        }
        finally
        {
            dlg.Close();
        }
    });

    [Fact]
    public async Task Diagnostic_RepeatedCancelAndReview_LeavesNoBusyLockOrStaleDialog()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = CacheDir(fx);
        for (int i = 0; i < 16; i++) fx.CreateFile(Path.Combine(dir, $"f_{i:000000}"), 2048);

        var env = Env(fx);
        var scan = await ScanAsync(env);
        var vm = CreateReadOnlyVm(fx);
        string vol = scan.Session!.Volume.CompositeId;
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", vol);
        vm.LoadReportForTest(scan, env with { VolumeId = vol });
        vm.DeselectAll();
        Assert.Single(vm.CleanupCandidates, x => x.Item.TargetPath.Equals(dir, StringComparison.OrdinalIgnoreCase)).IsSelected = true;

        int dialogs = 0;
        vm.ConfirmCleanupCallback = _ => { dialogs++; return null; };

        // Repeat cancel twice in a row using deterministic pause on file #1
        for (int round = 1; round <= 2; round++)
        {
            using var firstHit = new ManualResetEventSlim();
            using var resume = new ManualResetEventSlim();
            var pausing = new PausingOnceProvider(firstHit, resume);
            typeof(MainViewModel).GetField("_planBuilder", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
                .SetValue(vm, new CleanupPlanBuilder(new PathGuard(), pausing));

            var sw = Stopwatch.StartNew();
            Task reviewTask = vm.OpenReadOnlyPlanReviewAsync();
            Assert.True(await Task.Run(() => firstHit.Wait(TimeSpan.FromSeconds(6))));
            Assert.True(vm.CancelAndUnlockDriveCommand.CanExecute(null));
            vm.CancelAndUnlockDriveCommand.Execute(null);
            resume.Set();
            await reviewTask;
            sw.Stop();
            log.WriteLine($"cancel round {round}: elapsedMs={sw.ElapsedMilliseconds} calls={pausing.Calls} dialogs={dialogs}");

            Assert.Equal(0, dialogs);
            Assert.False(vm.IsBusy);
            Assert.True(vm.CanChangeDrive);
            Assert.Null(vm.LastReadOnlyPlan);
            Assert.Equal(0, vm.ProgressPercent);
            Assert.Equal(1, pausing.Calls);
        }

        // Subsequent normal review succeeds cleanly with 1 dialog
        typeof(MainViewModel).GetField("_planBuilder", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!
            .SetValue(vm, new CleanupPlanBuilder(new PathGuard()));
        await vm.OpenReadOnlyPlanReviewAsync();
        Assert.Equal(1, dialogs);
        Assert.NotNull(vm.LastReadOnlyPlan);
        Assert.True(vm.LastReadOnlyPlan!.IsValid);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public async Task Diagnostic_ReadOnlyBuild_BlocksLiveExecutionAndMaintainsZeroWrites()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = CacheDir(fx);
        string sampleFile = fx.CreateFile(Path.Combine(cache, "f_000001"), 2048);
        var env = Env(fx);
        var bin = new MockRecycleBinService((_, _) => throw new InvalidOperationException("recycle must not be called"));
        var cmd = new MockCommandRunner();
        var executor = new CleanupExecutor(new PathGuard(), bin, cmd,
            specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => throw new InvalidOperationException("shell must not be called"), TimeSpan.Zero, enforceReadOnlyDiagnosticMode: true),
            enforceReadOnlyDiagnosticMode: true);

        CleanupAuditReport blocked = await executor.ExecuteAsync(new CleanupExecutionRequest(
            env, [MakeCacheItem("ro-live", cache)], [], Recycle, Recycle,
            AllowPermanentFallbackForLongPaths: false,
            ExplicitHighRiskConfirmed: true,
            IsDryRun: false,
            AuditOutputDirectory: Path.Combine(fx.RootTempDir, "ro_audit")));

        Assert.Single(blocked.Items);
        Assert.Equal("BlockedReadOnlyDiagnosticBuild", blocked.Items[0].Status);
        Assert.Empty(bin.Requests);
        Assert.Empty(cmd.Invocations);
        Assert.True(File.Exists(sampleFile));
    }

    [Fact]
    public async Task Diagnostic_ManualNotes_StandardUsersPath_RoundTripSucceeds_AndDoubleRedactionIdempotent()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "vol-users-rt");
        SelfCheckRunReport? run = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(run);

        string marker = "UsrRt" + Guid.NewGuid().ToString("N")[..8];
        string userNote = $@"失败路径 C:\Users\Client{marker}\Desktop\报表_{marker}.xlsx 需核对";
        string once = DiagnosticPrivacySanitizer.RedactFreeText(userNote);
        string twice = DiagnosticPrivacySanitizer.RedactFreeText(once);
        Assert.Equal(once, twice);
        Assert.DoesNotContain(marker, once, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(DiagnosticPrivacySanitizer.FindPrivacyViolations(once));

        vm.ManualChecklist[0].Status = ManualCheckStatus.Abnormal;
        vm.ManualChecklist[0].Note = userNote;

        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "users_rt_out"));
        AiAcceptanceExportResult res = vm.ExportAiAcceptanceBundleToDirectory(outDir);
        Assert.True(res.Succeeded, res.ErrorMessage);
        Assert.True(res.RoundTripVerified);
        Assert.True(res.PrivacyAudit!.Shareable);
        string manualMd = ReadZipEntry(res.ZipPath!, "manual-checklist.md");
        Assert.DoesNotContain(marker, manualMd, StringComparison.OrdinalIgnoreCase);
        Assert.Contains("<已脱敏用户>", manualMd, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("sys_traversal", @"C:\Windows\Temp\..\..\Users\Alice\{M}.docx")]
    [InlineData("public_docs", @"C:\Users\Public\Documents\{M}.docx")]
    [InlineData("public_traversal", @"C:\Users\Public\..\Alice\{M}.docx")]
    [InlineData("default_traversal", @"C:\Users\Default\..\Bob\Tax_{M}.xlsx")]
    [InlineData("extended_unc", @"\\?\UNC\filesrv\share\{M}.docx")]
    [InlineData("json_extended_unc", @"\\\\?\\UNC\\filesrv\\share\\{M}.docx")]
    [InlineData("file_uri_unc", @"file://filesrv/share/{M}.docx")]
    [InlineData("forged_placeholder_prefix", @"D:\Secret{M}\<已脱敏路径>")]
    [InlineData("relative_desktop_zh", @"检查 桌面\客户报价_{M}.xlsx 正常")]
    [InlineData("relative_desktop_en", @"Desktop\Work (2026)\client_{M}.docx")]
    [InlineData("relative_docs_slash", @"Documents/2026/tax_{M}.pdf")]
    [InlineData("relative_wechat", @"WeChat Files\wxid_{M}\FileStorage\msg.db")]
    [InlineData("leading_slash_desktop", @"\Desktop\{M}.xlsx")]
    public void Diagnostic_PrivacyViolations_BlocksTraversalPublicDocsExtendedUncAndFileUri(string variant, string template)
    {
        string marker = "Adv" + Guid.NewGuid().ToString("N")[..8];
        string raw = template.Replace("{M}", marker, StringComparison.Ordinal);

        IReadOnlyList<string> rawViolations = DiagnosticPrivacySanitizer.FindPrivacyViolations(raw);
        log.WriteLine($"variant={variant} rawViolations=[{string.Join(",", rawViolations)}]");
        Assert.NotEmpty(rawViolations);

        if (variant == "sys_traversal")
        {
            Assert.False(DiagnosticPrivacySanitizer.IsSystemInstallOrOsPath(raw));
        }

        string redacted = DiagnosticPrivacySanitizer.RedactFreeText(raw);
        log.WriteLine($"variant={variant} redacted='{redacted}'");
        Assert.DoesNotContain(marker, redacted, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(DiagnosticPrivacySanitizer.FindPrivacyViolations(redacted));
        Assert.Equal(redacted, DiagnosticPrivacySanitizer.RedactFreeText(redacted));
    }

    [Fact]
    public async Task Diagnostic_RefreshDrives_RemovedTargetFallback_ClearsScanSelfCheckAndExportOverride()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = CacheDir(fx);
        fx.CreateFile(Path.Combine(dir, "f_000001"), 1024);
        var env = Env(fx);
        var scan = await ScanAsync(env);

        var present = DriveInfo.GetDrives().Select(d => char.ToUpperInvariant(d.Name[0])).ToHashSet();
        char absentLetter = "ZYXWVUTSRQPONMLKJIHGFED".First(c => !present.Contains(c));

        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive($"{absentLetter}:\\", absentLetter.ToString(), "usb-removed-vol");
        vm.LoadReportForTest(scan, env with { VolumeId = "usb-removed-vol" });
        SelfCheckRunReport? run = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(run);

        string cust1ExportDir = Path.Combine(fx.RootTempDir, "cust1_export_override");
        vm.SelfCheckExportFolderOverride = cust1ExportDir;
        vm.ManualChecklist[4].Status = ManualCheckStatus.Abnormal;
        vm.ManualChecklist[4].Note = "RemovedDriveCustomerNote";

        // RefreshDrives() discovers absent drive is gone and falls back to an available ready drive (e.g. C:\)
        vm.RefreshDrives();

        Assert.NotNull(vm.SelectedDrive);
        Assert.NotEqual($"{absentLetter}:\\", vm.SelectedDrive!.DriveRoot, StringComparer.OrdinalIgnoreCase);
        Assert.False(vm.HasReport);
        Assert.Null(vm.LastSelfCheckReport);
        Assert.Null(vm.SelfCheckExportFolderOverride);
        Assert.All(vm.ManualChecklist, m =>
        {
            Assert.Equal(ManualCheckStatus.Unchecked, m.Status);
            Assert.Equal(string.Empty, m.Note);
        });
        Assert.NotEmpty(vm.SelfCheckSessionHistory);
    }

    [Fact]
    public async Task Diagnostic_SelfCheckA11_NonAclSkippedRegionsOnly_MustRemainManualRequired()
    {
        using var fx = new SyntheticWorkspaceFixture();
        // Create System Volume Information folder in disposable fixture root so VolumeInventoryEngine logs SystemProtectedRoot
        // (SkippedRegionCount > 0 while AccessDeniedCount == 0).
        fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "System Volume Information"));
        fx.CreateFile(Path.Combine(fx.SystemDriveRoot, "probe.txt"), 64);
        var svc = new ReadOnlySelfCheckService();
        SelfCheckRunReport report = await svc.RunAsync(new SelfCheckOptions(
            SelfCheckProfile.Basic,
            fx.SystemDriveRoot,
            IncludeDeepScan: true,
            IsSyntheticFixture: false));

        SelfCheckTestResult a11 = Assert.Single(report.Results, r => r.TestId == "A11");
        log.WriteLine($"A11={a11.Status} actual={a11.Actual} denied={report.Performance.AccessDeniedCount} skipped={report.ScanSummary.SkippedRegionCount} files={report.ScanSummary.ScannedFileCount}");
        Assert.True(report.ScanSummary.SkippedRegionCount.GetValueOrDefault() > 0, "Expected at least one non-ACL skipped region (SystemProtectedRoot)");
        Assert.Equal(0, report.Performance.AccessDeniedCount.GetValueOrDefault());
        Assert.Equal(SelfCheckItemStatus.MANUAL_REQUIRED, a11.Status);
    }

    [Fact]
    public async Task Diagnostic_InteractiveExport_ManualNotesPreview_DeclineKeepsDraft_ConfirmExports_AndNoCallbackFailsClosed()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "vol-interactive-preview");
        SelfCheckRunReport? run = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(run);

        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "interactive_preview_out"));
        vm.SelfCheckExportFolderOverride = outDir;

        string secret = "Priv" + Guid.NewGuid().ToString("N")[..8];
        string originalNote0 = $@"客户路径 D:\客户（2026）\财务_{secret}.docx 邮箱 {secret}@corp.invalid";
        vm.ManualChecklist[0].Status = ManualCheckStatus.Abnormal;
        vm.ManualChecklist[0].Note = originalNote0;
        vm.ManualChecklist[1].Status = ManualCheckStatus.Normal;
        vm.ManualChecklist[1].Note = "150% DPI 检查正常";

        // 1. Fail-closed when non-empty notes exist and no confirmation callback is wired
        string? errTitle = null;
        string? errMsg = null;
        vm.ConfirmManualNotesShareCallback = null;
        vm.NotifyErrorCallback = (t, m) => { errTitle = t; errMsg = m; };
        vm.ExportAiAcceptanceBundleCommand.Execute(null);

        Assert.Empty(Directory.GetFiles(outDir, "*.zip"));
        Assert.Null(vm.LastAcceptanceZipPath);
        Assert.Same(run, vm.LastSelfCheckReport);
        Assert.Equal(originalNote0, vm.ManualChecklist[0].Note);
        Assert.NotNull(errTitle);
        Assert.Contains("预览", errMsg!);

        // 2. Callback wired, user declines -> abort without writing ZIP, preserve local draft and report
        string? previewTitle = null;
        string? previewBody = null;
        int confirmCalls = 0;
        vm.ConfirmManualNotesShareCallback = (t, m) =>
        {
            confirmCalls++;
            previewTitle = t;
            previewBody = m;
            return false;
        };
        vm.ExportAiAcceptanceBundleCommand.Execute(null);

        Assert.Equal(1, confirmCalls);
        Assert.NotNull(previewTitle);
        Assert.NotNull(previewBody);
        Assert.Contains("M01 [已自动脱敏]", previewBody!, StringComparison.Ordinal);
        Assert.Contains("M02 [原样保留]：150% DPI 检查正常", previewBody!, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, previewBody!, StringComparison.OrdinalIgnoreCase);
        Assert.Empty(Directory.GetFiles(outDir, "*.zip"));
        Assert.Null(vm.LastAcceptanceZipPath);
        Assert.Same(run, vm.LastSelfCheckReport);
        Assert.Equal(originalNote0, vm.ManualChecklist[0].Note);
        Assert.Contains("已保留", vm.SelfCheckStatusText);

        // 3. User revises local draft and confirms -> exports verified shareable ZIP with zero leaks
        vm.ManualChecklist[0].Note = "已清除客户路径，仅保留布局核对结论";
        string? infoTitle = null;
        string? infoMsg = null;
        vm.NotifyInfoCallback = (t, m) => { infoTitle = t; infoMsg = m; };
        vm.ConfirmManualNotesShareCallback = (t, m) =>
        {
            confirmCalls++;
            previewBody = m;
            return true;
        };
        vm.ExportAiAcceptanceBundleCommand.Execute(null);

        Assert.Equal(2, confirmCalls);
        Assert.Contains("M01 [原样保留]：已清除客户路径，仅保留布局核对结论", previewBody!, StringComparison.Ordinal);
        Assert.NotNull(vm.LastAcceptanceZipPath);
        Assert.True(File.Exists(vm.LastAcceptanceZipPath));
        Assert.NotNull(infoTitle);
        Assert.Contains("已生成", infoMsg!);

        string manualMd = ReadZipEntry(vm.LastAcceptanceZipPath!, "manual-checklist.md");
        Assert.Contains("已清除客户路径，仅保留布局核对结论", manualMd, StringComparison.Ordinal);
        Assert.Contains("150% DPI 检查正常", manualMd, StringComparison.Ordinal);
        Assert.DoesNotContain(secret, manualMd, StringComparison.OrdinalIgnoreCase);

        using (JsonDocument pDoc = JsonDocument.Parse(ReadZipEntry(vm.LastAcceptanceZipPath!, "privacy-check.json")))
        {
            Assert.True(pDoc.RootElement.GetProperty("passed").GetBoolean());
            Assert.True(pDoc.RootElement.GetProperty("shareable").GetBoolean());
            Assert.Equal(0, pDoc.RootElement.GetProperty("violationCount").GetInt32());
        }

        // 4. Empty manual notes bypass manual-note confirmation and export cleanly
        vm.ManualChecklist[0].Note = string.Empty;
        vm.ManualChecklist[1].Note = string.Empty;
        int emptyConfirmCalls = 0;
        vm.ConfirmManualNotesShareCallback = (_, _) => { emptyConfirmCalls++; return false; };
        vm.ExportAiAcceptanceBundleCommand.Execute(null);
        Assert.Equal(0, emptyConfirmCalls);
        Assert.Equal(2, Directory.GetFiles(outDir, "*.zip").Length);

        // 5. Real MainWindow wires ConfirmManualNotesShareCallback & scrollable preview dialog in STA (12 long notes + phone/ID warning)
        for (int i = 0; i < vm.ManualChecklist.Count; i++)
        {
            vm.ManualChecklist[i].Note = i == 0
                ? "客户联系电话 13812345678 反馈卡顿，另有证件号 110101199001011234"
                : $"第{i + 1}项说明：" + new string('测', 260);
        }
        var previewItems = vm.PreviewRedactedManualChecklist().Where(p => !string.IsNullOrWhiteSpace(p.OriginalNote)).ToArray();
        string longPreview = vm.BuildManualNotesSharePreviewMessage(previewItems);
        Assert.Contains("[含疑似电话/证件号码，建议核对或清除]", longPreview, StringComparison.Ordinal);
        Assert.Contains("M01", longPreview, StringComparison.Ordinal);
        Assert.Contains("M12", longPreview, StringComparison.Ordinal);

        // Benign CJK prose slash (文档/图片) must NOT trigger false positive privacy violation
        const string benignProse = "打开桌面设置和文档/图片保护均正常，150% DPI 无遮挡";
        Assert.Empty(DiagnosticPrivacySanitizer.FindPrivacyViolations(benignProse));
        Assert.Equal(benignProse, DiagnosticPrivacySanitizer.RedactFreeText(benignProse));

        RunSta(() =>
        {
            var win = new MainWindow();
            try
            {
                var winVm = Assert.IsType<MainViewModel>(win.DataContext);
                Assert.NotNull(winVm.ConfirmManualNotesShareCallback);

                Window previewDialog = MainWindow.CreateManualNotesSharePreviewDialog(win, "分享前人工备注脱敏预览确认", longPreview);
                Assert.True(previewDialog.Height <= 520 && previewDialog.MaxHeight <= 520,
                    $"Preview dialog must fit high-DPI / 1040x680 viewport, got Height={previewDialog.Height}, MaxHeight={previewDialog.MaxHeight}");
                var grid = Assert.IsType<System.Windows.Controls.Grid>(previewDialog.Content);
                var box = grid.Children.OfType<System.Windows.Controls.TextBox>().Single();
                Assert.True(box.IsReadOnly);
                Assert.Equal(System.Windows.Controls.ScrollBarVisibility.Auto, box.VerticalScrollBarVisibility);
                Assert.Equal(System.Windows.TextWrapping.Wrap, box.TextWrapping);
                Assert.Contains("M12", box.Text, StringComparison.Ordinal);

                var buttons = grid.Children.OfType<System.Windows.Controls.StackPanel>().Single()
                    .Children.OfType<System.Windows.Controls.Button>().ToArray();
                var declineBtn = Assert.Single(buttons, b => b.Name == "DeclineShareButton");
                var approveBtn = Assert.Single(buttons, b => b.Name == "ApproveShareButton");
                Assert.True(declineBtn.IsCancel);
                Assert.False(declineBtn.IsDefault);
                Assert.False(approveBtn.IsDefault);
            }
            finally
            {
                win.Close();
            }
        });
    }

    [Fact]
    public async Task Diagnostic_LargeBatch94Items_FullViewModelLatencyAndRepeatedCancelBenchmark()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var env = Env(fx);
        var items = new List<ScanCandidateItem>(94);

        string userDataRoot = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data"));
        // Item 0: Single 5 MiB large file (> 4 MiB full-hash threshold)
        string largeDir = fx.EnsureDir(Path.Combine(userDataRoot, "Default", "Cache"));
        fx.CreateFile(Path.Combine(largeDir, "f_000001"), 5 * 1024 * 1024);
        items.Add(MakeCacheItem("large-0", largeDir, 5 * 1024 * 1024));

        // Items 1..93: Deep nested tree (a/b/c/d/e) + many small files (total 207 files across 94 targets)
        int totalFilesExpected = 1;
        for (int i = 1; i < 94; i++)
        {
            string profileCache = fx.EnsureDir(Path.Combine(userDataRoot, $"Profile {i:00}", "Cache"));
            string fileDir = i == 1
                ? fx.EnsureDir(Path.Combine(profileCache, "a", "b", "c", "d", "e"))
                : profileCache;
            int filesHere = (i <= 5) ? 6 : 2;
            for (int f = 0; f < filesHere; f++)
            {
                fx.CreateFile(Path.Combine(fileDir, $"f_{f:000000}"), 1024);
                totalFilesExpected++;
            }
            items.Add(MakeCacheItem($"batch-{i}", profileCache, filesHere * 1024));
        }

        ScanReport baseScan = await ScanAsync(env);
        string volId = baseScan.Session!.Volume.CompositeId;
        ScanReport syntheticScan = baseScan with { CleanupCandidates = items };

        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", volId);
        vm.LoadReportForTest(syntheticScan, env with { VolumeId = volId });
        foreach (var row in vm.CleanupCandidates) row.IsSelected = true;
        Assert.Equal(94, vm.CleanupCandidates.Count(c => c.IsSelected));

        int dialogCount = 0;
        vm.ConfirmCleanupCallback = _ => { dialogCount++; return null; };

        var planBuilderField = typeof(MainViewModel).GetField("_planBuilder", System.Reflection.BindingFlags.NonPublic | System.Reflection.BindingFlags.Instance)!;

        // Scenario 1: Pre-cancel (token already canceled before BuildPlan starts)
        using (var preCts = new CancellationTokenSource())
        {
            preCts.Cancel();
            var preProbe = new TriggeringMetadataProvider(preCts, triggerCall: int.MaxValue);
            var preSw = Stopwatch.StartNew();
            Assert.Throws<OperationCanceledException>(() =>
                new CleanupPlanBuilder(new PathGuard(), preProbe).BuildPlan(env, items, [], Recycle, Recycle, false, cancellationToken: preCts.Token));
            preSw.Stop();
            log.WriteLine($"BENCH_PRE_CANCEL|items=94|expectedFiles={totalFilesExpected}|stopMs={preSw.Elapsed.TotalMilliseconds:F2}|metaCalls={preProbe.Calls}|dialogs=0|residual=false");
            Assert.Equal(0, preProbe.Calls);
        }

        // Helper to measure interactive cancel at a specific file call index through MainViewModel
        async Task RunInteractiveCancelAtAsync(string tag, int pauseAtCall)
        {
            using var hit = new ManualResetEventSlim();
            using var resume = new ManualResetEventSlim();
            var provider = new PausingAtCallProvider(pauseAtCall, hit, resume);
            planBuilderField.SetValue(vm, new CleanupPlanBuilder(new PathGuard(), provider));

            double? uiFeedbackMs = null;
            double? unlockMs = null;
            var clickSw = new Stopwatch();
            void OnPropChanged(object? sender, System.ComponentModel.PropertyChangedEventArgs e)
            {
                if (!clickSw.IsRunning) return;
                if (uiFeedbackMs == null && e.PropertyName == nameof(MainViewModel.StatusMessage) && vm.StatusMessage.Contains("取消", StringComparison.Ordinal))
                {
                    uiFeedbackMs = clickSw.Elapsed.TotalMilliseconds;
                }
                if (unlockMs == null && !vm.IsBusy && vm.CanChangeDrive)
                {
                    unlockMs = clickSw.Elapsed.TotalMilliseconds;
                }
            }

            vm.PropertyChanged += OnPropChanged;
            try
            {
                Task reviewTask = vm.OpenReadOnlyPlanReviewAsync();
                Assert.True(await Task.Run(() => hit.Wait(TimeSpan.FromSeconds(10))), $"Timed out waiting for pauseAtCall={pauseAtCall}");
                Assert.True(vm.IsBusy);
                Assert.False(vm.CanChangeDrive);
                string stageAtCancel = vm.StatusMessage;

                clickSw.Start();
                vm.CancelAndUnlockDriveCommand.Execute(null);
                if (uiFeedbackMs == null && vm.StatusMessage.Contains("取消", StringComparison.Ordinal))
                {
                    uiFeedbackMs = clickSw.Elapsed.TotalMilliseconds;
                }
                resume.Set();
                await reviewTask;
                clickSw.Stop();
                double stopMs = clickSw.Elapsed.TotalMilliseconds;
                unlockMs ??= stopMs;

                int callsAtStop = provider.Calls;
                await Task.Delay(50);
                bool residualWork = provider.Calls != callsAtStop || vm.IsBusy || vm.LastReadOnlyPlan != null;

                log.WriteLine($"BENCH_{tag}|items=94|pauseAt={pauseAtCall}|uiFeedbackMs={uiFeedbackMs:F2}|stopMs={stopMs:F2}|unlockMs={unlockMs:F2}|metaCalls={callsAtStop}/{totalFilesExpected}|stage={stageAtCancel}|dialogs={dialogCount}|residual={residualWork}");

                Assert.Equal(0, dialogCount);
                Assert.False(vm.IsBusy);
                Assert.True(vm.CanChangeDrive);
                Assert.Null(vm.LastReadOnlyPlan);
                Assert.Equal(0, vm.ProgressPercent);
                Assert.Equal(pauseAtCall, callsAtStop);
                Assert.False(residualWork);
            }
            finally
            {
                vm.PropertyChanged -= OnPropChanged;
            }
        }

        // Scenario 2: Mid-flight cancel at file #1 (the 5 MiB file)
        await RunInteractiveCancelAtAsync("MID_CANCEL_FIRST", pauseAtCall: 1);

        // Scenario 3: Mid-flight cancel at the very last file (file #207)
        await RunInteractiveCancelAtAsync("MID_CANCEL_LAST", pauseAtCall: totalFilesExpected);

        // Scenario 4: Repeated mid-flight cancel (#2 consecutive)
        await RunInteractiveCancelAtAsync("REPEAT_CANCEL_2", pauseAtCall: 1);

        // Scenario 5: Full 94-item freeze + review recovery after repeated cancels
        planBuilderField.SetValue(vm, new CleanupPlanBuilder(new PathGuard()));
        var fullSw = Stopwatch.StartNew();
        await vm.OpenReadOnlyPlanReviewAsync();
        fullSw.Stop();

        Assert.Equal(1, dialogCount);
        Assert.NotNull(vm.LastReadOnlyPlan);
        Assert.True(vm.LastReadOnlyPlan!.IsValid);
        int frozenFiles = vm.LastReadOnlyPlan.Items.Sum(x => x.ExpandedFiles.Count);
        Assert.Equal(totalFilesExpected, frozenFiles);
        Assert.False(vm.IsBusy);
        Assert.True(vm.CanChangeDrive);
        log.WriteLine($"BENCH_FULL_FREEZE|items=94|frozenFiles={frozenFiles}|elapsedMs={fullSw.Elapsed.TotalMilliseconds:F2}|dialogs={dialogCount}|valid={vm.LastReadOnlyPlan.IsValid}|residual=false");
    }

    private sealed class PausingAtCallProvider(int pauseAtCall, ManualResetEventSlim hit, ManualResetEventSlim resume) : IFileMetadataProvider
    {
        private readonly WindowsFileMetadataProvider _inner = new();
        public int Calls;
        public IEnumerable<string> EnumerateDirectories(string path) => _inner.EnumerateDirectories(path);
        public IEnumerable<string> EnumerateFiles(string path) => _inner.EnumerateFiles(path);
        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            if (Interlocked.Increment(ref Calls) == pauseAtCall)
            {
                hit.Set();
                if (!resume.Wait(TimeSpan.FromSeconds(10))) throw new TimeoutException("Pause wait timed out");
            }
            return _inner.GetFileMetadata(path, isDirectory);
        }
    }

    private sealed class PausingOnceProvider(ManualResetEventSlim firstHit, ManualResetEventSlim resume) : IFileMetadataProvider
    {
        private readonly WindowsFileMetadataProvider _inner = new();
        public int Calls;
        public IEnumerable<string> EnumerateDirectories(string path) => _inner.EnumerateDirectories(path);
        public IEnumerable<string> EnumerateFiles(string path) => _inner.EnumerateFiles(path);
        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            if (Interlocked.Increment(ref Calls) == 1)
            {
                firstHit.Set();
                if (!resume.Wait(TimeSpan.FromSeconds(8))) throw new TimeoutException("Pause wait timed out");
            }
            return _inner.GetFileMetadata(path, isDirectory);
        }
    }
}
