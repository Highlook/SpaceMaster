using System.Globalization;
using System.IO;
using System.IO.Compression;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Controls.Primitives;
using System.Windows.Media;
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

// Comprehensive v2.5.4 remediation verification, randomized privacy matrix, concurrency/cancel stress,
// share-preview snapshot consistency, GUI missing-target guard, and self-check truthfulness tests.
// Uses isolated disposable fixtures, random synthetic markers, and recording mocks only.
public sealed class V254RemediationRound2Tests(ITestOutputHelper log)
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;

    private static string RandToken(string prefix = "Tok") =>
        prefix + Guid.NewGuid().ToString("N")[..10];

    private static string CacheDir(SyntheticWorkspaceFixture fx) =>
        fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));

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

    private static MainViewModel CreateReadOnlyVm(SyntheticWorkspaceFixture fx, string? initialDriveArg = null, bool autoRefreshDrives = false) =>
        new(initialDriveArg: initialDriveArg,
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            autoRefreshDrives: autoRefreshDrives,
            auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit"),
            readOnlyDiagnosticMode: true);

    private static ScanCandidateItem MakeCacheItem(string path) =>
        new("c1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", path, null, 2048,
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

    [Fact]
    public async Task Diagnostic_R1R2_RandomizedPrivacyMatrix_ReportsAndZipAndIdempotency()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = CacheDir(fx);
        fx.CreateFile(Path.Combine(cache, "f_000001"), 2048);
        var env = Env(fx);
        var scan = await ScanAsync(env);
        var bin = new MockRecycleBinService((_, _) => throw new InvalidOperationException("no recycle"));
        var cmd = new MockCommandRunner();
        var executor = new CleanupExecutor(new PathGuard(), bin, cmd,
            specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => false, TimeSpan.Zero, enforceReadOnlyDiagnosticMode: true),
            enforceReadOnlyDiagnosticMode: true);
        CleanupAuditReport dry = await executor.ExecuteAsync(new(env, [MakeCacheItem(cache)], [], Recycle, Recycle, false, false, true, Path.Combine(fx.RootTempDir, "trial")));

        string user = RandToken("Usr");
        string dir = RandToken("CustDir");
        string file = RandToken("Doc");
        string mail = RandToken("Mail");
        string ultraLongSub = string.Join("\\", Enumerable.Range(1, 14).Select(i => $"层级_{i}_{RandToken("Seg")}"));

        (string Name, string Payload, string[] SensitiveTokens)[] matrix =
        [
            ("email_trailing_period", $"Please reply to {mail}@example.invalid.", [mail]),
            ("email_double_period_cjk", $"请联系（{mail}.vip+01@sub.corp.invalid.），尽快处理。", [mail]),
            ("cjk_comma_spaces", $@"读取 D:\{dir} (2026)\合同，  终稿 {file}.pdf，请确认", [dir, file]),
            ("cjk_fullwidth_colon_bang", $@"失败 D:\{dir}\报价：重要！客户 {file}.xlsx", [dir, file]),
            ("unbalanced_numbered_paren", $@"打开 E:\{dir}\1) 终稿 {file}.docx 异常", [dir, file]),
            ("backtick_folder_and_file", $@"目录 D:\{dir}\版本`2\汇报`终版 {file}.docx", [dir, file]),
            ("markdown_backtick_wrapped", $@"路径 `D:\{dir}\版本`2\{file}.pdf` 需核对", [dir, file]),
            ("volume_guid_root_file", $@"卷 \\?\Volume{{a1b2c3d4-1111-2222-3333-444455556666}}\{file}.pdf", ["a1b2c3d4", file]),
            ("volume_guid_nested_cjk", $@"卷 \\?\Volume{{a1b2c3d4-1111-2222-3333-444455556666}}\{dir}\合同，终稿 {file}.pdf", ["a1b2c3d4", dir, file]),
            ("volume_guid_json_escaped", $@"\\\\?\\Volume{{b2c3d4e5-1111-2222-3333-444455556666}}\\{dir}\\{file}.pdf", ["b2c3d4e5", dir, file]),
            ("extended_drive_path", $@"长路径 \\?\D:\{dir}\子目录\{file}.pptx", [dir, file]),
            ("globalroot_device_path", $@"设备 \\?\GLOBALROOT\Device\HarddiskVolume3\Users\{user}\Desktop\{file}.pdf", [user, file]),
            ("unc_cjk_comma_spaces", $@"共享 \\filesrv01\Share\{dir}\资料，终稿 {file}.pdf", [dir, file]),
            ("extended_unc_backtick", $@"扩展共享 \\?\UNC\filesrv01\Share\版本`2\{file}.docx", [file]),
            ("multi_sensitive_one_line", $@"用户 C:\Users\{user}\Documents\{file}.pdf 与 \\nas\dept\{dir} 邮箱 {mail}@corp.invalid.", [user, dir, file, mail]),
            ("ultra_long_path", $@"D:\{dir}\{ultraLongSub}\{file}.pdf", [dir, file]),
            ("nested_cjk_brackets", $@"错误（（D:\客户（2026（终版））\{dir}\合同【{file}】.pdf））", [dir, file]),
            ("dot_before_cjk_comma", $@"读取失败：D:\{dir}\v2.0a，终稿 {file}.pdf", [dir, file]),
            ("mr_dot_before_cjk_comma", $@"读取失败：D:\{dir}\Mr.Zhang，合同 {file}.pdf", [dir, file]),
            ("dot_before_rparen_space", $@"打开 E:\{dir}\1.2a) 终稿 {file}.docx 异常", [dir, file]),
            ("markdown_backtick_internal_space", $@"路径 `D:\{dir}\版本`2 终稿 {file}.pdf` 需核对", [dir, file]),
            ("markdown_backtick_trailing_space", $@"路径 `D:\{dir}\版本` 终稿 {file}.pdf` 需核对", [dir, file]),
            ("email_trailing_hyphen", $"联系 {mail}@example.invalid-已核对", [mail]),
            ("email_trailing_underscore", $"联系 {mail}@example.invalid_bak", [mail]),
            ("email_punycode_tld", $"联系 {mail}@example.xn--fiqs8s.", [mail, "fiqs8s"]),
            ("nt_objmgr_unc", $@"访问 \??\UNC\filesrv01\Share\{dir}\{file}.pdf", [dir, file]),
            ("nt_objmgr_volguid", $@"访问 \??\Volume{{a1b2c3d4-1111-2222-3333-444455556666}}\{dir}\{file}.pdf", ["a1b2c3d4", dir, file]),
            ("nt_objmgr_drive", $@"访问 \??\D:\{dir}\{file}.pdf", [dir, file]),
            ("cn_curly_quotes_wrapped", $"读取“D:\\{dir}\\合同 {file}.pdf”失败，请重试", [dir, file])
        ];

        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "vol-matrix");
        SelfCheckRunReport? run = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(run);

        foreach (var entry in matrix)
        {
            // 1. FreeText idempotency (1x, 2x, 3x)
            string r1 = DiagnosticPrivacySanitizer.RedactFreeText(entry.Payload);
            string r2 = DiagnosticPrivacySanitizer.RedactFreeText(r1);
            string r3 = DiagnosticPrivacySanitizer.RedactFreeText(r2);
            Assert.Equal(r1, r2);
            Assert.Equal(r2, r3);
            foreach (string tok in entry.SensitiveTokens)
            {
                Assert.DoesNotContain(tok, r1, StringComparison.OrdinalIgnoreCase);
            }
            Assert.Empty(DiagnosticPrivacySanitizer.FindPrivacyViolations(r1));
            Assert.Empty(DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks(r1, includeStrictFilenameCheck: true));

            // 2. Default technical JSON & client Markdown + explicit local mode preservation
            CleanupAuditReport sample = dry with { RecoveryGuidance = [entry.Payload] };
            string techJson = DiagnosticReportExporter.ExportTechnicalJson(scan, sample, redactPersonalInfo: true);
            string clientMd = DiagnosticReportExporter.ExportClientMarkdown(scan, sample, redactPersonalInfo: true);
            string explicitLocal = DiagnosticReportExporter.ExportTechnicalJson(scan, sample, redactPersonalInfo: false);

            using JsonDocument doc = JsonDocument.Parse(techJson);
            string guidanceOut = doc.RootElement.GetProperty("AuditReport").GetProperty("RecoveryGuidance")[0].GetString()!;
            foreach (string tok in entry.SensitiveTokens)
            {
                Assert.DoesNotContain(tok, guidanceOut, StringComparison.OrdinalIgnoreCase);
                Assert.DoesNotContain(tok, clientMd, StringComparison.OrdinalIgnoreCase);
                Assert.Contains(tok, explicitLocal, StringComparison.OrdinalIgnoreCase);
            }
        }

        // 3. Multi-entry interactive ZIP export with 12 simultaneous diverse sensitive notes -> all redacted, verified, shareable
        for (int i = 0; i < vm.ManualChecklist.Count; i++)
        {
            vm.ManualChecklist[i].Status = ManualCheckStatus.Abnormal;
            vm.ManualChecklist[i].Note = matrix[i].Payload;
        }
        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "matrix_zip"));
        vm.SelfCheckExportFolderOverride = outDir;
        vm.ConfirmManualNotesShareCallback = (_, _) => true;
        vm.ExportAiAcceptanceBundleCommand.Execute(null);

        Assert.NotNull(vm.LastAcceptanceZipPath);
        string manualMd = ReadZipEntry(vm.LastAcceptanceZipPath!, "manual-checklist.md");
        foreach (string tok in new[] { user, dir, file, mail })
        {
            Assert.DoesNotContain(tok, manualMd, StringComparison.OrdinalIgnoreCase);
        }
        using (JsonDocument pDoc = JsonDocument.Parse(ReadZipEntry(vm.LastAcceptanceZipPath!, "privacy-check.json")))
        {
            Assert.True(pDoc.RootElement.GetProperty("passed").GetBoolean());
            Assert.True(pDoc.RootElement.GetProperty("shareable").GetBoolean());
            Assert.Contains("INDEPENDENT_SECONDARY_RESIDUAL_AUDIT",
                pDoc.RootElement.GetProperty("checkedPatterns").EnumerateArray().Select(e => e.GetString()).ToArray());
        }

        log.WriteLine($"Verified {matrix.Length} randomized privacy matrix scenarios across FreeText, JSON, Markdown, and verified ZIP.");
    }

    [Fact]
    public async Task Diagnostic_R2_IndependentSecondaryAudit_CatchesGluedTailsDanglingFragmentsAndBarePersonalFilenames()
    {
        // Direct tests of independent secondary verifier (decoupled from primary scanner)
        Assert.Contains("SECONDARY_RESIDUAL_PLACEHOLDER_TAIL",
            DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks("<已脱敏卷标识>Archive\\secret.pdf"));
        Assert.Contains("SECONDARY_RESIDUAL_PLACEHOLDER_TAIL",
            DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks("<已脱敏路径>`2\\secret.docx"));
        Assert.Contains("SECONDARY_RESIDUAL_PATH_FRAGMENT",
            DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks("残留 Archive\\secret.txt"));
        Assert.Contains("SECONDARY_RESIDUAL_EMAIL",
            DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks("Contact foo@bar.invalid."));
        Assert.Contains("SECONDARY_RESIDUAL_PERSONAL_FILENAME",
            DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks("备注提到 税务报表_2026.xlsx"));

        // Secondary audit must NOT let safe OS paths swallow adjacent relative paths or prose-separated fragments
        Assert.Contains("SECONDARY_RESIDUAL_PATH_FRAGMENT",
            DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks(@"C:\Windows\System32\cmd.exe 以及 Archive\QaSecret123.txt"));
        Assert.Contains("SECONDARY_RESIDUAL_PATH_FRAGMENT",
            DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks(@"C:\Program Files (x86)\Vendor\tool.exe and SecretDir\QaSecret123.log"));

        // Safe OS paths, bare drive root + prose, Chinese curly-quoted paths, and benign prose must NOT corrupt or false-positive
        Assert.Empty(DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks(@"C:\Program Files (x86)\Vendor\tool.exe 与 C:\Windows\System32\cmd.exe"));
        Assert.Empty(DiagnosticPrivacySanitizer.FindIndependentResidualPrivacyRisks("诊断编号 QA-2026-001，文档/图片保护正常，150% DPI 无遮挡"));
        Assert.Equal(@"目标磁盘 C:\ 空间不足，请清理", DiagnosticPrivacySanitizer.RedactFreeText(@"目标磁盘 C:\ 空间不足，请清理"));
        string quotedOut = DiagnosticPrivacySanitizer.RedactFreeText("读取“D:\\客户\\合同 QaTok99.pdf”失败，请重试");
        Assert.Contains("失败，请重试", quotedOut, StringComparison.Ordinal);
        Assert.DoesNotContain("QaTok99", quotedOut, StringComparison.Ordinal);

        // End-to-end: bare personal filename in manual note MUST block shareable ZIP and keep local draft
        using var fx = new SyntheticWorkspaceFixture();
        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "vol-bare-file");
        SelfCheckRunReport? run = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(run);

        string bareFile = $"客户清单_{RandToken()}.xlsx";
        vm.ManualChecklist[4].Status = ManualCheckStatus.Abnormal;
        vm.ManualChecklist[4].Note = $"人工观察到 {bareFile} 存在";
        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "blocked_bare"));
        vm.SelfCheckExportFolderOverride = outDir;
        vm.ConfirmManualNotesShareCallback = (_, _) => true;
        vm.ExportAiAcceptanceBundleCommand.Execute(null);

        Assert.Null(vm.LastAcceptanceZipPath);
        Assert.Empty(Directory.GetFiles(outDir, "*.zip"));
        Assert.Contains(bareFile, vm.ManualChecklist[4].Note);
    }

    [Theory]
    [InlineData(240)]
    [InlineData(241)]
    [InlineData(260)]
    [InlineData(500)]
    [InlineData(1000)]
    public async Task Diagnostic_R3_LongNotePreview_ExactFullSnapshotConsistencyAcrossLengths(int prefixLen)
    {
        using var fx = new SyntheticWorkspaceFixture();
        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "vol-long-r3");
        SelfCheckRunReport? run = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(run);

        string startMark = RandToken("Start");
        string midMark = RandToken("Mid");
        string tailMark = RandToken("Tail");
        string note = $"{startMark} " + new string('甲', prefixLen / 2) + $" {midMark} " + new string('乙', prefixLen - (prefixLen / 2)) + $" 尾部：{tailMark}";

        vm.ManualChecklist[4].Status = ManualCheckStatus.Abnormal;
        vm.ManualChecklist[4].Note = note;
        string? capturedPreview = null;
        vm.ConfirmManualNotesShareCallback = (_, msg) => { capturedPreview = msg; return true; };

        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, $"long_{prefixLen}"));
        vm.SelfCheckExportFolderOverride = outDir;
        vm.ExportAiAcceptanceBundleCommand.Execute(null);

        Assert.NotNull(capturedPreview);
        Assert.NotNull(vm.LastAcceptanceZipPath);
        string manualMd = ReadZipEntry(vm.LastAcceptanceZipPath!, "manual-checklist.md");

        Assert.Contains(startMark, capturedPreview!, StringComparison.Ordinal);
        Assert.Contains(midMark, capturedPreview!, StringComparison.Ordinal);
        Assert.Contains(tailMark, capturedPreview!, StringComparison.Ordinal);
        Assert.DoesNotContain("...", capturedPreview!, StringComparison.Ordinal);
        Assert.Contains(tailMark, manualMd, StringComparison.Ordinal);
    }

    [Theory]
    [InlineData("noteMutated")]
    [InlineData("statusMutated")]
    [InlineData("driveSwitched")]
    [InlineData("volumeSwapped")]
    public async Task Diagnostic_R3_PostPreviewChangeInvalidatesConfirmation_AndBlocksExport(string mutation)
    {
        using var fx = new SyntheticWorkspaceFixture();
        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "vol-a");
        SelfCheckRunReport? run = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(run);

        vm.ManualChecklist[4].Status = ManualCheckStatus.Abnormal;
        vm.ManualChecklist[4].Note = "预览前的原始备注内容";
        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, $"mutate_{mutation}"));
        vm.SelfCheckExportFolderOverride = outDir;

        string? errorMsg = null;
        vm.NotifyErrorCallback = (_, m) => errorMsg = m;
        vm.ConfirmManualNotesShareCallback = (_, _) =>
        {
            if (mutation == "noteMutated") vm.ManualChecklist[4].Note = "确认期间偷偷篡改的尾部内容";
            else if (mutation == "statusMutated") vm.ManualChecklist[4].Status = ManualCheckStatus.Normal;
            else if (mutation == "driveSwitched") vm.SelectedDrive = MakeDrive(fx.EnsureDir(Path.Combine(fx.RootTempDir, "other")), "D", "vol-b");
            else if (mutation == "volumeSwapped") vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "vol-b");
            return true;
        };

        vm.ExportAiAcceptanceBundleCommand.Execute(null);

        Assert.Null(vm.LastAcceptanceZipPath);
        Assert.Empty(Directory.GetFiles(outDir, "*.zip"));
        Assert.NotNull(errorMsg);
        Assert.Contains("失效", errorMsg!, StringComparison.Ordinal);
    }

    [Fact]
    public void Diagnostic_R3_TwelveLongMultilineNotes_PreviewDialogScrollableAndFocusSafeInSta() => RunSta(() =>
    {
        using var fx = new SyntheticWorkspaceFixture();
        var vm = CreateReadOnlyVm(fx);
        string[] tailMarkers = new string[12];
        for (int i = 0; i < 12; i++)
        {
            tailMarkers[i] = RandToken($"M{i + 1:00}Tail");
            vm.ManualChecklist[i].Status = ManualCheckStatus.Abnormal;
            vm.ManualChecklist[i].Note = $"第一行说明\r\n第二行：{new string('测', 320)}\n尾部标记：{tailMarkers[i]}";
        }
        var nonEmpty = vm.PreviewRedactedManualChecklist().Where(p => !string.IsNullOrWhiteSpace(p.OriginalNote)).ToArray();
        string previewMsg = vm.BuildManualNotesSharePreviewMessage(nonEmpty);

        for (int i = 0; i < 12; i++)
        {
            Assert.Contains(tailMarkers[i], previewMsg, StringComparison.Ordinal);
        }

        Window dialog = MainWindow.CreateManualNotesSharePreviewDialog(null, "分享前人工备注脱敏预览确认", previewMsg);
        try
        {
            Assert.True(dialog.Height <= 520 && dialog.MaxHeight <= 520);
            var grid = Assert.IsType<Grid>(dialog.Content);
            var box = grid.Children.OfType<TextBox>().Single();
            Assert.Equal(previewMsg, box.Text);
            Assert.True(box.IsReadOnly);
            Assert.True(box.IsTabStop);
            Assert.Equal(ScrollBarVisibility.Auto, box.VerticalScrollBarVisibility);
            Assert.Equal(TextWrapping.Wrap, box.TextWrapping);

            grid.Measure(new Size(dialog.Width, dialog.Height));
            grid.Arrange(new Rect(0, 0, dialog.Width, dialog.Height));
            grid.UpdateLayout();
            Assert.True(box.ActualHeight > 0);
        }
        finally
        {
            dialog.Close();
        }
    });

    [Fact]
    public async Task Diagnostic_R4_SelfCheckRepeatedStartCancelSwitchSwapAndException_NeverLocks()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "cust-1");

        // 1. Consecutive start + mid-probe cancel + rapid double-cancel + restart (4 rounds)
        for (int round = 1; round <= 4; round++)
        {
            var ready = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var release = new TaskCompletionSource<double?>(TaskCreationOptions.RunContinuationsAsynchronously);
            vm.UiResponsivenessProbe = () => { ready.TrySetResult(true); return release.Task; };

            var runTask = vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(15));
            Assert.True(vm.IsSelfCheckRunning);
            Assert.True(vm.CancelSelfCheckCommand.CanExecute(null));

            vm.CancelSelfCheckCommand.Execute(null);
            // Rapid second cancel click must be disabled/safe no-op
            Assert.False(vm.CancelSelfCheckCommand.CanExecute(null));
            vm.CancelSelfCheckCommand.Execute(null);

            var cancelledResult = await runTask.WaitAsync(TimeSpan.FromSeconds(15));
            release.TrySetResult(2.0);

            Assert.Null(cancelledResult);
            Assert.False(vm.IsSelfCheckRunning);
            Assert.True(vm.StartSelfCheckCommand.CanExecute(null));
            Assert.False(vm.CancelSelfCheckCommand.CanExecute(null));
            Assert.False(vm.ExportAiAcceptanceBundleCommand.CanExecute(null));
            Assert.Equal(0, vm.SelfCheckProgressPercent);
        }

        // 2. Exception thrown inside UiMetricsProvider during RunSelfCheckAsync -> clean recovery
        vm.UiResponsivenessProbe = null;
        vm.UiMetricsProvider = () => throw new InvalidOperationException(@"Simulated UI error D:\SecretDir\leak.pdf");
        SelfCheckRunReport? errRun = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.Null(errRun);
        Assert.False(vm.IsSelfCheckRunning);
        Assert.True(vm.StartSelfCheckCommand.CanExecute(null));
        Assert.Equal(0, vm.SelfCheckProgressPercent);
        Assert.DoesNotContain("SecretDir", vm.SelfCheckStatusText, StringComparison.OrdinalIgnoreCase);

        // 3. Recovery across multiple sequential customers on same process
        vm.UiMetricsProvider = null;
        string? prevSession = null;
        for (int cust = 1; cust <= 3; cust++)
        {
            vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", $"cust-seq-{cust}");
            SelfCheckRunReport? ok = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
            Assert.NotNull(ok);
            Assert.NotEqual(prevSession, ok!.SessionId);
            prevSession = ok.SessionId;
            Assert.False(vm.IsSelfCheckRunning);
            Assert.True(vm.StartSelfCheckCommand.CanExecute(null));
            Assert.True(vm.ExportAiAcceptanceBundleCommand.CanExecute(null));
        }
    }

    [Fact]
    public void Diagnostic_R5_ExplicitMissingOrMalformedDriveArg_NeverFallsBackAndRecoversOnExplicitSelection() => RunSta(() =>
    {
        var present = DriveInfo.GetDrives().Select(d => char.ToUpperInvariant(d.Name[0])).ToHashSet();
        char missingLetter = "ZYXWVUTSRQPONMLKJIHGFED".First(c => !present.Contains(c));

        // Test App.ParseDriveArgument variants
        Assert.Equal("Z:\\", SpaceSnifferCleaner.App.App.ParseDriveArgument(["--drive", "Z:\\"]));
        Assert.Equal("Z:", SpaceSnifferCleaner.App.App.ParseDriveArgument(["-d", "Z:"]));
        Assert.Equal("Z:\\", SpaceSnifferCleaner.App.App.ParseDriveArgument(["--drive=Z:\\"]));
        Assert.Equal("Z:\\", SpaceSnifferCleaner.App.App.ParseDriveArgument(["-d=Z:\\"]));
        Assert.Null(SpaceSnifferCleaner.App.App.ParseDriveArgument([]));

        foreach (string badArg in new[] { $"{missingLetter}:\\", $"{missingLetter}", "C:/not-root" })
        {
            var win = new MainWindow(badArg);
            try
            {
                var vm = Assert.IsType<MainViewModel>(win.DataContext);
                win.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);

                Assert.Null(vm.SelectedDrive);
                Assert.False(vm.QuickScanCommand.CanExecute(null));
                Assert.False(vm.DeepScanCommand.CanExecute(null));
                Assert.False(vm.StartScanCommand.CanExecute(null));
                Assert.False(vm.StartSelfCheckCommand.CanExecute(null));
                Assert.Contains("不存在、已移除或尚未就绪", vm.StatusMessage, StringComparison.Ordinal);

                // RefreshDrives while target is still absent must NOT silently switch to system drive
                vm.RefreshDrives();
                Assert.Null(vm.SelectedDrive);
                Assert.False(vm.QuickScanCommand.CanExecute(null));

                // Direct RunSelfCheckAsync while explicit target is unresolved must refuse silent fallback to C:\
                SelfCheckRunReport? refused = vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true).GetAwaiter().GetResult();
                Assert.Null(refused);

                // Once user explicitly picks an available drive, normal operation resumes
                Assert.NotEmpty(vm.Drives);
                vm.SelectedDrive = vm.Drives[0];
                Assert.NotNull(vm.SelectedDrive);
                Assert.True(vm.QuickScanCommand.CanExecute(null));
                Assert.True(vm.DeepScanCommand.CanExecute(null));
                Assert.True(vm.StartSelfCheckCommand.CanExecute(null));
            }
            finally
            {
                win.Close();
            }
        }
    });

    [Theory]
    [InlineData("invalidVersionType")]
    [InlineData("invalidReadOnlyType")]
    [InlineData("filesVsKeyAssembliesConflict")]
    [InlineData("duplicateFilesEntry")]
    [InlineData("duplicateKeyAssembliesKey")]
    [InlineData("keyAssemblyEmptySha")]
    [InlineData("keyAssemblyMissingSha")]
    [InlineData("filesEmptyShaConflict")]
    [InlineData("filesMalformedHexSha")]
    public async Task Diagnostic_R6_ManifestStrictValidation_RejectsInvalidTypesAndConflicts(string mode)
    {
        using var fx = new SyntheticWorkspaceFixture();
        var core = typeof(CleanupExecutor).Assembly;
        string realHash = ReadOnlySelfCheckService.ComputeFileSha256(core.Location);
        string ver = core.GetName().Version!.ToString(3);
        bool ro = ProductBuildPolicy.IsReadOnlyDiagnosticBuild;
        string roJson = ro ? "true" : "false";

        string json = mode switch
        {
            "invalidVersionType" => $$"""{"ProductVersion":254,"ReadOnlyDiagnosticBuild":{{roJson}},"KeyAssemblies":[{"Name":"SpaceSnifferCleaner.Core.dll","Sha256":"{{realHash}}"}]}""",
            "invalidReadOnlyType" => $$"""{"ProductVersion":"{{ver}}","ReadOnlyDiagnosticBuild":"{{roJson}}","KeyAssemblies":[{"Name":"SpaceSnifferCleaner.Core.dll","Sha256":"{{realHash}}"}]}""",
            "filesVsKeyAssembliesConflict" => $$"""{"ProductVersion":"{{ver}}","ReadOnlyDiagnosticBuild":{{roJson}},"KeyAssemblies":[{"Name":"SpaceSnifferCleaner.Core.dll","Sha256":"{{realHash}}"}],"Files":[{"RelativePath":"SpaceSnifferCleaner.Core.dll","Sha256":"{{new string('0', 64)}}"}]}""",
            "duplicateFilesEntry" => $$"""{"ProductVersion":"{{ver}}","ReadOnlyDiagnosticBuild":{{roJson}},"KeyAssemblies":[{"Name":"SpaceSnifferCleaner.Core.dll","Sha256":"{{realHash}}"}],"Files":[{"RelativePath":"a.txt","Sha256":"{{realHash}}"},{"RelativePath":"a.txt","Sha256":"{{realHash}}"}]}""",
            "duplicateKeyAssembliesKey" => $$"""{"ProductVersion":"{{ver}}","ReadOnlyDiagnosticBuild":{{roJson}},"KeyAssemblies":[{"Name":"SpaceSnifferCleaner.Core.dll","Sha256":"{{realHash}}"}],"KeyAssemblies":[{"Name":"SpaceSnifferCleaner.Core.dll","Sha256":"{{realHash}}"}]}""",
            "keyAssemblyEmptySha" => $$"""{"ProductVersion":"{{ver}}","ReadOnlyDiagnosticBuild":{{roJson}},"KeyAssemblies":[{"Name":"SpaceSnifferCleaner.Core.dll","Sha256":"{{realHash}}"},{"Name":"SpaceSnifferCleaner.dll","Sha256":""}]}""",
            "keyAssemblyMissingSha" => $$"""{"ProductVersion":"{{ver}}","ReadOnlyDiagnosticBuild":{{roJson}},"KeyAssemblies":[{"Name":"SpaceSnifferCleaner.Core.dll","Sha256":"{{realHash}}"},{"Name":"SpaceSnifferCleaner.dll"}]}""",
            "filesEmptyShaConflict" => $$"""{"ProductVersion":"{{ver}}","ReadOnlyDiagnosticBuild":{{roJson}},"KeyAssemblies":[{"Name":"SpaceSnifferCleaner.Core.dll","Sha256":"{{realHash}}"}],"Files":[{"RelativePath":"SpaceSnifferCleaner.Core.dll","Sha256":""}]}""",
            "filesMalformedHexSha" => $$"""{"ProductVersion":"{{ver}}","ReadOnlyDiagnosticBuild":{{roJson}},"KeyAssemblies":[{"Name":"SpaceSnifferCleaner.Core.dll","Sha256":"{{realHash}}"}],"Files":[{"RelativePath":"readme.txt","Sha256":"NOT_A_VALID_SHA256"}]}""",
            _ => throw new ArgumentException(mode)
        };

        string path = Path.Combine(fx.RootTempDir, $"manifest_{mode}.json");
        File.WriteAllText(path, json);
        SelfCheckRunReport run = await new ReadOnlySelfCheckService().RunAsync(
            new SelfCheckOptions(SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true, ExpectedManifestPath: path));

        Assert.NotEqual("VERIFIED_MATCH", run.Environment.PackageManifestStatus);
        Assert.Equal(SelfCheckItemStatus.FAIL, run.Results.Single(r => r.TestId == "A01").Status);
        Assert.Equal(SelfCheckItemStatus.FAIL, run.Results.Single(r => r.TestId == "A02").Status);
        log.WriteLine($"mode={mode} status={run.Environment.PackageManifestStatus} A01={run.Results.Single(r => r.TestId == "A01").ErrorCode}");
    }

    [Fact]
    public async Task Diagnostic_Proactive_A10InventoryMidCancel_A12FallbackCandidates_AndA21AllFiveProbeStates()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var svc = new ReadOnlySelfCheckService();

        // 1. NOT_CONFIGURED probe + check A10 & A12 truthful evidence
        SelfCheckRunReport rNotCfg = await svc.RunAsync(new SelfCheckOptions(
            SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true, UiResponsivenessProbe: null));
        SelfCheckTestResult a10 = rNotCfg.Results.Single(r => r.TestId == "A10");
        SelfCheckTestResult a12 = rNotCfg.Results.Single(r => r.TestId == "A12");
        SelfCheckTestResult a21NotCfg = rNotCfg.Results.Single(r => r.TestId == "A21");

        Assert.Equal(SelfCheckItemStatus.PASS, a10.Status);
        Assert.Contains("midScanCancelCaught=True", a10.Evidence);
        Assert.Contains("midCancelCaught=True", a10.Evidence);
        Assert.Equal(SelfCheckItemStatus.PASS, a12.Status);
        Assert.Contains("fallbackUsed=True", a12.Evidence);
        Assert.Contains("scope=simulated_missing_tool", a12.Evidence);
        Assert.Contains("uiProbeState=NOT_CONFIGURED", a21NotCfg.Evidence);
        Assert.Null(rNotCfg.Performance.UiResponsivenessDelayMs);

        // 2. MEASURED
        SelfCheckRunReport rMeasured = await svc.RunAsync(new SelfCheckOptions(
            SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true, UiResponsivenessProbe: () => Task.FromResult<double?>(4.2)));
        Assert.Contains("uiProbeState=MEASURED", rMeasured.Results.Single(r => r.TestId == "A21").Evidence);
        Assert.Equal(4.2, rMeasured.Performance.UiResponsivenessDelayMs);

        // 3. TIMEOUT
        SelfCheckRunReport rTimeout = await svc.RunAsync(new SelfCheckOptions(
            SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true, UiResponsivenessProbe: () => Task.FromException<double?>(new TimeoutException("probe timed out"))));
        Assert.Contains("uiProbeState=TIMEOUT", rTimeout.Results.Single(r => r.TestId == "A21").Evidence);
        Assert.Null(rTimeout.Performance.UiResponsivenessDelayMs);

        // 4. ERROR
        SelfCheckRunReport rError = await svc.RunAsync(new SelfCheckOptions(
            SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true, UiResponsivenessProbe: () => Task.FromException<double?>(new InvalidOperationException("probe err"))));
        Assert.Contains("uiProbeState=ERROR", rError.Results.Single(r => r.TestId == "A21").Evidence);
        Assert.Null(rError.Performance.UiResponsivenessDelayMs);

        // 5. NO_SAMPLE
        SelfCheckRunReport rNoSample = await svc.RunAsync(new SelfCheckOptions(
            SelfCheckProfile.Basic, fx.SystemDriveRoot, IsSyntheticFixture: true, UiResponsivenessProbe: () => Task.FromResult<double?>(null)));
        Assert.Contains("uiProbeState=NO_SAMPLE", rNoSample.Results.Single(r => r.TestId == "A21").Evidence);
        Assert.Null(rNoSample.Performance.UiResponsivenessDelayMs);
    }

    [Fact]
    public async Task Diagnostic_R7_ExportFolderOverride_ClearedOnSameVolumeRerunAndCancel_PreservedOnSameSession()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var vm = CreateReadOnlyVm(fx);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "vol-r7");

        SelfCheckRunReport? s1 = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(s1);
        string cust1Dir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "cust1_export"));
        vm.SelfCheckExportFolderOverride = cust1Dir;

        // Same session re-export preserves override
        vm.ExportAiAcceptanceBundleCommand.Execute(null);
        Assert.Equal(cust1Dir, vm.SelfCheckExportFolderOverride);
        Assert.Single(Directory.GetFiles(cust1Dir, "*.zip"));

        // Same-volume rerun starts new session and MUST clear override
        SelfCheckRunReport? s2 = await vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);
        Assert.NotNull(s2);
        Assert.NotEqual(s1!.SessionId, s2!.SessionId);
        Assert.Null(vm.SelfCheckExportFolderOverride);
    }

    [Fact]
    public void Diagnostic_R4R5_WindowCloseCancelsSelfCheck_AndDriveRemovalPreservesStatusWarning() => RunSta(() =>
    {
        var present = DriveInfo.GetDrives().Select(d => char.ToUpperInvariant(d.Name[0])).ToHashSet();
        char absentLetter = "ZYXWVUTSRQPONMLKJIHGFED".First(c => !present.Contains(c));

        var win = new MainWindow();
        try
        {
            var vm = Assert.IsType<MainViewModel>(win.DataContext);
            // 1. Removed drive warning in StatusMessage must NOT be clobbered on RefreshDrives
            vm.SelectedDrive = MakeDrive($"{absentLetter}:\\", absentLetter.ToString(), "removed-usb-01");
            vm.RefreshDrives();
            Assert.Contains("已移除或切换", vm.StatusMessage, StringComparison.Ordinal);

            // 2. Closing MainWindow while self-check is running must cancel active self-check cleanly
            var dispatcher = Dispatcher.CurrentDispatcher;
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));
            var ready = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            var never = new TaskCompletionSource<double?>(TaskCreationOptions.RunContinuationsAsynchronously);
            vm.UiResponsivenessProbe = () => { ready.TrySetResult(true); return never.Task; };
            var pending = vm.RunSelfCheckAsync(SelfCheckProfile.Basic, isSyntheticFixture: true);

            Assert.True(ready.Task.Wait(TimeSpan.FromSeconds(15)));
            Assert.True(vm.IsSelfCheckRunning);

            win.Close();
            var frame = new DispatcherFrame();
            _ = pending.ContinueWith(_ => dispatcher.BeginInvoke(new Action(() => frame.Continue = false)), TaskScheduler.Default);
            Dispatcher.PushFrame(frame);

            Assert.Null(pending.GetAwaiter().GetResult());
            Assert.False(vm.IsSelfCheckRunning);
            Assert.Equal(0, vm.SelfCheckProgressPercent);
        }
        finally
        {
            if (win.IsLoaded) win.Close();
        }
    });

    private static T? FindVisualDescendant<T>(DependencyObject root) where T : DependencyObject
    {
        int count = VisualTreeHelper.GetChildrenCount(root);
        for (int i = 0; i < count; i++)
        {
            DependencyObject child = VisualTreeHelper.GetChild(root, i);
            if (child is T typed) return typed;
            T? found = FindVisualDescendant<T>(child);
            if (found != null) return found;
        }
        return null;
    }

    private sealed class PausingVolumeIdentityProvider(
        ManualResetEventSlim entered,
        ManualResetEventSlim release) : IVolumeIdentityProvider
    {
        private readonly WindowsVolumeIdentityProvider _inner = new();
        public bool ShouldPause { get; set; } = true;
        public VolumeIdentity GetVolumeIdentity(string pathOrDriveRoot)
        {
            if (ShouldPause)
            {
                entered.Set();
                release.Wait(TimeSpan.FromSeconds(10));
            }
            return _inner.GetVolumeIdentity(pathOrDriveRoot);
        }
    }

    [Fact]
    public void Diagnostic_VmUiDefects_1024x720Layout_CheckboxNoClip_BothSelfCheckGridsVisible_SplitterMovable() => RunSta(() =>
    {
        var win = new MainWindow();
        try
        {
            var vm = Assert.IsType<MainViewModel>(win.DataContext);
            // Populate realistic 23 self-check results including A11 MANUAL_REQUIRED and long multi-clause Actual text
            vm.SelfCheckResults.Clear();
            for (int i = 1; i <= 23; i++)
            {
                string id = $"A{i:00}";
                SelfCheckItemStatus st = i == 11 ? SelfCheckItemStatus.MANUAL_REQUIRED : SelfCheckItemStatus.PASS;
                string actual = i == 11
                    ? "未在当前目录观测到真实 ACL 拒绝样本（accessDenied=0，skippedRegions=3），需在标准用户受限目录实机复核"
                    : $"检查项 {id} 实测完成：已验证隔离边界、数据一致性及长文本在 1024×720 窄屏下的自动换行展示效果";
                vm.SelfCheckResults.Add(new SelfCheckTestResult(id, $"检查项名称 {id}", st, "预期说明", actual, DateTime.UtcNow, 12, []));
            }

            vm.OpenSelfCheckTabCommand.Execute(null);
            win.Width = 1024;
            win.Height = 720;
            // Measure/Arrange as a real 1024x720 window (taskbar subtracted on 1024x768)
            win.Show();
            win.Dispatcher.Invoke(() => { }, DispatcherPriority.Render);
            win.Measure(new Size(1024, 720));
            win.Arrange(new Rect(0, 0, 1024, 720));
            win.UpdateLayout();

            // Defect #1: Exhaustive checkbox wraps cleanly with ToolTip and never overlaps QuickScanButton
            var exhaustiveCb = Assert.IsType<CheckBox>(win.FindName("ExhaustiveModeCheckBox"));
            var exhaustiveText = Assert.IsType<TextBlock>(win.FindName("ExhaustiveModeText"));
            var quickScanBtn = Assert.IsType<Button>(win.FindName("QuickScanButton"));
            Assert.Contains("技师穷举模式", exhaustiveCb.ToolTip?.ToString() ?? string.Empty);
            Assert.Equal(TextWrapping.Wrap, exhaustiveText.TextWrapping);
            Point cbRight = exhaustiveCb.TransformToAncestor(win).Transform(new Point(exhaustiveCb.ActualWidth, 0));
            Point qsLeft = quickScanBtn.TransformToAncestor(win).Transform(new Point(0, 0));
            log.WriteLine($"Defect1: cbRightX={cbRight.X:F1} qsLeftX={qsLeft.X:F1} cbH={exhaustiveCb.ActualHeight:F1}");
            Assert.True(cbRight.X <= qsLeft.X + 0.5, $"Exhaustive checkbox ({cbRight.X:F1}) overlapped QuickScanButton ({qsLeft.X:F1})");

            // Defects #2 & #3: Both SelfCheckResultsGrid and ManualChecklistGrid visible & splitter movable at 1024x720
            var resultsRow = Assert.IsType<RowDefinition>(win.FindName("SelfCheckResultsRow"));
            var manualRow = Assert.IsType<RowDefinition>(win.FindName("ManualChecklistRow"));
            var resultsGrid = Assert.IsType<DataGrid>(win.FindName("SelfCheckResultsGrid"));
            var manualGrid = Assert.IsType<DataGrid>(win.FindName("ManualChecklistGrid"));
            var splitter = Assert.IsType<GridSplitter>(win.FindName("SelfCheckGridSplitter"));
            log.WriteLine($"Defect2/3: resultsRow={resultsRow.ActualHeight:F1} (min={resultsRow.MinHeight:F1}) manualRow={manualRow.ActualHeight:F1} (min={manualRow.MinHeight:F1}) resultsGrid={resultsGrid.ActualHeight:F1} manualGrid={manualGrid.ActualHeight:F1}");
            Assert.True(resultsRow.ActualHeight >= 96, $"SelfCheckResultsRow collapsed: {resultsRow.ActualHeight:F1}");
            Assert.True(manualRow.ActualHeight >= 96, $"ManualChecklistRow collapsed: {manualRow.ActualHeight:F1}");
            Assert.True(resultsGrid.ActualHeight > 40, $"SelfCheckResultsGrid too short: {resultsGrid.ActualHeight:F1}");
            Assert.True(manualGrid.ActualHeight > 40, $"ManualChecklistGrid too short: {manualGrid.ActualHeight:F1}");
            Assert.Equal(GridResizeDirection.Rows, splitter.ResizeDirection);
            Assert.Equal(GridResizeBehavior.PreviousAndNext, splitter.ResizeBehavior);
            Assert.True(resultsRow.ActualHeight > resultsRow.MinHeight + 10,
                $"GridSplitter locked upward: resultsRow={resultsRow.ActualHeight:F1} min={resultsRow.MinHeight:F1}");

            // Defect #4: Status column fits "MANUAL_REQUIRED" with margin; Actual column wraps text
            var statusCol = Assert.IsType<DataGridTextColumn>(resultsGrid.Columns[1]);
            var actualCol = Assert.IsType<DataGridTextColumn>(resultsGrid.Columns[5]);
            var formatted = new FormattedText(
                nameof(SelfCheckItemStatus.MANUAL_REQUIRED),
                CultureInfo.CurrentUICulture,
                FlowDirection.LeftToRight,
                new Typeface(resultsGrid.FontFamily, resultsGrid.FontStyle, resultsGrid.FontWeight, resultsGrid.FontStretch),
                resultsGrid.FontSize,
                Brushes.Black,
                VisualTreeHelper.GetDpi(win).PixelsPerDip);
            double statusWidth = statusCol.ActualWidth > 0 ? statusCol.ActualWidth : statusCol.Width.Value;
            log.WriteLine($"Defect4: statusWidth={statusWidth:F1} textWidth={formatted.Width:F1}");
            Assert.True(statusWidth >= 140, $"Status column width too narrow: {statusWidth:F1}");
            Assert.True(statusWidth >= formatted.Width + 16, $"Status column ({statusWidth:F1}) clips MANUAL_REQUIRED ({formatted.Width:F1})");
            Assert.NotNull(actualCol.ElementStyle);
            Assert.Contains(actualCol.ElementStyle.Setters.OfType<Setter>(),
                s => s.Property == TextBlock.TextWrappingProperty && Equals(s.Value, TextWrapping.Wrap));

            // Defect #5: ManualChecklistGrid note column is single-click editable TextBox with placeholder hint
            var noteCol = Assert.IsType<DataGridTemplateColumn>(manualGrid.Columns[4]);
            Assert.NotNull(noteCol.CellTemplate);
            manualGrid.ScrollIntoView(vm.ManualChecklist[0]);
            manualGrid.UpdateLayout();
            var rowContainer = (DataGridRow)manualGrid.ItemContainerGenerator.ContainerFromIndex(0);
            Assert.NotNull(rowContainer);
            var presenter = FindVisualDescendant<DataGridCellsPresenter>(rowContainer);
            Assert.NotNull(presenter);
            var noteCell = (DataGridCell)presenter.ItemContainerGenerator.ContainerFromIndex(4);
            Assert.NotNull(noteCell);
            var noteBox = FindVisualDescendant<TextBox>(noteCell);
            var placeholder = FindVisualDescendant<TextBlock>(noteCell);
            Assert.NotNull(noteBox);
            Assert.NotNull(placeholder);
            Assert.True(noteBox.Focusable && !noteBox.IsReadOnly);
            Assert.Equal(Visibility.Visible, placeholder.Visibility);
            vm.ManualChecklist[0].Note = "已核验可编辑";
            win.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);
            manualGrid.UpdateLayout();
            Assert.Equal(Visibility.Collapsed, placeholder.Visibility);
            Assert.Equal("已核验可编辑", noteBox.Text);
        }
        finally
        {
            if (win.IsLoaded) win.Close();
        }
    });

    [Fact]
    public void Diagnostic_VmUiDefects_BusyScanningPlaceholder_NoBlankScreenDuringScan_RestoresOnCancelOrComplete() => RunSta(() =>
    {
        using var fx = new SyntheticWorkspaceFixture();
        using var entered = new ManualResetEventSlim();
        using var release = new ManualResetEventSlim();
        var pausingVol = new PausingVolumeIdentityProvider(entered, release);
        var coordinator = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null),
            volumeIdentityProvider: pausingVol);

        var vm = new MainViewModel(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            scanCoordinator: coordinator,
            autoRefreshDrives: false,
            auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit"),
            readOnlyDiagnosticMode: true);
        vm.SelectedDrive = MakeDrive(fx.SystemDriveRoot, "C", "vol-busy-test");

        var notified = new List<(string Name, bool Value)>();
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName == nameof(vm.ShowBusyScanningPlaceholder))
                notified.Add((e.PropertyName, vm.ShowBusyScanningPlaceholder));
            else if (e.PropertyName == nameof(vm.ShowEmptyHome))
                notified.Add((e.PropertyName, vm.ShowEmptyHome));
        };

        var win = new MainWindow();
        try
        {
            win.DataContext = vm;
            win.Show();
            win.UpdateLayout();

            var overlay = Assert.IsType<Border>(win.FindName("BusyScanningOverlay"));
            var cancelBtn = Assert.IsType<Button>(win.FindName("BusyOverlayCancelButton"));
            Assert.False(vm.ShowBusyScanningPlaceholder);
            Assert.True(vm.ShowEmptyHome);
            Assert.False(vm.ShowWorkspaceTabs);
            Assert.Equal(Visibility.Collapsed, overlay.Visibility);

            var dispatcher = Dispatcher.CurrentDispatcher;
            SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));

            // 1. Start paused scan -> pump dispatcher until ScanAsync reaches the pause hook (overlay MUST be visible)
            Task scanTask = vm.StartScanAsync(ScanProfileKind.Quick);
            var enteredTask = Task.Run(() => entered.Wait(TimeSpan.FromSeconds(10)));
            var enterFrame = new DispatcherFrame();
            _ = enteredTask.ContinueWith(_ => dispatcher.BeginInvoke(new Action(() => enterFrame.Continue = false)), TaskScheduler.Default);
            Dispatcher.PushFrame(enterFrame);
            Assert.True(enteredTask.GetAwaiter().GetResult(), "Scan did not reach pausing volume identity hook within 10s");
            win.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);
            win.UpdateLayout();

            Assert.True(vm.IsBusy);
            Assert.False(vm.HasReport);
            Assert.False(vm.ShowEmptyHome);
            Assert.False(vm.ShowWorkspaceTabs);
            Assert.True(vm.ShowBusyScanningPlaceholder);
            Assert.Contains(fx.SystemDriveRoot, vm.BusyScanningTitle, StringComparison.OrdinalIgnoreCase);
            Assert.Equal(Visibility.Visible, overlay.Visibility);
            Assert.True(cancelBtn.Command.CanExecute(null));

            // 2. Cancel -> releases busy state, hides overlay, restores ShowEmptyHome
            cancelBtn.Command.Execute(null);
            release.Set();
            var cancelFrame = new DispatcherFrame();
            _ = scanTask.ContinueWith(_ => dispatcher.BeginInvoke(new Action(() => cancelFrame.Continue = false)), TaskScheduler.Default);
            Dispatcher.PushFrame(cancelFrame);
            scanTask.GetAwaiter().GetResult();
            win.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);

            Assert.False(vm.IsBusy);
            Assert.False(vm.ShowBusyScanningPlaceholder);
            Assert.True(vm.ShowEmptyHome);
            Assert.Equal(Visibility.Collapsed, overlay.Visibility);
            Assert.Contains((nameof(vm.ShowBusyScanningPlaceholder), true), notified);
            Assert.Contains((nameof(vm.ShowBusyScanningPlaceholder), false), notified);
            Assert.Contains((nameof(vm.ShowEmptyHome), true), notified);

            // 3. Normal scan completion -> hides overlay, shows workspace tabs with report
            pausingVol.ShouldPause = false;
            Task fullScan = vm.StartScanAsync(ScanProfileKind.Quick);
            var doneFrame = new DispatcherFrame();
            _ = fullScan.ContinueWith(_ => dispatcher.BeginInvoke(new Action(() => doneFrame.Continue = false)), TaskScheduler.Default);
            Dispatcher.PushFrame(doneFrame);
            fullScan.GetAwaiter().GetResult();
            win.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);

            Assert.False(vm.IsBusy);
            Assert.True(vm.HasReport);
            Assert.False(vm.ShowBusyScanningPlaceholder);
            Assert.False(vm.ShowEmptyHome);
            Assert.True(vm.ShowWorkspaceTabs);
            Assert.Equal(Visibility.Collapsed, overlay.Visibility);
        }
        finally
        {
            release.Set();
            if (win.IsLoaded) win.Close();
        }
    });
}
