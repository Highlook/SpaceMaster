using System.Diagnostics;
using System.IO;
using System.Runtime.ExceptionServices;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;
using SpaceSnifferCleaner.App.Themes;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Core.SpaceSniffer;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V260UiAndTelemetryTests
{
    private static readonly string[] LockedMainWindowNames =
    [
        "QuickScanButton",
        "ReturnToHomeButton",
        "ExhaustiveModeCheckBox",
        "ExhaustiveModeText",
        "BusyScanningOverlay",
        "BusyOverlayCancelButton",
        "HeaderSelfCheckButton",
        "StartSelfCheckButton",
        "SelfCheckGridSplitter",
        "SelfCheckResultsGrid",
        "SelfCheckResultsRow",
        "ManualChecklistGrid",
        "ManualChecklistRow",
        "AuditFilterComboBox",
        "AuditResultsGrid",
        "AuditRecoveryBanner",
        "BannerSaveAuditReportButton"
    ];

    private static readonly string[] LockedConfirmationNames =
    [
        "CancelButton",
        "ConfirmButton",
        "TargetDriveText",
        "ExecutableSizeText",
        "ImmediateSizeText",
        "ExecutionOptionsPanel",
        "PermanentVerifiedCacheCheck",
        "HighRiskConfirmCheck",
        "HighRiskListBox",
        "FileManifestListBox"
    ];

    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private sealed class CancellingMetadataProvider(CancellationTokenSource cts, int cancelOnCall) : IFileMetadataProvider
    {
        private readonly WindowsFileMetadataProvider _inner = new();
        private int _calls;

        public IEnumerable<string> EnumerateDirectories(string path) => _inner.EnumerateDirectories(path);
        public IEnumerable<string> EnumerateFiles(string path) => _inner.EnumerateFiles(path);

        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            if (Interlocked.Increment(ref _calls) == cancelOnCall)
            {
                cts.Cancel();
            }
            return _inner.GetFileMetadata(path, isDirectory);
        }
    }

    private static void RunSta(Action action)
    {
        ExceptionDispatchInfo? ex = null;
        var thread = new Thread(() =>
        {
            try
            {
                action();
            }
            catch (Exception e)
            {
                ex = ExceptionDispatchInfo.Capture(e);
            }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(30)), "STA test timed out.");
        ex?.Throw();
    }

    [Fact]
    public void V260_Branding_Version_And_Icon_Contracts() => RunSta(() =>
    {
        var win = new MainWindow();
        try
        {
            var vm = Assert.IsType<MainViewModel>(win.DataContext);
            Assert.Equal("v2.6.0", vm.AppVersion);
            Assert.StartsWith("SpaceMaster v2.6.0", vm.WindowTitle, StringComparison.Ordinal);

            // All 17 locked x:Names present
            foreach (string name in LockedMainWindowNames)
            {
                Assert.NotNull(win.FindName(name));
            }

            // Counted Pivot tab buttons must display full Chinese labels (guards against Button.Content StringFormat bug)
            win.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.DataBind);
            var expectedPivotLabels = new (string AutomationId, string Prefix)[]
            {
                ("PivotCleanupRecommended", "推荐清理"),
                ("PivotCleanupReview", "需核实与维护"),
                ("PivotCleanupSelected", "已选清单"),
                ("PivotAnalysisDuplicates", "重复组"),
                ("PivotAnalysisOldFiles", "旧文件")
            };
            var allButtons = new List<Button>();
            void CollectButtons(DependencyObject node)
            {
                if (node is Button b) allButtons.Add(b);
                foreach (object child in LogicalTreeHelper.GetChildren(node))
                {
                    if (child is DependencyObject d) CollectButtons(d);
                }
            }
            CollectButtons(win);
            foreach (var (autoId, prefix) in expectedPivotLabels)
            {
                Button btn = Assert.Single(allButtons, b => AutomationProperties.GetAutomationId(b) == autoId);
                string text = btn.Content is TextBlock tb ? tb.Text : btn.Content?.ToString() ?? string.Empty;
                Assert.StartsWith(prefix, text, StringComparison.Ordinal);
            }

            // Vector logo resource resolves as DrawingImage
            var logo = win.TryFindResource("SpaceMasterLogoImage") as DrawingImage;
            Assert.NotNull(logo);
            Assert.NotNull(logo.Drawing);

            // Banned legacy titles must not appear in MainWindow.Title
            Assert.DoesNotContain("SpaceSniffer Cleaner", win.Title, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("技师深度磁盘诊断", win.Title, StringComparison.Ordinal);

            // Verify multi-size ICO header if repo Assets folder is discoverable
            string? dir = AppContext.BaseDirectory;
            for (int i = 0; i < 6 && !string.IsNullOrEmpty(dir); i++)
            {
                string candidate = Path.Combine(dir, "src", "SpaceSnifferCleaner.App", "Assets", "SpaceMaster.ico");
                if (File.Exists(candidate))
                {
                    byte[] ico = File.ReadAllBytes(candidate);
                    Assert.True(ico.Length > 1024, "SpaceMaster.ico looks unexpectedly tiny.");
                    Assert.Equal(0, BitConverter.ToUInt16(ico, 0));
                    Assert.Equal(1, BitConverter.ToUInt16(ico, 2));
                    ushort count = BitConverter.ToUInt16(ico, 4);
                    Assert.Equal(6, count);
                    int[] sizes = Enumerable.Range(0, count)
                        .Select(idx => ico[6 + idx * 16] == 0 ? 256 : ico[6 + idx * 16])
                        .OrderBy(s => s)
                        .ToArray();
                    Assert.Equal([16, 24, 32, 48, 64, 256], sizes);
                    break;
                }
                dir = Directory.GetParent(dir)?.FullName;
            }
        }
        finally
        {
            win.Close();
        }
    });

    [Fact]
    public void V260_VolumeInventory_ThrottledProgress_Monotonic_And_FastCancel()
    {
        using var fx = new SyntheticWorkspaceFixture();
        for (int d = 0; d < 6; d++)
        {
            string sub = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, $"Sub_{d:00}"));
            for (int f = 0; f < 15; f++)
            {
                fx.CreateFile(Path.Combine(sub, $"file_{f:00}.log"), 4096);
            }
        }

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        var reports = new List<VolumeInventoryProgress>();
        var engine = new VolumeInventoryEngine();
        VolumeInventoryResult result = engine.BuildInventory(
            env,
            installedApps: [],
            driveTotalBytes: 100L * 1024 * 1024,
            driveFreeBytes: 60L * 1024 * 1024,
            profile: ScanProfile.CreateDeep(),
            utcNowOverride: null,
            progress: new SyncProgress<VolumeInventoryProgress>(p => reports.Add(p)),
            cancellationToken: CancellationToken.None);

        Assert.NotEmpty(reports);
        for (int i = 1; i < reports.Count; i++)
        {
            Assert.True(reports[i].FilesEnumerated >= reports[i - 1].FilesEnumerated);
            Assert.True(reports[i].DirectoriesEnumerated >= reports[i - 1].DirectoriesEnumerated);
            Assert.True(reports[i].LogicalBytes >= reports[i - 1].LogicalBytes);
        }
        Assert.Equal(result.Summary.TotalFilesEnumerated, reports[^1].FilesEnumerated);

        // Pre-cancelled fast exit
        using var preCts = new CancellationTokenSource();
        preCts.Cancel();
        var swPre = Stopwatch.StartNew();
        Assert.Throws<OperationCanceledException>(() =>
            engine.BuildInventory(env, [], 100L * 1024 * 1024, 60L * 1024 * 1024, ScanProfile.CreateDeep(), null, null, preCts.Token));
        swPre.Stop();
        Assert.True(swPre.ElapsedMilliseconds < 1000, $"Pre-cancel took {swPre.ElapsedMilliseconds}ms");

        // Mid-traversal fast cancel
        using var midCts = new CancellationTokenSource();
        var cancelEngine = new VolumeInventoryEngine(new CancellingMetadataProvider(midCts, cancelOnCall: 5));
        var swMid = Stopwatch.StartNew();
        Assert.Throws<OperationCanceledException>(() =>
            cancelEngine.BuildInventory(env, [], 100L * 1024 * 1024, 60L * 1024 * 1024, ScanProfile.CreateDeep(), null, null, midCts.Token));
        swMid.Stop();
        Assert.True(swMid.ElapsedMilliseconds < 1000, $"Mid-cancel took {swMid.ElapsedMilliseconds}ms");
    }

    [Fact]
    public async Task V260_LocalScanCoordinator_RulesHeartbeat_StageTiming_And_ZeroLivePathLeakage()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string chromeCache = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        fx.CreateFile(Path.Combine(chromeCache, "f_000001"), 4096);

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        var updates = new List<ScanProgressUpdate>();
        var coordinator = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        ScanReport report = await coordinator.ScanAsync(
            env,
            new SyncProgress<ScanProgressUpdate>(u => updates.Add(u)),
            CancellationToken.None);

        Assert.Contains(updates, u => u.Stage == "Rules" && u.RuleTotal > 0 && u.RuleIndex > 0 && !string.IsNullOrWhiteSpace(u.CurrentRuleName));
        Assert.NotNull(report.StageStatuses);
        Assert.NotEmpty(report.StageStatuses);
        Assert.All(report.StageStatuses, s => Assert.True(s.DurationMs >= 0));

        string techJson = DiagnosticReportExporter.ExportTechnicalJson(report, auditReport: null);
        string clientMd = DiagnosticReportExporter.ExportClientMarkdown(report, auditReport: null);
        Assert.DoesNotContain("ScanCurrentPathDisplay", techJson, StringComparison.Ordinal);
        Assert.DoesNotContain("RecentScannedDirs", techJson, StringComparison.Ordinal);
        Assert.DoesNotContain("ScanCurrentPathDisplay", clientMd, StringComparison.Ordinal);
        Assert.DoesNotContain("RecentScannedDirs", clientMd, StringComparison.Ordinal);
    }

    [Fact]
    public void V260_ThemeManager_ThreeStateSwitching_And_ReadOnlyZeroDiskWrite() => RunSta(() =>
    {
        AppThemeMode original = ThemeManager.CurrentMode;
        var win = new MainWindow();
        try
        {
            ThemeManager.SetThemeMode(AppThemeMode.Dark, persist: false);
            var micaDark = Assert.IsType<SolidColorBrush>(win.TryFindResource("Brush.MicaBg"));
            var accentDark = Assert.IsType<SolidColorBrush>(win.TryFindResource("Brush.Accent"));
            var disabledDark = Assert.IsType<SolidColorBrush>(win.TryFindResource("Brush.DisabledText"));
            Assert.Equal("#FF202020", micaDark.Color.ToString());
            Assert.Equal("#FF60CDFF", accentDark.Color.ToString());
            Assert.Equal("#FFA8A8A8", disabledDark.Color.ToString());

            ThemeManager.SetThemeMode(AppThemeMode.Light, persist: false);
            var micaLight = Assert.IsType<SolidColorBrush>(win.TryFindResource("Brush.MicaBg"));
            var accentLight = Assert.IsType<SolidColorBrush>(win.TryFindResource("Brush.Accent"));
            var disabledLight = Assert.IsType<SolidColorBrush>(win.TryFindResource("Brush.DisabledText"));
            Assert.Equal("#FFF3F3F3", micaLight.Color.ToString());
            Assert.Equal("#FF0067C0", accentLight.Color.ToString());
            Assert.Equal("#FF5E5E5E", disabledLight.Color.ToString());

            // Ensure System mode switches cleanly (with persist=true in RO build it must still skip disk write without throwing)
            ThemeManager.SetThemeMode(AppThemeMode.System, persist: ProductBuildPolicy.IsReadOnlyDiagnosticBuild);
            Assert.Equal(AppThemeMode.System, ThemeManager.CurrentMode);
        }
        finally
        {
            ThemeManager.SetThemeMode(original, persist: false);
            win.Close();
        }
    });

    [Fact]
    public void V260_ConfirmationDialog_931MBRecycleBin_NoZeroByteContradiction_BoxOnlyCheckbox_NoDefaultEnter() => RunSta(() =>
    {
        long rbBytes = 931L * 1024 * 1024;
        var rbItem = new ScanCandidateItem(
            Id: "rb-c",
            Origin: TargetOrigin.CatalogRule,
            Kind: TargetKind.SpecialHandler,
            SpecialHandler: SpecialHandlerKind.RecycleBin,
            Tier: RiskTier.L2_SystemOrConfirm,
            Category: "RecycleBin",
            DisplayName: "C 盘回收站",
            TargetPath: @"C:\$RECYCLE.BIN",
            FilePattern: null,
            EstimatedBytes: rbBytes,
            IsSelectedByDefault: false,
            RequiresExplicitSelection: true,
            IsDeletable: true,
            RequiresElevation: false,
            RemoveContainerIfEmpty: false,
            Evidence: "回收站占用",
            StatusNote: "不可恢复");

        var model = new ConfirmationDialogModel
        {
            TargetDriveRoot = @"C:\",
            VolumeLabel = "System",
            SelectedCount = 1,
            EstimatedReclaimBytes = rbBytes,
            HighRiskItems = [rbItem],
            ElevationRequiredItems = [],
            SelectedItemsSnapshot = [rbItem],
            IsProcessElevated = true,
            IsReadOnlyReview = false,
            IsReadOnlyDiagnosticBuild = ProductBuildPolicy.IsReadOnlyDiagnosticBuild
        };

        var dlg = new ConfirmationDialog(model);
        try
        {
            dlg.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.DataBind);
            dlg.Measure(new Size(680, 740));
            dlg.Arrange(new Rect(0, 0, 680, 740));
            dlg.UpdateLayout();
            foreach (string name in LockedConfirmationNames)
            {
                Assert.NotNull(dlg.FindName(name));
            }

            var execText = Assert.IsType<TextBlock>(dlg.FindName("ExecutableSizeText"));
            Assert.NotEqual("0 B", execText.Text.Trim());
            Assert.Contains("931", execText.Text, StringComparison.Ordinal);

            var hrList = Assert.IsType<ListBox>(dlg.FindName("HighRiskListBox"));
            string joinedHr = string.Join(" | ", hrList.Items.Cast<object>().Select(o => o?.ToString() ?? string.Empty));
            Assert.Contains("回收站", joinedHr, StringComparison.Ordinal);
            Assert.DoesNotContain("[RecycleBin]", joinedHr, StringComparison.OrdinalIgnoreCase);
            Assert.DoesNotContain("$RECYCLE.BIN", joinedHr, StringComparison.OrdinalIgnoreCase);

            var permChk = Assert.IsType<CheckBox>(dlg.FindName("PermanentVerifiedCacheCheck"));
            var hrChk = Assert.IsType<CheckBox>(dlg.FindName("HighRiskConfirmCheck"));
            Assert.Null(permChk.Content);
            Assert.Null(hrChk.Content);
            Assert.NotNull(AutomationProperties.GetLabeledBy(permChk));
            Assert.NotNull(AutomationProperties.GetLabeledBy(hrChk));

            var confirmBtn = Assert.IsType<Button>(dlg.FindName("ConfirmButton"));
            Assert.False(confirmBtn.IsDefault);
            if (model.IsReadOnlyDiagnosticBuild)
            {
                Assert.False(confirmBtn.IsEnabled);
            }
        }
        finally
        {
            dlg.Close();
        }
    });

    [Fact]
    public void V260_ConfirmationDialog_PermanentVerifiedCache_ZeroHeightJump() => RunSta(() =>
    {
        var cacheItem = new ScanCandidateItem(
            Id: "cache-1",
            Origin: TargetOrigin.CatalogRule,
            Kind: TargetKind.DirectoryContents,
            SpecialHandler: SpecialHandlerKind.None,
            Tier: RiskTier.L1_SafeCleanup,
            Category: "BrowserCache",
            DisplayName: "Edge 缓存",
            TargetPath: @"C:\Users\Demo\AppData\Local\Microsoft\Edge\User Data\Default\Cache",
            FilePattern: null,
            EstimatedBytes: 120L * 1024 * 1024,
            IsSelectedByDefault: true,
            RequiresExplicitSelection: false,
            IsDeletable: true,
            RequiresElevation: false,
            RemoveContainerIfEmpty: false,
            Evidence: "Rule",
            StatusNote: "Ready",
            IsRebuildable: true);

        var model = new ConfirmationDialogModel
        {
            TargetDriveRoot = @"C:\",
            SelectedCount = 1,
            EstimatedReclaimBytes = cacheItem.EstimatedBytes,
            HighRiskItems = [],
            ElevationRequiredItems = [],
            SelectedItemsSnapshot = [cacheItem],
            IsProcessElevated = false,
            IsReadOnlyReview = false,
            IsReadOnlyDiagnosticBuild = false
        };

        var dlg = new ConfirmationDialog(model);
        try
        {
            var panel = Assert.IsType<Border>(dlg.FindName("ExecutionOptionsPanel"));
            var permChk = Assert.IsType<CheckBox>(dlg.FindName("PermanentVerifiedCacheCheck"));
            panel.Measure(new Size(640, 400));
            panel.Arrange(new Rect(0, 0, 640, panel.DesiredSize.Height));
            double beforeH = panel.ActualHeight;

            permChk.IsChecked = true;
            panel.Measure(new Size(640, 400));
            panel.Arrange(new Rect(0, 0, 640, panel.DesiredSize.Height));
            double afterH = panel.ActualHeight;

            Assert.True(Math.Abs(afterH - beforeH) <= 1.0, $"Permanent cache panel height jumped from {beforeH:F1} to {afterH:F1}");
        }
        finally
        {
            dlg.Close();
        }
    });

    [Fact]
    public void V260_BatchSplitDialog_BoxOnlyCheckbox_And_NeverDefaultEnter() => RunSta(() =>
    {
        var ordItem = new ScanCandidateItem(
            Id: "ord-1", Origin: TargetOrigin.CatalogRule, Kind: TargetKind.DirectoryContents,
            SpecialHandler: SpecialHandlerKind.None, Tier: RiskTier.L1_SafeCleanup, Category: "Temp",
            DisplayName: "临时文件", TargetPath: @"C:\Temp\demo", FilePattern: null,
            EstimatedBytes: 50L * 1024 * 1024, IsSelectedByDefault: true, RequiresExplicitSelection: false,
            IsDeletable: true, RequiresElevation: false, RemoveContainerIfEmpty: false, Evidence: "Rule", StatusNote: "Ready");
        var rbItem = new ScanCandidateItem(
            Id: "rb-1", Origin: TargetOrigin.CatalogRule, Kind: TargetKind.SpecialHandler,
            SpecialHandler: SpecialHandlerKind.RecycleBin, Tier: RiskTier.L2_SystemOrConfirm, Category: "RecycleBin",
            DisplayName: "C 盘回收站", TargetPath: @"C:\$RECYCLE.BIN", FilePattern: null,
            EstimatedBytes: 931L * 1024 * 1024, IsSelectedByDefault: false, RequiresExplicitSelection: true,
            IsDeletable: true, RequiresElevation: false, RemoveContainerIfEmpty: false, Evidence: "RB", StatusNote: "Irreversible");

        var dlg = new BatchSplitDialog("C", [ordItem], [rbItem], ordinaryIncludesPermanent: false, preAckIrreversible: false);
        try
        {
            dlg.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.DataBind);
            dlg.Measure(new Size(510, 480));
            dlg.Arrange(new Rect(0, 0, 510, 480));
            dlg.UpdateLayout();
            var confirmBtn = Assert.IsType<Button>(dlg.FindName("SplitConfirmButton"));
            var irrevChk = Assert.IsType<CheckBox>(dlg.FindName("BatchSplitIrrevCheck"));
            var maintRadio = Assert.IsType<RadioButton>(dlg.FindName("MaintenanceRadioButton"));

            Assert.False(confirmBtn.IsDefault);
            Assert.Null(irrevChk.Content);
            Assert.NotNull(AutomationProperties.GetLabeledBy(irrevChk));
            Assert.True(confirmBtn.IsEnabled);

            maintRadio.IsChecked = true;
            Assert.False(confirmBtn.IsEnabled);

            irrevChk.IsChecked = true;
            Assert.True(confirmBtn.IsEnabled);
        }
        finally
        {
            dlg.Close();
        }
    });

    [Fact]
    public void V260_ExclusionGuardrails_And_DiagnosticsPrivacyLocalization()
    {
        var rbItem = new ScanCandidateItem(
            Id: "rb-g", Origin: TargetOrigin.CatalogRule, Kind: TargetKind.SpecialHandler,
            SpecialHandler: SpecialHandlerKind.RecycleBin, Tier: RiskTier.L2_SystemOrConfirm, Category: "RecycleBin",
            DisplayName: "C 盘回收站", TargetPath: @"C:\$RECYCLE.BIN", FilePattern: null,
            EstimatedBytes: 1024, IsSelectedByDefault: false, RequiresExplicitSelection: true,
            IsDeletable: true, RequiresElevation: false, RemoveContainerIfEmpty: false, Evidence: "RB", StatusNote: "Irreversible");
        var dismItem = rbItem with { Id = "dism-g", SpecialHandler = SpecialHandlerKind.DismComponentStore, DisplayName = "DISM 组件存储", TargetPath = @"C:\Windows\WinSxS" };
        var rootChild = rbItem with { Id = "root-g", SpecialHandler = SpecialHandlerKind.None, Origin = TargetOrigin.CatalogRule, DisplayName = "RootChild", TargetPath = @"C:\SomeFolder" };

        var rbRow = new CandidateRowViewModel(rbItem, (_, _) => true);
        var dismRow = new CandidateRowViewModel(dismItem, (_, _) => true);
        var rootChildRow = new CandidateRowViewModel(rootChild, (_, _) => true);

        Assert.False(rbRow.CanExcludeThisItem);
        Assert.False(rbRow.CanExcludeParentFolder);
        Assert.False(dismRow.CanExcludeThisItem);
        Assert.False(dismRow.CanExcludeParentFolder);
        Assert.True(rootChildRow.CanExcludeThisItem);
        Assert.False(rootChildRow.CanExcludeParentFolder);
        Assert.Null(CandidateRowViewModel.GetSafeParentDirectory(@"C:\SomeFolder"));

        using var fx = new SyntheticWorkspaceFixture();
        var vm = new MainViewModel(spaceSnifferRunner: new MockSpaceSnifferRunner(), autoRefreshDrives: false);
        Assert.DoesNotContain(".exe", vm.SpaceSnifferStatusSummaryText, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain(@":\", vm.SpaceSnifferStatusSummaryText, StringComparison.Ordinal);

        var env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        var report = new ScanReport(
            TimestampUtc: DateTime.UtcNow,
            TargetDriveRoot: fx.SystemDriveRoot,
            DriveTotalBytes: 100_000_000,
            DriveFreeBytes: 60_000_000,
            IsElevated: false,
            SpaceSnifferFallbackUsed: false,
            SpaceSnifferEntries: [],
            SpaceSnifferSummary: null,
            CleanupCandidates: [],
            LargeSuspiciousItems: [],
            UnknownPlugins: [],
            InstalledSoftware: [],
            ProtectedPathsSummary: [],
            DismStatus: null,
            DuplicateGroups: [],
            DeadFileCandidates: [],
            ExternalTools: [],
            Warnings:
            [
                "Skipped 3 locked or unreadable files during duplicate scan.",
                "Skipped 2 inaccessible directories during dead-file scan."
            ]);

        vm.LoadReportForTest(report, env);
        Assert.Contains(vm.LocalizedDiagnosticWarnings, w => w.Contains("已跳过 3 个锁定或不可读文件", StringComparison.Ordinal));
        Assert.Contains(vm.LocalizedDiagnosticWarnings, w => w.Contains("已跳过 2 处无权限访问目录", StringComparison.Ordinal));
    }

    [Fact]
    public void V260_ResponsiveBreakpoints_960_To_1920_LayoutAdaptation() => RunSta(() =>
    {
        var win = new MainWindow();
        try
        {
            win.Width = 960;
            win.Height = 620;
            win.Show();
            win.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.Render);
            Assert.True(win.IsCompactRail);
            Assert.True(win.IsNarrowLayout);
            Assert.False(win.IsWideLayout);

            win.Width = 1280;
            win.Height = 800;
            win.UpdateLayout();
            win.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.Render);
            Assert.False(win.IsCompactRail);
            Assert.False(win.IsNarrowLayout);
            Assert.False(win.IsWideLayout);

            win.Width = 1920;
            win.Height = 1080;
            win.UpdateLayout();
            win.Dispatcher.Invoke(() => { }, System.Windows.Threading.DispatcherPriority.Render);
            Assert.False(win.IsCompactRail);
            Assert.False(win.IsNarrowLayout);
            Assert.True(win.IsWideLayout);
        }
        finally
        {
            win.Close();
        }
    });
}
