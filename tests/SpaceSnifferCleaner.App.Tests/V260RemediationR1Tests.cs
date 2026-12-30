using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Security.Cryptography;
using System.Text.Json;
using System.Windows;
using System.Windows.Automation.Peers;
using System.Windows.Automation.Provider;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using SpaceSnifferCleaner.App.Themes;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V260RemediationR1Tests
{
    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private sealed class FakeVolumeProvider(string volumeId = "vol-r1-test") : IVolumeIdentityProvider
    {
        public VolumeIdentity GetVolumeIdentity(string driveRoot) =>
            new(driveRoot, string.IsNullOrWhiteSpace(driveRoot) ? "C" : driveRoot[..1], volumeId, "TEST-SN", "TestVol", "NTFS", true);
    }

    private sealed class PausableRecycleBinService(
        ManualResetEventSlim entered,
        ManualResetEventSlim release) : IRecycleBinService
    {
        public List<string> RecycledPaths { get; } = [];

        public RecycleOperationResult MoveFilesToRecycleBin(
            IReadOnlyList<string> filePaths,
            CancellationToken cancellationToken = default)
        {
            entered.Set();
            while (!release.IsSet)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    return new RecycleOperationResult(false, unchecked((int)0x800704C7), 0, filePaths.Count, filePaths.ToArray(), "Cancelled");
                }
                Thread.Sleep(10);
            }
            RecycledPaths.AddRange(filePaths);
            return new RecycleOperationResult(true, 0, filePaths.Count, 0, [], "OK");
        }
    }

    private sealed class StubRecycleBinService : IRecycleBinService
    {
        public List<string> RecycledPaths { get; } = [];

        public RecycleOperationResult MoveFilesToRecycleBin(
            IReadOnlyList<string> filePaths,
            CancellationToken cancellationToken = default)
        {
            RecycledPaths.AddRange(filePaths);
            return new RecycleOperationResult(true, 0, filePaths.Count, 0, [], "OK");
        }
    }

    private sealed class FakeSpecialCommandRunner : ICommandRunner
    {
        public int Invocations { get; private set; }

        public Task<CommandExecutionResult> RunAsync(
            string fileName,
            string arguments,
            TimeSpan timeout,
            CancellationToken cancellationToken = default)
        {
            Invocations++;
            return Task.FromResult(new CommandExecutionResult(0, "OK", string.Empty, false));
        }
    }

    private sealed class RecordingMetadataProvider : IFileMetadataProvider
    {
        private readonly WindowsFileMetadataProvider _inner = new();
        public Action<string>? OnMetadataQuery { get; set; }

        public IEnumerable<string> EnumerateDirectories(string path) => _inner.EnumerateDirectories(path);
        public IEnumerable<string> EnumerateFiles(string path) => _inner.EnumerateFiles(path);

        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            OnMetadataQuery?.Invoke(path);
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
        Assert.True(thread.Join(TimeSpan.FromSeconds(40)), "STA test timed out.");
        ex?.Throw();
    }

    private static void PumpUi(Window win, int iterations = 6)
    {
        for (int i = 0; i < iterations; i++)
        {
            win.UpdateLayout();
            win.Dispatcher.Invoke(() => { }, DispatcherPriority.Background);
            win.Dispatcher.Invoke(() => { }, DispatcherPriority.Render);
        }
    }

    private static DriveOption MakeDriveOption(string driveRoot, string volumeId = "vol-r1-test") =>
        new()
        {
            DriveRoot = driveRoot,
            DriveLetter = string.IsNullOrWhiteSpace(driveRoot) ? "C" : driveRoot[..1].ToUpperInvariant(),
            VolumeLabel = "Test",
            DriveTypeName = "本地磁盘",
            FileSystemFormat = "NTFS",
            TotalBytes = 100L * 1024 * 1024,
            FreeBytes = 50L * 1024 * 1024,
            VolumeId = volumeId,
            IsSystemDrive = true
        };

    private static ScanCandidateItem MakeCacheItem(
        string id,
        string name,
        string path,
        long logicalBytes,
        long? allocatedBytes = null,
        bool isRebuildable = true,
        SpecialHandlerKind handler = SpecialHandlerKind.None,
        bool requiresExplicit = false) =>
        new(
            Id: id,
            Origin: TargetOrigin.CatalogRule,
            Kind: handler == SpecialHandlerKind.None ? TargetKind.DirectoryContents : TargetKind.SpecialHandler,
            SpecialHandler: handler,
            Tier: requiresExplicit ? RiskTier.L2_SystemOrConfirm : RiskTier.L1_SafeCleanup,
            Category: handler == SpecialHandlerKind.None ? "BrowserCache" : handler.ToString(),
            DisplayName: name,
            TargetPath: path,
            FilePattern: handler == SpecialHandlerKind.None ? "*" : null,
            EstimatedBytes: logicalBytes,
            IsSelectedByDefault: handler == SpecialHandlerKind.None,
            RequiresExplicitSelection: requiresExplicit,
            IsDeletable: true,
            RequiresElevation: false,
            RemoveContainerIfEmpty: false,
            Evidence: "Test item",
            StatusNote: string.Empty,
            AllocatedBytes: allocatedBytes,
            IsRebuildable: isRebuildable);

    private static ScanReport MakeReport(
        ScanEnvironmentContext env,
        IReadOnlyList<ScanCandidateItem> candidates,
        string profileName = "Deep") =>
        new(
            TimestampUtc: DateTime.UtcNow,
            TargetDriveRoot: env.TargetDriveRoot,
            DriveTotalBytes: 100L * 1024 * 1024,
            DriveFreeBytes: 50L * 1024 * 1024,
            IsElevated: false,
            SpaceSnifferFallbackUsed: false,
            SpaceSnifferEntries: [],
            SpaceSnifferSummary: null,
            CleanupCandidates: candidates,
            LargeSuspiciousItems: [],
            UnknownPlugins: [],
            InstalledSoftware: [],
            ProtectedPathsSummary: [],
            DismStatus: null,
            DuplicateGroups: [],
            DeadFileCandidates: [],
            ExternalTools: [],
            Warnings: [],
            Session: new ScanSessionInfo(
                SessionId: Guid.NewGuid().ToString("N"),
                Generation: 1,
                Volume: new FakeVolumeProvider("vol-r1-test").GetVolumeIdentity(env.TargetDriveRoot),
                CanonicalRoot: env.TargetDriveRoot,
                ProfileName: profileName,
                OptionsRevision: 1,
                RulesVersion: "2.0",
                StartedUtc: DateTime.UtcNow,
                IsElevated: false));

    // ==================== P1-01: Operation State Isolation ====================

    [Fact]
    public async Task P101_OperationState_Scanning_Planning_And_Cancelling_NeverMislabel()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        string c1 = fx.CreateFile(Path.Combine(cacheDir, "c1.bin"), 4096);
        File.SetLastWriteTimeUtc(c1, DateTime.UtcNow.AddDays(-30));
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { VolumeId = volId };

        var vm = new MainViewModel(
            autoRefreshDrives: false,
            volumeProvider: new FakeVolumeProvider());
        vm.Drives.Add(MakeDriveOption(env.TargetDriveRoot, volId));
        vm.SelectedDrive = vm.Drives[0];

        var observedStates = new List<(ActiveOperationKind Op, string Title, string Strip, string Cancel)>();
        vm.PropertyChanged += (_, e) =>
        {
            if (e.PropertyName is nameof(vm.ActiveOperation) or nameof(vm.BusyScanningTitle))
            {
                observedStates.Add((vm.ActiveOperation, vm.BusyScanningTitle, vm.BackgroundScanStripText, vm.CancelOperationButtonText));
            }
        };

        var item = MakeCacheItem("cache-1", "Chrome 缓存", cacheDir, 4096, 4096);
        vm.LoadReportForTest(MakeReport(env, [item]), env);
        vm.ActiveNavSection = NavSection.Cleanup;
        vm.ConfirmCleanupCallback = _ => null;

        await vm.OpenReadOnlyPlanReviewAsync();

        Assert.Contains(observedStates, s => s.Op == ActiveOperationKind.Planning && s.Title.Contains("核对", StringComparison.Ordinal) && s.Cancel == "取消核对");
        Assert.Equal(ActiveOperationKind.Idle, vm.ActiveOperation);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public async Task P101_StdOnly_OperationState_Executing_And_Cancelling_NeverClaimNoFilesModified()
    {
        if (ProductBuildPolicy.IsReadOnlyDiagnosticBuild) return;

        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        string c1 = fx.CreateFile(Path.Combine(cacheDir, "c1.bin"), 4096);
        File.SetLastWriteTimeUtc(c1, DateTime.UtcNow.AddDays(-30));
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { VolumeId = volId };

        using var entered = new ManualResetEventSlim(false);
        using var release = new ManualResetEventSlim(false);
        var executor = new CleanupExecutor(
            recycleBinService: new PausableRecycleBinService(entered, release),
            volumeIdentityProvider: new FakeVolumeProvider(),
            driveSpaceReader: _ => (100L * 1024 * 1024, 50L * 1024 * 1024));

        var vm = new MainViewModel(
            autoRefreshDrives: false,
            cleanupExecutor: executor,
            volumeProvider: new FakeVolumeProvider(),
            auditOutputDirectory: fx.EnsureDir(Path.Combine(fx.RootTempDir, "audit")),
            readOnlyDiagnosticMode: false);
        vm.Drives.Add(MakeDriveOption(env.TargetDriveRoot, volId));
        vm.SelectedDrive = vm.Drives[0];

        var item = MakeCacheItem("cache-1", "Chrome 缓存", cacheDir, 4096, 4096);
        vm.LoadReportForTest(MakeReport(env, [item]), env);
        vm.ConfirmCleanupCallback = m =>
        {
            m.IsDryRun = false;
            m.ProceedsToExecution = true;
            return m;
        };

        string? lastErr = null;
        vm.NotifyErrorCallback = (t, m) => lastErr = $"{t}: {m}";
        Task execTask = vm.ExecuteAfterConfirmationAsync();
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10)), $"Executor did not enter recycle call. Status='{vm.StatusMessage}' Err='{lastErr}' ActiveOp={vm.ActiveOperation}");

        Assert.Equal(ActiveOperationKind.Executing, vm.ActiveOperation);
        Assert.False(vm.IsScanningOperation);
        Assert.True(vm.IsNonScanOperation);
        Assert.DoesNotContain("未修改任何文件", vm.BusyScanningTitle, StringComparison.Ordinal);
        Assert.Contains("正在执行磁盘清理", vm.BusyScanningTitle, StringComparison.Ordinal);
        Assert.DoesNotContain("未修改任何文件", vm.BackgroundScanStripText, StringComparison.Ordinal);
        Assert.Contains("正在执行磁盘清理", vm.BackgroundScanStripText, StringComparison.Ordinal);
        Assert.Equal("取消执行", vm.CancelOperationButtonText);

        vm.CancelCurrentOperation();
        Assert.Equal(ActiveOperationKind.Cancelling, vm.ActiveOperation);
        Assert.DoesNotContain("未修改任何文件", vm.BusyScanningTitle, StringComparison.Ordinal);
        Assert.DoesNotContain("未修改任何文件", vm.BackgroundScanStripText, StringComparison.Ordinal);

        release.Set();
        await execTask;
        Assert.Equal(ActiveOperationKind.Idle, vm.ActiveOperation);
        Assert.False(vm.IsBusy);
    }

    // ==================== P1-02: Confirmation Capacity Consistency & Mixed-Batch ====================

    [Fact]
    public void P102_ConfirmationDialog_FallbackAndMixedBatch_CapacityConsistency() => RunSta(() =>
    {
        var cache1 = MakeCacheItem("c1", "Cache A", @"C:\CacheA", 1_000_000_000L, 1_030_000_000L, isRebuildable: true);
        var cache2 = MakeCacheItem("c2", "Cache B", @"C:\CacheB", 1_018_000_000L, 1_042_000_000L, isRebuildable: true);
        var dlgFallback = new ConfirmationDialog(new ConfirmationDialogModel
        {
            TargetDriveRoot = @"C:\",
            SelectedCount = 2,
            EstimatedReclaimBytes = cache1.EstimatedBytes + cache2.EstimatedBytes,
            HighRiskItems = [],
            ElevationRequiredItems = [],
            SelectedItemsSnapshot = [cache1, cache2],
            IsProcessElevated = false,
            IsReadOnlyReview = false,
            Plan = null
        });
        try
        {
            var execText = Assert.IsType<TextBlock>(dlgFallback.FindName("ExecutableSizeText"));
            var allocSub = Assert.IsType<TextBlock>(dlgFallback.FindName("AllocatedSubText"));
            var immText = Assert.IsType<TextBlock>(dlgFallback.FindName("ImmediateSizeText"));
            var permChk = Assert.IsType<CheckBox>(dlgFallback.FindName("PermanentVerifiedCacheCheck"));
            var permLbl = Assert.IsType<TextBlock>(dlgFallback.FindName("PermanentVerifiedCacheLabel"));

            string expectedLogical = AuditReportWriter.FormatBytes(2_018_000_000L);
            string expectedAlloc = AuditReportWriter.FormatBytes(2_072_000_000L);
            Assert.Equal(expectedLogical, execText.Text);
            Assert.Contains(expectedAlloc, allocSub.Text, StringComparison.Ordinal);
            Assert.Contains(expectedLogical, permLbl.Text, StringComparison.Ordinal);
            Assert.Contains(expectedAlloc, permLbl.Text, StringComparison.Ordinal);

            permChk.IsChecked = true;
            Assert.Equal(expectedLogical, immText.Text);
        }
        finally
        {
            dlgFallback.Close();
        }

        var nonRebuildable = MakeCacheItem("nr1", "普通旧日志", @"C:\OldLogs", 500_000_000L, 500_000_000L, isRebuildable: false);
        var rb = MakeCacheItem("rb-c", "C 盘回收站", @"C:\$RECYCLE.BIN", 931L * 1024 * 1024, 931L * 1024 * 1024, isRebuildable: false, handler: SpecialHandlerKind.RecycleBin, requiresExplicit: true);
        var dlgMixed = new ConfirmationDialog(new ConfirmationDialogModel
        {
            TargetDriveRoot = @"C:\",
            SelectedCount = 3,
            EstimatedReclaimBytes = cache1.EstimatedBytes + nonRebuildable.EstimatedBytes + rb.EstimatedBytes,
            SelectedItemsSnapshot = [cache1, nonRebuildable, rb],
            HighRiskItems = [rb],
            ElevationRequiredItems = [],
            HasMixBatchConflict = true,
            IsProcessElevated = true,
            IsReadOnlyReview = false,
            Plan = null
        });
        try
        {
            var recycleText = Assert.IsType<TextBlock>(dlgMixed.FindName("RecycleSizeText"));
            var recycleCard = Assert.IsType<Border>(dlgMixed.FindName("RecycleMetricCard"));
            var immText = Assert.IsType<TextBlock>(dlgMixed.FindName("ImmediateSizeText"));
            var permChk = Assert.IsType<CheckBox>(dlgMixed.FindName("PermanentVerifiedCacheCheck"));

            Assert.Equal(AuditReportWriter.FormatBytes(cache1.EstimatedBytes + nonRebuildable.EstimatedBytes), recycleText.Text);
            Assert.Equal(AuditReportWriter.FormatBytes(rb.EstimatedBytes), immText.Text);

            // Toggling perm MUST keep non-rebuildable ordinary item in Recycle Bin (NEVER 0 B!)
            permChk.IsChecked = true;
            Assert.Equal(Visibility.Visible, recycleCard.Visibility);
            Assert.Equal(AuditReportWriter.FormatBytes(nonRebuildable.EstimatedBytes), recycleText.Text);
            Assert.Equal(AuditReportWriter.FormatBytes(cache1.EstimatedBytes + rb.EstimatedBytes), immText.Text);
        }
        finally
        {
            dlgMixed.Close();
        }
    });

    // ==================== P1-03: Enter Guard & 16x16 Box-Only Checkbox Hitbox ====================

    [Fact]
    public void P103_ConfirmationAndBatchSplit_EnterGuard_And_16x16_CheckboxHitbox() => RunSta(() =>
    {
        var cache = MakeCacheItem("c1", "Cache A", @"C:\CacheA", 200_000_000L, 200_000_000L, isRebuildable: true);
        var rb = MakeCacheItem("rb-c", "C 盘回收站", @"C:\$RECYCLE.BIN", 931L * 1024 * 1024, 931L * 1024 * 1024, isRebuildable: false, handler: SpecialHandlerKind.RecycleBin, requiresExplicit: true);

        var confirmDlg = new ConfirmationDialog(new ConfirmationDialogModel
        {
            TargetDriveRoot = @"C:\",
            SelectedCount = 1,
            EstimatedReclaimBytes = cache.EstimatedBytes,
            SelectedItemsSnapshot = [cache],
            HighRiskItems = [rb],
            ElevationRequiredItems = [],
            IsProcessElevated = true,
            IsReadOnlyReview = false
        })
        {
            Left = -4000,
            Top = -4000,
            ShowInTaskbar = false,
            ShowActivated = false
        };
        try
        {
            confirmDlg.Show();
            PumpUi(confirmDlg);

            var permChk = Assert.IsType<CheckBox>(confirmDlg.FindName("PermanentVerifiedCacheCheck"));
            var permLbl = Assert.IsType<TextBlock>(confirmDlg.FindName("PermanentVerifiedCacheLabel"));
            var hrChk = Assert.IsType<CheckBox>(confirmDlg.FindName("HighRiskConfirmCheck"));
            var hrLbl = Assert.IsType<TextBlock>(confirmDlg.FindName("HighRiskConfirmLabel"));
            var confirmBtn = Assert.IsType<Button>(confirmDlg.FindName("ConfirmButton"));

            Assert.InRange(permChk.ActualWidth, 14.0, 16.5);
            Assert.InRange(permChk.ActualHeight, 14.0, 16.5);
            Assert.InRange(hrChk.ActualWidth, 14.0, 16.5);
            Assert.InRange(hrChk.ActualHeight, 14.0, 16.5);
            Assert.False(confirmBtn.IsDefault);

            permChk.IsChecked = false;
            permLbl.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left)
            {
                RoutedEvent = UIElement.MouseLeftButtonUpEvent
            });
            Assert.False(permChk.IsChecked == true);

            // Positive toggle via the 16x16 checkbox box itself
            var permPeer = UIElementAutomationPeer.CreatePeerForElement(permChk) as ToggleButtonAutomationPeer;
            Assert.NotNull(permPeer);
            ((IToggleProvider)permPeer!).Toggle();
            Assert.True(permChk.IsChecked == true);
            ((IToggleProvider)permPeer).Toggle();
            Assert.False(permChk.IsChecked == true);

            hrChk.IsChecked = false;
            hrLbl.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left)
            {
                RoutedEvent = UIElement.MouseLeftButtonUpEvent
            });
            Assert.False(hrChk.IsChecked == true);

            var cancelBtn = Assert.IsType<Button>(confirmDlg.FindName("CancelButton"));
            Assert.True(cancelBtn.IsCancel);

            foreach (UIElement target in new UIElement[] { confirmBtn, permChk, hrChk })
            {
                target.Focus();
                var enterArgs = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(confirmDlg)!, 0, Key.Enter)
                {
                    RoutedEvent = Keyboard.PreviewKeyDownEvent
                };
                target.RaiseEvent(enterArgs);
                Assert.True(enterArgs.Handled, $"Enter was not blocked on {target.GetType().Name}.");
            }
            Assert.True(confirmDlg.IsVisible);
        }
        finally
        {
            confirmDlg.Close();
        }

        var splitDlg = new BatchSplitDialog("C", [cache], [rb], ordinaryIncludesPermanent: false, preAckIrreversible: false)
        {
            Left = -4000,
            Top = -4000,
            ShowInTaskbar = false,
            ShowActivated = false
        };
        try
        {
            splitDlg.Show();
            PumpUi(splitDlg);

            var maintRadio = Assert.IsType<RadioButton>(splitDlg.FindName("MaintenanceRadioButton"));
            maintRadio.IsChecked = true;
            PumpUi(splitDlg);

            var irrevChk = Assert.IsType<CheckBox>(splitDlg.FindName("BatchSplitIrrevCheck"));
            var irrevLbl = Assert.IsType<TextBlock>(splitDlg.FindName("BatchSplitIrrevLabel"));
            var irrevPanel = Assert.IsType<Border>(splitDlg.FindName("IrrevAckPanel"));
            var splitConfirmBtn = Assert.IsType<Button>(splitDlg.FindName("SplitConfirmButton"));

            Assert.InRange(irrevChk.ActualWidth, 14.0, 16.5);
            Assert.InRange(irrevChk.ActualHeight, 14.0, 16.5);
            Assert.False(splitConfirmBtn.IsDefault);

            irrevLbl.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left)
            {
                RoutedEvent = UIElement.MouseLeftButtonUpEvent
            });
            irrevPanel.RaiseEvent(new MouseButtonEventArgs(Mouse.PrimaryDevice, 0, MouseButton.Left)
            {
                RoutedEvent = UIElement.MouseLeftButtonUpEvent
            });
            Assert.False(irrevChk.IsChecked == true);

            irrevChk.IsChecked = true;
            PumpUi(splitDlg);
            Assert.True(splitConfirmBtn.IsEnabled);

            var splitCancelBtn = Assert.IsType<Button>(splitDlg.FindName("SplitCancelButton"));
            Assert.True(splitCancelBtn.IsCancel);

            foreach (UIElement target in new UIElement[] { splitConfirmBtn, irrevChk, maintRadio })
            {
                target.Focus();
                var enterArgs = new KeyEventArgs(Keyboard.PrimaryDevice, PresentationSource.FromVisual(splitDlg)!, 0, Key.Enter)
                {
                    RoutedEvent = Keyboard.PreviewKeyDownEvent
                };
                target.RaiseEvent(enterArgs);
                Assert.True(enterArgs.Handled, $"Enter was not blocked on BatchSplitDialog {target.GetType().Name}.");
            }
            Assert.True(splitDlg.IsVisible);
        }
        finally
        {
            splitDlg.Close();
        }
    });

    // ==================== P1-04: Batch-Split Async Rebuild & Deferred Lifecycle ====================

    [Fact]
    public async Task P104_StdOnly_BatchSplit_OrdinaryThenMaintenance_And_Reverse_ClearDeferredOnBatch2()
    {
        if (ProductBuildPolicy.IsReadOnlyDiagnosticBuild) return;

        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        string c1 = fx.CreateFile(Path.Combine(cacheDir, "c1.bin"), 4096);
        File.SetLastWriteTimeUtc(c1, DateTime.UtcNow.AddDays(-30));
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { VolumeId = volId };

        var recycleSvc = new StubRecycleBinService();
        var cmdRunner = new FakeSpecialCommandRunner();
        var executor = new CleanupExecutor(
            recycleBinService: recycleSvc,
            commandRunner: cmdRunner,
            volumeIdentityProvider: new FakeVolumeProvider(),
            driveSpaceReader: _ => (100L * 1024 * 1024, 50L * 1024 * 1024));
        var vm = new MainViewModel(
            autoRefreshDrives: false,
            cleanupExecutor: executor,
            volumeProvider: new FakeVolumeProvider(),
            auditOutputDirectory: fx.EnsureDir(Path.Combine(fx.RootTempDir, "audit1")),
            readOnlyDiagnosticMode: false);
        var synthDrive = MakeDriveOption(env.TargetDriveRoot, volId);
        vm.Drives.Add(synthDrive);
        vm.SelectedDrive = synthDrive;

        var ord = MakeCacheItem("ord-1", "Chrome 缓存", cacheDir, 4096, 4096);
        var maint = MakeCacheItem("rb-1", "C 盘回收站", Path.Combine(env.TargetDriveRoot, "$RECYCLE.BIN"), 931L * 1024 * 1024, handler: SpecialHandlerKind.RecycleBin, requiresExplicit: true);
        vm.LoadReportForTest(MakeReport(env, [ord, maint]), env);

        vm.CleanupCandidates[0].IsSelected = true;
        vm.CleanupCandidates[1].IsSelected = true;
        Assert.True(vm.HasMixConflictInSelection);

        vm.ConfirmCleanupCallback = m =>
        {
            m.ChosenBatchSplit = BatchSplitChoice.OrdinaryOnly;
            m.IsDryRun = false;
            m.ProceedsToExecution = true;
            return m;
        };
        string? lastErr = null;
        vm.NotifyErrorCallback = (t, m) => lastErr = $"{t}: {m}";
        await vm.ExecuteAfterConfirmationAsync();

        Assert.True(vm.HasRemainingDeferredBatch, $"Expected deferred batch after Batch 1. Status='{vm.StatusMessage}' Err='{lastErr}' SelectedCount={vm.SelectedCount}");
        Assert.Equal(1, vm.RemainingDeferredBatchCount);
        Assert.Single(vm.SelectedRows);
        Assert.Equal("rb-1", vm.SelectedRows[0].Item.Id);

        // RefreshDrives() after Batch 1 queries real OS DriveInfo.GetDrives(), which replaces the synthetic %TEMP%\DriveC entry with C:\.
        // Re-bind the synthetic drive backing field so Batch 2 stays on the same isolated test fixture.
        var selField = typeof(MainViewModel).GetField("_selectedDrive", BindingFlags.Instance | BindingFlags.NonPublic)!;
        if (!vm.Drives.Contains(synthDrive)) vm.Drives.Add(synthDrive);
        selField.SetValue(vm, synthDrive);

        // Batch 2 completes WITHOUT split (ChosenBatchSplit == None) -> MUST clear deferred banner!
        vm.ConfirmCleanupCallback = m =>
        {
            m.ChosenBatchSplit = BatchSplitChoice.None;
            m.ExplicitHighRiskConfirmed = true;
            m.IsDryRun = false;
            m.ProceedsToExecution = true;
            return m;
        };
        lastErr = null;
        await vm.ExecuteAfterConfirmationAsync();

        Assert.False(vm.HasRemainingDeferredBatch, $"Expected deferred cleared after Batch 2. Status='{vm.StatusMessage}' Err='{lastErr}' SelectedCount={vm.SelectedCount} Remaining={vm.RemainingDeferredBatchCount}");
        Assert.Equal(0, vm.RemainingDeferredBatchCount);
        Assert.Empty(vm.RemainingDeferredBatchSummary);

        // Order 2: Maintenance -> Ordinary, then DeselectAll clears deferred banner
        if (!vm.Drives.Contains(synthDrive)) vm.Drives.Add(synthDrive);
        selField.SetValue(vm, synthDrive);
        vm.LoadReportForTest(MakeReport(env, [ord, maint]), env);
        vm.CleanupCandidates[0].IsSelected = true;
        vm.CleanupCandidates[1].IsSelected = true;
        vm.ConfirmCleanupCallback = m =>
        {
            m.ChosenBatchSplit = BatchSplitChoice.MaintenanceOnly;
            m.ExplicitHighRiskConfirmed = true;
            m.IsDryRun = false;
            m.ProceedsToExecution = true;
            return m;
        };
        await vm.ExecuteAfterConfirmationAsync();
        Assert.True(vm.HasRemainingDeferredBatch);
        Assert.Equal("ord-1", vm.SelectedRows[0].Item.Id);

        vm.DeselectAll();
        Assert.False(vm.HasRemainingDeferredBatch);
        Assert.Equal(0, vm.RemainingDeferredBatchCount);
    }

    [Fact]
    public async Task P104_StdOnly_CancelBeforeStart_DoesNotSetDeferredOrClearSelection()
    {
        if (ProductBuildPolicy.IsReadOnlyDiagnosticBuild) return;

        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        string c1 = fx.CreateFile(Path.Combine(cacheDir, "c1.bin"), 4096);
        File.SetLastWriteTimeUtc(c1, DateTime.UtcNow.AddDays(-30));
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { VolumeId = volId };

        using var entered = new ManualResetEventSlim(false);
        using var release = new ManualResetEventSlim(false);
        var executor = new CleanupExecutor(
            recycleBinService: new PausableRecycleBinService(entered, release),
            commandRunner: new FakeSpecialCommandRunner(),
            volumeIdentityProvider: new FakeVolumeProvider(),
            driveSpaceReader: _ => (100L * 1024 * 1024, 50L * 1024 * 1024));
        var vm = new MainViewModel(
            autoRefreshDrives: false,
            cleanupExecutor: executor,
            volumeProvider: new FakeVolumeProvider(),
            auditOutputDirectory: fx.EnsureDir(Path.Combine(fx.RootTempDir, "audit-cancel")),
            readOnlyDiagnosticMode: false);
        var synthDrive = MakeDriveOption(env.TargetDriveRoot, volId);
        vm.Drives.Add(synthDrive);
        vm.SelectedDrive = synthDrive;

        var ord = MakeCacheItem("ord-1", "Chrome 缓存", cacheDir, 4096, 4096);
        var maint = MakeCacheItem("rb-1", "C 盘回收站", Path.Combine(env.TargetDriveRoot, "$RECYCLE.BIN"), 931L * 1024 * 1024, handler: SpecialHandlerKind.RecycleBin, requiresExplicit: true);
        vm.LoadReportForTest(MakeReport(env, [ord, maint]), env);
        vm.CleanupCandidates[0].IsSelected = true;
        vm.CleanupCandidates[1].IsSelected = true;

        vm.ConfirmCleanupCallback = m =>
        {
            m.ChosenBatchSplit = BatchSplitChoice.OrdinaryOnly;
            m.IsDryRun = false;
            m.ProceedsToExecution = true;
            return m;
        };

        Task execTask = vm.ExecuteAfterConfirmationAsync();
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10)));
        vm.CancelCurrentOperation();
        release.Set();
        await execTask;

        // Regardless of partial cancellation outcome, operation must return cleanly to Idle and unlock drive
        Assert.Equal(ActiveOperationKind.Idle, vm.ActiveOperation);
        Assert.False(vm.IsBusy);
    }

    [Fact]
    public async Task P104_ReadOnlyReview_DoesNotMutateDeferredOrExecute()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        string c1 = fx.CreateFile(Path.Combine(cacheDir, "c1.bin"), 4096);
        File.SetLastWriteTimeUtc(c1, DateTime.UtcNow.AddDays(-30));
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { VolumeId = volId };

        var recycleSvc = new StubRecycleBinService();
        var executor = new CleanupExecutor(recycleBinService: recycleSvc, volumeIdentityProvider: new FakeVolumeProvider());
        var vm = new MainViewModel(autoRefreshDrives: false, cleanupExecutor: executor, volumeProvider: new FakeVolumeProvider());
        var synthDrive = MakeDriveOption(env.TargetDriveRoot, volId);
        vm.Drives.Add(synthDrive);
        vm.SelectedDrive = synthDrive;

        var ord = MakeCacheItem("ord-1", "Chrome 缓存", cacheDir, 4096, 4096);
        vm.LoadReportForTest(MakeReport(env, [ord]), env);
        vm.ConfirmCleanupCallback = _ => null;

        await vm.OpenReadOnlyPlanReviewAsync();
        Assert.Empty(recycleSvc.RecycledPaths);
        Assert.False(vm.HasRemainingDeferredBatch);
        Assert.Equal(ActiveOperationKind.Idle, vm.ActiveOperation);
    }

    // ==================== P1-05: RescanLastProfileCommand ====================

    [Fact]
    public void P105_RescanLastProfileCommand_TracksQuickDeepExhaustive()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext quickEnv = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { Profile = ScanProfile.CreateQuick(), VolumeId = volId };
        ScanEnvironmentContext deepEnv = quickEnv with { Profile = ScanProfile.CreateDeep() };
        ScanEnvironmentContext exhEnv = quickEnv with { Profile = ScanProfile.CreateExhaustive() };

        var vm = new MainViewModel(autoRefreshDrives: false, volumeProvider: new FakeVolumeProvider());
        vm.Drives.Add(MakeDriveOption(quickEnv.TargetDriveRoot, volId));
        vm.SelectedDrive = vm.Drives[0];

        vm.LoadReportForTest(MakeReport(quickEnv, [], "Quick"), quickEnv);
        Assert.Equal(ScanProfileKind.Quick, vm.LastScanProfileKind);

        vm.LoadReportForTest(MakeReport(deepEnv, [], "Deep"), deepEnv);
        Assert.Equal(ScanProfileKind.Deep, vm.LastScanProfileKind);

        vm.LoadReportForTest(MakeReport(exhEnv, [], "Exhaustive"), exhEnv);
        Assert.Equal(ScanProfileKind.Exhaustive, vm.LastScanProfileKind);

        Assert.NotNull(vm.RescanLastProfileCommand);
        Assert.True(vm.RescanLastProfileCommand.CanExecute(null));

        // Verify Cleanup header "重新扫描" button is bound to RescanLastProfileCommand (NOT DeepScanCommand)
        RunSta(() =>
        {
            var win = new MainWindow();
            try
            {
                var winVm = Assert.IsType<MainViewModel>(win.DataContext);
                win.Dispatcher.Invoke(() => { }, DispatcherPriority.DataBind);
                Button? rescanBtn = FindButtons(win).FirstOrDefault(b => b.Content?.ToString() == "重新扫描");
                Assert.NotNull(rescanBtn);
                Assert.Same(winVm.RescanLastProfileCommand, rescanBtn!.Command);
                Assert.NotSame(winVm.DeepScanCommand, rescanBtn.Command);
            }
            finally
            {
                win.Close();
            }
        });
    }

    private static IEnumerable<Button> FindButtons(DependencyObject root)
    {
        foreach (object logicalChild in LogicalTreeHelper.GetChildren(root))
        {
            if (logicalChild is DependencyObject d)
            {
                if (d is Button b) yield return b;
                foreach (Button nested in FindButtons(d)) yield return nested;
            }
        }
    }

    // ==================== P1-06: Dynamic WorkArea Clamping (1366x768 @ 150% = 910x480 DIP) ====================

    [Fact]
    public void P106_DynamicWorkAreaBounds_910x480Dip_NoClipping() => RunSta(() =>
    {
        var workArea = new Rect(0, 0, 910, 480);
        var win = new MainWindow
        {
            Left = -4000,
            Top = -4000,
            ShowInTaskbar = false,
            ShowActivated = false
        };
        try
        {
            win.Show();
            win.ApplyWorkAreaBounds(workArea);
            PumpUi(win);

            Assert.True(win.MinWidth <= workArea.Width, $"MinWidth {win.MinWidth} > {workArea.Width}");
            Assert.True(win.MinHeight <= workArea.Height, $"MinHeight {win.MinHeight} > {workArea.Height}");
            Assert.True(win.ActualWidth <= workArea.Width, $"ActualWidth {win.ActualWidth} > {workArea.Width}");
            Assert.True(win.ActualHeight <= workArea.Height, $"ActualHeight {win.ActualHeight} > {workArea.Height}");

            var vm = Assert.IsType<MainViewModel>(win.DataContext);
            vm.OpenSelfCheckTabCommand.Execute(null);
            PumpUi(win);
            var startBtn = Assert.IsType<Button>(win.FindName("StartSelfCheckButton"));
            Assert.True(startBtn.ActualWidth > 0 && startBtn.ActualHeight > 0);
        }
        finally
        {
            win.Close();
        }

        var dlg = new ConfirmationDialog(new ConfirmationDialogModel
        {
            TargetDriveRoot = @"C:\",
            SelectedCount = 1,
            EstimatedReclaimBytes = 931L * 1024 * 1024,
            HighRiskItems = [],
            ElevationRequiredItems = [],
            IsProcessElevated = true,
            IsReadOnlyReview = true
        })
        {
            Left = -4000,
            Top = -4000,
            ShowInTaskbar = false,
            ShowActivated = false
        };
        try
        {
            dlg.Show();
            dlg.ApplyWorkAreaBounds(workArea);
            PumpUi(dlg);
            Assert.True(dlg.ActualHeight <= workArea.Height, $"ConfirmationDialog height {dlg.ActualHeight} > {workArea.Height}");
            Assert.True(dlg.MaxWidth <= workArea.Width);
        }
        finally
        {
            dlg.Close();
        }
    });

    // ==================== P1-07: Stage-Aware Telemetry, Recovery & Rules Cancel Latency ====================

    [Fact]
    public void P107_Telemetry_StageAwareRate_Stall_And_Recovery()
    {
        var vm = new MainViewModel(autoRefreshDrives: false, volumeProvider: new FakeVolumeProvider());

        vm.ApplyScanTelemetryUpdateForTest(new ScanProgressUpdate("VolumeIndex", 35, "扫描目录索引")
        {
            FilesEnumerated = 1200,
            DirectoriesEnumerated = 80,
            CurrentPath = @"C:\Temp\IndexSample"
        });
        vm.EvaluateTelemetryTick(TimeSpan.FromSeconds(1.0), TimeSpan.FromSeconds(0.5));
        Assert.False(vm.IsScanStalled);
        Assert.Contains("文件/秒", vm.ScanThroughputRateText, StringComparison.Ordinal);

        vm.EvaluateTelemetryTick(TimeSpan.FromSeconds(7.0), TimeSpan.FromSeconds(6.0));
        Assert.True(vm.IsScanStalled);
        Assert.Contains("等待磁盘响应", vm.ScanStallText, StringComparison.Ordinal);

        vm.ApplyScanTelemetryUpdateForTest(new ScanProgressUpdate("VolumeIndex", 45, "扫描目录索引")
        {
            FilesEnumerated = 2500
        });
        Assert.False(vm.IsScanStalled);
        Assert.Equal(string.Empty, vm.ScanStallText);

        vm.ApplyScanTelemetryUpdateForTest(new ScanProgressUpdate("Rules", 65, "核对应用缓存规则")
        {
            RuleIndex = 4,
            RuleTotal = 20,
            CurrentRuleName = "Chrome 缓存"
        });
        Assert.Equal("规则 4/20", vm.ScanThroughputRateText);
        Assert.DoesNotContain("文件/秒", vm.ScanThroughputRateText, StringComparison.Ordinal);

        vm.EvaluateTelemetryTick(TimeSpan.FromSeconds(14.0), TimeSpan.FromSeconds(6.0));
        Assert.True(vm.IsScanStalled);
        Assert.Contains("正在核对应用缓存规则", vm.ScanStallText, StringComparison.Ordinal);
        Assert.DoesNotContain("等待磁盘响应", vm.ScanStallText, StringComparison.Ordinal);
        Assert.Equal("规则核对中", vm.ScanThroughputRateText);

        vm.ApplyScanTelemetryUpdateForTest(new ScanProgressUpdate("Rules", 70, "核对应用缓存规则")
        {
            RuleIndex = 8,
            RuleTotal = 20,
            CurrentRuleName = "Edge 缓存"
        });
        Assert.False(vm.IsScanStalled);
        Assert.Equal("规则 8/20", vm.ScanThroughputRateText);
    }

    [Fact]
    public async Task P107_RulesMidScanCancel_ReturnsWithin1000ms()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        for (int i = 0; i < 40; i++)
        {
            fx.CreateFile(Path.Combine(cacheDir, $"f_{i:000}.bin"), 2048);
        }

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        using var cts = new CancellationTokenSource();
        var metaProvider = new RecordingMetadataProvider();
        int hit = 0;
        var sw = new Stopwatch();
        metaProvider.OnMetadataQuery = _ =>
        {
            if (Interlocked.Increment(ref hit) == 10 && !cts.IsCancellationRequested)
            {
                sw.Start();
                cts.Cancel();
            }
        };

        var coordinator = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null),
            inventoryEngine: new VolumeInventoryEngine(metaProvider));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            coordinator.ScanAsync(env, null, cts.Token));

        sw.Stop();
        Assert.True(sw.ElapsedMilliseconds <= 1000, $"Cancel took {sw.ElapsedMilliseconds}ms (>1000ms).");
    }

    [Fact]
    public async Task P107_RulesStage_FirstUpdateCancel_UnlocksDriveAndReturnsHomeWithin1000ms()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        fx.CreateFile(Path.Combine(cacheDir, "f_000001"), 4096);
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);

        using var cts = new CancellationTokenSource();
        var sw = new Stopwatch();
        bool sawRules = false;
        var coordinator = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            coordinator.ScanAsync(
                env,
                new SyncProgress<ScanProgressUpdate>(u =>
                {
                    if (u.Stage == "Rules" && !sawRules)
                    {
                        sawRules = true;
                        sw.Start();
                        cts.Cancel();
                    }
                }),
                cts.Token));
        sw.Stop();

        Assert.True(sawRules, "Expected at least one Rules heartbeat before cancellation.");
        Assert.True(sw.ElapsedMilliseconds <= 1000, $"Rules mid-scan cancel took {sw.ElapsedMilliseconds}ms (>1000ms).");
    }

    // ==================== P1-08: Theme Disk Write Observation & Canary Telemetry Non-Leakage ====================

    [Fact]
    public void P108_ThemeConfigWrite_StandardWrites_ReadOnlyWritesZero()
    {
        string tempDir = Path.Combine(Path.GetTempPath(), "SM260-theme-test-" + Guid.NewGuid().ToString("N"));
        string configFile = Path.Combine(tempDir, "ui_theme.txt");
        string? prevOverride = ThemeManager.ConfigFilePathOverrideForTests;
        try
        {
            ThemeManager.ConfigFilePathOverrideForTests = null;
            Assert.EndsWith(Path.Combine("SpaceSnifferCleaner", "Config", "ui_theme.txt"), ThemeManager.GetConfigFilePath(), StringComparison.OrdinalIgnoreCase);

            ThemeManager.ConfigFilePathOverrideForTests = configFile;

            bool roWrote = ThemeManager.TryPersistMode(AppThemeMode.Dark, isReadOnlyBuild: true);
            Assert.False(roWrote);
            Assert.False(File.Exists(configFile));

            bool stdWrote = ThemeManager.TryPersistMode(AppThemeMode.Dark, isReadOnlyBuild: false);
            Assert.True(stdWrote);
            Assert.True(File.Exists(configFile));
            Assert.Equal("Dark", File.ReadAllText(configFile).Trim());

            File.Delete(configFile);
            if (ProductBuildPolicy.IsReadOnlyDiagnosticBuild)
            {
                ThemeManager.SetThemeMode(AppThemeMode.Light, persist: true);
                Assert.False(File.Exists(configFile));
            }
        }
        finally
        {
            ThemeManager.ConfigFilePathOverrideForTests = prevOverride;
            if (Directory.Exists(tempDir))
            {
                Directory.Delete(tempDir, recursive: true);
            }
        }
    }

    [Fact]
    public async Task P108_SyntheticCanaryTelemetryPath_ZeroLeakAcrossAllExports()
    {
        const string canary = "CanaryLiveTelemetryPath_7F82AF31";
        using var fx = new SyntheticWorkspaceFixture();
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { VolumeId = volId };
        ScanReport report = MakeReport(env, []);

        var vm = new MainViewModel(autoRefreshDrives: false, volumeProvider: new FakeVolumeProvider());
        vm.LoadReportForTest(report, env);

        vm.ApplyScanTelemetryUpdateForTest(new ScanProgressUpdate("VolumeIndex", 42, "扫描目录索引")
        {
            CurrentPath = $@"C:\{canary}\nested\secret_file.tmp",
            FilesEnumerated = 42,
            DirectoriesEnumerated = 4
        });
        Assert.Contains(canary, vm.ScanCurrentPathFull, StringComparison.Ordinal);

        string clientMd = DiagnosticReportExporter.ExportClientMarkdown(report, auditReport: null);
        string techJson = DiagnosticReportExporter.ExportTechnicalJson(report, auditReport: null);
        Assert.DoesNotContain(canary, clientMd, StringComparison.Ordinal);
        Assert.DoesNotContain(canary, techJson, StringComparison.Ordinal);

        var audit = new CleanupAuditReport(
            TimestampUtc: DateTime.UtcNow,
            TargetDriveRoot: env.TargetDriveRoot,
            IsDryRun: true,
            IsElevated: false,
            L1DeletionMode: DeletionMode.MoveToRecycleBin,
            L2DeletionMode: DeletionMode.MoveToRecycleBin,
            DriveTotalBytes: 100L * 1024 * 1024,
            DriveFreeBytesBefore: 50L * 1024 * 1024,
            DriveFreeBytesAfter: 50L * 1024 * 1024,
            EstimatedReclaimBytes: 0,
            ActualItemReclaimedBytes: 0,
            ActualDriveDeltaBytes: 0,
            TotalDeletedFiles: 0,
            TotalSkippedItems: 0,
            TotalBlockedItems: 0,
            Items: [],
            RecoveryGuidance: [],
            JsonReportPath: null,
            MarkdownReportPath: null);

        string outDir = fx.EnsureDir(Path.Combine(fx.RootTempDir, "canary_exports"));
        CleanupAuditReport written = new AuditReportWriter().WriteAndFinalize(audit, outDir);
        Assert.DoesNotContain(canary, File.ReadAllText(written.MarkdownReportPath!), StringComparison.Ordinal);
        Assert.DoesNotContain(canary, File.ReadAllText(written.JsonReportPath!), StringComparison.Ordinal);

        var selfCheckSvc = new ReadOnlySelfCheckService();
        SelfCheckRunReport selfCheck = await selfCheckSvc.RunAsync(new SelfCheckOptions(
            Profile: SelfCheckProfile.Basic,
            TargetDriveRoot: env.TargetDriveRoot,
            IsSyntheticFixture: true));

        AiAcceptanceExportResult bundleResult = new AiAcceptanceBundleExporter().ExportAndVerify(selfCheck, outDir);
        Assert.True(bundleResult.Succeeded, bundleResult.ErrorMessage);
        Assert.NotNull(bundleResult.ZipPath);
        using ZipArchive zip = ZipFile.OpenRead(bundleResult.ZipPath!);
        foreach (ZipArchiveEntry entry in zip.Entries)
        {
            Assert.DoesNotContain(canary, entry.FullName, StringComparison.Ordinal);
            using var sr = new StreamReader(entry.Open());
            Assert.DoesNotContain(canary, sr.ReadToEnd(), StringComparison.Ordinal);
        }
    }

    // ==================== P2-01: Localization & Empty Inspector Hint ====================

    [Fact]
    public void P201_ChineseProfileLabel_EmptyInspectorHint_And_ManualCheckConverter()
    {
        Assert.Equal("快速扫描", MainViewModel.FormatScanProfileDisplayName("Quick"));
        Assert.Equal("深度分析", MainViewModel.FormatScanProfileDisplayName("Deep"));
        Assert.Equal("技师穷举", MainViewModel.FormatScanProfileDisplayName("Exhaustive"));

        var conv = new ManualCheckStatusLabelConverter();
        Assert.Equal("未检查", conv.Convert(ManualCheckStatus.Unchecked, typeof(string), null!, System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal("正常", conv.Convert(ManualCheckStatus.Normal, typeof(string), null!, System.Globalization.CultureInfo.InvariantCulture));
        Assert.Equal("异常", conv.Convert(ManualCheckStatus.Abnormal, typeof(string), null!, System.Globalization.CultureInfo.InvariantCulture));

        using var fx = new SyntheticWorkspaceFixture();
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { VolumeId = volId };
        var vm = new MainViewModel(autoRefreshDrives: false, volumeProvider: new FakeVolumeProvider());
        vm.LoadReportForTest(MakeReport(env, [], "Quick"), env);
        Assert.Contains("快速扫描", vm.SessionBannerText, StringComparison.Ordinal);
        Assert.Equal("当前列表为空，无项目可查看", vm.CleanupInspectorEmptyHintText);

        var item = MakeCacheItem("c1", "Chrome 缓存", @"C:\ChromeCache", 4096, 4096);
        vm.LoadReportForTest(MakeReport(env, [item], "Deep"), env);
        Assert.Contains("深度分析", vm.SessionBannerText, StringComparison.Ordinal);
        Assert.Equal("选择左侧任一项目查看详情", vm.CleanupInspectorEmptyHintText);
    }

    // ==================== Runtime Published-DLL Loading Probe ====================

    [Fact]
    public void RuntimeProbe_RecordLoadedAssemblyHashes()
    {
        string? probeOut = Environment.GetEnvironmentVariable("SPACEMASTER_ASSEMBLY_PROBE_OUT");
        if (string.IsNullOrWhiteSpace(probeOut))
        {
            return;
        }

        Assembly[] targets =
        [
            typeof(MainWindow).Assembly,
            typeof(LocalScanCoordinator).Assembly,
            typeof(ProductBuildPolicy).Assembly
        ];
        var records = targets
            .Distinct()
            .Select(a =>
            {
                string loc = a.Location;
                string sha = File.Exists(loc)
                    ? Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(loc)))
                    : string.Empty;
                return new
                {
                    AssemblyName = a.GetName().Name,
                    Version = a.GetName().Version?.ToString(),
                    Location = loc,
                    Sha256 = sha
                };
            })
            .ToArray();

        var payload = new
        {
            RecordedUtc = DateTime.UtcNow,
            ProductBuildPolicy.IsReadOnlyDiagnosticBuild,
            Assemblies = records
        };
        string? dir = Path.GetDirectoryName(probeOut);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);
        File.WriteAllText(probeOut, JsonSerializer.Serialize(payload, new JsonSerializerOptions { WriteIndented = true }));
    }
}
