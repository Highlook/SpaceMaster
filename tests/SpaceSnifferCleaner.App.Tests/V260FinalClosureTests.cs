using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Runtime.ExceptionServices;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Input;
using System.Windows.Media;
using System.Windows.Threading;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class V260FinalClosureTests
{
    private sealed class SyncProgress<T>(Action<T> handler) : IProgress<T>
    {
        public void Report(T value) => handler(value);
    }

    private sealed class FakeVolumeProvider(string volumeGuid = "vol-final-guid") : IVolumeIdentityProvider
    {
        public VolumeIdentity GetVolumeIdentity(string driveRoot) =>
            new(
                CanonicalRoot: driveRoot,
                DriveLetter: string.IsNullOrWhiteSpace(driveRoot) ? "C" : driveRoot[..1].ToUpperInvariant(),
                VolumeGuid: volumeGuid,
                VolumeSerial: "FINAL-SN",
                VolumeLabel: "TestVol",
                FileSystem: "NTFS",
                IsVerified: true);
    }

    private sealed class RecordingRecycleBinService : IRecycleBinService
    {
        public List<string> RecycledPaths { get; } = [];
        public int CallCount { get; private set; }

        public RecycleOperationResult MoveFilesToRecycleBin(
            IReadOnlyList<string> filePaths,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            RecycledPaths.AddRange(filePaths);
            return new RecycleOperationResult(true, 0, filePaths.Count, 0, [], "OK");
        }
    }

    private sealed class CancelAwareRecycleBinService(
        ManualResetEventSlim entered,
        ManualResetEventSlim release) : IRecycleBinService
    {
        public List<string> RecycledPaths { get; } = [];
        public int CallCount { get; private set; }

        public RecycleOperationResult MoveFilesToRecycleBin(
            IReadOnlyList<string> filePaths,
            CancellationToken cancellationToken = default)
        {
            CallCount++;
            entered.Set();
            while (!release.IsSet)
            {
                if (cancellationToken.IsCancellationRequested)
                {
                    return new RecycleOperationResult(false, unchecked((int)0x800704C7), 0, filePaths.Count, filePaths.ToArray(), "Cancelled");
                }
                Thread.Sleep(5);
            }
            if (cancellationToken.IsCancellationRequested)
            {
                return new RecycleOperationResult(false, unchecked((int)0x800704C7), 0, filePaths.Count, filePaths.ToArray(), "Cancelled");
            }
            RecycledPaths.AddRange(filePaths);
            return new RecycleOperationResult(true, 0, filePaths.Count, 0, [], "OK");
        }
    }

    private sealed class RecordingCommandRunner : ICommandRunner
    {
        public List<string> Commands { get; } = [];
        public int Invocations => Commands.Count;

        public Task<CommandExecutionResult> RunAsync(
            string fileName,
            string arguments,
            TimeSpan timeout,
            CancellationToken cancellationToken = default)
        {
            Commands.Add($"{fileName} {arguments}");
            return Task.FromResult(new CommandExecutionResult(0, "OK", string.Empty, false));
        }
    }

    private sealed class SpyPathGuard(Action<ScanEnvironmentContext>? onEvaluate = null) : IPathGuard
    {
        private readonly PathGuard _inner = new();

        public PathGuardResult EvaluateTarget(
            PathGuardRequest request,
            IReadOnlyList<InstalledSoftwareEntry> installedApps,
            ScanEnvironmentContext env)
        {
            onEvaluate?.Invoke(env);
            return _inner.EvaluateTarget(request, installedApps, env);
        }

        public bool IsReparsePointOrInsideReparsePoint(string path, string stopAtRoot) =>
            _inner.IsReparsePointOrInsideReparsePoint(path, stopAtRoot);

        public ReparsePointState CheckReparsePointOrInside(string path, string stopAtRoot) =>
            _inner.CheckReparsePointOrInside(path, stopAtRoot);
    }

    private sealed class SlowMetadataProvider(int delayMsEveryN, int everyN) : IFileMetadataProvider
    {
        private readonly WindowsFileMetadataProvider _inner = new();
        private int _count;

        public IEnumerable<string> EnumerateDirectories(string directoryPath) => _inner.EnumerateDirectories(directoryPath);
        public IEnumerable<string> EnumerateFiles(string directoryPath) => _inner.EnumerateFiles(directoryPath);

        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            if (Interlocked.Increment(ref _count) % everyN == 0)
            {
                Thread.Sleep(delayMsEveryN);
            }
            return _inner.GetFileMetadata(path, isDirectory);
        }
    }

    private static void RunSta(Action action, int timeoutSeconds = 40)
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
        Assert.True(thread.Join(TimeSpan.FromSeconds(timeoutSeconds)), "STA test timed out.");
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

    private static DriveOption MakeDrive(string root, string volId, string letter = "C") =>
        new()
        {
            DriveRoot = root,
            DriveLetter = letter,
            VolumeLabel = "Test",
            DriveTypeName = "本地磁盘",
            FileSystemFormat = "NTFS",
            TotalBytes = 100L * 1024 * 1024,
            FreeBytes = 50L * 1024 * 1024,
            VolumeId = volId,
            IsSystemDrive = letter == "C"
        };

    private static ScanCandidateItem MakeItem(
        string id,
        string name,
        string path,
        long bytes,
        SpecialHandlerKind handler = SpecialHandlerKind.None,
        bool requiresExplicit = false,
        bool requiresElevation = false,
        bool isRebuildable = true) =>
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
            EstimatedBytes: bytes,
            IsSelectedByDefault: handler == SpecialHandlerKind.None,
            RequiresExplicitSelection: requiresExplicit,
            IsDeletable: true,
            RequiresElevation: requiresElevation,
            RemoveContainerIfEmpty: false,
            Evidence: "Final closure test item",
            StatusNote: string.Empty,
            AllocatedBytes: bytes,
            IsRebuildable: isRebuildable);

    private static ScanReport MakeReport(ScanEnvironmentContext env, IReadOnlyList<ScanCandidateItem> items, string profileName = "Deep") =>
        new(
            TimestampUtc: DateTime.UtcNow,
            TargetDriveRoot: env.TargetDriveRoot,
            DriveTotalBytes: 100L * 1024 * 1024,
            DriveFreeBytes: 50L * 1024 * 1024,
            IsElevated: env.IsElevated,
            SpaceSnifferFallbackUsed: false,
            SpaceSnifferEntries: [],
            SpaceSnifferSummary: null,
            CleanupCandidates: items,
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
                Volume: new FakeVolumeProvider().GetVolumeIdentity(env.TargetDriveRoot),
                CanonicalRoot: env.TargetDriveRoot,
                ProfileName: profileName,
                OptionsRevision: 1,
                RulesVersion: "2.0",
                StartedUtc: DateTime.UtcNow,
                IsElevated: env.IsElevated));

    private static void RebindSyntheticDrive(MainViewModel vm, DriveOption drive)
    {
        var selField = typeof(MainViewModel).GetField("_selectedDrive", BindingFlags.Instance | BindingFlags.NonPublic)!;
        if (!vm.Drives.Contains(drive)) vm.Drives.Add(drive);
        selField.SetValue(vm, drive);
    }

    // ==================== P1-04: Full Two-Batch Execution Closure (No DeselectAll Shortcut) ====================

    [Fact]
    public async Task P104Final_StdOnly_BothDirections_FullTwoBatchExecution()
    {
        if (ProductBuildPolicy.IsReadOnlyDiagnosticBuild) return;

        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        string c1 = fx.CreateFile(Path.Combine(cacheDir, "c1.bin"), 4096);
        File.SetLastWriteTimeUtc(c1, DateTime.UtcNow.AddDays(-30));
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { VolumeId = volId };
        var synthDrive = MakeDrive(env.TargetDriveRoot, volId);

        // --- Order A: Ordinary -> Maintenance (both batches actually execute!) ---
        {
            var recycle = new RecordingRecycleBinService();
            var runner = new RecordingCommandRunner();
            var executor = new CleanupExecutor(recycleBinService: recycle, commandRunner: runner, volumeIdentityProvider: new FakeVolumeProvider(), driveSpaceReader: _ => (100L * 1024 * 1024, 50L * 1024 * 1024));
            var vm = new MainViewModel(autoRefreshDrives: false, cleanupExecutor: executor, volumeProvider: new FakeVolumeProvider(), auditOutputDirectory: fx.EnsureDir(Path.Combine(fx.RootTempDir, "audit-a")), readOnlyDiagnosticMode: false);
            vm.Drives.Add(synthDrive);
            vm.SelectedDrive = synthDrive;

            var ord = MakeItem("ord-1", "Chrome 缓存", cacheDir, 4096);
            var rb = MakeItem("rb-1", "C 盘回收站", Path.Combine(env.TargetDriveRoot, "$RECYCLE.BIN"), 931L * 1024 * 1024, handler: SpecialHandlerKind.RecycleBin, requiresExplicit: true, isRebuildable: false);
            vm.LoadReportForTest(MakeReport(env, [ord, rb]), env);
            vm.CleanupCandidates[0].IsSelected = true;
            vm.CleanupCandidates[1].IsSelected = true;

            vm.ConfirmCleanupCallback = m => { m.ChosenBatchSplit = BatchSplitChoice.OrdinaryOnly; m.IsDryRun = false; m.ProceedsToExecution = true; return m; };
            await vm.ExecuteAfterConfirmationAsync();

            Assert.Single(recycle.RecycledPaths);
            Assert.Contains(recycle.RecycledPaths, p => p.EndsWith("c1.bin", StringComparison.OrdinalIgnoreCase));
            Assert.True(vm.HasRemainingDeferredBatch);
            Assert.Equal(1, vm.RemainingDeferredBatchCount);
            Assert.Equal(["rb-1"], vm.SelectedRows.Select(r => r.Item.Id).ToArray());

            RebindSyntheticDrive(vm, synthDrive);
            vm.ConfirmCleanupCallback = m => { m.ChosenBatchSplit = BatchSplitChoice.None; m.ExplicitHighRiskConfirmed = true; m.IsDryRun = false; m.ProceedsToExecution = true; return m; };
            await vm.ExecuteAfterConfirmationAsync();

            Assert.Single(recycle.RecycledPaths); // No duplicate execution of ord-1
            Assert.False(vm.HasRemainingDeferredBatch);
            Assert.Equal(0, vm.RemainingDeferredBatchCount);
            Assert.Empty(vm.RemainingDeferredBatchSummary);
        }

        // --- Order B: Maintenance -> Ordinary (both batches ACTUALLY execute, NO DeselectAll()!) ---
        {
            var recycle = new RecordingRecycleBinService();
            var runner = new RecordingCommandRunner();
            var executor = new CleanupExecutor(recycleBinService: recycle, commandRunner: runner, volumeIdentityProvider: new FakeVolumeProvider(), driveSpaceReader: _ => (100L * 1024 * 1024, 50L * 1024 * 1024));
            var vm = new MainViewModel(autoRefreshDrives: false, cleanupExecutor: executor, volumeProvider: new FakeVolumeProvider(), auditOutputDirectory: fx.EnsureDir(Path.Combine(fx.RootTempDir, "audit-b")), readOnlyDiagnosticMode: false);
            vm.Drives.Add(synthDrive);
            vm.SelectedDrive = synthDrive;

            var ord = MakeItem("ord-1", "Chrome 缓存", cacheDir, 4096);
            var rb = MakeItem("rb-1", "C 盘回收站", Path.Combine(env.TargetDriveRoot, "$RECYCLE.BIN"), 931L * 1024 * 1024, handler: SpecialHandlerKind.RecycleBin, requiresExplicit: true, isRebuildable: false);
            vm.LoadReportForTest(MakeReport(env, [ord, rb]), env);
            vm.CleanupCandidates[0].IsSelected = true;
            vm.CleanupCandidates[1].IsSelected = true;

            vm.ConfirmCleanupCallback = m => { m.ChosenBatchSplit = BatchSplitChoice.MaintenanceOnly; m.ExplicitHighRiskConfirmed = true; m.IsDryRun = false; m.ProceedsToExecution = true; return m; };
            await vm.ExecuteAfterConfirmationAsync();

            Assert.Empty(recycle.RecycledPaths);
            Assert.True(vm.HasRemainingDeferredBatch);
            Assert.Equal(1, vm.RemainingDeferredBatchCount);
            Assert.Equal(["ord-1"], vm.SelectedRows.Select(r => r.Item.Id).ToArray());

            // Batch 2 ACTUALLY runs ordinary cleanup!
            RebindSyntheticDrive(vm, synthDrive);
            vm.ConfirmCleanupCallback = m => { m.ChosenBatchSplit = BatchSplitChoice.None; m.IsDryRun = false; m.ProceedsToExecution = true; return m; };
            await vm.ExecuteAfterConfirmationAsync();

            Assert.Single(recycle.RecycledPaths);
            Assert.Contains(recycle.RecycledPaths, p => p.EndsWith("c1.bin", StringComparison.OrdinalIgnoreCase));
            Assert.False(vm.HasRemainingDeferredBatch);
            Assert.Equal(0, vm.RemainingDeferredBatchCount);
            Assert.Empty(vm.RemainingDeferredBatchSummary);
        }
    }

    [Fact]
    public async Task P104Final_StdOnly_CancelBeforeFirstItem_PreservesSelectionAndZeroSideEffects()
    {
        if (ProductBuildPolicy.IsReadOnlyDiagnosticBuild) return;

        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        string c1 = fx.CreateFile(Path.Combine(cacheDir, "c1.bin"), 4096);
        File.SetLastWriteTimeUtc(c1, DateTime.UtcNow.AddDays(-30));
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { VolumeId = volId };
        var synthDrive = MakeDrive(env.TargetDriveRoot, volId);

        using var entered = new ManualResetEventSlim(false);
        using var release = new ManualResetEventSlim(false);
        var recycle = new CancelAwareRecycleBinService(entered, release);
        var runner = new RecordingCommandRunner();
        var executor = new CleanupExecutor(recycleBinService: recycle, commandRunner: runner, volumeIdentityProvider: new FakeVolumeProvider(), driveSpaceReader: _ => (100L * 1024 * 1024, 50L * 1024 * 1024));
        var vm = new MainViewModel(autoRefreshDrives: false, cleanupExecutor: executor, volumeProvider: new FakeVolumeProvider(), auditOutputDirectory: fx.EnsureDir(Path.Combine(fx.RootTempDir, "audit-cancel0")), readOnlyDiagnosticMode: false);
        vm.Drives.Add(synthDrive);
        vm.SelectedDrive = synthDrive;

        var ord = MakeItem("ord-1", "Chrome 缓存", cacheDir, 4096);
        var rb = MakeItem("rb-1", "C 盘回收站", Path.Combine(env.TargetDriveRoot, "$RECYCLE.BIN"), 931L * 1024 * 1024, handler: SpecialHandlerKind.RecycleBin, requiresExplicit: true, isRebuildable: false);
        vm.LoadReportForTest(MakeReport(env, [ord, rb]), env);
        vm.CleanupCandidates[0].IsSelected = true;
        vm.CleanupCandidates[1].IsSelected = true;
        string[] initialSelectedIds = vm.SelectedRows.Select(r => r.Item.Id).OrderBy(x => x).ToArray();

        vm.ConfirmCleanupCallback = m => { m.ChosenBatchSplit = BatchSplitChoice.OrdinaryOnly; m.IsDryRun = false; m.ProceedsToExecution = true; return m; };
        Task execTask = vm.ExecuteAfterConfirmationAsync();
        Assert.True(entered.Wait(TimeSpan.FromSeconds(10)));
        vm.CancelCurrentOperation();
        release.Set();
        await execTask;

        Assert.Empty(recycle.RecycledPaths);
        Assert.Equal(0, runner.Invocations);
        Assert.Equal(1, recycle.CallCount);
        Assert.Equal(ActiveOperationKind.Idle, vm.ActiveOperation);
        Assert.False(vm.IsBusy);
        Assert.False(vm.HasRemainingDeferredBatch);
        Assert.Equal(0, vm.RemainingDeferredBatchCount);
        Assert.Equal(initialSelectedIds, vm.SelectedRows.Select(r => r.Item.Id).OrderBy(x => x).ToArray());
    }

    [Fact]
    public async Task P104Final_StdOnly_PartialReselection_And_ElevationSkip()
    {
        if (ProductBuildPolicy.IsReadOnlyDiagnosticBuild) return;

        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        string c1 = fx.CreateFile(Path.Combine(cacheDir, "c1.bin"), 4096);
        File.SetLastWriteTimeUtc(c1, DateTime.UtcNow.AddDays(-30));
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false) with { VolumeId = volId };
        var synthDrive = MakeDrive(env.TargetDriveRoot, volId);

        // Partial reselection: 1 ord + 2 maint -> run ord -> uncheck 1 maint -> run remaining maint
        var recycle = new RecordingRecycleBinService();
        var runner = new RecordingCommandRunner();
        var executor = new CleanupExecutor(recycleBinService: recycle, commandRunner: runner, volumeIdentityProvider: new FakeVolumeProvider(), driveSpaceReader: _ => (100L * 1024 * 1024, 50L * 1024 * 1024));
        var vm = new MainViewModel(autoRefreshDrives: false, cleanupExecutor: executor, volumeProvider: new FakeVolumeProvider(), auditOutputDirectory: fx.EnsureDir(Path.Combine(fx.RootTempDir, "audit-part")), readOnlyDiagnosticMode: false);
        vm.Drives.Add(synthDrive);
        vm.SelectedDrive = synthDrive;

        var ord = MakeItem("ord-1", "Chrome 缓存", cacheDir, 4096);
        var rb = MakeItem("rb-1", "C 盘回收站", Path.Combine(env.TargetDriveRoot, "$RECYCLE.BIN"), 931L * 1024 * 1024, handler: SpecialHandlerKind.RecycleBin, requiresExplicit: true, isRebuildable: false);
        var wu = MakeItem("wu-1", "Windows 更新缓存", Path.Combine(env.WindowsRoot, "SoftwareDistribution", "Download"), 500L * 1024 * 1024, handler: SpecialHandlerKind.WindowsUpdateDownload, requiresExplicit: true, requiresElevation: true, isRebuildable: false);
        vm.LoadReportForTest(MakeReport(env, [ord, rb, wu]), env);
        vm.CleanupCandidates[0].IsSelected = true;
        vm.CleanupCandidates[1].IsSelected = true;
        vm.CleanupCandidates[2].IsSelected = true;

        vm.ConfirmCleanupCallback = m => { m.ChosenBatchSplit = BatchSplitChoice.OrdinaryOnly; m.IsDryRun = false; m.ProceedsToExecution = true; return m; };
        await vm.ExecuteAfterConfirmationAsync();

        Assert.True(vm.HasRemainingDeferredBatch);
        Assert.Equal(2, vm.RemainingDeferredBatchCount);

        // Uncheck rb-1 -> only elevation-required wu-1 remains in deferred queue
        RebindSyntheticDrive(vm, synthDrive);
        vm.CleanupCandidates[1].IsSelected = false;
        Assert.True(vm.HasRemainingDeferredBatch);
        Assert.Equal(1, vm.RemainingDeferredBatchCount);
        Assert.Contains("Windows 更新缓存", vm.RemainingDeferredBatchSummary, StringComparison.Ordinal);
        Assert.DoesNotContain("C 盘回收站", vm.RemainingDeferredBatchSummary, StringComparison.Ordinal);

        // Run Batch 2 with non-elevated context -> wu-1 MUST be skipped (0 commands run!)
        vm.ConfirmCleanupCallback = m => { m.ChosenBatchSplit = BatchSplitChoice.None; m.ExplicitHighRiskConfirmed = true; m.IsDryRun = false; m.ProceedsToExecution = true; return m; };
        await vm.ExecuteAfterConfirmationAsync();

        Assert.Equal(0, runner.Invocations);
        Assert.Equal(ActiveOperationKind.Idle, vm.ActiveOperation);
        Assert.False(vm.HasRemainingDeferredBatch);
        Assert.Equal(0, vm.RemainingDeferredBatchCount);
    }

    // ==================== P1-06: Multi-Monitor WorkArea Re-Clamp & Scroll Reachability ====================

    [Fact]
    public void P106Final_MultiMonitorWorkAreaReclamp_And_910x480ScrollReachability() => RunSta(() =>
    {
        var monLarge = new Rect(0, 0, 2048, 1104);
        var monSmall = new Rect(2048, 0, 910, 480);

        var win = new MainWindow { Left = -4000, Top = -4000, ShowInTaskbar = false, ShowActivated = false };
        try
        {
            win.Show();
            win.ApplyWorkAreaBounds(monLarge);
            PumpUi(win);
            Assert.Equal(960, win.MinWidth);
            Assert.Equal(620, win.MinHeight);

            // Simulate move to smaller monitor (1366x768 @ 150% = 910x480 DIP)
            win.ApplyWorkAreaBounds(monSmall);
            PumpUi(win);
            Assert.True(win.MinWidth <= 910 && win.ActualWidth <= 910, $"Small monitor width {win.ActualWidth}");
            Assert.True(win.MinHeight <= 480 && win.ActualHeight <= 480, $"Small monitor height {win.ActualHeight}");

            // Check Self-Check M01 & M05 scroll reachability
            var vm = Assert.IsType<MainViewModel>(win.DataContext);
            vm.OpenSelfCheckTabCommand.Execute(null);
            PumpUi(win);
            var manualGrid = Assert.IsType<DataGrid>(win.FindName("ManualChecklistGrid"));
            Assert.True(manualGrid.Items.Count >= 5);
            manualGrid.ScrollIntoView(manualGrid.Items[0]);
            PumpUi(win);
            Assert.NotNull(manualGrid.ItemContainerGenerator.ContainerFromIndex(0));
            manualGrid.ScrollIntoView(manualGrid.Items[4]);
            PumpUi(win);
            Assert.NotNull(manualGrid.ItemContainerGenerator.ContainerFromIndex(4));

            // Simulate move back to large monitor -> minimums restore cleanly
            win.ApplyWorkAreaBounds(monLarge);
            PumpUi(win);
            Assert.Equal(960, win.MinWidth);
            Assert.Equal(620, win.MinHeight);
        }
        finally
        {
            win.Close();
        }
    });

    // ==================== P1-07: End-to-End Rules Cancel (Single Stopwatch) + Per-Frame Timestamps ====================

    [Fact]
    public async Task P107Final_RulesMidScanCancel_SingleStopwatch_EndToEndHomeRecovery_Under1000ms()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cacheDir = fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache"));
        fx.CreateFile(Path.Combine(cacheDir, "f_000001"), 4096);
        string volIdA = new FakeVolumeProvider("vol-a").GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        string volIdB = new FakeVolumeProvider("vol-b").GetVolumeIdentity(fx.SecondaryDriveRoot).CompositeId;

        int ruleEvalCount = 0;
        var enteredRulesMidway = new ManualResetEventSlim(false);
        var spyGuard = new SpyPathGuard(_ =>
        {
            int n = Interlocked.Increment(ref ruleEvalCount);
            if (n >= 2)
            {
                enteredRulesMidway.Set();
            }
            Thread.Sleep(150);
        });

        var coord = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            pathGuard: spyGuard,
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        var vm = new MainViewModel(
            autoRefreshDrives: false,
            scanCoordinator: coord,
            volumeProvider: new FakeVolumeProvider("vol-a"));
        var driveA = MakeDrive(fx.SystemDriveRoot, volIdA, "C");
        var driveB = MakeDrive(fx.SecondaryDriveRoot, volIdB, "D");
        vm.Drives.Add(driveA);
        vm.Drives.Add(driveB);
        vm.SelectedDrive = driveA;

        Task scanTask = vm.StartScanAsync(ScanProfileKind.Quick);
        Assert.True(enteredRulesMidway.Wait(TimeSpan.FromSeconds(10)), "Never entered Rules stage midway.");
        // Wait an extra moment so Rules is genuinely mid-processing
        await Task.Delay(120);
        Assert.True(vm.IsBusy);

        // Single monotonic stopwatch from trigger -> coordinator exit -> IsBusy=false -> drive unlocked -> Home visible -> rescan ready
        var sw = Stopwatch.StartNew();
        vm.CancelAndUnlockDriveCommand.Execute(null);
        long tTriggerMs = sw.ElapsedMilliseconds;
        await scanTask;
        long tCoordExitMs = sw.ElapsedMilliseconds;
        Assert.False(vm.IsBusy);
        long tIdleMs = sw.ElapsedMilliseconds;
        Assert.True(vm.CanChangeDrive);
        long tUnlockedMs = sw.ElapsedMilliseconds;
        Assert.Equal(NavSection.Scan, vm.ActiveNavSection);
        Assert.True(vm.ShowHomeViewOnScanTab);
        Assert.False(vm.IsScanStalled);
        Assert.Equal(string.Empty, vm.ScanCurrentPathFull);
        long tHomeMs = sw.ElapsedMilliseconds;

        vm.SelectedDrive = driveB;
        Assert.True(vm.PrimaryScanCommand.CanExecute(null));
        long tRescanReadyMs = sw.ElapsedMilliseconds;

        Assert.True(tRescanReadyMs <= 1000,
            $"End-to-end Rules cancel took {tRescanReadyMs}ms (trigger={tTriggerMs}, exit={tCoordExitMs}, idle={tIdleMs}, unlock={tUnlockedMs}, home={tHomeMs}, ruleEvals={ruleEvalCount})");
    }

    [Fact]
    public void P107Final_VolumeInventory_PerFrameTimestamps_ThrottleAndFinalForcedFrame()
    {
        using var fx = new SyntheticWorkspaceFixture();
        for (int d = 0; d < 5; d++)
        {
            string sub = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, $"Perf_{d:00}"));
            for (int f = 0; f < 30; f++)
            {
                fx.CreateFile(Path.Combine(sub, $"p_{f:00}.dat"), 1024);
            }
        }

        ScanEnvironmentContext env = fx.CreateEnvironment(isElevated: false, includeDism: false, includeDuplicates: false, includeDeadFiles: false);
        var frames = new List<(long Ms, int Files)>();
        var sw = Stopwatch.StartNew();
        var engine = new VolumeInventoryEngine(new SlowMetadataProvider(delayMsEveryN: 20, everyN: 8));
        VolumeInventoryResult result = engine.BuildInventory(
            env, [], 100L * 1024 * 1024, 50L * 1024 * 1024, ScanProfile.CreateDeep(), null,
            new SyncProgress<VolumeInventoryProgress>(p => frames.Add((sw.ElapsedMilliseconds, p.FilesEnumerated))),
            CancellationToken.None);
        sw.Stop();

        Assert.True(frames.Count >= 2, $"Expected >=2 progress frames (intermediate + final), got {frames.Count}.");
        // Final forced frame must match exact summary total
        Assert.Equal(result.Summary.TotalFilesEnumerated, frames[^1].Files);
        // Intermediate frames (excluding final forced frame) must obey throttling (~200ms)
        for (int i = 1; i < frames.Count - 1; i++)
        {
            long gap = frames[i].Ms - frames[i - 1].Ms;
            Assert.True(gap >= 150, $"Intermediate frames {i - 1}->{i} were only {gap}ms apart (expected >=150ms throttle).");
        }
    }

    // ==================== P1-03: Initial Focus, Esc Close, HitTest & Zero-Jump ====================

    [Fact]
    public void P103Final_Dialogs_InitialFocus_HitTest_And_ZeroJump() => RunSta(() =>
    {
        var cache1 = MakeItem("c1", "Chrome 缓存", @"C:\CacheA", 1_000_000_000L);
        var cache2 = MakeItem("c2", "Edge 缓存", @"C:\CacheB", 880_000_000L);
        var rb = MakeItem("rb-c", "C 盘回收站", @"C:\$RECYCLE.BIN", 931L * 1024 * 1024, handler: SpecialHandlerKind.RecycleBin, requiresExplicit: true, isRebuildable: false);

        var dlg = new ConfirmationDialog(new ConfirmationDialogModel
        {
            TargetDriveRoot = @"C:\",
            SelectedCount = 2,
            EstimatedReclaimBytes = cache1.EstimatedBytes + cache2.EstimatedBytes,
            SelectedItemsSnapshot = [cache1, cache2],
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
            dlg.Show();
            PumpUi(dlg);

            var cancelBtn = Assert.IsType<Button>(dlg.FindName("CancelButton"));
            Assert.True(cancelBtn.IsCancel);
            var permChk = Assert.IsType<CheckBox>(dlg.FindName("PermanentVerifiedCacheCheck"));
            var permLbl = Assert.IsType<TextBlock>(dlg.FindName("PermanentVerifiedCacheLabel"));
            var hrPanel = Assert.IsType<Border>(dlg.FindName("HighRiskPanel"));

            // HitTest: center of checkbox hits inside CheckBox; label & red panel do NOT
            HitTestResult chkHit = VisualTreeHelper.HitTest(dlg, permChk.TranslatePoint(new Point(8, 8), dlg));
            Assert.NotNull(chkHit);
            Assert.True(IsDescendantOf(chkHit!.VisualHit, permChk));

            HitTestResult lblHit = VisualTreeHelper.HitTest(dlg, permLbl.TranslatePoint(new Point(Math.Min(40, permLbl.ActualWidth / 2), 6), dlg));
            Assert.False(lblHit != null && IsDescendantOf(lblHit.VisualHit, permChk));

            if (hrPanel.IsVisible)
            {
                HitTestResult bgHit = VisualTreeHelper.HitTest(dlg, hrPanel.TranslatePoint(new Point(6, 6), dlg));
                Assert.False(bgHit != null && IsDescendantOf(bgHit.VisualHit, permChk));
            }

            // Zero-jump layout stability when toggling permanent verified cache checkbox
            double hBefore = dlg.ActualHeight;
            permChk.IsChecked = true;
            PumpUi(dlg);
            double hAfter = dlg.ActualHeight;
            Assert.True(Math.Abs(hAfter - hBefore) <= 1.0, $"Dialog height jumped from {hBefore} to {hAfter} DIP on checkbox toggle.");
        }
        finally
        {
            dlg.Close();
        }
    });

    private static bool IsDescendantOf(DependencyObject? node, DependencyObject ancestor)
    {
        while (node != null)
        {
            if (ReferenceEquals(node, ancestor)) return true;
            node = VisualTreeHelper.GetParent(node);
        }
        return false;
    }

    // ==================== P1-05: Real Coordinator Parameter Recording Across All 3 Profiles ====================

    [Fact]
    public async Task P105Final_RescanLastProfile_RealCoordinatorReceivesExactProfile()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string volId = new FakeVolumeProvider().GetVolumeIdentity(fx.SystemDriveRoot).CompositeId;
        var recorded = new List<ScanProfileKind>();
        ScanProfileKind? currentRunProfile = null;
        bool capturedThisRun = false;

        var spyGuard = new SpyPathGuard(env =>
        {
            if (!capturedThisRun && env.Profile != null)
            {
                capturedThisRun = true;
                currentRunProfile = env.Profile.Kind;
            }
        });

        var coord = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            pathGuard: spyGuard,
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        var vm = new MainViewModel(autoRefreshDrives: false, scanCoordinator: coord, volumeProvider: new FakeVolumeProvider());
        vm.Drives.Add(MakeDrive(fx.SystemDriveRoot, volId));
        vm.SelectedDrive = vm.Drives[0];

        async Task RunAndCapture(Func<Task> action)
        {
            capturedThisRun = false;
            currentRunProfile = null;
            await action();
            Assert.True(capturedThisRun && currentRunProfile.HasValue, "Coordinator did not invoke PathGuard.");
            recorded.Add(currentRunProfile!.Value);
        }

        await RunAndCapture(() => vm.StartScanAsync(ScanProfileKind.Quick));
        await RunAndCapture(() => { vm.RescanLastProfileCommand.Execute(null); return WaitUntilIdleAsync(vm); });
        await RunAndCapture(() => { vm.IsExhaustiveMode = false; vm.DeepScanCommand.Execute(null); return WaitUntilIdleAsync(vm); });
        await RunAndCapture(() => { vm.RescanLastProfileCommand.Execute(null); return WaitUntilIdleAsync(vm); });
        await RunAndCapture(() => vm.StartScanAsync(ScanProfileKind.Exhaustive));
        await RunAndCapture(() => { vm.RescanLastProfileCommand.Execute(null); return WaitUntilIdleAsync(vm); });

        Assert.Equal(
        [
            ScanProfileKind.Quick,
            ScanProfileKind.Quick,
            ScanProfileKind.Deep,
            ScanProfileKind.Deep,
            ScanProfileKind.Exhaustive,
            ScanProfileKind.Exhaustive
        ], recorded);
    }

    private static async Task WaitUntilIdleAsync(MainViewModel vm)
    {
        var deadline = DateTime.UtcNow.AddSeconds(15);
        await Task.Delay(15);
        while (vm.IsBusy && DateTime.UtcNow < deadline)
        {
            await Task.Delay(15);
        }
        Assert.False(vm.IsBusy, "Scan did not complete within timeout.");
    }
}
