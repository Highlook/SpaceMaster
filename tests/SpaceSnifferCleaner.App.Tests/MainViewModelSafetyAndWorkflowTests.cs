using System.IO;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using Xunit;

namespace SpaceSnifferCleaner.App.Tests;

public sealed class MainViewModelSafetyAndWorkflowTests : IDisposable
{
    private readonly string _tempRoot;
    private readonly string _driveC;
    private readonly string _driveD;

    public MainViewModelSafetyAndWorkflowTests()
    {
        _tempRoot = Path.Combine(Path.GetTempPath(), $"SSC_AppTests_{Guid.NewGuid():N}");
        _driveC = Path.Combine(_tempRoot, "DriveC");
        _driveD = Path.Combine(_tempRoot, "DriveD");
        Directory.CreateDirectory(Path.Combine(_driveC, "Users", "U", "AppData", "Local", "Temp"));
        Directory.CreateDirectory(Path.Combine(_driveD, "Cache"));
    }

    public void Dispose()
    {
        try
        {
            if (Directory.Exists(_tempRoot)) Directory.Delete(_tempRoot, recursive: true);
        }
        catch { }
    }

    [Fact]
    public void P0_01_SwitchingDrive_InvalidatesOldReportAndDisablesReviewAndCleanup()
    {
        var vm = new MainViewModel(autoRefreshDrives: false);
        var optC = new DriveOption { DriveRoot = _driveC, DriveLetter = "C", VolumeLabel = "OS", DriveTypeName = "本地磁盘", TotalBytes = 1000, FreeBytes = 500, VolumeId = "VOL-C", IsSystemDrive = true };
        var optD = new DriveOption { DriveRoot = _driveD, DriveLetter = "D", VolumeLabel = "Data", DriveTypeName = "本地磁盘", TotalBytes = 1000, FreeBytes = 500, VolumeId = "VOL-D", IsSystemDrive = false };
        vm.Drives.Add(optC);
        vm.Drives.Add(optD);
        vm.SelectedDrive = optC;

        string chromeCache = Path.Combine(_driveC, "Users", "U", "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        Directory.CreateDirectory(chromeCache);
        var cand = new ScanCandidateItem(
            "c1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", chromeCache, null, 4096,
            true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");

        var volC = new VolumeIdentity(_driveC, "C", "{G-C}", "1111", "OS", "NTFS", true);
        var reportC = new ScanReport(DateTime.UtcNow, _driveC, 1000, 500, false, false, [], null, [cand], [], [], [], [], null, [], [], [], [],
            Session: new ScanSessionInfo("s-c", 1, volC, _driveC, "Deep", 1, "2.0", DateTime.UtcNow, false));
        var envC = new ScanEnvironmentContext(_driveC, _driveC, Path.Combine(_driveC, "Windows"), Path.Combine(_driveC, "ProgramData"),
            [Path.Combine(_driveC, "Users", "U")], [], DateTime.UtcNow.AddHours(-1), false, VolumeId: volC.CompositeId);

        vm.LoadReportForTest(reportC, envC);
        Assert.True(vm.CanSubmitPlan);

        // Switch to D -> old report MUST be invalidated and submit disabled
        vm.SelectedDrive = optD;
        Assert.False(vm.HasReport);
        Assert.False(vm.CanSubmitPlan);
        Assert.False(vm.ReviewPlanCommand.CanExecute(null));
        Assert.False(vm.ExecuteCleanupCommand.CanExecute(null));
        Assert.Empty(vm.CleanupCandidates);
    }

    [Fact]
    public void T10_SelectRecommendedOnly_ReplacesManualL2_ZeroDisablesSubmit_AndNumericSortBytesMatches()
    {
        var vm = new MainViewModel(autoRefreshDrives: false);
        var optC = new DriveOption { DriveRoot = _driveC, DriveLetter = "C", VolumeLabel = "OS", DriveTypeName = "本地磁盘", TotalBytes = 1000, FreeBytes = 500, VolumeId = "VOL-C", IsSystemDrive = true };
        vm.Drives.Add(optC);
        vm.SelectedDrive = optC;

        string p1 = Path.Combine(_driveC, "f1.bin");
        string p2 = Path.Combine(_driveC, "f2.bin");
        string p3 = Path.Combine(_driveC, "f3.bin");
        string p4 = Path.Combine(_driveC, "f4.bin");

        var items = new[]
        {
            new ScanCandidateItem("l1", TargetOrigin.CatalogRule, TargetKind.SingleFile, SpecialHandlerKind.None,
                RiskTier.L1_SafeCleanup, "Cache", "900K cache", p1, null, 900L * 1024, false, false, true, false, false, "Rule", "Ready", "browser-chrome-cache"),
            new ScanCandidateItem("l2a", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
                RiskTier.L2_SystemOrConfirm, "DeadFile", "20M old", p2, null, 20L * 1024 * 1024, false, true, true, false, false, "Old", "Confirm"),
            new ScanCandidateItem("l2b", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
                RiskTier.L2_SystemOrConfirm, "DeadFile", "2G old", p3, null, 2L * 1024 * 1024 * 1024, false, true, true, false, false, "Old", "Confirm"),
            new ScanCandidateItem("l1b", TargetOrigin.CatalogRule, TargetKind.SingleFile, SpecialHandlerKind.None,
                RiskTier.L1_SafeCleanup, "Cache", "Recommended", p4, null, 512L * 1024, true, false, true, false, false, "Rule", "Ready", "browser-edge-cache")
        };

        var volC = new VolumeIdentity(_driveC, "C", "{G-C}", "1111", "OS", "NTFS", true);
        var report = new ScanReport(DateTime.UtcNow, _driveC, 1000, 500, false, false, [], null, items, [], [], [], [], null, [], [], [], [],
            Session: new ScanSessionInfo("s1", 1, volC, _driveC, "Deep", 1, "2.0", DateTime.UtcNow, false));
        var env = new ScanEnvironmentContext(_driveC, _driveC, Path.Combine(_driveC, "Windows"), Path.Combine(_driveC, "ProgramData"),
            [Path.Combine(_driveC, "Users", "U")], [], DateTime.UtcNow.AddHours(-1), false, VolumeId: volC.CompositeId);

        vm.LoadReportForTest(report, env);

        // Manually select L2 items
        var l2aRow = vm.CleanupCandidates.First(r => r.Item.Id == "l2a");
        var l2bRow = vm.CleanupCandidates.First(r => r.Item.Id == "l2b");
        l2aRow.IsSelected = true;
        l2bRow.IsSelected = true;
        Assert.Equal(3, vm.SelectedRows.Count);

        // "仅选推荐" MUST REPLACE old L2 selections (not append!)
        vm.SelectRecommendedOnly();
        Assert.Single(vm.SelectedRows);
        Assert.Equal("l1b", vm.SelectedRows[0].Item.Id);

        // Numeric SortBytes orders 900 KiB < 20 MiB < 2 GiB
        var sorted = vm.CleanupCandidates
            .Where(r => r.Item.Id is "l1" or "l2a" or "l2b")
            .OrderBy(r => r.SortBytes)
            .Select(r => r.Item.Id)
            .ToArray();
        Assert.Equal(["l1", "l2a", "l2b"], sorted);

        // Deselect all -> Review/Submit disabled
        vm.DeselectAll();
        Assert.Empty(vm.SelectedRows);
        Assert.False(vm.CanSubmitPlan);
        Assert.False(vm.ReviewPlanCommand.CanExecute(null));
    }

    [Fact]
    public async Task P1_05_ReadOnlyPlanReview_CannotToggleToLiveDelete_AndZeroImmediateEstimateByDefault()
    {
        var vm = new MainViewModel(autoRefreshDrives: false);
        var volC = new VolumeIdentity(_driveC, "C", "{G-C}", "1111", "OS", "NTFS", true);
        var optC = new DriveOption { DriveRoot = _driveC, DriveLetter = "C", VolumeLabel = "OS", DriveTypeName = "本地磁盘", TotalBytes = 1000, FreeBytes = 500, VolumeId = volC.CompositeId, IsSystemDrive = true };
        vm.Drives.Add(optC);
        vm.SelectedDrive = optC;

        string cacheDir = Path.Combine(_driveC, "Users", "U", "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        Directory.CreateDirectory(cacheDir);
        string f = Path.Combine(cacheDir, "data_1");
        File.WriteAllBytes(f, new byte[4096]);

        var cand = new ScanCandidateItem(
            "c1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", cacheDir, null, 4096,
            true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");

        var report = new ScanReport(DateTime.UtcNow, _driveC, 1000, 500, false, false, [], null, [cand], [], [], [], [], null, [], [], [], [],
            Session: new ScanSessionInfo("s1", 1, volC, _driveC, "Deep", 1, "2.0", DateTime.UtcNow, false));
        var env = new ScanEnvironmentContext(_driveC, _driveC, Path.Combine(_driveC, "Windows"), Path.Combine(_driveC, "ProgramData"),
            [Path.Combine(_driveC, "Users", "U")], [], DateTime.UtcNow.AddHours(-1), false, VolumeId: volC.CompositeId);

        ConfirmationDialogModel? capturedReview = null;
        vm.ConfirmCleanupCallback = m =>
        {
            capturedReview = m;
            return null; // User closes read-only review
        };

        vm.LoadReportForTest(report, env);
        await vm.OpenReadOnlyPlanReviewAsync();

        Assert.NotNull(capturedReview);
        Assert.True(capturedReview!.IsReadOnlyReview);
        Assert.True(capturedReview.IsDryRun);
        Assert.Equal(DeletionMode.MoveToRecycleBin, capturedReview.L1DeletionMode);
        Assert.Equal(4096L, capturedReview.Plan!.PlannedRecycleBytes);
        Assert.Equal(0L, capturedReview.Plan.PlannedImmediateReleaseBytes);
        Assert.True(File.Exists(f));
    }

    [Fact]
    public void Exclusion_RemovesFromSelection_AndUndoRestoresAvailability()
    {
        var vm = new MainViewModel(autoRefreshDrives: false);
        var optC = new DriveOption { DriveRoot = _driveC, DriveLetter = "C", VolumeLabel = "OS", DriveTypeName = "本地磁盘", TotalBytes = 1000, FreeBytes = 500, VolumeId = "VOL-C", IsSystemDrive = true };
        vm.Drives.Add(optC);
        vm.SelectedDrive = optC;

        string target = Path.Combine(_driveC, "temp_cache");
        var cand = new ScanCandidateItem("c1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "Cache", "Temp Cache", target, null, 4096, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var volC = new VolumeIdentity(_driveC, "C", "{G-C}", "1111", "OS", "NTFS", true);
        vm.LoadReportForTest(
            new ScanReport(DateTime.UtcNow, _driveC, 1000, 500, false, false, [], null, [cand], [], [], [], [], null, [], [], [], [],
                Session: new ScanSessionInfo("s1", 1, volC, _driveC, "Deep", 1, "2.0", DateTime.UtcNow, false)),
            new ScanEnvironmentContext(_driveC, _driveC, Path.Combine(_driveC, "Windows"), Path.Combine(_driveC, "ProgramData"),
                [Path.Combine(_driveC, "Users", "U")], [], DateTime.UtcNow.AddHours(-1), false, VolumeId: volC.CompositeId));

        Assert.Single(vm.SelectedRows);
        vm.ExcludePath(target);
        Assert.Empty(vm.SelectedRows);
        Assert.Contains(target, vm.ExcludedPathsList);

        vm.RemoveExclusion(target);
        Assert.DoesNotContain(target, vm.ExcludedPathsList);
        Assert.True(vm.CleanupCandidates[0].CanSelect);
    }

    [Fact]
    public void SearchFilter_ShowsHiddenSelectedCountHint_WhenSelectedItemsAreFilteredOut()
    {
        var vm = new MainViewModel(autoRefreshDrives: false);
        var volC = new VolumeIdentity(_driveC, "C", "{G-C}", "1111", "OS", "NTFS", true);
        var optC = new DriveOption { DriveRoot = _driveC, DriveLetter = "C", VolumeLabel = "OS", DriveTypeName = "本地磁盘", TotalBytes = 1000, FreeBytes = 500, VolumeId = volC.CompositeId, IsSystemDrive = true };
        vm.Drives.Add(optC);
        vm.SelectedDrive = optC;

        var c1 = new ScanCandidateItem("a", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "Cache", "AlphaCache", Path.Combine(_driveC, "alpha"), null, 1024, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var c2 = new ScanCandidateItem("b", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "Cache", "BetaCache", Path.Combine(_driveC, "beta"), null, 2048, true, false, true, false, false, "Rule", "Ready", "browser-edge-cache");

        vm.LoadReportForTest(
            new ScanReport(DateTime.UtcNow, _driveC, 1000, 500, false, false, [], null, [c1, c2], [], [], [], [], null, [], [], [], [],
                Session: new ScanSessionInfo("s1", 1, volC, _driveC, "Deep", 1, "2.0", DateTime.UtcNow, false)),
            new ScanEnvironmentContext(_driveC, _driveC, Path.Combine(_driveC, "Windows"), Path.Combine(_driveC, "ProgramData"),
                [Path.Combine(_driveC, "Users", "U")], [], DateTime.UtcNow.AddHours(-1), false, VolumeId: volC.CompositeId));

        Assert.Equal(2, vm.SelectedRows.Count);
        vm.SearchQuery = "Alpha";
        Assert.Single(vm.RecommendedRows);
        Assert.Contains("隐藏 1 项", vm.HiddenSelectedHint);
    }

    [Fact]
    public void ConfirmationDialog_ConfirmButton_IsNeverDefaultEnterAction()
    {
        Exception? threadEx = null;
        var t = new Thread(() =>
        {
            try
            {
                var model = new ConfirmationDialogModel
                {
                    TargetDriveRoot = _driveC,
                    SelectedCount = 1,
                    EstimatedReclaimBytes = 4096,
                    HighRiskItems = [],
                    ElevationRequiredItems = [],
                    IsProcessElevated = false,
                    IsReadOnlyReview = false
                };
                var dlg = new ConfirmationDialog(model);
                var confirmBtn = dlg.FindName("ConfirmButton") as System.Windows.Controls.Button;
                Assert.NotNull(confirmBtn);
                Assert.False(confirmBtn!.IsDefault);
                dlg.Close();
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join();
        Assert.Null(threadEx);
    }

    [Fact]
    public void ConfirmationDialog_SpecialMaintenance_DoesNotClaimMoveToRecycleBin_AndHidesOrdinaryOptions()
    {
        Exception? threadEx = null;
        var t = new Thread(() =>
        {
            try
            {
                var rbItem = new ScanCandidateItem("rb", TargetOrigin.CatalogRule, TargetKind.SpecialHandler,
                    SpecialHandlerKind.RecycleBin, RiskTier.L2_SystemOrConfirm, "RecycleBin", "清空回收站",
                    Path.Combine(_driveD, "$RECYCLE.BIN"), null, 851L * 1024 * 1024, false, true, true, false, false, "rb", "Confirm", CleanupRuleCatalog.RecycleBinRuleId);
                var model = new ConfirmationDialogModel
                {
                    TargetDriveRoot = _driveD,
                    SelectedCount = 1,
                    EstimatedReclaimBytes = 851L * 1024 * 1024,
                    HighRiskItems = [rbItem],
                    ElevationRequiredItems = [],
                    IsProcessElevated = false,
                    IsReadOnlyReview = false
                };
                var dlg = new ConfirmationDialog(model);
                var confirmBtn = dlg.FindName("ConfirmButton") as System.Windows.Controls.Button;
                var execPanel = dlg.FindName("ExecutionOptionsPanel") as System.Windows.Controls.Border;
                Assert.NotNull(confirmBtn);
                Assert.False(confirmBtn!.IsDefault);
                Assert.DoesNotContain("移入回收站", confirmBtn.Content?.ToString() ?? string.Empty);
                Assert.Equal(System.Windows.Visibility.Collapsed, execPanel!.Visibility);
                dlg.Close();
            }
            catch (Exception ex)
            {
                threadEx = ex;
            }
        });
        t.SetApartmentState(ApartmentState.STA);
        t.Start();
        t.Join();
        Assert.Null(threadEx);
    }
}
