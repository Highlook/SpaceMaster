using System.IO;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;
using Xunit.Abstractions;

namespace SpaceSnifferCleaner.App.Tests;

// All destructive operations are confined to newly created disposable fixture data.
// No elevation, real service control, shell launch, or real Recycle Bin calls.
public sealed class AuditRecovery251(ITestOutputHelper log)
{
    private const DeletionMode Recycle = DeletionMode.MoveToRecycleBin;
    private static string Cache(SyntheticWorkspaceFixture fx) => Path.Combine(fx.PrimaryUserProfile,
        "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
    private static string Update(SyntheticWorkspaceFixture fx) => Path.Combine(fx.WindowsRoot, "SoftwareDistribution", "Download");
    private static string Delivery(SyntheticWorkspaceFixture fx) => Path.Combine(fx.WindowsRoot, "ServiceProfiles",
        "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization");
    private static void CheckFixture(SyntheticWorkspaceFixture fx, string dir)
    {
        string root = Path.GetFullPath(fx.RootTempDir);
        Assert.StartsWith("SpaceSnifferCleanerTests_", Path.GetFileName(root));
        Assert.Equal(Path.TrimEndingDirectorySeparator(Path.GetFullPath(Path.GetTempPath())), Path.GetDirectoryName(root), ignoreCase: true);
        Assert.Equal(Path.Combine(root, "DriveC"), fx.SystemDriveRoot, ignoreCase: true);
        Assert.StartsWith(fx.SystemDriveRoot + Path.DirectorySeparatorChar, Path.GetFullPath(dir), StringComparison.OrdinalIgnoreCase);
        for (var d = new DirectoryInfo(dir); d != null; d = d.Parent)
        {
            Assert.True(d.Exists && !d.Attributes.HasFlag(FileAttributes.ReparsePoint));
            if (d.FullName.Equals(root, StringComparison.OrdinalIgnoreCase)) return;
        }
        throw new InvalidOperationException("Not inside fixture");
    }
    private static MockRecycleBinService RecordOnly() => new((paths, _) =>
        new RecycleOperationResult(true, 0, paths.Count, 0, [], "record only"));
    private static CleanupExecutor Executor(MockRecycleBinService bin, MockCommandRunner cmd) =>
        new(new PathGuard(), bin, cmd, specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => throw new InvalidOperationException("No shell"), TimeSpan.Zero));
    private static async Task<ScanReport> Scan(ScanEnvironmentContext env) => await new LocalScanCoordinator(
        spaceSnifferRunner: new MockSpaceSnifferRunner(), softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
        commandRunner: new MockCommandRunner(), externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _=>false, _=>false, ()=>null)).ScanAsync(env);
    private static MainViewModel Load(SyntheticWorkspaceFixture fx, ScanReport report, ScanEnvironmentContext env, CleanupExecutor exec)
    {
        var vm = new MainViewModel(cleanupExecutor: exec, spaceSnifferRunner: new MockSpaceSnifferRunner(),
            autoRefreshDrives: false, auditOutputDirectory: Path.Combine(fx.RootTempDir, "audit"));
        string id = report.Session!.Volume.CompositeId;
        vm.SelectedDrive = new DriveOption { DriveRoot=fx.SystemDriveRoot, DriveLetter="C", VolumeLabel="Fixture", DriveTypeName="Fixed",
            TotalBytes=100000000, FreeBytes=50000000, VolumeId=id, IsSystemDrive=true };
        vm.LoadReportForTest(report, env with { VolumeId = id });
        return vm;
    }
    private static ScanCandidateItem CacheItem(string cache, long bytes) => new("cache", TargetOrigin.CatalogRule,
        TargetKind.DirectoryContents, SpecialHandlerKind.None, RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache",
        cache, null, bytes, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
    // The fixture uses mock shell, command and recycle services. Only disposable files are changed.
    private const int MiB = 1024 * 1024;
    private static string Audit(SyntheticWorkspaceFixture fx) => Path.Combine(fx.RootTempDir, "audit");
    private static ScanEnvironmentContext Env(SyntheticWorkspaceFixture fx) =>
        fx.CreateEnvironment(isElevated:true, includeDism:false, includeDuplicates:false, includeDeadFiles:false);
    private static void SelectOnly(MainViewModel vm, string path)
    {
        vm.DeselectAll();
        var row = Assert.Single(vm.CleanupCandidates, r => r.Item.TargetPath.Equals(path,StringComparison.OrdinalIgnoreCase));
        row.IsSelected = true; Assert.True(row.IsSelected);
    }
    [Theory]
    [InlineData("normal")]
    [InlineData("late-memory")]
    [InlineData("late-retry")]
    [InlineData("late-recover")]
    [InlineData("late-repeat")]
    [InlineData("late-conflict")]
    public async Task VerifyRecovery(string scenario)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string cache = Cache(fx), audit = Audit(fx); CheckFixture(fx,cache);
        string sample = fx.CreateFile(Path.Combine(cache,"receipt.txt"),4096);
        bool late = scenario != "normal"; bool simulatedFailure = false;
        var bin = new MockRecycleBinService((paths,_) =>
        {
            Assert.Equal(sample,Assert.Single(paths),ignoreCase:true);
            if (late)
            {
                Assert.True(Directory.Exists(audit));
                Directory.Move(audit, Path.Combine(fx.RootTempDir,"audit-before-write"));
                File.WriteAllText(audit,"fixture-only");
                simulatedFailure = true;
            }
            return new RecycleOperationResult(true,0,1,0,[],"record only");
        });
        var cmd = new MockCommandRunner(); var ex = Executor(bin,cmd); var env = Env(fx);
        var vm = Load(fx,await Scan(env),env,ex); SelectOnly(vm,cache);
        int dialogs = 0;
        vm.ConfirmCleanupCallback = m => { dialogs++; if(m.IsReadOnlyReview) m.ProceedsToExecution=true; else m.IsDryRun=false; return m; };
        await vm.OpenReadOnlyPlanReviewAsync();
        var report = Assert.IsType<CleanupAuditReport>(vm.LastAuditReport);
        log.WriteLine($"BEFORE {scenario} dialogs={dialogs} simulated={simulatedFailure} calls={bin.Requests.Count} bytes={report.ActualRecycledBytes} failed={report.AuditPersistenceFailed} alert={vm.HasAuditRecoveryWarnings}");
        Assert.Equal(2,dialogs); Assert.Equal(late,simulatedFailure); Assert.Single(bin.Requests); Assert.Empty(cmd.Invocations);
        Assert.Equal(4096L,report.ActualRecycledBytes); Assert.True(File.Exists(sample)); Assert.Equal(late,report.AuditPersistenceFailed);
        Assert.False(string.IsNullOrWhiteSpace(report.AuditBatchId)); Assert.Equal(6,vm.SelectedTabIndex);
        if(late) Assert.True(vm.HasAuditRecoveryWarnings);
        if(scenario=="late-memory") return;
        if(scenario=="late-retry")
        {
            var rejected=vm.SaveAuditReportToDirectory(audit); Assert.False(rejected.Succeeded);
            Assert.Equal(report.AuditBatchId,vm.LastAuditReport!.AuditBatchId);Assert.True(vm.LastAuditReport.AuditPersistenceFailed);
            Assert.Single(bin.Requests); Assert.Equal(4096L,vm.LastAuditReport.ActualRecycledBytes); return;
        }
        string fallback=fx.EnsureDir(Path.Combine(fx.RootTempDir,"recovered"));
        string occupied=Path.Combine(fallback,$"audit_{report.AuditBatchId}.json");
        if(scenario=="late-conflict") File.WriteAllText(occupied,"preserve");
        if(late)
        {
            var saved=vm.SaveAuditReportToDirectory(fallback); Assert.True(saved.Succeeded,saved.ErrorMessage);
            if(scenario=="late-repeat")
            {
                string first=vm.LastAuditReport!.JsonReportPath!; string original=File.ReadAllText(first);
                var again=vm.SaveAuditReportToDirectory(fallback);Assert.True(again.Succeeded,again.ErrorMessage);
                Assert.Equal(original,File.ReadAllText(first));
            }
        }
        if(scenario=="late-conflict") Assert.Equal("preserve",File.ReadAllText(occupied));
        var last=Assert.IsType<CleanupAuditReport>(vm.LastAuditReport);
        using var parsed=System.Text.Json.JsonDocument.Parse(File.ReadAllText(last.JsonReportPath!));
        var json=parsed.RootElement; string diskId=json.GetProperty("AuditBatchId").GetString()!;
        bool diskFailed=json.GetProperty("AuditPersistenceFailed").GetBoolean();
        bool diskError=json.TryGetProperty("AuditPersistenceError",out var e)&&!string.IsNullOrWhiteSpace(e.GetString());
        string md=File.ReadAllText(last.MarkdownReportPath!);
        log.WriteLine($"AFTER {scenario} calls={bin.Requests.Count} bytes={json.GetProperty("ActualRecycledBytes").GetInt64()} uiFailed={last.AuditPersistenceFailed} diskFailed={diskFailed} error={diskError} sameId={last.AuditBatchId==diskId} mdId={md.Contains(diskId)}");
        Assert.Single(bin.Requests); Assert.Empty(cmd.Invocations); Assert.True(File.Exists(sample));
        Assert.Equal(4096L,json.GetProperty("ActualRecycledBytes").GetInt64()); Assert.Contains(diskId,md);
        Assert.Equal(last.JsonReportPath,json.GetProperty("JsonReportPath").GetString());
        Assert.False(last.AuditPersistenceFailed); Assert.Equal(last.AuditBatchId,diskId);
        Assert.Equal(last.AuditPersistenceFailed,diskFailed); Assert.False(diskError);
    }
}
