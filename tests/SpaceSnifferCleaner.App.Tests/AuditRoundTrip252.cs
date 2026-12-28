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
public sealed class AuditRoundTrip252(ITestOutputHelper log)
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

    // Verification stays inside the disposable fixture; only the recording recycle service receives the item.
    [Theory]
    [InlineData("before")]
    [InlineData("after")]
    [InlineData("repeat")]
    [InlineData("collision")]
    public async Task ModelAndLatestPair(string stage)
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Cache(fx); CheckFixture(fx,dir);
        string file=fx.CreateFile(Path.Combine(dir,"paper.txt"),4096); var env=Env(fx); string audit=Audit(fx);
        if(stage=="before") fx.CreateFile(audit,64);
        var bin=new MockRecycleBinService((paths,_)=>{
            Assert.Equal(file,Assert.Single(paths)); Assert.True(Directory.Exists(audit));
            Directory.Move(audit,Path.Combine(fx.RootTempDir,"first-audit"));
            File.WriteAllText(audit,"test only");
            return new RecycleOperationResult(true,0,1,0,[],"record only");
        });
        var cmd=new MockCommandRunner(); var ex=Executor(bin,cmd);var vm=Load(fx,await Scan(env),env,ex); SelectOnly(vm,dir);
        string? opened=null; vm.OpenFileCallback=path=>opened=path;
        vm.ConfirmCleanupCallback=m=>{if(m.IsReadOnlyReview)m.ProceedsToExecution=true;else m.IsDryRun=false;return m;};
        await vm.OpenReadOnlyPlanReviewAsync();var failed=Assert.IsType<CleanupAuditReport>(vm.LastAuditReport);
        Assert.True(failed.AuditPersistenceFailed); Assert.False(vm.OpenAuditLogCommand.CanExecute(null));
        Assert.False(string.IsNullOrEmpty(failed.InitialAuditPersistenceError));
        var dest=fx.EnsureDir(Path.Combine(fx.RootTempDir,"补存 空格"));
        var marker=Path.Combine(dest,$"audit_{failed.AuditBatchId}.md");
        if(stage=="collision") Directory.CreateDirectory(marker);
        Assert.True(vm.SaveAuditReportToDirectory(dest).Succeeded);
        var saved=Assert.IsType<CleanupAuditReport>(vm.LastAuditReport);
        Assert.False(vm.SaveAuditReportToDirectory(audit).Succeeded); Assert.Same(saved,vm.LastAuditReport);
        if(stage=="repeat"){
            string original=File.ReadAllText(saved.JsonReportPath!);
            Assert.True(vm.SaveAuditReportToDirectory(dest).Succeeded);
            Assert.Equal(original,File.ReadAllText(saved.JsonReportPath!));
        }
        var cur=Assert.IsType<CleanupAuditReport>(vm.LastAuditReport);
        Assert.True(vm.OpenAuditLogCommand.CanExecute(null)); vm.OpenAuditLogCommand.Execute(null); Assert.Equal(cur.MarkdownReportPath,opened);
        string md=File.ReadAllText(opened!);using var json=System.Text.Json.JsonDocument.Parse(File.ReadAllText(cur.JsonReportPath!));
        var root=json.RootElement; bool changed=cur.AuditBatchId!=failed.AuditBatchId;
        log.WriteLine($"PAIR stage={stage} calls={bin.Requests.Count} bytes={cur.ActualRecycledBytes} status={cur.Items.Single().Status} idChanged={changed} latestOpened={opened==cur.MarkdownReportPath} history={cur.InitialAuditPersistenceError==failed.InitialAuditPersistenceError} saved={ !cur.AuditPersistenceFailed}");
        Assert.Equal(failed.AuditBatchId,cur.OriginalAuditBatchId);Assert.Equal(cur.AuditBatchId,root.GetProperty("AuditBatchId").GetString());
        Assert.Equal(failed.AuditBatchId,root.GetProperty("OriginalAuditBatchId").GetString());
        Assert.Equal(failed.InitialAuditPersistenceError,root.GetProperty("InitialAuditPersistenceError").GetString());
        Assert.Equal(cur.JsonReportPath,root.GetProperty("JsonReportPath").GetString());
        Assert.Equal(cur.MarkdownReportPath,root.GetProperty("MarkdownReportPath").GetString());
        Assert.False(root.GetProperty("AuditPersistenceFailed").GetBoolean());Assert.Null(root.GetProperty("AuditPersistenceError").GetString());
        Assert.Contains(cur.AuditBatchId!,md);Assert.Contains(failed.AuditBatchId!,md);
        Assert.Equal(stage is "repeat" or "collision",changed);
        if(stage=="collision") Assert.True(Directory.Exists(marker));
        if(stage=="before") Assert.Equal("BlockedAuditDestinationUnavailable",Assert.Single(cur.Items).Status);
        Assert.Equal(stage=="before"?0:1,bin.Requests.Count); Assert.Empty(cmd.Invocations);Assert.True(File.Exists(file));
        Assert.Equal(stage=="before"?0L:4096L,root.GetProperty("ActualRecycledBytes").GetInt64());
    }

    [Fact]
    public async Task Diagnostic_ParallelExportsOfOneBatch()
    {
        using var fx=new SyntheticWorkspaceFixture();string dir=Cache(fx); CheckFixture(fx,dir);
        fx.CreateFile(Path.Combine(dir,"preview.txt"),2048); var item=CacheItem(dir,2048);
        var bin=RecordOnly();var cmd=new MockCommandRunner();var ex=Executor(bin,cmd);
        var sample=await ex.ExecuteAsync(new(Env(fx),[item],[],Recycle,Recycle,false,false,true,Audit(fx)));
        Assert.True(sample.IsDryRun);Assert.NotNull(sample.AuditBatchId);
        string folder=fx.EnsureDir(Path.Combine(fx.RootTempDir,"shared"));
        var writer=new AuditReportWriter();
        var pairs=await Task.WhenAll(Enumerable.Range(0,12).Select(_=>Task.Run(()=>writer.WriteAndFinalize(sample,folder))));
        var ids=pairs.Select(p=>p.AuditBatchId).Distinct().Count();var files=Directory.GetFiles(folder);
        log.WriteLine($"PARALLEL policy={ProductBuildPolicy.IsReadOnlyDiagnosticBuild} exports={pairs.Length} ids={ids} files={files.Length} calls={bin.Requests.Count}");
        Assert.Equal(12,ids); Assert.Equal(24,files.Length);Assert.Empty(bin.Requests);Assert.Empty(cmd.Invocations);
        foreach(var p in pairs){
            Assert.Equal(sample.AuditBatchId,p.OriginalAuditBatchId);
            using var j=System.Text.Json.JsonDocument.Parse(File.ReadAllText(p.JsonReportPath!));
            Assert.Equal(p.AuditBatchId,j.RootElement.GetProperty("AuditBatchId").GetString());
            Assert.Equal(sample.AuditBatchId,j.RootElement.GetProperty("OriginalAuditBatchId").GetString());
            var text=File.ReadAllText(p.MarkdownReportPath!);Assert.Contains(p.AuditBatchId!,text);Assert.Contains(sample.AuditBatchId!,text);
        }
    }

    // Exercise error-history privacy with a real dry-run audit. Only synthetic paths are supplied.
    [Theory]
    [InlineData("standard","technical")]
    [InlineData("custom","technical")]
    [InlineData("custom","client")]
    [InlineData("custom","recovered")]
    [InlineData("standard","recovered")]
    [InlineData("custom","local")]
    public async Task Diagnostic_ErrorHistory(string location,string channel)
    {
        using var fx=new SyntheticWorkspaceFixture();var dir=Cache(fx);CheckFixture(fx,dir);
        fx.CreateFile(Path.Combine(dir,"paper.txt"),4096);var env=Env(fx);var bin=RecordOnly();var cmd=new MockCommandRunner();
        var root=location=="standard"?Path.Combine(fx.PrimaryUserProfile,"Documents"):Path.Combine(fx.SystemDriveRoot,"MovedPersonal");
        fx.EnsureDir(root);CheckFixture(fx,root);
        env=env with {PersonalProtectedRoots=fx.BuildDefaultPersonalRoots().Append(root).Distinct().ToArray()};
        const string token="Private252Marker";string blocked=fx.CreateFile(Path.Combine(root,token+"_客户甲"),16);
        var scan=await Scan(env);var ex=Executor(bin,cmd);
        var fail=await ex.ExecuteAsync(new(env,[CacheItem(dir,4096)],[],Recycle,Recycle,false,false,true,blocked));
        Assert.True(fail.IsDryRun);Assert.True(fail.AuditPersistenceFailed);Assert.Contains(token,fail.InitialAuditPersistenceError!);
        var audit=channel=="recovered"?new AuditReportWriter().WriteAndFinalize(fail,Audit(fx)):fail;
        string output;bool current=false,history=false,guidance=false;
        if(channel=="client"){ output=DiagnosticReportExporter.ExportClientMarkdown(scan,audit);guidance=output.Contains(token); }
        else {
            output=DiagnosticReportExporter.ExportTechnicalJson(scan,audit,redactPersonalInfo:channel!="local");
            using var json=System.Text.Json.JsonDocument.Parse(output); var a=json.RootElement.GetProperty("AuditReport");
            current=a.GetProperty("AuditPersistenceError").GetString()?.Contains(token)==true;
            history=a.GetProperty("InitialAuditPersistenceError").GetString()?.Contains(token)==true;
            guidance=a.GetProperty("RecoveryGuidance").EnumerateArray().Any(x=>x.GetString()?.Contains(token)==true);
        }
        log.WriteLine($"EXPORT location={location} channel={channel} policy={ProductBuildPolicy.IsReadOnlyDiagnosticBuild} dry={audit.IsDryRun} failure={audit.AuditPersistenceFailed} currentName={current} historyName={history} guidanceName={guidance} calls={bin.Requests.Count}");
        Assert.Empty(bin.Requests);Assert.Empty(cmd.Invocations); Assert.True(File.Exists(blocked));
        if(channel=="local"){Assert.True(current&&history);return;}
        Assert.False(current||history||guidance,"Default export retained a protected personal name in the audit section");
    }
}
