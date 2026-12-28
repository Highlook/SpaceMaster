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
public sealed class AuthorizationAndOutcomeTests(ITestOutputHelper log)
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
    private static CommandExecutionResult Ok(string output="") => new(0,output,"",false);
    private static CommandExecutionResult Denied() => new(5,"","Access denied in fixture",false);

    private const DeletionMode Permanent=DeletionMode.PermanentDelete;
    private static ScanCandidateItem Pick(ScanReport r,SpecialHandlerKind kind) =>
        Assert.Single(r.CleanupCandidates,c=>c.SpecialHandler==kind);

    // Must observe STOPPED, not just the absence of a stop error.
    [Theory]
    [InlineData("1  STOPPED",true)]
    [InlineData("2  START_PENDING",false)]
    [InlineData("3  STOP_PENDING",false)]
    [InlineData("unknown",false)]
    public async Task InitialServiceState(string state,bool canDelete)
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Update(fx); CheckFixture(fx,dir);
        string file=fx.CreateFile(Path.Combine(dir,"fixture.cab"),4096);
        var env=Env(fx); var r=await Scan(env); var wu=Pick(r,SpecialHandlerKind.WindowsUpdateDownload);
        Assert.Equal(dir,wu.TargetPath,ignoreCase:true);
        var cmd=new MockCommandRunner((_,args,_,_)=>args.StartsWith("query")?Ok("STATE : "+state):Denied());
        var ex=Executor(RecordOnly(),cmd); var vm=Load(fx,r,env,ex); SelectOnly(vm,dir);
        int callbacks=0; vm.ConfirmCleanupCallback=m=>{
            callbacks++; if(m.IsReadOnlyReview) {m.ProceedsToExecution=true;return m;}
            var planned=Assert.Single(Assert.Single(m.PreviewPolicyPlan!(true,false).Items).ExpandedFiles);
            Assert.Equal(file,planned.CanonicalPath,ignoreCase:true);
            m.ExplicitHighRiskConfirmed=true; m.IsDryRun=false; return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync(); Assert.Equal(2,callbacks);
        var a=Assert.IsType<CleanupAuditReport>(ex.LastAuditReport); var i=Assert.Single(a.Items);
        log.WriteLine($"WU initial={state} callbacks={callbacks} calls={cmd.Invocations.Count} exists={File.Exists(file)} permanent={a.ActualPermanentDeletedBytes} status={i.Status} claimedStopped={i.Message.Contains("原已停止")}");
        Assert.Contains(cmd.Invocations,c=>c.Arguments.StartsWith("query"));
        Assert.Equal(canDelete,!File.Exists(file)); Assert.Equal(canDelete?4096L:0L,a.ActualPermanentDeletedBytes);
        if(!canDelete) Assert.DoesNotContain("原已停止",i.Message);
    }

    [Fact]
    public async Task EmptyUpdateManifestMustNotStopServices()
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Update(fx); CheckFixture(fx,dir);
        string file=fx.CreateFile(Path.Combine(dir,"locked.cab"),4096); var env=Env(fx);
        var wu=Pick(await Scan(env),SpecialHandlerKind.WindowsUpdateDownload);
        using var held=File.Open(file,FileMode.Open,FileAccess.ReadWrite,FileShare.None);
        var plan=new CleanupPlanBuilder().BuildPlan(env,[wu],[],Recycle,Recycle,true); var p=Assert.Single(plan.Items);
        Assert.True(plan.IsValid); Assert.Empty(p.ExpandedFiles); bool stopped=false;
        var cmd=new MockCommandRunner((_,args,_,_)=>{
            if(args.StartsWith("stop")) stopped=true; if(args.StartsWith("start")) stopped=false;
            return Ok(stopped?"STATE : 1  STOPPED":"STATE : 4  RUNNING");
        });
        var a=await Executor(RecordOnly(),cmd).ExecuteAsync(new CleanupExecutionRequest(env,[wu],[],Recycle,Recycle,false,true,false,Audit(fx),ApprovedPlan:plan));
        log.WriteLine($"EMPTY disposition={p.Disposition} files={p.FileCount} ops={string.Join(",",cmd.Invocations.Select(x=>x.Arguments.Split(' ')[0]))} status={a.Items.Single().Status}");
        Assert.DoesNotContain(cmd.Invocations,c=>c.Arguments.StartsWith("stop") || c.Arguments.StartsWith("start"));
    }

    // The plan is FINAL, not just the read-only preview. The request must not add destructive actions.
    [Theory]
    [InlineData("recycle")]
    [InlineData("explicit")]
    [InlineData("l1-only")]
    [InlineData("verified-flag")]
    [InlineData("long-fallback")]
    [InlineData("long-only")]
    public async Task FinalActionMustBeBound(string test)
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Cache(fx); CheckFixture(fx,dir);
        bool lp=test=="long-fallback" || test=="long-only", approved=test=="explicit", drift=test=="l1-only" || test=="verified-flag" || lp;
        string file=lp ? fx.CreateLongPathFile(dir,"notes.txt",320,4096) : fx.CreateFile(Path.Combine(dir,"f_000001"),4096);
        if(test=="long-fallback") fx.CreateFile(Path.Combine(dir,"short.txt"),1024);
        var env=Env(fx); var it=CacheItem(dir,test=="long-fallback"?5120:4096); var b=new CleanupPlanBuilder();
        var p=b.BuildPlan(env,[it],[],Recycle,Recycle,false);
        var signed=b.ApplyConfirmedPolicyToFrozenPlan(p,env,[it],[],approved?Permanent:Recycle,Recycle,false,approved);
        var i=Assert.Single(signed.Items); Assert.True(signed.IsValid);
        if(lp) Assert.Equal(1,i.SkippedLongPathCount); else Assert.Equal(approved?Permanent:Recycle,Assert.Single(i.ExpandedFiles).EffectiveMode);
        var bin=RecordOnly(); var cmd=new MockCommandRunner();
        var req=new CleanupExecutionRequest(env,[it],[],approved||test=="l1-only"?Permanent:Recycle,Recycle,lp,false,false,Audit(fx),
            ApprovedPlan:signed,PermanentDeleteVerifiedRebuildableOnly:approved || test=="verified-flag");
        var a=await Executor(bin,cmd).ExecuteAsync(req); bool exists=File.Exists(ProtectedPathCatalog.ToLongIoPath(file));
        log.WriteLine($"MODE {test} approvedRecycle={signed.PlannedRecycleBytes} approvedSkip={i.SkippedLongPathCount} approvedImmediate={signed.PlannedImmediateReleaseBytes} actualPermanent={a.ActualPermanentDeletedBytes} bin={bin.Requests.Count} exists={exists} status={a.Items.Single().Status}");
        Assert.Equal(!approved,exists); Assert.Equal(approved?4096L:0L,a.ActualPermanentDeletedBytes);
        if(drift) { Assert.Empty(cmd.Invocations); Assert.Empty(bin.Requests); }
        if(test=="recycle") Assert.Equal(4096L,a.ActualRecycledBytes);
    }

    [Fact]
    public async Task HighRiskFlagCannotPromoteAPlanThatWasOnlyReviewedAsPending()
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Delivery(fx); CheckFixture(fx,dir);
        fx.CreateFile(Path.Combine(dir,"fixture.bin"),4096); var env=Env(fx);
        var r=await Scan(env); var it=Pick(r,SpecialHandlerKind.DeliveryOptimization);
        var plan=new CleanupPlanBuilder().BuildPlan(env,[it],[],Recycle,Recycle,explicitHighRiskConfirmed:false,session:r.Session,activeVolumeId:r.Session!.Volume.CompositeId);
        var p=Assert.Single(plan.Items); Assert.True(plan.IsValid); Assert.Equal(PlannedItemDisposition.PendingConfirmation,p.Disposition);
        var cmd=new MockCommandRunner(); var bin=RecordOnly();
        var audit=await Executor(bin,cmd).ExecuteAsync(new CleanupExecutionRequest(env,[it],[],Recycle,Recycle,false,true,false,Audit(fx),Session:r.Session,ActiveVolumeId:r.Session.Volume.CompositeId,ApprovedPlan:plan));
        bool invoked=cmd.Invocations.Any(x=>x.Arguments.Contains("Delete-DeliveryOptimizationCache"));
        log.WriteLine($"PENDING approved={p.Disposition} currentFlag=true commands={cmd.Invocations.Count} invoked={invoked} status={audit.Items.Single().Status}");
        Assert.False(invoked); Assert.Contains(audit.Items,i=>i.Status.StartsWith("Blocked",StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("matched")]
    [InlineData("missing-session")]
    [InlineData("missing-volume")]
    [InlineData("different-session")]
    [InlineData("not-elevated-at-approval")]
    public async Task BoundMaintenanceIdentity(string test)
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Delivery(fx); CheckFixture(fx,dir);
        fx.CreateFile(Path.Combine(dir,"fixture.bin"),4096); var r=await Scan(Env(fx)); var it=Pick(r,SpecialHandlerKind.DeliveryOptimization);
        var s=Assert.IsType<ScanSessionInfo>(r.Session); var env=Env(fx) with {VolumeId=s.Volume.CompositeId};
        bool volumeOnly=test=="missing-volume", elevate=test=="not-elevated-at-approval";
        var before=env with {IsElevated=!elevate};
        var plan=new CleanupPlanBuilder().BuildPlan(before,[it],[],Recycle,Recycle,true,session:volumeOnly?null:elevate?s with { IsElevated=false }:s,activeVolumeId:s.Volume.CompositeId);
        Assert.True(plan.IsValid); Assert.False(string.IsNullOrWhiteSpace(plan.VolumeId));
        if(!volumeOnly) Assert.False(string.IsNullOrWhiteSpace(plan.SessionId));
        if(elevate) Assert.Equal(PlannedItemDisposition.ElevationRequired,Assert.Single(plan.Items).Disposition);
        var cmd=new MockCommandRunner(); var bin=RecordOnly();
        var after=volumeOnly?env with {VolumeId=null}:env;
        var session=volumeOnly||test=="missing-session"?null:test=="different-session"?s with {SessionId="new-session"}:s;
        var a=await Executor(bin,cmd).ExecuteAsync(new CleanupExecutionRequest(after,[it],[],Recycle,Recycle,false,true,false,Audit(fx),Session:session,ApprovedPlan:plan));
        bool invoked=cmd.Invocations.Any(x=>x.Arguments.Contains("Delete-DeliveryOptimizationCache"));
        log.WriteLine($"BIND {test} disposition={plan.Items.Single().Disposition} commands={cmd.Invocations.Count} invoked={invoked} status={a.Items.Single().Status}");
        if(test=="matched") Assert.True(invoked); else Assert.Empty(cmd.Invocations);
    }

    [Theory]
    [InlineData("after-denied")]
    [InlineData("after-cancel")]
    [InlineData("after-zero")]
    [InlineData("after-known")]
    public async Task VssCompletedCommandSurvivesPostQueryProblems(string test)
    {
        using var fx=new SyntheticWorkspaceFixture(); var env=Env(fx);
        var vss=new ScanCandidateItem("oldest",TargetOrigin.CatalogRule,TargetKind.SpecialHandler,SpecialHandlerKind.VssShadowStorage,
            RiskTier.L2_SystemOrConfirm,"SystemRestore","Oldest",fx.SystemDriveRoot,null,1024L*MiB,false,true,true,true,false,"Rule","Confirm","doubao-vss-shadow-storage");
        using var cts=new CancellationTokenSource(); bool commandCompleted=false;
        var cmd=new MockCommandRunner((_,args,_,_)=>{
            if(args.StartsWith("delete ")) {commandCompleted=true; return Ok();}
            Assert.StartsWith("list ",args,StringComparison.Ordinal);
            if(test=="after-cancel"){cts.Cancel();cts.Token.ThrowIfCancellationRequested();}
            return test=="after-denied"?Denied():Ok(test=="after-zero"?"Used Shadow Copy Storage space: 0 bytes (0%)":"Used Shadow Copy Storage space: 768 MB (3%)");
        });
        var ex=Executor(RecordOnly(),cmd);
        var p=new CleanupPlanBuilder().BuildPlan(env,[vss],[],Recycle,Recycle,true); Assert.True(p.IsValid);
        try {await ex.ExecuteAsync(new CleanupExecutionRequest(env,[vss],[],Recycle,Recycle,false,true,false,Audit(fx),ApprovedPlan:p),cancellationToken:cts.Token);}
        catch(OperationCanceledException) when(cts.IsCancellationRequested) {}
        var a=Assert.IsType<CleanupAuditReport>(ex.LastAuditReport); var i=Assert.Single(a.Items);
        log.WriteLine($"VSS {test} completed={commandCompleted} status={i.Status} notStarted={a.TotalNotStartedItems} cancelled={a.WasCancelled} unknown={i.IsReclaimedBytesUnknown} after={i.AfterBytes} permanent={a.ActualPermanentDeletedBytes}");
        Assert.True(commandCompleted); Assert.Equal(0,a.TotalNotStartedItems); Assert.NotEqual("NotStarted",i.Status);
        if(test=="after-cancel"||test=="after-denied"){ Assert.True(i.IsReclaimedBytesUnknown); Assert.Equal(0L,a.ActualPermanentDeletedBytes); }
        else {Assert.False(i.IsAfterBytesUnknown); Assert.Equal(test=="after-zero"?0L:768L*MiB,i.AfterBytes);}
    }

    [Fact]
    public async Task TwoAuditsInOneSecondMustSurvive()
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Cache(fx); CheckFixture(fx,dir);
        fx.CreateFile(Path.Combine(dir,"info.txt"),4096); var env=Env(fx); var it=CacheItem(dir,4096);
        var a=await Executor(RecordOnly(),new MockCommandRunner()).ExecuteAsync(new CleanupExecutionRequest(env,[it],[],Recycle,Recycle,false,false,true,Audit(fx)));
        var writer=new AuditReportWriter(); var folder=Path.Combine(fx.RootTempDir,"reports");
        var t=new DateTime(2026,12,25,1,0,0,DateTimeKind.Utc);
        var first=writer.Write(a with {TimestampUtc=t,SessionId="case-one"},folder);
        var second=writer.Write(a with {TimestampUtc=t.AddMilliseconds(750),SessionId="case-two"},folder);
        bool firstKept=File.ReadAllText(first.JsonPath).Contains("case-one");
        log.WriteLine($"AUDIT jsonSame={first.JsonPath==second.JsonPath} mdSame={first.MarkdownPath==second.MarkdownPath} files={Directory.GetFiles(folder).Length} firstKept={firstKept}");
        Assert.True(firstKept); Assert.NotEqual(first.JsonPath,second.JsonPath); Assert.NotEqual(first.MarkdownPath,second.MarkdownPath);
    }

    [Theory]
    [InlineData("f_000001",true)]
    [InlineData("recovery.tmp",false)]
    [InlineData("~$contract.docx.tmp",false)]
    [InlineData("~$预算表.xlsx.tmp",false)]
    [InlineData("backup_customer_data.bin",false)]
    [InlineData("contract.docx.tmp",false)]
    [InlineData("预算表.xlsx.tmp",false)]
    [InlineData("备份_客户资料.bin",false)]
    public async Task PositiveEvidenceMustExcludeWorkingCopies(string name,bool qualifies)
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Cache(fx); CheckFixture(fx,dir);
        string file=fx.CreateFile(Path.Combine(dir,name),4096); var env=Env(fx);
        var vm=Load(fx,await Scan(env),env,Executor(RecordOnly(),new MockCommandRunner())); SelectOnly(vm,dir);
        PlannedFileEntry? f=null;
        vm.ConfirmCleanupCallback=m=>{
            if(m.IsReadOnlyReview){m.ProceedsToExecution=true;return m;}
            var plan=m.PreviewPolicyPlan!(false,true);
            f=Assert.Single(plan.Items.SelectMany(x=>x.ExpandedFiles),x=>x.CanonicalPath.Equals(file,StringComparison.OrdinalIgnoreCase));
            return null; // Stop at final preview, none of the working-copy samples may be deleted.
        };
        await vm.OpenReadOnlyPlanReviewAsync(); Assert.NotNull(f);
        log.WriteLine($"EVIDENCE {name} action={f.EffectiveMode} verified={f.IsVerifiedRebuildableCache} evidence={f.VerificationEvidence}");
        Assert.Equal(qualifies,f.IsVerifiedRebuildableCache); Assert.Equal(qualifies?Permanent:Recycle,f.EffectiveMode);
    }

    [Fact]
    public async Task MixedOutcomeMustDistinguishTheRecoverableFile()
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Cache(fx); CheckFixture(fx,dir);
        string receipt=fx.CreateFile(Path.Combine(dir,"receipt.txt"),1024); string cached=fx.CreateFile(Path.Combine(dir,"f_000001"),4096);
        var env=Env(fx); var bin=RecordOnly(); var ex=Executor(bin,new MockCommandRunner()); var vm=Load(fx,await Scan(env),env,ex); SelectOnly(vm,dir);
        vm.ConfirmCleanupCallback=m=>{
            if(m.IsReadOnlyReview){m.ProceedsToExecution=true;return m;}
            var plan=m.PreviewPolicyPlan!(false,true); Assert.Equal(1024L,plan.PlannedRecycleBytes); Assert.Equal(4096L,plan.PlannedImmediateReleaseBytes);
            m.ExplicitPermanentVerifiedCacheConfirmed=true; m.IsDryRun=false; return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync(); var a=Assert.IsType<CleanupAuditReport>(ex.LastAuditReport);
        Assert.Equal(receipt,Assert.Single(Assert.Single(bin.Requests))); Assert.False(File.Exists(cached));
        var md=File.ReadAllText(a.MarkdownReportPath!); string modes=string.Join(",",a.Items.Select(i=>i.EffectiveMode));
        bool named=md.Contains("receipt.txt") && md.Contains("f_000001");
        log.WriteLine($"MIXED recycle={a.ActualRecycledBytes} permanent={a.ActualPermanentDeletedBytes} modes={modes} rows={a.Items.Count} named={named} message={a.Items.First().Message}");
        Assert.Equal(1024L,a.ActualRecycledBytes); Assert.Equal(4096L,a.ActualPermanentDeletedBytes);
        Assert.True(a.Items.Count>1 || modes.Contains("Mixed") || named || (a.Items[0].Message.Contains("回收") && a.Items[0].Message.Contains("永久")),"No mixed outcome visible in audit detail");
    }
}
