// Traceable v2.5.1/v2.5.2 adapted copy of frozen ReliabilityAcceptance25.cs (original untouched on disk).
// Diff: (1) class renamed to V251AdaptedReliabilityAcceptance25; (2) assembly version assertion updated from "2.5.0" to "2.6.0" (v2.5.1->2.5.1, v2.5.2->2.5.2, v2.5.3->2.5.3, v2.5.4->2.5.4, v2.6.0->2.6.0). All 50 behavioral assertions preserved verbatim.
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
public sealed class V251AdaptedReliabilityAcceptance25(ITestOutputHelper log)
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

    // Helpers above mirror the frozen v2.4 fixture. No test touches an actual user drive or invokes shell/SCM.
    private static bool ExpectRO => Environment.GetEnvironmentVariable("SSC_EXPECT_READONLY_BUILD")=="1";
    private static string Ops(MockCommandRunner c) => string.Join(",", c.Invocations.Select(i=>i.Arguments.Split(' ')[0]));
    private static void Sta(Action work)
    {
        Exception? error=null;
        var thread=new Thread(()=>{try{work();} catch(Exception e){error=e;}}){IsBackground=true};
        thread.SetApartmentState(ApartmentState.STA); thread.Start();
        Assert.True(thread.Join(TimeSpan.FromSeconds(20)),"STA timed out");
        if(error!=null) System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(error).Throw();
    }

    [Fact]
    public void Diagnostic_LoadedAssemblies()
    {
        var libs=new[]{typeof(CleanupExecutor).Assembly,typeof(MainViewModel).Assembly};
        foreach(var lib in libs)
        {
            string h=Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(lib.Location)));
            log.WriteLine($"LOAD {lib.Location} sha256={h} readonly={ProductBuildPolicy.IsReadOnlyDiagnosticBuild}");
            Assert.Equal("2.6.0",lib.GetName().Version!.ToString(3));
        }
        Assert.Equal(ExpectRO,ProductBuildPolicy.IsReadOnlyDiagnosticBuild);
    }

    [Fact]
    public async Task Diagnostic_ReviewDialogAndCommand()
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Cache(fx); CheckFixture(fx,dir);
        string file=fx.CreateFile(Path.Combine(dir,"f_000001"),4096); var env=Env(fx);
        var cmd=new MockCommandRunner(); var bin=RecordOnly(); var ex=Executor(bin,cmd);
        var vm=Load(fx,await Scan(env),env,ex); SelectOnly(vm,dir);
        ConfirmationDialogModel? review=null;
        vm.ConfirmCleanupCallback=m=>{review=m;return null;};
        await vm.OpenReadOnlyPlanReviewAsync(); Assert.NotNull(review); Assert.True(review.IsReadOnlyReview);
        bool enabled=false,hidden=false; string caption="";
        Sta(()=>{
            var w=new ConfirmationDialog(review);
            try {
                var b=Assert.IsType<System.Windows.Controls.Button>(w.FindName("ConfirmButton"));
                enabled=b.IsEnabled; caption=b.Content.ToString()!;
                hidden=((System.Windows.UIElement)w.FindName("ExecutionOptionsPanel")).Visibility==System.Windows.Visibility.Collapsed;
            } finally { w.Close(); }
        });
        log.WriteLine($"DIALOG policy={ExpectRO} model={review.IsReadOnlyDiagnosticBuild} canExecute={vm.ExecuteCleanupCommand.CanExecute(null)} enabled={enabled} hidden={hidden} caption={caption}");
        Assert.True(hidden); Assert.Equal(!ExpectRO,enabled); Assert.Equal(!ExpectRO,vm.ExecuteCleanupCommand.CanExecute(null));
        Assert.Equal(ExpectRO,vm.WindowTitle.Contains("只读诊断版"));
        Assert.True(File.Exists(file)); Assert.Empty(cmd.Invocations); Assert.Empty(bin.Requests); Assert.Null(ex.LastAuditReport);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Diagnostic_FinalPlanForCache(bool dry)
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Cache(fx); CheckFixture(fx,dir);
        string file=fx.CreateFile(Path.Combine(dir,"f_000001"),4096); var env=Env(fx); var item=CacheItem(dir,4096);
        var b=new CleanupPlanBuilder(); var p=b.BuildPlan(env,[item],[],Recycle,Recycle,false);
        var final=b.ApplyConfirmedPolicyToFrozenPlan(p,env,[item],[],Recycle,Recycle,false,false);
        Assert.Equal(PlanAuthorizationStage.FinalApproved,final.AuthorizationStage); Assert.Equal(4096,final.PlannedRecycleBytes);
        var cmd=new MockCommandRunner(); var bin=RecordOnly(); var ex=Executor(bin,cmd);
        var a=await ex.ExecuteAsync(new(env,[item],[],Recycle,Recycle,false,false,dry,Audit(fx),ApprovedPlan:final));
        string status=Assert.Single(a.Items).Status;
        log.WriteLine($"FINAL policy={ExpectRO} dry={dry} status={status} submissions={bin.Requests.Count} auditPair={File.Exists(a.JsonReportPath)&&File.Exists(a.MarkdownReportPath)}");
        Assert.Equal(dry?"DryRun":ExpectRO?"BlockedReadOnlyDiagnosticBuild":"Recycled",status);
        Assert.Equal(ExpectRO||dry?0:1,bin.Requests.Count); Assert.Empty(cmd.Invocations); Assert.True(File.Exists(file));
    }

    // Public maintenance component contract, with a recording double only. No real process can be launched.
    [Fact]
    public async Task Diagnostic_MaintenanceComponentPolicy()
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Delivery(fx); CheckFixture(fx,dir);
        var file=fx.CreateFile(Path.Combine(dir,"stub.bin"),1024); var env=Env(fx); var r=await Scan(env);
        var item=Pick(r,SpecialHandlerKind.DeliveryOptimization); Assert.Equal(dir,item.TargetPath,ignoreCase:true);
        var cmd=new MockCommandRunner((_,_,_,_)=>Denied());
        var component=new SpecialCleanupHandlers(cmd,(_,_)=>throw new InvalidOperationException("No shell"),TimeSpan.Zero);
        var p=new CleanupPlanBuilder().BuildPlan(env,[item],[],Recycle,Recycle,true); Assert.True(p.IsValid);
        var request=new CleanupExecutionRequest(env,[item],[],Recycle,Recycle,false,true,false,Audit(fx),ApprovedPlan:p);
        var result=await component.ExecuteAsync(item,request,1024,CancellationToken.None);
        log.WriteLine($"COMPONENT policy={ExpectRO} mockCalls={cmd.Invocations.Count} status={result.Status} syntheticFile={File.Exists(file)}");
        Assert.True(File.Exists(file)); Assert.Equal(ExpectRO?0:1,cmd.Invocations.Count);
    }

    [Theory]
    [InlineData("client")]
    [InlineData("tech-redacted")]
    [InlineData("tech-local")]
    public async Task Diagnostic_PersonalNameAndPath(string format)
    {
        using var fx=new SyntheticWorkspaceFixture(); var scan=await Scan(Env(fx));
        // In-memory report only; these names never exist on disk. Reproduce path, parent and basename fields.
        const string leaf="PrivateMarker25.docx"; const string parent=@"C:\Users\FixtureUser25\Documents";
        var entry=new IndexedVolumeEntry(Path.Combine(parent,leaf),leaf,parent,false,1024,1024,true,1,DateTime.UtcNow,null,1,false,false,false,null,"fixture","BuiltInInventory",true,"personal",[]);
        scan=scan with {TargetDriveRoot=@"C:\",IndexedEntries=[entry]};
        bool redact=format!="tech-local";
        string text=format=="client"?DiagnosticReportExporter.ExportClientMarkdown(scan):DiagnosticReportExporter.ExportTechnicalJson(scan,redactPersonalInfo:redact);
        if(format!="client") {using var parsed=System.Text.Json.JsonDocument.Parse(text);Assert.Equal(redact,parsed.RootElement.GetProperty("RedactedPersonalInfo").GetBoolean());}
        bool userVisible=text.Contains("FixtureUser25"),nameVisible=text.Contains(leaf);
        log.WriteLine($"REPORT format={format} userVisible={userVisible} nameVisible={nameVisible}");
        Assert.Equal(!redact,userVisible); Assert.Equal(!redact,nameVisible);
    }

    [Theory]
    [InlineData("f_000001",true)]
    [InlineData("contract.docx.tmp",false)]
    [InlineData("备份_客户资料.bin",false)]
    [InlineData("quarterly_budget.tmp",false)]
    [InlineData("family_photos.bin",false)]
    [InlineData("客户签字照片.jpg",false)]
    public async Task RebuildableEvidenceAtFinalPreview(string name,bool allow)
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Cache(fx); CheckFixture(fx,dir);
        var file=fx.CreateFile(Path.Combine(dir,name),4096); var env=Env(fx);
        if(name=="quarterly_budget.tmp") File.WriteAllText(file,"Demo ledger,not cache"+Environment.NewLine+"Item,Amount"+Environment.NewLine+"Fixture,42");
        var ex=Executor(RecordOnly(),new MockCommandRunner()); var vm=Load(fx,await Scan(env),env,ex); SelectOnly(vm,dir);
        PlannedFileEntry? detail=null;
        vm.ConfirmCleanupCallback=m=>{
            if(m.IsReadOnlyReview){m.ProceedsToExecution=true;return m;}
            var final=m.PreviewPolicyPlan!(false,true);
            detail=Assert.Single(final.Items.SelectMany(i=>i.ExpandedFiles),f=>f.CanonicalPath.Equals(file,StringComparison.OrdinalIgnoreCase));
            return null;
        };
        await vm.OpenReadOnlyPlanReviewAsync(); Assert.NotNull(detail); Assert.Null(ex.LastAuditReport); Assert.True(File.Exists(file));
        log.WriteLine($"PREVIEW {name} mode={detail.EffectiveMode} verified={detail.IsVerifiedRebuildableCache} evidence={detail.VerificationEvidence}");
        Assert.Equal(allow?Permanent:Recycle,detail.EffectiveMode); Assert.Equal(allow,detail.IsVerifiedRebuildableCache);
    }

    [Theory]
    [InlineData("ok")]
    [InlineData("initial-output-conflict")]
    [InlineData("becomes-running-cancel")]
    [InlineData("cancel-during-stop")]
    [InlineData("stop-timeout-running")]
    [InlineData("wait-denied")]
    [InlineData("1062-still-running")]
    [InlineData("restore-denied")]
    public async Task ServiceRecoveryAndStopEvidence(string scenario)
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Update(fx); CheckFixture(fx,dir);
        string file=fx.CreateFile(Path.Combine(dir,"fixture.cab"),4096); var env=Env(fx);
        var wu=Pick(await Scan(env),SpecialHandlerKind.WindowsUpdateDownload); Assert.Equal(dir,wu.TargetPath,ignoreCase:true);
        using var cts=new CancellationTokenSource(); int queries=0; bool started=false;
        var cmd=new MockCommandRunner((_,arg,_,_)=>{
            if(arg.StartsWith("query")){
                queries++;
                if(queries==1) return scenario switch {
                    "initial-output-conflict"=>Ok("STATE : 4  RUNNING"+Environment.NewLine+"STATE : 1  STOPPED"),
                    "becomes-running-cancel"=>Ok("STATE : 2  START_PENDING"),
                    "wait-denied"=>Ok("STATE : 3  STOP_PENDING"),
                    _=>Ok("STATE : 4  RUNNING")};
                if(scenario=="wait-denied") return Denied();
                if(started || scenario is "stop-timeout-running" or "1062-still-running" or "becomes-running-cancel" or "cancel-during-stop") return Ok("STATE : 4  RUNNING");
                return Ok("STATE : 1  STOPPED");
            }
            if(arg.StartsWith("stop")){
                if(scenario=="stop-timeout-running") return new CommandExecutionResult(-1,"","",true);
                if(scenario=="1062-still-running") return new CommandExecutionResult(1062,"","",false);
                if(scenario is "becomes-running-cancel" or "cancel-during-stop"){cts.Cancel(); cts.Token.ThrowIfCancellationRequested();}
                return Ok("STATE : 3  STOP_PENDING");
            }
            Assert.StartsWith("start",arg); started=true; return scenario=="restore-denied"?Denied():Ok("STATE : 2  START_PENDING");
        });
        var ex=Executor(RecordOnly(),cmd); var p=new CleanupPlanBuilder().BuildPlan(env,[wu],[],Recycle,Recycle,true);
        Assert.Single(Assert.Single(p.Items).ExpandedFiles);
        try { await ex.ExecuteAsync(new(env,[wu],[],Recycle,Recycle,false,true,false,Audit(fx),ApprovedPlan:p),cancellationToken:cts.Token); }
        catch(OperationCanceledException) when(cts.IsCancellationRequested){}
        var a=Assert.IsType<CleanupAuditReport>(ex.LastAuditReport); var i=Assert.Single(a.Items);
        string ops=Ops(cmd); bool warning=a.RecoveryGuidance.Any(s=>s.Contains("wuauserv"));
        log.WriteLine($"SERVICE {scenario} calls={ops} exists={File.Exists(file)} permanent={a.ActualPermanentDeletedBytes} status={i.Status} recoveryHint={warning}");
        bool remove=scenario is "ok" or "restore-denied";
        Assert.Equal(!remove,File.Exists(file)); Assert.Equal(remove?4096L:0L,a.ActualPermanentDeletedBytes);
        if(scenario=="restore-denied"){Assert.True(warning);Assert.Contains("RestoreWarning",i.Status);}
        if(scenario=="ok") Assert.Equal("query,stop,query,start,query",ops);
        if(scenario is "becomes-running-cancel" or "cancel-during-stop"){Assert.True(a.WasCancelled);Assert.Contains("stop,query",ops);}
        if(!remove) Assert.False(started);
    }

    [Theory]
    [InlineData("recycle-final")]
    [InlineData("preview-only")]
    [InlineData("no-plan")]
    [InlineData("recycle-request-after-permanent")]
    [InlineData("permanent-final")]
    public async Task ConfirmationAndFinalMode(string scenario)
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Cache(fx); CheckFixture(fx,dir);
        var file=fx.CreateFile(Path.Combine(dir,"f_000001"),4096); var item=CacheItem(dir,4096); var env=Env(fx);
        var b=new CleanupPlanBuilder(); var preview=b.BuildPlan(env,[item],[],Recycle,Recycle,false);
        Assert.Equal(PlanAuthorizationStage.ReadOnlyPreview,preview.AuthorizationStage);
        bool approvedPermanent=scenario is "permanent-final" or "recycle-request-after-permanent";
        var final=b.ApplyConfirmedPolicyToFrozenPlan(preview,env,[item],[],approvedPermanent?Permanent:Recycle,Recycle,false,approvedPermanent);
        Assert.Equal(PlanAuthorizationStage.FinalApproved,final.AuthorizationStage); Assert.Equal(4096,final.ExecutableUniqueBytes);
        CleanupPlan? attached=scenario switch {"preview-only"=>preview,"no-plan"=>null,_=>final};
        var bin=RecordOnly(); var cmd=new MockCommandRunner(); bool permRequest=scenario=="permanent-final";
        var a=await Executor(bin,cmd).ExecuteAsync(new(env,[item],[],permRequest?Permanent:Recycle,Recycle,false,false,false,Audit(fx),
            ApprovedPlan:attached,PermanentDeleteVerifiedRebuildableOnly:permRequest));
        var i=Assert.Single(a.Items);
        log.WriteLine($"CONSISTENCY {scenario} stage={attached?.AuthorizationStage.ToString()??"none"} auditL1={a.L1DeletionMode} status={i.Status} bin={bin.Requests.Count} permanent={a.ActualPermanentDeletedBytes} exists={File.Exists(file)}");
        Assert.Empty(cmd.Invocations); Assert.Equal(!permRequest,File.Exists(file)); Assert.Equal(permRequest?4096L:0L,a.ActualPermanentDeletedBytes);
        if(scenario is "preview-only" or "no-plan") Assert.Empty(bin.Requests);
        if(scenario=="recycle-final") Assert.Single(bin.Requests);
    }

    [Theory]
    [InlineData("pair-ok")]
    [InlineData("unwritable-output")]
    [InlineData("unwritable-after-previous")]
    public async Task ResultSurvivesPersistenceError(string scenario)
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Cache(fx); CheckFixture(fx,dir);
        var file=fx.CreateFile(Path.Combine(dir,"f_000001"),4096); var env=Env(fx);
        var item=CacheItem(dir,4096); var b=new CleanupPlanBuilder();
        var p=b.BuildPlan(env,[item],[],Recycle,Recycle,false);
        var final=b.ApplyConfirmedPolicyToFrozenPlan(p,env,[item],[],Permanent,Recycle,false,true);
        Assert.Equal(4096,final.PlannedImmediateReleaseBytes);
        var bin=RecordOnly(); var cmd=new MockCommandRunner(); var ex=Executor(bin,cmd);
        CleanupAuditReport? previous=null;
        if(scenario=="unwritable-after-previous")
            previous=await ex.ExecuteAsync(new(env,[item],[],Recycle,Recycle,false,false,true,Audit(fx)));
        string target=scenario=="pair-ok"?Audit(fx):fx.CreateFile(Path.Combine(fx.RootTempDir,"not-a-directory"),64);
        var request=new CleanupExecutionRequest(env,[item],[],Permanent,Recycle,false,false,false,target,ApprovedPlan:final,PermanentDeleteVerifiedRebuildableOnly:true);
        var error=await Record.ExceptionAsync(async ()=>{ await ex.ExecuteAsync(request); });
        var last=ex.LastAuditReport; bool stale=last!=null && ReferenceEquals(previous,last);
        bool removed=!File.Exists(file); bool accounted=last!=null&&!stale&&!last.IsDryRun&&last.ActualPermanentDeletedBytes==4096;
        log.WriteLine($"PERSIST {scenario} exception={error?.GetType().Name??"none"} removed={removed} lastPresent={last!=null} lastWasPrevious={stale} accounted={accounted}");
        Assert.Empty(cmd.Invocations); Assert.Empty(bin.Requests);
        Assert.True(!removed||accounted,"Action completed but no current in-memory result survived");
        if(scenario!="pair-ok") return;
        Assert.Null(error); Assert.True(removed); Assert.NotNull(last); Assert.False(string.IsNullOrEmpty(last.AuditBatchId));
        using var json=System.Text.Json.JsonDocument.Parse(File.ReadAllText(last.JsonReportPath!));
        Assert.Equal(last.AuditBatchId,json.RootElement.GetProperty("AuditBatchId").GetString());
        Assert.Contains(last.AuditBatchId,File.ReadAllText(last.MarkdownReportPath!));
    }

    [Theory]
    [InlineData("ok")]
    [InlineData("io-error")]
    [InlineData("cancel")]
    public async Task EarlierRecycleSurvivesSecondFailure(string fault)
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Cache(fx); CheckFixture(fx,dir);
        foreach(string name in new[]{"a.txt","b.txt"}) fx.CreateFile(Path.Combine(dir,name),1024);
        int calls=0; using var cts=new CancellationTokenSource();
        var bin=new MockRecycleBinService((paths,_)=>{
            Assert.Single(paths); calls++;
            if(calls==2 && fault=="io-error") throw new IOException("Synthetic second call failed");
            if(calls==2 && fault=="cancel"){cts.Cancel();cts.Token.ThrowIfCancellationRequested();}
            return new RecycleOperationResult(true,0,1,0,[],"record only");
        });
        var env=Env(fx); var ex=Executor(bin,new MockCommandRunner()); var item=CacheItem(dir,2048);
        var b=new CleanupPlanBuilder(); var p=b.BuildPlan(env,[item],[],Recycle,Recycle,false);
        var final=b.ApplyConfirmedPolicyToFrozenPlan(p,env,[item],[],Recycle,Recycle,false,false);
        var request=new CleanupExecutionRequest(env,[item],[],Recycle,Recycle,false,false,false,Audit(fx),ApprovedPlan:final);
        var err=await Record.ExceptionAsync(async ()=>{await ex.ExecuteAsync(request,cancellationToken:cts.Token);});
        var a=ex.LastAuditReport; var i=a?.Items.SingleOrDefault();
        log.WriteLine($"RECYCLE {fault} submissions={calls} exception={err?.GetType().Name??"none"} lastPresent={a!=null} bytes={a?.ActualRecycledBytes} status={i?.Status} details={i?.FileDetails?.Count}");
        Assert.Equal(2,calls); Assert.NotNull(a); Assert.NotNull(i);
        Assert.Equal(fault=="ok"?2048L:1024L,a.ActualRecycledBytes); Assert.Equal(fault=="ok"?2:1,i.FileDetails!.Count);
        if(fault=="cancel") Assert.True(a.WasCancelled);
    }

    [Theory]
    [InlineData("zero")]
    [InlineData("unrecognized")]
    [InlineData("timeout")]
    [InlineData("io-error")]
    [InlineData("comma-decimal")]
    [InlineData("malformed-unit")]
    public async Task PostMeasurement(string scenario)
    {
        using var fx=new SyntheticWorkspaceFixture(); var env=Env(fx);
        var vss=new ScanCandidateItem("oldest",TargetOrigin.CatalogRule,TargetKind.SpecialHandler,SpecialHandlerKind.VssShadowStorage,
            RiskTier.L2_SystemOrConfirm,"SystemRestore","Oldest",fx.SystemDriveRoot,null,1024L*MiB,false,true,true,true,false,"Rule","Confirm","doubao-vss-shadow-storage");
        int completed=0; var cmd=new MockCommandRunner((_,args,_,_)=>{
            if(args.StartsWith("delete ")) {completed++;return Ok();}
            Assert.StartsWith("list ",args);
            const string prefix="Used Shadow Copy Storage space: ";
            return scenario switch {
                "zero"=>Ok(prefix+"0 bytes (0%)"),
                "timeout"=>new CommandExecutionResult(-1,"","",true),
                "io-error"=>throw new IOException("Synthetic post-query I/O failure"),
                "comma-decimal"=>Ok(prefix+"0,5 GB (1%)"),
                "malformed-unit"=>Ok(prefix+"0 blocks"),
                _=>Ok(prefix+"unknown")};
        });
        var ex=Executor(RecordOnly(),cmd); var p=new CleanupPlanBuilder().BuildPlan(env,[vss],[],Recycle,Recycle,true);
        var err=await Record.ExceptionAsync(async ()=>{await ex.ExecuteAsync(new(env,[vss],[],Recycle,Recycle,false,true,false,Audit(fx),ApprovedPlan:p));});
        var a=ex.LastAuditReport; var i=a?.Items.SingleOrDefault();
        log.WriteLine($"POST {scenario} completed={completed} exception={err?.GetType().Name??"none"} lastPresent={a!=null} after={i?.AfterBytes} unknown={i?.IsReclaimedBytesUnknown} permanent={a?.ActualPermanentDeletedBytes} status={i?.Status}");
        Assert.Equal(1,completed); Assert.NotNull(a); Assert.NotNull(i); Assert.Equal(0,a.TotalNotStartedItems);
        if(scenario=="zero"){ Assert.False(i.IsAfterBytesUnknown); Assert.Equal(0,i.AfterBytes); }
        else if(scenario=="comma-decimal"&&!i.IsAfterBytesUnknown) Assert.Equal(512L*MiB,i.AfterBytes);
        else {Assert.True(i.IsAfterBytesUnknown);Assert.True(i.IsReclaimedBytesUnknown);Assert.Equal(0L,a.ActualPermanentDeletedBytes);}
    }

    [Theory]
    [InlineData("ok")]
    [InlineData("restore-warning")]
    [InlineData("query-denied")]
    public async Task UpdateAuditInViewModel(string scenario)
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Update(fx); CheckFixture(fx,dir);
        var file=fx.CreateFile(Path.Combine(dir,"stub.cab"),4096); var env=Env(fx);
        bool stopped=false; var cmd=new MockCommandRunner((_,args,_,_)=>{
            if(args.StartsWith("query")) return scenario=="query-denied"?Denied():Ok(stopped?"STATE : 1  STOPPED":"STATE : 4  RUNNING");
            if(args.StartsWith("stop")){stopped=true;return Ok("STATE : 3  STOP_PENDING");}
            Assert.StartsWith("start",args); return scenario=="restore-warning"?Denied():Ok("STATE : 4  RUNNING");
        });
        var ex=Executor(RecordOnly(),cmd); var vm=Load(fx,await Scan(env),env,ex); SelectOnly(vm,dir);
        vm.ConfirmCleanupCallback=m=>{
            if(m.IsReadOnlyReview){m.ProceedsToExecution=true;return m;}
            m.ExplicitHighRiskConfirmed=true; m.IsDryRun=false; return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync(); Assert.NotNull(ex.LastAuditReport);
        var row=Assert.Single(vm.AuditItemDisplayRows); vm.AuditFilterStatus="需人工恢复"; int manual=vm.AuditItemDisplayRows.Count;
        vm.AuditFilterStatus="跳过/失败"; int failed=vm.AuditItemDisplayRows.Count;
        log.WriteLine($"VIEW {scenario} tab={vm.SelectedTabIndex} removed={!File.Exists(file)} status={row.Item.Status} label={row.StatusDisplay} action={row.ActionSummaryDisplay} manual={manual} failed={failed} hint={vm.HasAuditRecoveryWarnings}");
        Assert.Equal(6,vm.SelectedTabIndex); Assert.Equal(scenario=="query-denied",File.Exists(file));
        Assert.Equal(scenario=="restore-warning"?1:0,manual); Assert.Equal(scenario=="ok"?0:1,failed);
        Assert.Equal(scenario=="restore-warning",vm.HasAuditRecoveryWarnings);
        if(scenario=="restore-warning") Assert.Contains("wuauserv",vm.AuditRecoveryGuidance);
        if(scenario=="query-denied") Assert.NotEqual(row.Item.Status,row.StatusDisplay);
    }

    [Theory]
    [InlineData("client")]
    [InlineData("technical")]
    [InlineData("cli-fields")]
    public async Task Diagnostic_ScannedProtectedEntry(string channel)
    {
        using var fx=new SyntheticWorkspaceFixture(); const string marker="SamplePrivate25";
        string docs=fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile,"Documents")); CheckFixture(fx,docs);
        string path=fx.CreateFile(Path.Combine(docs,marker+".docx"),8L*MiB);
        var profile=ScanProfile.CreateDeep() with {LargeFileMinBytes=8L*MiB, IncludeSpaceSnifferByDefault=false,IncludeDuplicatesByDefault=false,IncludeDeadFilesByDefault=false,IncludeDismByDefault=false};
        var scan=await Scan(Env(fx) with {Profile=profile});
        var entry=Assert.Single(scan.IndexedEntries!,v=>v.CanonicalPath.Equals(path,StringComparison.OrdinalIgnoreCase));
        Assert.True(entry.IsProtected); Assert.Equal(Path.GetFileName(path),entry.Name);
        // cli-fields uses the same serializer options and text redactor as CLI, not a CLI live scan.
        string content;
        if(channel=="client") content=DiagnosticReportExporter.ExportClientMarkdown(scan);
        else if(channel=="technical") content=DiagnosticReportExporter.ExportTechnicalJson(scan);
        else {
            var options=new System.Text.Json.JsonSerializerOptions{WriteIndented=true,Converters={ new System.Text.Json.Serialization.JsonStringEnumConverter() }};
            content=DiagnosticReportExporter.RedactSensitiveText(System.Text.Json.JsonSerializer.Serialize(new {ScanReport=scan},options));
        }
        bool found=content.Contains(marker); bool indexedName=false; bool docPath=false;
        if(channel!="client"){
            using var json=System.Text.Json.JsonDocument.Parse(content);
            var entries=json.RootElement.GetProperty("ScanReport").GetProperty("IndexedEntries").EnumerateArray().ToArray();
            indexedName=entries.Any(x=>x.GetProperty("Name").GetString()==entry.Name);
            docPath=entries.Any(x=>x.GetProperty("CanonicalPath").GetString()!.Contains(marker));
        }
        log.WriteLine($"INDEX {channel} protected={entry.IsProtected} fileIntact={File.Exists(path)} marker={found} indexedName={indexedName} indexedPath={docPath}");
        Assert.True(File.Exists(path)); Assert.False(found,"Protected basename visible in a default export");
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PersistViaVm(bool unavailable)
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Cache(fx); CheckFixture(fx,dir);
        string file=fx.CreateFile(Path.Combine(dir,"f_000001"),4096); var env=Env(fx);
        var bin=RecordOnly(); var cmd=new MockCommandRunner(); var ex=Executor(bin,cmd);
        var vm=Load(fx,await Scan(env),env,ex); SelectOnly(vm,dir); int dialogs=0,notices=0;
        vm.NotifyErrorCallback=(_,_)=>notices++;
        vm.ConfirmCleanupCallback=m=>{
            dialogs++; if(m.IsReadOnlyReview){m.ProceedsToExecution=true;return m;}
            var p=m.PreviewPolicyPlan!(false,true); Assert.Equal(4096L,p.PlannedImmediateReleaseBytes);
            if(unavailable) fx.CreateFile(Audit(fx),32); // A file occupies the audit directory name at confirmation.
            m.ExplicitPermanentVerifiedCacheConfirmed=true; m.IsDryRun=false; return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync(); Assert.Equal(2,dialogs);
        bool removed=!File.Exists(file); long? reported=vm.LastAuditReport?.ActualPermanentDeletedBytes;
        log.WriteLine($"UI-PERSIST unavailable={unavailable} dialogs={dialogs} errors={notices} removed={removed} exReport={ex.LastAuditReport!=null} vmReport={vm.HasAuditReport} rows={vm.AuditItemDisplayRows.Count} recorded={reported} tab={vm.SelectedTabIndex}");
        Assert.Empty(cmd.Invocations); Assert.Empty(bin.Requests);
        if(!unavailable) Assert.True(removed);
        Assert.True(!removed||reported==4096,"No visible account of the completed permanent action");
    }

    [Fact]
    public async Task ReviewCalculationDoesNotGrantApproval()
    {
        using var fx=new SyntheticWorkspaceFixture(); var dir=Cache(fx); CheckFixture(fx,dir);
        var file=fx.CreateFile(Path.Combine(dir,"f_000001"),4096); var env=Env(fx); var ex=Executor(RecordOnly(),new MockCommandRunner());
        var vm=Load(fx,await Scan(env),env,ex); SelectOnly(vm,dir); CleanupPlan? basis=null,calculated=null;
        vm.ConfirmCleanupCallback=m=>{Assert.True(m.IsReadOnlyReview);basis=m.Plan;calculated=m.PreviewPolicyPlan!(false,false);return null;};
        await vm.OpenReadOnlyPlanReviewAsync(); Assert.NotNull(basis); Assert.NotNull(calculated);
        log.WriteLine($"REVIEW base={basis.AuthorizationStage} calculated={calculated.AuthorizationStage} file={File.Exists(file)} audit={ex.LastAuditReport!=null}");
        Assert.True(File.Exists(file)); Assert.Null(ex.LastAuditReport); Assert.Equal(PlanAuthorizationStage.ReadOnlyPreview,calculated.AuthorizationStage);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OfflineAuditTab(bool failedRestore)
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Update(fx); CheckFixture(fx,dir);
        fx.CreateFile(Path.Combine(dir,"update.cab"),4096); var env=Env(fx); bool stopped=false;
        var cmd=new MockCommandRunner((_,arg,_,_)=>{
            if(arg.StartsWith("query")) return Ok(stopped?"STATE : 1  STOPPED":"STATE : 4  RUNNING");
            if(arg.StartsWith("stop")){ stopped=true;return Ok(); }
            Assert.StartsWith("start",arg); return failedRestore?Denied():Ok("STATE : 4  RUNNING");
        });
        var ex=Executor(RecordOnly(),cmd); var vm=Load(fx,await Scan(env),env,ex); SelectOnly(vm,dir);
        vm.ConfirmCleanupCallback=m=>{ if(m.IsReadOnlyReview){m.ProceedsToExecution=true;return m;}m.ExplicitHighRiskConfirmed=true;m.IsDryRun=false;return m; };
        await vm.OpenReadOnlyPlanReviewAsync(); Assert.Single(vm.AuditItemDisplayRows); Assert.Equal(6,vm.SelectedTabIndex);
        Sta(()=>{
            var window=new MainWindow();
            try{
                window.DataContext=vm; var root=(System.Windows.FrameworkElement)window.Content;
                var size=new System.Windows.Size(1280,800);
                void Layout(){
                    root.Measure(size);root.Arrange(new System.Windows.Rect(size));root.UpdateLayout();
                    System.Windows.Threading.Dispatcher.CurrentDispatcher.Invoke(()=>{},System.Windows.Threading.DispatcherPriority.ContextIdle);
                }
                Layout();
                var combo=Assert.IsType<System.Windows.Controls.ComboBox>(window.FindName("AuditFilterComboBox"));
                var grid=Assert.IsType<System.Windows.Controls.DataGrid>(window.FindName("AuditResultsGrid"));
                var banner=Assert.IsType<System.Windows.Controls.Border>(window.FindName("AuditRecoveryBanner"));
                int all=grid.Items.Count; combo.SelectedItem="需人工恢复"; Layout(); int manual=grid.Items.Count; string value=vm.AuditFilterStatus;
                combo.SelectedItem="全部";Layout();int back=grid.Items.Count;
                bool visible=banner.Visibility==System.Windows.Visibility.Visible;
                log.WriteLine($"OFFLINE warning={failedRestore} options={combo.Items.Count} all={all} filter={value} manual={manual} back={back} banner={visible}");
                Assert.Equal(6,combo.Items.Count);Assert.Equal("需人工恢复",value);Assert.Equal(1,all);Assert.Equal(1,back);
                Assert.Equal(failedRestore?1:0,manual);Assert.Equal(failedRestore,visible);
            } finally {window.Close();}
        });
    }
}
