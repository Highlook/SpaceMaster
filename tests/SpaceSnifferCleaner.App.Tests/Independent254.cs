using System.IO;
using System.IO.Compression;
using System.Text.Json;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Data;
using System.Windows.Threading;
using System.Runtime.ExceptionServices;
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

// Independent acceptance: no actual cleanup or host drive scan. STA windows are not shown.
public sealed class Independent254(ITestOutputHelper log)
{
    static string Token() => "Qa"+Guid.NewGuid().ToString("N")[..12];
    const DeletionMode Bin = DeletionMode.MoveToRecycleBin;
    static SelfCheckTestResult A(SelfCheckRunReport r, string id) => Assert.Single(r.Results,x=>x.TestId==id);
    static Task<SelfCheckRunReport> Basic(SyntheticWorkspaceFixture fx, string? manifest=null) =>
        new ReadOnlySelfCheckService().RunAsync(new SelfCheckOptions(SelfCheckProfile.Basic,fx.SystemDriveRoot,IsSyntheticFixture:true,ExpectedManifestPath:manifest));
    static string Entry(string file,string name)
    {
        using var z=ZipFile.OpenRead(file);using var sr=new StreamReader(z.GetEntry(name)!.Open());return sr.ReadToEnd();
    }
    static string Cache(SyntheticWorkspaceFixture fx)=>fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile,"AppData","Local","Google","Chrome","User Data","Default","Cache"));
    static ScanEnvironmentContext Env(SyntheticWorkspaceFixture fx)=>fx.CreateEnvironment(isElevated:false,includeDism:false,includeDuplicates:false,includeDeadFiles:false);
    static Task<ScanReport> Scan(ScanEnvironmentContext env)=>new LocalScanCoordinator(spaceSnifferRunner:new MockSpaceSnifferRunner(),
        softwareInventory:new SoftwareInventoryService(new MockRegistryReader()),commandRunner:new MockCommandRunner(),
        externalToolDetector:new ExternalToolDetector(new MockRegistryReader(),_=>false,_=>false,()=>null)).ScanAsync(env);
    static DriveOption Drive(string root,string letter,string volume)=>new(){ DriveRoot=root,DriveLetter=letter,VolumeLabel="Test",DriveTypeName="Fixed",TotalBytes=100000000,FreeBytes=40000000,VolumeId=volume,IsSystemDrive=letter=="C" };
    static MainViewModel Vm(SyntheticWorkspaceFixture fx)=>new(spaceSnifferRunner:new MockSpaceSnifferRunner(),autoRefreshDrives:false,
        auditOutputDirectory:Path.Combine(fx.RootTempDir,"audit"),readOnlyDiagnosticMode:true);
    static ScanCandidateItem Item(string path)=>new("cache",TargetOrigin.CatalogRule,TargetKind.DirectoryContents,SpecialHandlerKind.None,
        RiskTier.L1_SafeCleanup,"BrowserCache","Chrome Cache",path,null,2048,true,false,true,false,false,"Rule","Ready","browser-chrome-cache");
    private sealed class Watch(CancellationTokenSource cts,int stopAt):IFileMetadataProvider
    {
        readonly WindowsFileMetadataProvider inner=new();
        public int Calls;
        public IEnumerable<string> EnumerateDirectories(string p)=>inner.EnumerateDirectories(p);
        public IEnumerable<string> EnumerateFiles(string p)=>inner.EnumerateFiles(p);
        public FileMetadataSnapshot? GetFileMetadata(string p,bool isDirectory)
        {
            if(++Calls==stopAt)cts.Cancel();return inner.GetFileMetadata(p,isDirectory);
        }
    }
    static void Sta(Action body)
    {
        ExceptionDispatchInfo? failure=null;var t=new Thread(()=>{try{body();}catch(Exception e){failure=ExceptionDispatchInfo.Capture(e);}});
        t.SetApartmentState(ApartmentState.STA);t.Start();Assert.True(t.Join(TimeSpan.FromSeconds(30)));failure?.Throw();
    }

    [Theory]
    [InlineData("cancel")]
    [InlineData("switch")]
    [InlineData("swap")]
    [InlineData("finish")]
    public async Task SelfCheckTerminalState(string action)
    {
        using var fx=new SyntheticWorkspaceFixture();var vm=Vm(fx);
        vm.SelectedDrive=Drive(fx.SystemDriveRoot,"C","one");
        var ready=new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
        var release=new TaskCompletionSource<double?>(TaskCreationOptions.RunContinuationsAsynchronously);
        vm.UiResponsivenessProbe=()=>{ready.TrySetResult(true);return release.Task;};
        var pending=vm.RunSelfCheckAsync(SelfCheckProfile.Basic,true);
        try
        {
            await ready.Task.WaitAsync(TimeSpan.FromSeconds(20));
            Assert.True(vm.IsSelfCheckRunning);Assert.False(pending.IsCompleted);
            if(action=="cancel"){Assert.True(vm.CancelSelfCheckCommand.CanExecute(null));vm.CancelSelfCheckCommand.Execute(null);}
            if(action=="switch" && vm.CanChangeDrive)vm.SelectedDrive=Drive(fx.EnsureDir(Path.Combine(fx.RootTempDir,"other")),"D","two");
            if(action=="swap" && vm.CanChangeDrive)vm.SelectedDrive=Drive(fx.SystemDriveRoot,"C","two");
        } finally {release.TrySetResult(1.0);}
        var result=await pending.WaitAsync(TimeSpan.FromSeconds(20));
        bool discard=action=="cancel" || vm.SelectedDrive?.VolumeId!="one";
        bool busy=vm.IsSelfCheckRunning,start=vm.StartSelfCheckCommand.CanExecute(null),cancel=vm.CancelSelfCheckCommand.CanExecute(null),export=vm.ExportAiAcceptanceBundleCommand.CanExecute(null);
        vm.UiResponsivenessProbe=null;var retry=await vm.RunSelfCheckAsync(SelfCheckProfile.Basic,true);
        bool fresh=retry!=null && retry.SessionId!=result?.SessionId;
        log.WriteLine($"action={action} discard={discard} nullReport={result==null} running={busy} start={start} cancel={cancel} export={export} freshRetry={fresh}");
        Assert.Equal(discard,result==null);Assert.Equal(!discard,export);
        Assert.True(!busy && start && !cancel && fresh,"Self check finished, but did not release the active operation for a retry");
    }

    [Fact]
    public void SelfCheckEarlyCancelSta()=>Sta(()=>
    {
        using var fx=new SyntheticWorkspaceFixture();var vm=Vm(fx);vm.SelectedDrive=Drive(fx.SystemDriveRoot,"C","first");
        var dispatcher=Dispatcher.CurrentDispatcher;SynchronizationContext.SetSynchronizationContext(new DispatcherSynchronizationContext(dispatcher));
        var pending=vm.RunSelfCheckAsync(SelfCheckProfile.StandardReadOnly,true);
        Assert.True(vm.CancelSelfCheckCommand.CanExecute(null));vm.CancelSelfCheckCommand.Execute(null);
        var frame=new DispatcherFrame();_ = pending.ContinueWith(_=>dispatcher.BeginInvoke(new Action(()=>frame.Continue=false)),TaskScheduler.Default);
        Dispatcher.PushFrame(frame);var result=pending.GetAwaiter().GetResult();
        bool start=vm.StartSelfCheckCommand.CanExecute(null);
        log.WriteLine($"earlySta nullReport={result==null} running={vm.IsSelfCheckRunning} start={start} progress={vm.SelfCheckProgressPercent} status={vm.SelfCheckStatusText}");
        Assert.Null(result);Assert.True(!vm.IsSelfCheckRunning && start && vm.SelfCheckProgressPercent==0,"Early cancel left self-check locked");
    });

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public void GuiInitialTarget(bool missing)=>Sta(()=>
    {
        var letters=DriveInfo.GetDrives().Select(d=>char.ToUpperInvariant(d.Name[0])).ToArray();
        char request=missing?"ZYXWVUTSRQPONMLKJIHGFED".First(c=>!letters.Contains(c)):char.ToUpperInvariant(Environment.SystemDirectory[0]);
        var win=new MainWindow(request+@":\");
        try{
            var vm=(MainViewModel)win.DataContext;win.Dispatcher.Invoke(()=>{},DispatcherPriority.DataBind);
            bool scan=vm.QuickScanCommand.CanExecute(null)||vm.DeepScanCommand.CanExecute(null);
            bool matched=vm.SelectedDrive?.DriveLetter==request.ToString();
            log.WriteLine($"missing={missing} matched={matched} selectedSystem={vm.SelectedDrive?.IsSystemDrive} scanEnabled={scan} selfCheckEnabled={vm.StartSelfCheckCommand.CanExecute(null)} messageMentionsRequestedDrive={vm.StatusMessage.Contains(request+":")}");
            if(!missing){Assert.True(matched&&scan);return;}
            Assert.False(scan && !matched,"Explicit missing GUI target silently enabled scans on another volume");
        }finally{win.Close();}
    });

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DeepInventoryCancelThenRescan(bool interrupt)
    {
        using var fx=new SyntheticWorkspaceFixture();var dir=Cache(fx);for(int i=0;i<32;i++)fx.CreateFile(Path.Combine(dir,$"f_{i:000000}"),2048);
        using var token=new CancellationTokenSource();var watch=new Watch(token,interrupt?3:-1);
        var env=Env(fx) with {Profile=ScanProfile.CreateDeep(),IncludeSpaceSniffer=false};
        var scan=new LocalScanCoordinator(spaceSnifferRunner:new MockSpaceSnifferRunner(),softwareInventory:new SoftwareInventoryService(new MockRegistryReader()),commandRunner:new MockCommandRunner(),externalToolDetector:new ExternalToolDetector(new MockRegistryReader(),_=>false,_=>false,()=>null),inventoryEngine:new VolumeInventoryEngine(watch));
        bool cancelled=false;try{await scan.ScanAsync(env,cancellationToken:token.Token);}catch(OperationCanceledException){cancelled=true;}
        int at=watch.Calls;var report=await scan.ScanAsync(env);
        log.WriteLine($"interrupt={interrupt} callsFirst={at} cancelled={cancelled} rescanFiles={report.InventorySummary?.TotalFilesEnumerated}");
        Assert.True(at>=3);Assert.Equal(interrupt,cancelled);Assert.True(report.InventorySummary?.TotalFilesEnumerated>=32);
    }

    static string Sample(string mode,string mark)=>mode switch
    {
        "mail"=>"Reply to "+mark+"@example.invalid",
        "period"=>"Reply to "+mark+"@example.invalid.",
        "guidRoot"=>@"卷 \\?\Volume{15151515-2222-3333-4444-111111111111}\"+mark+".pdf",
        "guidDir"=>@"卷 \\?\Volume{15151515-2222-3333-4444-111111111111}\Archive\"+mark+".pdf",
        "nested"=>@"D:\迁移 (2026)\合同，"+mark+".pdf",
        "space"=>@"D:\迁移 (2026)\合同，终稿 "+mark+".pdf",
        "tick"=>@"D:\资料\版本`2\"+mark+".docx",
        "unc"=>@"\\server\Share\资料，终稿 "+mark+".pdf",
        "plain"=>"诊断编号 "+mark,
        "long"=>new string('甲',260)+" 客户代称："+mark,
        _=>throw new ArgumentException(mode)
    };

    [Theory]
    [InlineData("mail")]
    [InlineData("period")]
    [InlineData("guidRoot")]
    [InlineData("guidDir")]
    [InlineData("nested")]
    [InlineData("space")]
    [InlineData("tick")]
    [InlineData("unc")]
    [InlineData("plain")]
    [InlineData("long")]
    public async Task InteractiveShare(string variant)
    {
        using var fx=new SyntheticWorkspaceFixture();var vm=Vm(fx);vm.SelectedDrive=Drive(fx.SystemDriveRoot,"C","customer-A");
        var run=await vm.RunSelfCheckAsync(SelfCheckProfile.Basic,true);Assert.NotNull(run);
        var mark=Token();string note=Sample(variant,mark);int calls=0;string preview="";
        vm.ManualChecklist[4].Status=ManualCheckStatus.Abnormal;vm.ManualChecklist[4].Note=note;
        vm.ConfirmManualNotesShareCallback=(_,msg)=>{calls++;preview=msg;return true;};
        string folder=Path.Combine(fx.RootTempDir,"export");vm.SelfCheckExportFolderOverride=folder;
        vm.ExportAiAcceptanceBundleCommand.Execute(null);
        bool emitted=vm.LastAcceptanceZipPath!=null;bool found=false,share=false,verified=false;
        if(emitted)
        {
            string path=vm.LastAcceptanceZipPath!;using var p=JsonDocument.Parse(Entry(path,"privacy-check.json"));
            share=p.RootElement.GetProperty("shareable").GetBoolean();
            found=Entry(path,"manual-checklist.md").Contains(mark);
            verified=AiAcceptanceBundleExporter.VerifyBundleZip(path,null,out var err)==14 && err==null;
            using var z=ZipFile.OpenRead(path);Assert.Equal(14,z.Entries.Count);
            Assert.Contains("M05",Entry(path,"manual-checklist.md"));
        }
        log.WriteLine($"case={variant} confirmed={calls} previewMarker={preview.Contains(mark)} emitted={emitted} verified={verified} shareable={share} zipMarker={found}");
        if(!emitted){Assert.Equal(note,vm.ManualChecklist[4].Note);Assert.DoesNotContain(variant,new[]{"plain","mail","nested"});return;}
        Assert.Equal(1,calls);Assert.True(verified);
        if(variant=="plain"){Assert.True(preview.Contains(mark) && found && share);return;}
        if(variant=="long"){Assert.False(found && !preview.Contains(mark),"Unshown note tail shipped in confirmed ZIP");return;}
        Assert.False(found && share,"Shareable ZIP retained identifying token");
    }

    [Theory]
    [InlineData("period")]
    [InlineData("guidDir")]
    [InlineData("tick")]
    [InlineData("space")]
    [InlineData("unc")]
    [InlineData("nested")]
    public async Task DefaultRecovery(string variant)
    {
        using var fx=new SyntheticWorkspaceFixture();string cache=Cache(fx);fx.CreateFile(Path.Combine(cache,"f_000001"),2048);
        var env=Env(fx);var scan=await Scan(env);
        var bin=new MockRecycleBinService((p,_)=>throw new InvalidOperationException("no recycle"));var cmd=new MockCommandRunner();
        var executor=new CleanupExecutor(new PathGuard(),bin,cmd,specialHandlers:new SpecialCleanupHandlers(cmd,(_,_)=>false,TimeSpan.Zero),enforceReadOnlyDiagnosticMode:true);
        var dry=await executor.ExecuteAsync(new(env,[Item(cache)],[],Bin,Bin,false,false,true,Path.Combine(fx.RootTempDir,"trial")));
        Assert.True(dry.IsDryRun);Assert.Empty(bin.Requests);Assert.Empty(cmd.Invocations);
        string mark=Token();var sample=dry with {RecoveryGuidance=["读取记录失败："+Sample(variant,mark)]};
        string tech=DiagnosticReportExporter.ExportTechnicalJson(scan,sample);
        string md=DiagnosticReportExporter.ExportClientMarkdown(scan,sample);
        using var doc=JsonDocument.Parse(tech);
        bool json=doc.RootElement.GetProperty("AuditReport").GetProperty("RecoveryGuidance")[0].GetString()!.Contains(mark);
        bool local=DiagnosticReportExporter.ExportTechnicalJson(scan,sample,redactPersonalInfo:false).Contains(mark);
        log.WriteLine($"variant={variant} defaultJson={json} clientMd={md.Contains(mark)} explicitLocal={local} calls={bin.Requests.Count}");
        Assert.True(local);Assert.False(json || md.Contains(mark),"Default diagnostic report retained identifying token");
    }

    [Theory]
    [InlineData("normal")]
    [InlineData("volumeSwap")]
    [InlineData("sameVolumeRerun")]
    public async Task SessionExportFolder(string timing)
    {
        using var fx=new SyntheticWorkspaceFixture();var vm=Vm(fx);vm.SelectedDrive=Drive(fx.SystemDriveRoot,"C","customer-A");
        var first=await vm.RunSelfCheckAsync(SelfCheckProfile.Basic,true);Assert.NotNull(first);
        string mark=Token();vm.ManualChecklist[3].Note=mark;var path=Path.Combine(fx.RootTempDir,"previous-customer");vm.SelfCheckExportFolderOverride=path;
        if(timing=="volumeSwap")vm.SelectedDrive=Drive(fx.SystemDriveRoot,"C","customer-B");
        var second=timing=="normal"?first:await vm.RunSelfCheckAsync(SelfCheckProfile.Basic,true);Assert.NotNull(second);
        bool same=first.SessionId==second.SessionId, retained=vm.SelfCheckExportFolderOverride==path;
        log.WriteLine($"route={timing} sameSession={same} oldFolder={retained} oldNote={vm.ManualChecklist[3].Note.Contains(mark)}");
        Assert.Equal(same,vm.ManualChecklist[3].Note.Contains(mark));Assert.Equal(same,retained);
    }

    [Theory]
    [InlineData("consistent")]
    [InlineData("twoVersions")]
    [InlineData("twoModes")]
    [InlineData("twoCoreRows")]
    public async Task ContradictoryMetadata(string mode)
    {
        using var fx=new SyntheticWorkspaceFixture();var path=Path.Combine(fx.RootTempDir,"manifest.json");
        var core=typeof(CleanupExecutor).Assembly;string hash=ReadOnlySelfCheckService.ComputeFileSha256(core.Location);
        bool ro=ProductBuildPolicy.IsReadOnlyDiagnosticBuild;
        var good=new {Name="SpaceSnifferCleaner.Core.dll",Sha256=hash};var bad=good with {Sha256=new string('0',64)};
        string first=mode switch {"twoVersions"=>JsonSerializer.Serialize(new {ProductVersion="0.0.1"}),"twoModes"=>JsonSerializer.Serialize(new {ReadOnlyDiagnosticBuild=!ro}), _=>""};
        string json=JsonSerializer.Serialize(new {ProductVersion=core.GetName().Version!.ToString(3),ReadOnlyDiagnosticBuild=ro,KeyAssemblies=mode=="twoCoreRows"?new[]{bad,good}:new[]{good}});
        if(first.Length>0)json=first[..^1]+","+json[1..];
        File.WriteAllText(path,json);var run=await Basic(fx,path);
        var a=A(run,"A01");var b=A(run,"A02");
        log.WriteLine($"mode={mode} status={run.Environment.PackageManifestStatus} A01={a.Status} A02={b.Status}");
        bool ok=run.Environment.PackageManifestStatus=="VERIFIED_MATCH" && a.Status==SelfCheckItemStatus.PASS && b.Status==SelfCheckItemStatus.PASS;
        if(mode=="consistent")Assert.True(ok);else Assert.NotEqual("VERIFIED_MATCH",run.Environment.PackageManifestStatus);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ProbeScope(bool throws)
    {
        using var fx=new SyntheticWorkspaceFixture();int calls=0;
        var report=await new ReadOnlySelfCheckService().RunAsync(new SelfCheckOptions(SelfCheckProfile.Basic,fx.SystemDriveRoot,IsSyntheticFixture:true,UiResponsivenessProbe:()=>
        {calls++;return throws?Task.FromException<double?>(new TimeoutException("fixture")):Task.FromResult<double?>(9.5);}));
        var a=A(report,"A21");
        log.WriteLine($"probeThrows={throws} calls={calls} A21={a.Status} delayUnknown={report.Performance.UiResponsivenessDelayMs==null} errors={report.Errors.Count}");
        Assert.Equal(1,calls);if(throws){Assert.Null(report.Performance.UiResponsivenessDelayMs);Assert.True(a.Status!=SelfCheckItemStatus.PASS || a.Actual.Contains("UNKNOWN"));}
        else Assert.Equal(9.5,report.Performance.UiResponsivenessDelayMs);
        Assert.Equal(0,report.AuditSummary.RealCommandCalls);Assert.Equal(0,report.AuditSummary.RealRecycleCalls);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CountAllStatuses(bool requestDeep)
    {
        using var fx=new SyntheticWorkspaceFixture();
        var present=DriveInfo.GetDrives().Select(d=>char.ToUpperInvariant(d.Name[0])).ToArray();
        var missing="ZYXWVUTSRQPONMLKJIHGFED".First(c=>!present.Contains(c))+@":\";
        var profile=requestDeep?SelfCheckProfile.DeepPerformance:SelfCheckProfile.Basic;
        var r=await new ReadOnlySelfCheckService().RunAsync(new SelfCheckOptions(profile,missing,IsSyntheticFixture:true));
        Assert.Equal(SelfCheckItemStatus.FAIL,A(r,"A05").Status);Assert.False(r.ScanSummary.ScanExecuted);
        var export=new AiAcceptanceBundleExporter().ExportAndVerify(r,Path.Combine(fx.RootTempDir,"missing"));
        Assert.True(export.Succeeded,export.ErrorMessage);Assert.True(export.RoundTripVerified);
        using var doc=JsonDocument.Parse(Entry(export.ZipPath!,"acceptance-results.json"));
        var counts=doc.RootElement.EnumerateArray().GroupBy(row=>row.GetProperty("status").GetString()!).ToDictionary(g=>g.Key,g=>g.Count());
        var line=Entry(export.ZipPath!,"summary.md").Split('\n').Single(s=>s.Contains("结果统计"));
        string[] absent=counts.Where(kv=>!line.Contains($"{kv.Key} `{kv.Value}`")).Select(kv=>kv.Key).ToArray();
        log.WriteLine($"deep={requestDeep} results={counts.Values.Sum()} blocked={counts.GetValueOrDefault("BLOCKED")} uncounted={string.Join(",",absent)}");
        Assert.Equal(23,counts.Values.Sum());Assert.Empty(absent);
    }

    [Fact]
    public async Task ReceiptAndRepeatExport()
    {
        using var fx=new SyntheticWorkspaceFixture();var r=await Basic(fx);var export=new AiAcceptanceBundleExporter();
        string folder=Path.Combine(fx.RootTempDir,"export-again");Assert.Equal(SelfCheckItemStatus.NOT_RUN,A(r,"A23").Status);
        var first=export.ExportAndVerify(r,folder);Assert.True(first.Succeeded,first.ErrorMessage);
        var second=export.ExportAndVerify(first.UpdatedReport!,folder);Assert.True(second.Succeeded,second.ErrorMessage);
        Assert.NotEqual(first.ZipPath,second.ZipPath);
        foreach(var item in new[]{first,second})
        {
            Assert.True(item.RoundTripVerified);Assert.Equal(14,item.VerifiedFileCount);
            Assert.Equal(Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(item.ZipPath!))),item.ZipSha256,true);
            var rr=item.UpdatedReport!;Assert.Equal(r.SessionId,rr.SessionId);Assert.Equal(SelfCheckItemStatus.PASS,A(rr,"A23").Status);
            log.WriteLine($"sessionConsistent=true receiptMatch=true verified={item.VerifiedFileCount} exportEvents={rr.Events.Count(e=>e.TestId=="A23")}");
        }
    }
}