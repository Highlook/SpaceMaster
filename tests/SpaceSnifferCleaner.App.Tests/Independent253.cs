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

// Independent v2.5.3 QA: disposable fixture, dry-run or preview only. No desktop Show(), real drive scan or maintenance.
public sealed class Independent253(ITestOutputHelper log)
{
    const string Mark = "SampleLeaf253X";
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

    [Theory]
    [InlineData("plain")]
    [InlineData("parenthesis")]
    [InlineData("comma")]
    [InlineData("unc")]
    public async Task DefaultReports_FreeText(string variant)
    {
        using var fx=new SyntheticWorkspaceFixture();string cache=Cache(fx);fx.CreateFile(Path.Combine(cache,"f_000001"),2048);
        var env=Env(fx);var scan=await Scan(env);
        var bin=new MockRecycleBinService((p,_)=>throw new InvalidOperationException("no recycle"));var cmd=new MockCommandRunner();
        var executor=new CleanupExecutor(new PathGuard(),bin,cmd,specialHandlers:new SpecialCleanupHandlers(cmd,(_,_)=>false,TimeSpan.Zero),enforceReadOnlyDiagnosticMode:true);
        var dry=await executor.ExecuteAsync(new(env,[Item(cache)],[],Bin,Bin,false,false,true,Path.Combine(fx.RootTempDir,"trial")));
        Assert.True(dry.IsDryRun);Assert.Empty(bin.Requests);Assert.Empty(cmd.Invocations);
        string prefix=variant switch {"plain"=>@"D:\迁移资料\", "parenthesis"=>@"D:\迁移资料 (2026)\", "comma"=>@"E:\客户,资料\", _=>@"\\example\share\归档 (2026)\"};
        var sample=dry with {RecoveryGuidance=["读取记录失败："+prefix+Mark+".docx"]};
        string tech=DiagnosticReportExporter.ExportTechnicalJson(scan,sample);
        string md=DiagnosticReportExporter.ExportClientMarkdown(scan,sample);
        using var doc=JsonDocument.Parse(tech);
        bool json=doc.RootElement.GetProperty("AuditReport").GetProperty("RecoveryGuidance")[0].GetString()!.Contains(Mark);
        bool local=DiagnosticReportExporter.ExportTechnicalJson(scan,sample,redactPersonalInfo:false).Contains(Mark);
        log.WriteLine($"variant={variant} defaultJson={json} clientMd={md.Contains(Mark)} explicitLocal={local} calls={bin.Requests.Count}");
        Assert.True(local);Assert.False(json || md.Contains(Mark),"Filename remained in default report guidance");
    }

    [Theory]
    [InlineData("plain")]
    [InlineData("folder")]
    [InlineData("mail")]
    [InlineData("explicitBlock")]
    public async Task ManualText_DefaultZip(string variant)
    {
        using var fx=new SyntheticWorkspaceFixture();var vm=Vm(fx);vm.SelectedDrive=Drive(fx.SystemDriveRoot,"C","synth-c");
        var run=await vm.RunSelfCheckAsync(SelfCheckProfile.Basic,true); Assert.NotNull(run);
        vm.ManualChecklist[0].Note=variant switch {"plain"=>@"错误 D:\Work\"+Mark+".docx", "folder"=>@"错误 D:\Work (2026)\"+Mark+".docx",
            "mail"=>"回访 "+Mark+"@example.invalid", _=>Mark};
        var result=vm.ExportAiAcceptanceBundleToDirectory(Path.Combine(fx.RootTempDir,"out"),variant=="explicitBlock"?[Mark]:null);
        bool found=result.Succeeded && Entry(result.ZipPath!,"manual-checklist.md").Contains(Mark);
        log.WriteLine($"variant={variant} success={result.Succeeded} shareable={result.PrivacyAudit?.Shareable} verified={result.RoundTripVerified} marker={found}");
        if(variant=="explicitBlock"){Assert.False(result.Succeeded);Assert.False(result.PrivacyAudit!.Shareable);return;}
        if(variant=="plain")Assert.True(result.Succeeded,result.ErrorMessage);
        Assert.False(found && result.PrivacyAudit?.Shareable==true,"Identifying text in shareable manual notes");
    }

    [Theory]
    [InlineData("same")]
    [InlineData("newTarget")]
    public async Task ManualSessionScope(string variant)
    {
        using var fx=new SyntheticWorkspaceFixture();var vm=Vm(fx);vm.SelectedDrive=Drive(fx.SystemDriveRoot,"C","first");
        var first=await vm.RunSelfCheckAsync(SelfCheckProfile.Basic,true);Assert.NotNull(first);
        vm.ManualChecklist[4].Status=ManualCheckStatus.Abnormal;vm.ManualChecklist[4].Note=Mark;
        if(variant=="newTarget")vm.SelectedDrive=Drive(fx.EnsureDir(Path.Combine(fx.RootTempDir,"OtherVolume")),"D","second");
        var current=variant=="same"?first:await vm.RunSelfCheckAsync(SelfCheckProfile.Basic,true);Assert.NotNull(current);
        bool fresh=current.SessionId!=first.SessionId;Assert.Equal(variant!="same",fresh);
        var exp=vm.ExportAiAcceptanceBundleToDirectory(Path.Combine(fx.RootTempDir,"new"));Assert.True(exp.Succeeded,exp.ErrorMessage);
        using var m=JsonDocument.Parse(Entry(exp.ZipPath!,"manifest.json"));Assert.Equal(current.SessionId,m.RootElement.GetProperty("sessionId").GetString());
        string notes=Entry(exp.ZipPath!,"manual-checklist.md");bool oldNote=notes.Contains(Mark);
        var m05=exp.UpdatedReport!.ManualChecklist.Single(x=>x.Id=="M05");
        log.WriteLine($"newSession={fresh} sameNoteInZip={oldNote} M05={m05.Status} shareable={exp.PrivacyAudit?.Shareable}");
        Assert.Equal(!fresh,oldNote);Assert.Equal(fresh?ManualCheckStatus.Unchecked:ManualCheckStatus.Abnormal,m05.Status);
    }

    [Theory]
    [InlineData("empty")]
    [InlineData("noCore")]
    [InlineData("valid")]
    [InlineData("wrongCore")]
    public async Task ManifestEvidence(string mode)
    {
        using var fx=new SyntheticWorkspaceFixture();var path=Path.Combine(fx.RootTempDir,"test-manifest.json");
        var core=typeof(CleanupExecutor).Assembly;string hash=ReadOnlySelfCheckService.ComputeFileSha256(core.Location);
        string json=JsonSerializer.Serialize(new {ProductVersion=core.GetName().Version!.ToString(3),ReadOnlyDiagnosticBuild=ProductBuildPolicy.IsReadOnlyDiagnosticBuild,
            KeyAssemblies=new[]{new{Name=mode=="noCore"?"other.dll":"SpaceSnifferCleaner.Core.dll",Sha256=mode=="wrongCore"?new string('0',64):hash}}});
        File.WriteAllText(path,mode=="empty"?"{}":json);var r=await Basic(fx,path);
        bool green=r.Environment.PackageManifestStatus=="VERIFIED_MATCH" && A(r,"A01").Status==SelfCheckItemStatus.PASS && A(r,"A02").Status==SelfCheckItemStatus.PASS;
        log.WriteLine($"mode={mode} status={r.Environment.PackageManifestStatus} A01={A(r,"A01").Status} A02={A(r,"A02").Status}");
        Assert.Equal(mode=="valid",green);
    }

    [Theory]
    [InlineData("acl")]
    [InlineData("stats")]
    [InlineData("exhaustive")]
    [InlineData("basic")]
    public async Task MeasurementSemantics(string mode)
    {
        using var fx=new SyntheticWorkspaceFixture();bool ex=mode=="exhaustive";
        var r=await new ReadOnlySelfCheckService().RunAsync(new SelfCheckOptions(mode=="basic"||ex?SelfCheckProfile.Basic:SelfCheckProfile.StandardReadOnly,
            fx.SystemDriveRoot,IncludeExhaustiveScan:ex,IsSyntheticFixture:true));
        var s=r.ScanSummary;var p=r.Performance;var acl=A(r,"A11");var accounting=A(r,"A15");
        log.WriteLine($"mode={mode} ran={s.ScanExecuted} scan={s.ProfileExecuted} candidates={s.TotalCandidateCount} ms={p.ScanDurationMs} skipped={s.SkippedRegionCount} denied={p.AccessDeniedCount} A11={acl.Status} A15={accounting.Status}:{accounting.Actual} A09={A(r,"A09").Actual}");
        Assert.True(r.IsSyntheticFixture);Assert.Equal(0,r.AuditSummary.RealRecycleCalls);Assert.Equal(0,r.AuditSummary.RealCommandCalls);
        if(mode=="basic"){Assert.False(s.ScanExecuted);Assert.Equal(SelfCheckItemStatus.MANUAL_REQUIRED,acl.Status);return;}
        Assert.True(s.ScanExecuted);
        if(ex){Assert.Equal("Exhaustive",s.ProfileExecuted);Assert.Equal(SelfCheckItemStatus.PASS,A(r,"A09").Status);Assert.NotNull(s.TotalCandidateCount);Assert.NotNull(p.ScanDurationMs);return;}
        if(mode=="acl" && p.AccessDeniedCount.GetValueOrDefault()==0 && s.SkippedRegionCount.GetValueOrDefault()==0)
            Assert.NotEqual(SelfCheckItemStatus.PASS,acl.Status);
        if(mode=="stats")Assert.DoesNotContain("未执行扫描",accounting.Actual);
    }

    [Fact]
    public async Task MissingTarget_NotBorrowingAnotherVolume()
    {
        var present=DriveInfo.GetDrives().Select(d=>char.ToUpperInvariant(d.Name[0])).ToArray();
        var missing="ZYXWVUTSRQPONMLKJIHGFED".First(c=>!present.Contains(c))+@":\";
        var r=await new ReadOnlySelfCheckService().RunAsync(new SelfCheckOptions(SelfCheckProfile.Basic,missing,IsSyntheticFixture:true));
        log.WriteLine($"missing=true A05={A(r,"A05").Status} role={r.Environment.DriveRole} hasCapacity={r.Environment.DriveTotalBytes.HasValue} scan={r.ScanSummary.ScanExecuted}");
        Assert.False(r.ScanSummary.ScanExecuted);Assert.NotEqual(SelfCheckItemStatus.PASS,A(r,"A05").Status);Assert.Null(r.Environment.DriveTotalBytes);
    }

    [Theory]
    [InlineData("summary")]
    [InlineData("progress")]
    [InlineData("guard")]
    public async Task SwitchVolume(string mode)
    {
        using var fx=new SyntheticWorkspaceFixture();var dir=Cache(fx);fx.CreateFile(Path.Combine(dir,"f_000001"),13);
        var env=Env(fx);var scan=await Scan(env);var vm=Vm(fx);string vol=scan.Session!.Volume.CompositeId;
        vm.SelectedDrive=Drive(fx.SystemDriveRoot,"C",vol);vm.LoadReportForTest(scan,env with {VolumeId=vol});vm.DeselectAll();
        Assert.Single(vm.CleanupCandidates,x=>x.Item.TargetPath.Equals(dir,StringComparison.OrdinalIgnoreCase)).IsSelected=true;
        bool shown=false;vm.ConfirmCleanupCallback=m=>{shown=m.IsReadOnlyReview;return null;};
        await vm.OpenReadOnlyPlanReviewAsync();Assert.True(shown,vm.StatusMessage);Assert.NotNull(vm.LastReadOnlyPlan);
        // Seed the completed scanner property only. Do not run a live volume scan.
        typeof(MainViewModel).GetProperty(nameof(vm.ProgressPercent))!.SetValue(vm,100);
        string before=vm.SelectedSummaryText;Assert.Contains("已选 1",before);
        vm.SelectedDrive=Drive(fx.EnsureDir(Path.Combine(fx.RootTempDir,"OtherVolume")),"D","other");
        log.WriteLine($"mode={mode} selected={vm.HasAnySelected} plan={vm.LastReadOnlyPlan!=null} submit={vm.CanSubmitPlan} progress={vm.ProgressPercent} stale={before==vm.SelectedSummaryText} footer={vm.SelectedSummaryText}");
        Assert.False(vm.HasReport||vm.HasAnySelected||vm.CanSubmitPlan);Assert.Null(vm.LastReadOnlyPlan);
        if(mode=="summary")Assert.DoesNotContain("已选 1",vm.SelectedSummaryText);
        if(mode=="progress")Assert.Equal(0,vm.ProgressPercent);
    }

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
    [Theory]
    [InlineData(0)]
    [InlineData(1)]
    [InlineData(-1)]
    public void CancelWhileFreezing(int trigger)
    {
        using var fx=new SyntheticWorkspaceFixture();var dir=Cache(fx);const int count=24;
        for(int i=0;i<count;i++)fx.CreateFile(Path.Combine(dir,$"f_{i:000000}"),2048);
        using var c=new CancellationTokenSource();if(trigger<0)c.Cancel();var probe=new Watch(c,trigger);
        bool cancelled=false;CleanupPlan? plan=null;
        try {plan=new CleanupPlanBuilder(new PathGuard(),probe).BuildPlan(Env(fx),[Item(dir)],[],Bin,Bin,false,cancellationToken:c.Token);} catch(OperationCanceledException){cancelled=true;}
        int frozen=plan?.Items.Sum(x=>x.ExpandedFiles.Count)??0;
        log.WriteLine($"trigger={trigger} calls={probe.Calls} requested={c.IsCancellationRequested} cancelled={cancelled} valid={plan?.IsValid} frozen={frozen}");
        if(trigger==0){Assert.True(plan!.IsValid);Assert.Equal(count,frozen);return;}
        Assert.True(c.IsCancellationRequested);Assert.True(cancelled || plan?.IsValid==false,"Cancellation completed as valid preview");Assert.InRange(probe.Calls,0,1);
    }

    static void Sta(Action body)
    {
        ExceptionDispatchInfo? failure=null;var t=new Thread(()=>{try{body();}catch(Exception e){failure=ExceptionDispatchInfo.Capture(e);}});
        t.SetApartmentState(ApartmentState.STA);t.Start();Assert.True(t.Join(TimeSpan.FromSeconds(30)));failure?.Throw();
    }
    [Fact]
    public void FreshSelfCheckTabVisible()=>Sta(()=>
    {
        var w=new MainWindow();try {
            var vm=(MainViewModel)w.DataContext;Assert.False(vm.HasReport);var btn=(Button)w.FindName("HeaderSelfCheckButton");
            var start=(Button)w.FindName("StartSelfCheckButton");w.Dispatcher.Invoke(()=>{},DispatcherPriority.DataBind);
            Assert.True(btn.Command.CanExecute(null));btn.Command.Execute(null);w.Dispatcher.Invoke(()=>{},DispatcherPriority.DataBind);
            var hidden=new List<string>();for(DependencyObject? a=start;a!=null;a=LogicalTreeHelper.GetParent(a))
                if(a is FrameworkElement e && e is not Window && e.Visibility!=Visibility.Visible)
                    hidden.Add(e.GetType().Name+":"+BindingOperations.GetBinding(e,UIElement.VisibilityProperty)?.Path?.Path);
            log.WriteLine($"report={vm.HasReport} main={vm.SelectedTabIndex} sub={vm.SelectedDiagnosticsSubTabIndex} hiddenAncestors={string.Join(",",hidden)}");
            Assert.Equal(7,vm.SelectedTabIndex);Assert.Equal(3,vm.SelectedDiagnosticsSubTabIndex);Assert.Empty(hidden);
        } finally {w.Close();}
    });
    [Theory]
    [InlineData("OS")]
    [InlineData("Workstation System Volume")]
    public void ConfirmationFit(string label)=>Sta(()=>
    {
        var w=new ConfirmationDialog(new ConfirmationDialogModel{TargetDriveRoot=@"C:\",VolumeLabel=label,SelectedCount=1,EstimatedReclaimBytes=13,
            HighRiskItems=[],ElevationRequiredItems=[],IsProcessElevated=false,IsReadOnlyReview=true,IsReadOnlyDiagnosticBuild=true});
        try {
            var target=(TextBlock)w.FindName("TargetDriveText");var size=(TextBlock)w.FindName("ExecutableSizeText");
            var grid=(Grid)((StackPanel)target.Parent).Parent;
            // Upper bound: use full declared Window.Width even without any margins or borders. DIP only.
            grid.Measure(new Size(w.Width,400));grid.Arrange(new Rect(0,0,w.Width,400));grid.UpdateLayout();
            double budget=grid.ColumnDefinitions[0].ActualWidth;var probe=new TextBlock{Text=target.Text,FontFamily=target.FontFamily,FontSize=target.FontSize,FontWeight=target.FontWeight};
            probe.Measure(new Size(double.PositiveInfinity,double.PositiveInfinity));double text=probe.DesiredSize.Width;
            log.WriteLine($"label={label} window={w.Width} available={budget} needed={text} mode={target.TextWrapping} trim={target.TextTrimming} value={size.Text}");
            Assert.True(budget>0);Assert.True(text<=budget || target.TextWrapping!=TextWrapping.NoWrap || target.TextTrimming!=TextTrimming.None,"Single line cannot fit the first column");
        }finally{w.Close();}
    });

    // Inject a deterministic pause in the first metadata call, not a timeout-based race.
    private sealed class PausingProvider : IFileMetadataProvider, IDisposable
    {
        public int Calls;
        public readonly ManualResetEventSlim First=new(),Resume=new();
        readonly WindowsFileMetadataProvider real=new();
        public IEnumerable<string> EnumerateFiles(string p)=>real.EnumerateFiles(p);
        public IEnumerable<string> EnumerateDirectories(string p)=>real.EnumerateDirectories(p);
        public FileMetadataSnapshot? GetFileMetadata(string p,bool isDirectory)
        {
            if(++Calls==1){First.Set();if(!Resume.Wait(TimeSpan.FromSeconds(8)))throw new TimeoutException();}
            return real.GetFileMetadata(p,isDirectory);
        }
        public void Dispose(){First.Dispose();Resume.Dispose();}
    }
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ReviewCancellation(bool stop)
    {
        using var fx=new SyntheticWorkspaceFixture();var dir=Cache(fx);for(int i=0;i<24;i++)fx.CreateFile(Path.Combine(dir,$"f_{i:000000}"),2048);
        var env=Env(fx);var scan=await Scan(env);var vm=Vm(fx);string vol=scan.Session!.Volume.CompositeId;
        vm.SelectedDrive=Drive(fx.SystemDriveRoot,"C",vol);vm.LoadReportForTest(scan,env with {VolumeId=vol});vm.DeselectAll();
        Assert.Single(vm.CleanupCandidates,x=>x.Item.TargetPath.Equals(dir,StringComparison.OrdinalIgnoreCase)).IsSelected=true;
        using var probe=new PausingProvider();
        typeof(MainViewModel).GetField("_planBuilder",System.Reflection.BindingFlags.NonPublic|System.Reflection.BindingFlags.Instance)!.SetValue(vm,new CleanupPlanBuilder(new PathGuard(),probe));
        int dialogs=0;vm.ConfirmCleanupCallback=m=>{dialogs++;return null;};
        Task review=vm.OpenReadOnlyPlanReviewAsync();bool hit=await Task.Run(()=>probe.First.Wait(TimeSpan.FromSeconds(6)));
        bool enabled=vm.CancelAndUnlockDriveCommand.CanExecute(null);if(stop&&hit&&enabled)vm.CancelAndUnlockDriveCommand.Execute(null);
        probe.Resume.Set();await review;
        log.WriteLine($"stop={stop} reachedFirst={hit} cancelEnabled={enabled} calls={probe.Calls} dialogs={dialogs} plan={vm.LastReadOnlyPlan?.IsValid} busy={vm.IsBusy} audit={vm.LastAuditReport!=null}");
        Assert.True(hit&&enabled);Assert.False(vm.IsBusy);Assert.Null(vm.LastAuditReport);
        if(stop){Assert.Equal(0,dialogs);Assert.Null(vm.LastReadOnlyPlan);}else{Assert.Equal(1,dialogs);Assert.True(vm.LastReadOnlyPlan!.IsValid);}
    }

    [Fact]
    public void HomeBindingWhenBusyEnds()
    {
        using var fx=new SyntheticWorkspaceFixture();var vm=Vm(fx);bool bound=vm.ShowEmptyHome;
        vm.PropertyChanged+=(_,e)=>{if(e.PropertyName==nameof(vm.ShowEmptyHome))bound=vm.ShowEmptyHome;};
        // Simulate StartScanAsync cancellation catch/finally ordering, not a desktop scan.
        var busy=typeof(MainViewModel).GetProperty(nameof(vm.IsBusy))!;busy.SetValue(vm,true);
        vm.InvalidateCurrentReportAndSelection("cancel");busy.SetValue(vm,false);
        log.WriteLine($"getter={vm.ShowEmptyHome} lastNotified={bound} busy={vm.IsBusy}");
        Assert.True(vm.ShowEmptyHome);Assert.Equal(vm.ShowEmptyHome,bound);
    }
}
