// Traceable v2.5.1 adapted copy of frozen ExecutionConsistencyTests.cs (original untouched on disk).
// Diff: (1) class renamed to V251AdaptedExecutionConsistencyTests; (2) engine-native cache names f_000001/f_000002/f_000003 replace generic cache.bin/later.bin/old.bin in 3 permanent-delete tests; (3) ApprovedPlan attached on VSS live ExecuteAsync.
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Windows.Controls;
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
public sealed class V251AdaptedExecutionConsistencyTests(ITestOutputHelper log)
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
    private static ConfirmationDialogModel AsSimulatedAdmin(ConfirmationDialogModel m) => new()
    {
        // VM reads actual process elevation; align only the dialog flag to the fixture environment.
        TargetDriveRoot=m.TargetDriveRoot, SelectedCount=m.SelectedCount, EstimatedReclaimBytes=m.EstimatedReclaimBytes,
        HighRiskItems=m.HighRiskItems, ElevationRequiredItems=m.ElevationRequiredItems, IsProcessElevated=true,
        IsReadOnlyReview=m.IsReadOnlyReview, Plan=m.Plan, PreviewPolicyPlan=m.PreviewPolicyPlan, VolumeLabel=m.VolumeLabel,
        ScanTimestampUtc=m.ScanTimestampUtc, L1DeletionMode=m.L1DeletionMode, L2DeletionMode=m.L2DeletionMode,
        AllowPermanentFallbackForLongPaths=m.AllowPermanentFallbackForLongPaths, IsDryRun=m.IsDryRun,
        ExplicitHighRiskConfirmed=m.ExplicitHighRiskConfirmed, ExplicitPermanentVerifiedCacheConfirmed=m.ExplicitPermanentVerifiedCacheConfirmed
    };
    private static (string Label, bool Enabled, string[] Lines) InspectDialog(ConfirmationDialogModel model)
    {
        Exception? error = null;
        (string, bool, string[]) result = ("", false, []);
        var thread = new Thread(() =>
        {
            try
            {
                var d = new ConfirmationDialog(model); // instantiate actual WPF controls without showing a window
                var b = (Button)d.FindName("ConfirmButton");
                var list = (ListBox)d.FindName("FileManifestListBox");
                result = (b.Content.ToString()!, b.IsEnabled, list.Items.Cast<string>().ToArray());
                d.Close();
            } catch (Exception e) { error = e; }
        });
        thread.SetApartmentState(ApartmentState.STA);
        thread.Start(); thread.Join();
        if (error != null) throw error;
        return result;
    }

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

    [Theory]
    [InlineData(5, false)]
    [InlineData(3, true)]
    [InlineData(5, true)]
    public async Task ChangingPolicyMustNotPermitChangedFile(int mib, bool change)
    {
        using var fx = new SyntheticWorkspaceFixture(); string dir=Cache(fx); CheckFixture(fx,dir);
        string path=fx.CreateFile(Path.Combine(dir,"f_000001"),mib*MiB);
        var env=Env(fx); var bin=RecordOnly(); var exec=Executor(bin,new MockCommandRunner());
        var vm=Load(fx,await Scan(env),env,exec); SelectOnly(vm,dir);
        bool full=false; int calls=0;
        vm.ConfirmCleanupCallback = m => {
            calls++;
            if(m.IsReadOnlyReview) { m.ProceedsToExecution=true; return m; }
            var preview=m.PreviewPolicyPlan!(false,true);
            var entry=Assert.Single(preview.Items.SelectMany(p=>p.ExpandedFiles));
            Assert.Equal(path,entry.CanonicalPath); Assert.Equal(DeletionMode.PermanentDelete,entry.EffectiveMode);
            full=!string.IsNullOrEmpty(entry.FullContentHash);
            m.ExplicitPermanentVerifiedCacheConfirmed=true;
            if(change)
            {
                var stamp=File.GetLastWriteTimeUtc(path);
                CheckFixture(fx,dir);
                using(var file=File.Open(path,FileMode.Open,FileAccess.ReadWrite,FileShare.None))
                {
                    file.Position=MiB; int old=file.ReadByte(); file.Position=MiB; file.WriteByte((byte)(old^1));
                }
                File.SetLastWriteTimeUtc(path,stamp); Assert.Equal(stamp,File.GetLastWriteTimeUtc(path));
            }
            return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync();
        var audit=Assert.IsType<CleanupAuditReport>(exec.LastAuditReport);
        log.WriteLine($"POLICY MiB={mib} changed={change} fullAtFinalPreview={full} exists={File.Exists(path)} permanent={audit.ActualPermanentDeletedBytes} status={audit.Items.Single().Status}");
        Assert.Equal(2,calls); Assert.Equal(change,File.Exists(path)); Assert.Equal(change?0L:mib*MiB,audit.ActualPermanentDeletedBytes);
    }

    [Theory]
    [InlineData("control")]
    [InlineData("replace")]
    [InlineData("cancel")]
    public async Task MixedItemMustValidateAtDispatchAndPreservePartialAudit(string scenario)
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Cache(fx); CheckFixture(fx,dir);
        var recycle=fx.CreateFile(Path.Combine(dir,"notes.txt"),1024);
        var later=fx.CreateFile(Path.Combine(dir,"f_000002"),4096);
        using var cts=new CancellationTokenSource(); bool submitted=false;
        var bin=new MockRecycleBinService((paths,_)=> {
            Assert.Equal(recycle,Assert.Single(paths)); submitted=true;
            if(scenario=="replace")
            {
                CheckFixture(fx,dir); File.Move(later,Path.Combine(dir,"previous.bin"));
                fx.CreateFile(later,8192);
            }
            if(scenario=="cancel") cts.Cancel();
            return new RecycleOperationResult(true,0,1,0,[],"record only: confirmed one");
        });
        var env=Env(fx); var item=CacheItem(dir,5120); var builder=new CleanupPlanBuilder();
        var plan=builder.BuildPlan(env,[item],[],Recycle,Recycle,false);
        var final=builder.ApplyConfirmedPolicyToFrozenPlan(plan,env,[item],[],DeletionMode.PermanentDelete,Recycle,false,true);
        Assert.Equal(4096,final.PlannedImmediateReleaseBytes); Assert.Equal(1024,final.PlannedRecycleBytes);
        var exec=Executor(bin,new MockCommandRunner());
        try
        {
            await exec.ExecuteAsync(new CleanupExecutionRequest(env,[item],[],DeletionMode.PermanentDelete,Recycle,false,false,false,
                Audit(fx),ApprovedPlan:final,PermanentDeleteVerifiedRebuildableOnly:true),cancellationToken:cts.Token);
        } catch(OperationCanceledException) when(cts.IsCancellationRequested) { }
        var audit=Assert.IsType<CleanupAuditReport>(exec.LastAuditReport);
        log.WriteLine($"DISPATCH {scenario} submitted={submitted} newPathExists={File.Exists(later)} recycle={audit.ActualRecycledBytes} permanent={audit.ActualPermanentDeletedBytes} status={audit.Items.Single().Status} cancelled={audit.WasCancelled}");
        Assert.True(submitted);
        if(scenario=="replace") Assert.True(File.Exists(later) && new FileInfo(later).Length==8192,"Unreviewed replacement was removed");
        Assert.Equal(1024L,audit.ActualRecycledBytes); Assert.Equal(scenario=="control"?4096L:0L,audit.ActualPermanentDeletedBytes);
        if(scenario=="cancel") { Assert.True(audit.WasCancelled); Assert.Equal(0,audit.TotalNotStartedItems); }
    }

    [Fact]
    public async Task OfficeFormatsAreNotVerifiedCacheByFolderAlone()
    {
        using var fx=new SyntheticWorkspaceFixture();
        string dir=fx.EnsureDir(Path.Combine(fx.PrimaryUserProfile,"AppData","Roaming","kingsoft","office6","cache"));
        CheckFixture(fx,dir);
        foreach(var ext in new[]{"docx","wps","et","dps","xlsm","odt"}) fx.CreateFile(Path.Combine(dir,"fixture."+ext),4096);
        var env=Env(fx); var report=await Scan(env);
        var row=Assert.Single(report.CleanupCandidates,c=>c.TargetPath.Equals(dir,StringComparison.OrdinalIgnoreCase));
        var b=new CleanupPlanBuilder(); var p=b.BuildPlan(env,[row],[],Recycle,Recycle,false);
        var f=b.ApplyConfirmedPolicyToFrozenPlan(p,env,[row],[],DeletionMode.PermanentDelete,Recycle,false,true);
        var files=f.Items.SelectMany(x=>x.ExpandedFiles).ToArray();
        log.WriteLine($"OFFICE {row.RuleId} default={row.IsSelectedByDefault} " + string.Join(" ",files.Select(x=>Path.GetExtension(x.CanonicalPath)+":"+x.EffectiveMode).OrderBy(x=>x)));
        Assert.DoesNotContain(files,x=>x.EffectiveMode==DeletionMode.PermanentDelete);
    }

    [Fact]
    public async Task LongPathNoticeMustSurvivePreviewAndAudit()
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Cache(fx); CheckFixture(fx,dir);
        fx.CreateLongPathFile(dir,targetTotalLength:320,sizeBytes:4096); fx.CreateFile(Path.Combine(dir,"normal.bin"),1024);
        var env=Env(fx); var exec=Executor(RecordOnly(),new MockCommandRunner()); var vm=Load(fx,await Scan(env),env,exec); SelectOnly(vm,dir);
        int frozen=-1, displayed=-1, lines=-1;
        vm.ConfirmCleanupCallback=m=> {
            if(m.IsReadOnlyReview) { m.ProceedsToExecution=true; return m; }
            frozen=m.Plan!.TotalSkippedLongPathFiles; displayed=m.PreviewPolicyPlan!(false,false).TotalSkippedLongPathFiles;
            lines=InspectDialog(AsSimulatedAdmin(m)).Lines.Count(s=>s.Contains("超长路径")); return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync(); var a=Assert.IsType<CleanupAuditReport>(exec.LastAuditReport);
        log.WriteLine($"LONG frozen={frozen} preview={displayed} dialogNotices={lines} auditSkipped={a.TotalSkippedItems} submittedBytes={a.ActualRecycledBytes}");
        Assert.Equal(1,frozen); Assert.Equal(1024,a.ActualRecycledBytes); Assert.Equal(1,displayed); Assert.True(lines>0); Assert.True(a.TotalSkippedItems>0);
    }

    [Theory]
    [InlineData("stopped")]
    [InlineData("denied")]
    [InlineData("poll-and-restore-failed")]
    [InlineData("cancel-and-restore-failed")]
    [InlineData("start-pending")]
    public async Task ServiceOutcomeMustBeVerifiedAndRecorded(string scenario)
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Update(fx); CheckFixture(fx,dir);
        string file=fx.CreateFile(Path.Combine(dir,"package.cab"),4096); var env=Env(fx);
        var report=await Scan(env); var wu=Assert.Single(report.CleanupCandidates,c=>c.SpecialHandler==SpecialHandlerKind.WindowsUpdateDownload);
        Assert.Equal(dir,wu.TargetPath,ignoreCase:true);
        var plan=new CleanupPlanBuilder().BuildPlan(env,[wu],[],Recycle,Recycle,true);
        using var cts=new CancellationTokenSource(); int queries=0, starts=0;
        var cmd=new MockCommandRunner((_,args,_,_)=> {
            if(args.StartsWith("query"))
            {
                queries++;
                if(scenario=="stopped") return Ok("STATE : 1  STOPPED");
                if(queries==1) return Ok("STATE : 4  RUNNING");
                if(scenario=="poll-and-restore-failed") return Denied();
                if(scenario=="cancel-and-restore-failed") { cts.Cancel(); cts.Token.ThrowIfCancellationRequested(); }
                if(starts>0) { return Ok("STATE : 1  STOPPED"); }
                return Ok("STATE : 1  STOPPED");
            }
            if(args.StartsWith("stop")) return scenario=="denied" ? Denied() : Ok("STATE : 3  STOP_PENDING");
            if(args.StartsWith("start")) { starts++; return scenario=="start-pending" ? Ok("STATE : 2  START_PENDING") : Denied(); }
            throw new InvalidOperationException("Unexpected command in fixture");
        });
        var exec=new CleanupExecutor(new PathGuard(),RecordOnly(),cmd,new SpecialCleanupHandlers(cmd,(_,_)=>false,TimeSpan.Zero));
        try { await exec.ExecuteAsync(new CleanupExecutionRequest(env,[wu],[],Recycle,Recycle,false,true,false,Audit(fx),ApprovedPlan:plan),cancellationToken:cts.Token); }
        catch(OperationCanceledException) when(cts.IsCancellationRequested) { }
        var a=Assert.IsType<CleanupAuditReport>(exec.LastAuditReport);
        bool warning=a.RecoveryGuidance.Any(s=>s.Contains("wuauserv",StringComparison.OrdinalIgnoreCase) || s.Contains("Windows Update"));
        log.WriteLine($"SERVICE {scenario} queries={queries} starts={starts} deleted={!File.Exists(file)} status={a.Items.Single().Status} restoreWarning={warning} cancelled={a.WasCancelled}");
        if(scenario=="stopped") { Assert.Equal(0,starts); Assert.False(File.Exists(file)); return; }
        if(scenario!="start-pending") Assert.True(File.Exists(file));
        if(scenario=="denied") { Assert.Equal(0,starts); return; }
        Assert.True(warning,"Restoration was never verified and manual recovery guidance was missing");
    }

    [Theory]
    [InlineData("ok")]
    [InlineData("denied")]
    [InlineData("timeout")]
    public async Task UnknownVssAfterSizeIsNotZero(string scenario)
    {
        using var fx=new SyntheticWorkspaceFixture(); var env=Env(fx);
        var vss=new ScanCandidateItem("oldest",TargetOrigin.CatalogRule,TargetKind.SpecialHandler,SpecialHandlerKind.VssShadowStorage,
            RiskTier.L2_SystemOrConfirm,"SystemRestore","Oldest",fx.SystemDriveRoot,null,1024L*MiB,false,true,true,true,false,"Rule","Confirm","doubao-vss-shadow-storage");
        var cmd=new MockCommandRunner((_,args,_,_)=>args.StartsWith("list ") ? scenario switch {
            "ok"=>Ok("Used Shadow Copy Storage space: 768 MB (3%)"),
            "denied"=>Denied(), _=>new CommandExecutionResult(-1,"","timeout",true)
        } : Ok());
        var exec=Executor(RecordOnly(),cmd);
        var vssPlan=new CleanupPlanBuilder().BuildPlan(env,[vss],[],Recycle,Recycle,true);
        var audit=await exec.ExecuteAsync(new CleanupExecutionRequest(env,[vss],[],Recycle,Recycle,false,true,false,Audit(fx),ApprovedPlan:vssPlan));
        log.WriteLine($"VSS {scenario} commands={cmd.Invocations.Count} after={audit.Items.Single().AfterBytes} permanent={audit.ActualPermanentDeletedBytes} status={audit.Items.Single().Status}");
        Assert.Equal(2,cmd.Invocations.Count); Assert.Equal(scenario=="ok"?256L*MiB:0L,audit.ActualPermanentDeletedBytes);
    }

    [Theory]
    [InlineData("matched")]
    [InlineData("added")]
    [InlineData("changed-selection")]
    public async Task ASecondMaintenanceTaskNotInReviewedPlanMustNotRun(string scenario)
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Delivery(fx); CheckFixture(fx,dir);
        string rb=fx.EnsureDir(Path.Combine(fx.SystemDriveRoot,"$RECYCLE.BIN")); CheckFixture(fx,rb);
        fx.CreateFile(Path.Combine(dir,"do.bin"),4096); fx.CreateFile(Path.Combine(rb,"discard.bin"),8192);
        var env=Env(fx); var report=await Scan(env);
        var delivery=Assert.Single(report.CleanupCandidates,c=>c.SpecialHandler==SpecialHandlerKind.DeliveryOptimization);
        var empty=Assert.Single(report.CleanupCandidates,c=>c.SpecialHandler==SpecialHandlerKind.RecycleBin);
        var cmd=new MockCommandRunner(); var exec=Executor(RecordOnly(),cmd);
        var plan=new CleanupPlanBuilder().BuildPlan(env,[delivery],[],Recycle,Recycle,true);
        Assert.True(plan.IsValid); Assert.Equal(delivery.Id,Assert.Single(plan.Items).ItemId);
        ScanCandidateItem[] selection=scenario switch {"matched"=>[delivery], "added"=>[delivery,empty], _=>[empty]};
        var result=await exec.ExecuteAsync(new CleanupExecutionRequest(env,selection,[],Recycle,Recycle,false,true,false,Audit(fx),ApprovedPlan:plan));
        bool cleared=cmd.Invocations.Any(x=>x.Arguments.Contains("Clear-RecycleBin"));
        bool cleaned=cmd.Invocations.Any(x=>x.Arguments.Contains("Delete-DeliveryOptimizationCache"));
        log.WriteLine($"BINDING {scenario} approved=DeliveryOptimization deliveryCommand={cleaned} emptyBinCommand={cleared} statuses={string.Join(",",result.Items.Select(i=>i.Status))}");
        Assert.False(cleared,"Unreviewed recycle-bin maintenance reached the mock command runner");
        if(scenario=="matched") Assert.True(cleaned);
    }

    [Fact]
    public async Task ExcludedDescendantMustBlockUnfilterableWholeCacheMaintenance()
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Delivery(fx); CheckFixture(fx,dir);
        var omitted=fx.EnsureDir(Path.Combine(dir,"excluded")); fx.CreateFile(Path.Combine(omitted,"keep.bin"),8192);
        fx.CreateFile(Path.Combine(dir,"ok.bin"),4096); var env=Env(fx); var cmd=new MockCommandRunner();
        var exec=Executor(RecordOnly(),cmd); var vm=Load(fx,await Scan(env),env,exec);
        SelectOnly(vm,dir); vm.ExcludePath(omitted); Assert.Contains(omitted,vm.ExcludedPathsList);
        int callbacks=0; bool warned=false;
        vm.ConfirmCleanupCallback=m=>{
            callbacks++; if(m.IsReadOnlyReview) { m.ProceedsToExecution=true; return m; }
            var dialog=InspectDialog(AsSimulatedAdmin(m));
            warned=dialog.Lines.Any(x=>x.Contains(omitted,StringComparison.OrdinalIgnoreCase));
            m.ExplicitHighRiskConfirmed=true; return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync();
        bool submitted=cmd.Invocations.Any(x=>x.Arguments.Contains("Delete-DeliveryOptimizationCache"));
        log.WriteLine($"EXCLUSION delivery callbacks={callbacks} exclusionShown={warned} wholeCacheCommand={submitted}");
        Assert.False(submitted,"Whole-cache API cannot respect a protected child path");
    }

    [Fact]
    public async Task MixedModesFromRealScanMustProtectAReplacement()
    {
        using var fx=new SyntheticWorkspaceFixture(); string dir=Cache(fx); CheckFixture(fx,dir);
        string txt=fx.CreateFile(Path.Combine(dir,"info.txt"),1024);
        string later=fx.CreateFile(Path.Combine(dir,"f_000003"),4096);
        bool replaced=false, listed=false;
        var bin=new MockRecycleBinService((paths,_)=> {
            Assert.Equal(txt,Assert.Single(paths)); CheckFixture(fx,dir);
            File.Move(later,Path.Combine(dir,"old.saved")); fx.CreateFile(later,8192);
            replaced=File.Exists(later) && new FileInfo(later).Length==8192;
            return new RecycleOperationResult(true,0,1,0,[],"record only");
        });
        var env=Env(fx); var exec=Executor(bin,new MockCommandRunner());
        var vm=Load(fx,await Scan(env),env,exec); SelectOnly(vm,dir);
        vm.ConfirmCleanupCallback=m=> {
            if(m.IsReadOnlyReview) {m.ProceedsToExecution=true; return m;}
            var p=m.PreviewPolicyPlan!(false,true);
            var target=Assert.Single(p.Items.SelectMany(i=>i.ExpandedFiles),e=>e.CanonicalPath==later);
            Assert.Equal(4096,target.SizeBytes); Assert.Equal(DeletionMode.PermanentDelete,target.EffectiveMode);
            listed=!string.IsNullOrEmpty(target.FullContentHash); m.ExplicitPermanentVerifiedCacheConfirmed=true; return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync(); var audit=Assert.IsType<CleanupAuditReport>(exec.LastAuditReport);
        log.WriteLine($"UIFLOW reviewed=4096 fullHash={listed} replacedBy8192={replaced} replacementSurvives={File.Exists(later)} oldSaved={File.Exists(Path.Combine(dir,"old.saved"))} reportedPermanent={audit.ActualPermanentDeletedBytes} status={audit.Items.Single().Status}");
        Assert.True(replaced); Assert.True(File.Exists(later) && new FileInfo(later).Length==8192,"Replacement was permanently deleted");
        Assert.Equal(0,audit.ActualPermanentDeletedBytes);
    }

    // A Dispatcher keeps the original review continuation on one UI thread. No visible windows.
    [Fact]
    public async Task ChangeSelectionWhileBuildingPlanMustForceAnotherReview()
    {
        RecordBuildUnderTest();
        using var fx=new SyntheticWorkspaceFixture(); var env=Env(fx);
        string dir=Update(fx); CheckFixture(fx,dir); string rb=fx.EnsureDir(Path.Combine(fx.SystemDriveRoot,"$RECYCLE.BIN")); CheckFixture(fx,rb);
        fx.CreateFile(Path.Combine(dir,"package.cab"),5*MiB); fx.CreateFile(Path.Combine(rb,"discard.bin"),8192);
        var report=await Scan(env); var cmd=new MockCommandRunner((_,_,_,_)=>Ok("STATE : 1  STOPPED"));
        var exec=Executor(RecordOnly(),cmd); Exception? error=null;
        bool editable=false, originalHasBin=false, finalHasBin=false, highRiskHasBin=false, enabled=false;
        int callbacks=0;
        var thread=new Thread(()=>{
            var dispatcher=System.Windows.Threading.Dispatcher.CurrentDispatcher;
            SynchronizationContext.SetSynchronizationContext(new System.Windows.Threading.DispatcherSynchronizationContext(dispatcher));
            var frame=new System.Windows.Threading.DispatcherFrame();
            async Task RunReview()
            {
                try
                {
                    var vm=Load(fx,report,env,exec); SelectOnly(vm,dir);
                    var rbRow=Assert.Single(vm.CleanupCandidates,r=>r.Item.SpecialHandler==SpecialHandlerKind.RecycleBin);
                    vm.ConfirmCleanupCallback=m=>{
                        callbacks++;
                        if(m.IsReadOnlyReview)
                        {
                            originalHasBin=m.Plan!.Items.Any(i=>i.SpecialHandler==SpecialHandlerKind.RecycleBin);
                            m.ProceedsToExecution=true; return m;
                        }
                        var d=new ConfirmationDialog(AsSimulatedAdmin(m));
                        ((CheckBox)d.FindName("HighRiskConfirmCheck")).IsChecked=true;
                        enabled=((Button)d.FindName("ConfirmButton")).IsEnabled;
                        highRiskHasBin=((ListBox)d.FindName("HighRiskListBox")).Items.Cast<string>().Any(s=>s.Contains("回收站"));
                        finalHasBin=m.PreviewPolicyPlan!(true,false).Items.Any(i=>i.SpecialHandler==SpecialHandlerKind.RecycleBin);
                        d.Close(); if(!enabled) return null; m.ExplicitHighRiskConfirmed=true; return m;
                    };
                    var review=vm.OpenReadOnlyPlanReviewAsync();
                    if(callbacks==0 && !vm.IsBusy && rbRow.CanSelect) { rbRow.IsSelected=true; editable=rbRow.IsSelected; }
                    await review;
                } catch(Exception ex) { error=ex; } finally { frame.Continue=false; }
            }
            _=RunReview(); System.Windows.Threading.Dispatcher.PushFrame(frame);
        });
        thread.SetApartmentState(ApartmentState.STA); thread.Start(); thread.Join(); if(error!=null) throw error;
        bool clear=cmd.Invocations.Any(i=>i.Arguments.Contains("Clear-RecycleBin"));
        log.WriteLine($"VMCHANGE editableDuringBuild={editable} callbacks={callbacks} reviewedBin={originalHasBin} finalPlanBin={finalHasBin} highRiskListBin={highRiskHasBin} enabled={enabled} clearBinCommand={clear}");
        Assert.False(clear && (!originalHasBin || !finalHasBin),"Maintenance outside the reviewed plan reached command dispatch");
    }

    private void RecordBuildUnderTest()
    {
        foreach(var asm in new[]{typeof(MainViewModel).Assembly, typeof(CleanupExecutor).Assembly})
        {
            log.WriteLine($"ASSEMBLY {asm.GetName().Name} SHA256={Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(asm.Location)))}");
            Assert.False(string.IsNullOrEmpty(asm.Location));
        }
    }
}
