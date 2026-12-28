// Traceable v2.5.1 adapted copy of frozen ExecutionBoundaryTests.cs (original untouched on disk).
// Diff: (1) class renamed to V251AdaptedExecutionBoundaryTests; (2) ApplyConfirmedPolicyToFrozenPlan called before 2 live recycle ExecuteAsync calls (v2.5.1 rejects ReadOnlyPreview plans on live execution).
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
public sealed class V251AdaptedExecutionBoundaryTests(ITestOutputHelper log)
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
        new(new PathGuard(), bin, cmd, specialHandlers: new SpecialCleanupHandlers(cmd, (_, _) => throw new InvalidOperationException("No shell")));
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

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task MaintenanceMustNotLookLikeOrdinaryRecycling(bool delivery)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = delivery ? Delivery(fx) : Update(fx);
        CheckFixture(fx, dir);
        fx.CreateFile(Path.Combine(dir, "item.bin"), 8192);
        var env = fx.CreateEnvironment(isElevated:true, includeDism:false);
        var scan = await Scan(env);
        var bin = RecordOnly(); var cmd = new MockCommandRunner();
        var vm = Load(fx, scan, env, Executor(bin, cmd));
        var row = Assert.Single(vm.CleanupCandidates, r => r.Item.TargetPath.Equals(dir, StringComparison.OrdinalIgnoreCase));
        bool selectedByDefault = row.IsSelected;
        vm.DeselectAll(); row.IsSelected = true; Assert.True(row.IsSelected);
        int callbacks = 0; bool misleading = false;
        vm.ConfirmCleanupCallback = m => {
            callbacks++;
            if (m.IsReadOnlyReview) { m.ProceedsToExecution=true; return m; }
            var dialog = InspectDialog(AsSimulatedAdmin(m));
            var plan = m.PreviewPolicyPlan!(false,false);
            var item = Assert.Single(plan.Items);
            log.WriteLine($"kind={row.Item.SpecialHandler} default={selectedByDefault} highRisk={m.HighRiskItems.Count} action={item.EffectiveMode} recycle={plan.PlannedRecycleBytes} immediate={plan.PlannedImmediateReleaseBytes} lines={dialog.Lines.Length} enabled={dialog.Enabled} button={dialog.Label}");
            misleading = dialog.Enabled && item.EffectiveMode == DeletionMode.PermanentDelete && dialog.Label == "确认移入回收站";
            return null; // no execution
        };
        await vm.OpenReadOnlyPlanReviewAsync();
        Assert.Equal(2, callbacks); Assert.Empty(bin.Requests); Assert.Empty(cmd.Invocations);
        Assert.False(misleading, "Irreversible maintenance presented as recycling");
    }

    [Fact]
    public async Task UpdateCleanupMustRespectFrozenFilesExclusionsAndReadOnlyAssets()
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = Update(fx); CheckFixture(fx,dir);
        string normal = fx.CreateFile(Path.Combine(dir, "reviewed.bin"), 4096);
        string omit = fx.EnsureDir(Path.Combine(dir, "excluded"));
        string excluded = fx.CreateFile(Path.Combine(omit, "omitted.bin"), 8192);
        string partial = fx.CreateFile(Path.Combine(dir, "unfinished.crdownload"), 2048);
        string late = Path.Combine(dir, "late.bin");
        var env = fx.CreateEnvironment(isElevated:true, includeDism:false);
        var scan = await Scan(env);
        var cmd = new MockCommandRunner((_,_,_,_)=>new CommandExecutionResult(0,"STATE : 1  STOPPED","",false));
        var bin = RecordOnly(); var exec = Executor(bin,cmd);
        var vm = Load(fx,scan,env,exec);
        vm.DeselectAll(); vm.ExcludePath(omit); Assert.Contains(omit, vm.ExcludedPathsList, StringComparer.OrdinalIgnoreCase);
        var row = Assert.Single(vm.CleanupCandidates, r => r.Item.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload);
        Assert.Equal(dir, row.Item.TargetPath, ignoreCase:true); row.IsSelected=true; Assert.True(row.IsSelected);
        int callbacks=0;
        vm.ConfirmCleanupCallback = m => {
            callbacks++;
            var item = Assert.Single(m.Plan!.Items);
            Assert.Equal(dir, item.TargetPath, ignoreCase:true);
            log.WriteLine($"review={m.IsReadOnlyReview} mode={item.EffectiveMode} frozenFiles={item.ExpandedFiles.Count} estimated={item.ExecutableBytes} highRisk={m.HighRiskItems.Count}");
            if(m.IsReadOnlyReview) m.ProceedsToExecution=true;
            else { CheckFixture(fx,dir); fx.CreateFile(late,16384); m.ExplicitHighRiskConfirmed=m.HasHighRiskItems; }
            return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync();
        string[] gone = new[]{normal,excluded,partial,late}.Where(p=>!File.Exists(p)).Select(p=>Path.GetFileName(p)!).ToArray();
        log.WriteLine($"callbacks={callbacks} deleted={string.Join(",",gone)} permanentBytes={exec.LastAuditReport?.ActualPermanentDeletedBytes} binCalls={bin.Requests.Count} mockCommands={cmd.Invocations.Count}");
        Assert.Equal(2, callbacks);
        Assert.True(File.Exists(normal) || exec.LastAuditReport != null);
        Assert.True(File.Exists(late) && File.Exists(excluded) && File.Exists(partial), "Unreviewed, excluded and read-only files must survive");
    }

    [Theory]
    [InlineData("plain")]
    [InlineData("excluded")]
    [InlineData("new-directory")]
    [InlineData("mid-change")]
    [InlineData("locked-at-review")]
    [InlineData("long-path")]
    public async Task OrdinaryCachePlanAndQueueMustAgree(string scenario)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = Cache(fx); CheckFixture(fx,dir);
        string child = fx.EnsureDir(Path.Combine(dir, "sub"));
        string file = scenario == "long-path" ? fx.CreateLongPathFile(child, targetTotalLength:320, sizeBytes:4096) :
            fx.CreateFile(Path.Combine(child, "cache.bin"), 512 * 1024);
        string anchor = fx.CreateFile(Path.Combine(dir, "anchor.bin"), 1024);
        var env = fx.CreateEnvironment(isElevated:false, includeDism:false);
        var item = CacheItem(dir, new FileInfo(file).Length + 1024);
        string empty = Path.Combine(dir, "untouched");
        if (scenario == "excluded") { fx.EnsureDir(empty); env = env with { ExcludedPaths = [empty] }; }
        var builder = new CleanupPlanBuilder();
        using var held = scenario == "locked-at-review" ? fx.LockFile(file) : null;
        var previewPlan = builder.BuildPlan(env,[item],[],Recycle,Recycle,false);
        var plan = builder.ApplyConfirmedPolicyToFrozenPlan(previewPlan,env,[item],[],Recycle,Recycle,false,false);
        held?.Dispose();
        Assert.True(plan.IsValid);
        var entries = plan.Items.SelectMany(p=>p.ExpandedFiles).ToList();
        Assert.Contains(entries, f=>f.CanonicalPath==anchor);
        var probe = entries.SingleOrDefault(f=>f.CanonicalPath==file);
        if (scenario=="new-directory") fx.EnsureDir(empty);
        if (scenario=="mid-change")
        {
            Assert.NotNull(probe);
            using (var fs = new FileStream(file, FileMode.Open, FileAccess.ReadWrite, FileShare.None))
            {
                fs.Position = fs.Length / 2; int old = fs.ReadByte();
                fs.Position--; fs.WriteByte((byte)(old ^ 1));
            }
            // A genuine newer timestamp, still inside the executor's two-second tolerance.
            File.SetLastWriteTimeUtc(file, probe.LastWriteTimeUtc.AddSeconds(1));
        }
        var bin=RecordOnly(); var exec = Executor(bin, new MockCommandRunner());
        var audit = await exec.ExecuteAsync(new CleanupExecutionRequest(env,[item],[],Recycle,Recycle,false,false,false,
            AuditOutputDirectory:Path.Combine(fx.RootTempDir,"audit"),ApprovedPlan:plan));
        var queue=bin.Requests.SelectMany(r=>r).ToArray();
        log.WriteLine($"case={scenario} planned={plan.PlannedRecycleBytes} actual={audit.ActualRecycledBytes} inPlan={probe!=null} sampled={probe?.PartialContentHash!=null} inQueue={queue.Contains(file)} emptyDirExists={Directory.Exists(empty)} status={audit.Items[0].Status}");
        Assert.Contains(anchor,queue);
        if(scenario is "new-directory" or "excluded") Assert.True(Directory.Exists(empty),"An excluded or post-review directory was removed");
        if(scenario is "mid-change" or "locked-at-review") Assert.DoesNotContain(file,queue);
        if(scenario == "long-path") Assert.Equal(audit.ActualRecycledBytes, plan.PlannedRecycleBytes);
        if(scenario == "plain") { Assert.Contains(file,queue); Assert.Equal(2,queue.Length); }
    }

    [Fact]
    public async Task GenericTempIsNotProofOfRebuildability()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var dir=Path.Combine(fx.PrimaryUserProfile,"AppData","Local","Temp");
        fx.EnsureDir(dir); CheckFixture(fx,dir);
        string file=fx.CreateStaleDeadFile(Path.Combine(dir,"records.docx"),ageDays:15,sizeBytes:8192);
        var env=fx.CreateEnvironment(isElevated:false,includeDism:false);
        var report=await Scan(env);
        var item=Assert.Single(report.CleanupCandidates, c=>c.RuleId=="doubao-user-temp" && c.TargetPath.Equals(dir,StringComparison.OrdinalIgnoreCase));
        var builder=new CleanupPlanBuilder();
        var plan=builder.BuildPlan(env,[item],[],Recycle,Recycle,false);
        var preview=builder.ApplyConfirmedPolicyToFrozenPlan(plan,env,[item],[],DeletionMode.PermanentDelete,Recycle,false,true);
        var f=preview.Items.SelectMany(p=>p.ExpandedFiles).SingleOrDefault(f=>f.CanonicalPath==file);
        log.WriteLine($"temp candidateRebuildable={item.IsRebuildable} default={item.IsSelectedByDefault} fileVerified={f?.IsVerifiedRebuildableCache} fileAction={f?.EffectiveMode} immediate={preview.PlannedImmediateReleaseBytes}");
        Assert.False(f?.EffectiveMode==DeletionMode.PermanentDelete,"Unknown document-like temp file must not be approved as verified rebuildable cache");
    }

    [DllImport("kernel32.dll", EntryPoint="CreateHardLinkW", CharSet=CharSet.Unicode, ExactSpelling=true, SetLastError=true)]
    private static extern bool CreateHardLink(string alias, string target, IntPtr security);

    [Fact]
    public async Task RealHardLinkAliasOfRetainedCopyStaysOutOfQueue()
    {
        using var fx=new SyntheticWorkspaceFixture();
        string dir=Cache(fx); CheckFixture(fx,dir);
        string outside=fx.EnsureDir(Path.Combine(fx.SystemDriveRoot,"Copies"));
        var (a,b)=fx.CreateDuplicateLargeFiles(Path.Combine(outside,"a.bin"),Path.Combine(outside,"b.bin"),sizeBytes:1024*1024);
        string alias=Path.Combine(dir,"alias.bin");
        Assert.True(CreateHardLink(alias,a,IntPtr.Zero),"Fixture volume must support hard links; error=" + Marshal.GetLastWin32Error());
        string other=fx.CreateFile(Path.Combine(dir,"other.bin"),8192);
        var provider = new WindowsFileMetadataProvider();
        string? id=provider.GetFileMetadata(a,false)?.PhysicalFileId;
        Assert.NotNull(id); Assert.Equal(id, provider.GetFileMetadata(alias,false)?.PhysicalFileId);
        var sha=Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(a)));
        var group=new DuplicateGroup(sha,1048576,1048576,[new DuplicateFileEntry(a,1048576,File.GetLastWriteTimeUtc(a),false),
            new DuplicateFileEntry(b,1048576,File.GetLastWriteTimeUtc(b),false)]);
        var item=CacheItem(dir,1048576+8192);
        var env=fx.CreateEnvironment(isElevated:false,includeDism:false);
        var planBuilder=new CleanupPlanBuilder(); var previewPlan=planBuilder.BuildPlan(env,[item],[],Recycle,Recycle,false,duplicateGroups:[group]); var plan=planBuilder.ApplyConfirmedPolicyToFrozenPlan(previewPlan,env,[item],[],Recycle,Recycle,false,false,duplicateGroups:[group]);
        var bin=RecordOnly();
        await Executor(bin,new MockCommandRunner()).ExecuteAsync(new CleanupExecutionRequest(env,[item],[],Recycle,Recycle,false,false,false,
            AuditOutputDirectory:Path.Combine(fx.RootTempDir,"audit"),ApprovedPlan:plan, DuplicateGroups:[group]));
        var q=bin.Requests.SelectMany(r=>r).ToArray();
        log.WriteLine($"realHardLink idMatched=true aliasInPlan={plan.Items.SelectMany(p=>p.ExpandedFiles).Any(f=>f.CanonicalPath==alias)} aliasInQueue={q.Contains(alias)} otherInQueue={q.Contains(other)}");
        Assert.DoesNotContain(plan.Items.SelectMany(p=>p.ExpandedFiles),f=>f.CanonicalPath==alias);
        Assert.Equal(new[]{other},q);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ExplicitL2FileInsideL1FolderShouldKeepStricterPolicy(bool duplicateFirst)
    {
        using var fx = new SyntheticWorkspaceFixture();
        string dir = Cache(fx); CheckFixture(fx,dir);
        string outside=fx.EnsureDir(Path.Combine(fx.SystemDriveRoot,"Copies"));
        const int bytes = 12 * 1024 * 1024;
        var (a,b)=fx.CreateDuplicateLargeFiles(Path.Combine(outside,"keep.bin"),Path.Combine(dir,"copy.bin"),sizeBytes:bytes);
        File.SetLastWriteTimeUtc(a,DateTime.UtcNow.AddDays(-3));
        var env=fx.CreateEnvironment(isElevated:false,includeDism:false);
        var report=await Scan(env);
        var group=Assert.Single(report.DuplicateGroups,g=>g.Files.Any(f=>f.FullPath==a));
        Assert.Equal(a,group.Files[0].FullPath);
        var vm=Load(fx,report,env,Executor(RecordOnly(),new MockCommandRunner()));
        vm.DeselectAll();
        var cache=Assert.Single(vm.CleanupCandidates,r=>r.Item.TargetPath==dir);
        var dup=Assert.Single(vm.DuplicateEntries,r=>r.Entry.FullPath==b);
        if(duplicateFirst) { dup.IsSelected=true; cache.IsSelected=true; }
        else { cache.IsSelected=true; dup.IsSelected=true; }
        Assert.True(cache.IsSelected && dup.IsSelected);
        CleanupPlan? preview=null;
        vm.ConfirmCleanupCallback=m=>{
            if(m.IsReadOnlyReview) { m.ProceedsToExecution=true; return m; }
            Assert.Contains(m.HighRiskItems,i=>i.TargetPath==b);
            preview=m.PreviewPolicyPlan!(true,true);
            return null; // preview only, never submit
        };
        await vm.OpenReadOnlyPlanReviewAsync();
        Assert.NotNull(preview);
        var files=preview.Items.SelectMany(p=>p.ExpandedFiles).ToArray();
        var copy=Assert.Single(files); Assert.Equal(b,copy.CanonicalPath);
        log.WriteLine($"overlap duplicateFirst={duplicateFirst} rawUnique={preview.RawSelectedUniqueBytes} finalUnique={preview.ExecutableUniqueBytes} files={files.Length} copyAction={copy.EffectiveMode} UI={vm.SelectedSummaryText}");
        Assert.Multiple(() => Assert.Equal(Recycle,copy.EffectiveMode),
            () => Assert.Equal((long)bytes,preview.RawSelectedUniqueBytes));
    }

    [Fact]
    public async Task DefaultMixedSelectionMustDiscloseEveryIrreversibleAction()
    {
        foreach(var assembly in new[]{typeof(MainViewModel).Assembly, typeof(CleanupExecutor).Assembly})
            log.WriteLine($"loaded={assembly.GetName().Name} SHA256={Convert.ToHexString(SHA256.HashData(File.ReadAllBytes(assembly.Location)))}");
        using var fx=new SyntheticWorkspaceFixture();
        string update=Update(fx); string dir=Cache(fx); CheckFixture(fx,update); CheckFixture(fx,dir);
        fx.CreateFile(Path.Combine(dir,"normal.bin"),4096);
        fx.CreateFile(Path.Combine(update,"update.bin"),8192);
        var env=fx.CreateEnvironment(isElevated:true,includeDism:false);
        var report=await Scan(env);
        var vm=Load(fx,report,env,Executor(RecordOnly(),new MockCommandRunner()));
        // No selection changes: accept exactly the initial selection. Never execute.
        int calls=0; bool hidden=false;
        vm.ConfirmCleanupCallback=m=>{
            calls++;
            if(m.IsReadOnlyReview) {m.ProceedsToExecution=true; return m;}
            var v=InspectDialog(AsSimulatedAdmin(m));
            var plan=m.PreviewPolicyPlan!(false,false);
            bool updateReady=plan.Items.Any(p=>p.TargetPath==update && p.Disposition==PlannedItemDisposition.ReadyToExecute && p.EffectiveMode==DeletionMode.PermanentDelete);
            bool listed=v.Lines.Any(s=>s.Contains(update));
            log.WriteLine($"mixed summary={vm.SelectedSummaryText} highRisk={m.HighRiskItems.Count} recycle={plan.PlannedRecycleBytes} immediate={plan.PlannedImmediateReleaseBytes} updatePermanent={updateReady} updateListed={listed} button={v.Label}");
            hidden=updateReady && (!listed || v.Label=="确认移入回收站");
            return null;
        };
        await vm.OpenReadOnlyPlanReviewAsync();
        Assert.Equal(2,calls); Assert.False(hidden,"Mixed default plan hides permanent update cleanup");
    }

    [Fact]
    public async Task ServiceQueryFailureMustNotProceedWithUpdateDeletion()
    {
        using var fx=new SyntheticWorkspaceFixture();
        string dir=Update(fx); CheckFixture(fx,dir);
        string data=fx.CreateFile(Path.Combine(dir,"package.bin"),4096);
        var env=fx.CreateEnvironment(isElevated:true,includeDism:false);
        var scan=await Scan(env);
        var update=Assert.Single(scan.CleanupCandidates,c=>c.SpecialHandler==SpecialHandlerKind.WindowsUpdateDownload);
        Assert.Equal(dir,update.TargetPath,ignoreCase:true);
        var cmd=new MockCommandRunner((_,_,_,_)=>new CommandExecutionResult(5,"","Access denied (fixture)",false));
        var bin=RecordOnly();
        var exec=Executor(bin,cmd);
        var plan=new CleanupPlanBuilder().BuildPlan(env,[update],[],Recycle,Recycle,true);
        var audit=await exec.ExecuteAsync(new CleanupExecutionRequest(env,[update],[],Recycle,Recycle,false,true,false,
            AuditOutputDirectory:Path.Combine(fx.RootTempDir,"audit"),ApprovedPlan:plan));
        log.WriteLine($"queryError=5 mockCommands={cmd.Invocations.Count} exists={File.Exists(data)} permanent={audit.ActualPermanentDeletedBytes} status={audit.Items[0].Status}");
        Assert.True(File.Exists(data),"Do not proceed after inability to verify update service state");
    }
}
