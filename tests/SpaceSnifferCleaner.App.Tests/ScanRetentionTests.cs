using SpaceSnifferCleaner.Core.Analyzers;
using System.IO;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;
using Xunit.Abstractions;
public sealed class ScanRetentionTests(ITestOutputHelper log)
{
    [Theory]
    [InlineData("parent")]
    [InlineData("parent-plus-copy")]
    [InlineData("changed-retained")]
    [InlineData("manual-keep")]
    [InlineData("control")]
    public async Task RetentionAcrossCategories(string scenario)
    {
        using var fx = new SyntheticWorkspaceFixture();
        var root = fx.SystemDriveRoot;
        var env = fx.CreateEnvironment(isElevated:false,includeSpaceSniffer:false,includeDuplicates:true,includeDeadFiles:true,includeDism:false);
        var cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        const int size = 12 * 1024 * 1024;
        bool parent = scenario.StartsWith("parent");
        bool changeKeep = scenario is "manual-keep" or "changed-retained";
        string outside = fx.EnsureDir(Path.Combine(root, "Scratch", "Review"));
        var (alpha,beta) = fx.CreateDuplicateLargeFiles(Path.Combine(parent ? cache : outside, "alpha.log"), Path.Combine(outside, "beta.log"), sizeBytes:size);
        var date = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(alpha,date);
        File.SetLastWriteTimeUtc(beta,date.AddDays(1));
        var scan = new LocalScanCoordinator(
            spaceSnifferRunner:new MockSpaceSnifferRunner(),
            softwareInventory:new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner:new MockCommandRunner(),
            externalToolDetector:new ExternalToolDetector(new MockRegistryReader(), _=>false, _=>false, ()=>null));
        var report = await scan.ScanAsync(env);
        var vol = report.Session!.Volume;
        env = env with { VolumeId=vol.CompositeId };
        log.WriteLine("groups="+report.DuplicateGroups.Count+" candidates="+string.Join(",",report.CleanupCandidates.Where(c=>c.TargetPath==alpha || c.TargetPath==beta || c.TargetPath==cache).Select(c=>c.Category+":"+Path.GetFileName(c.TargetPath))));
        var group = Assert.Single(report.DuplicateGroups, g=>g.Files.Any(f=>f.FullPath==alpha));
        Assert.Equal(alpha, group.Files.First().FullPath);
        string sha = group.Sha256;
        var bin = new MockRecycleBinService((paths,_)=>new RecycleOperationResult(true,0,paths.Count,0,[],"record only"));
        var exec = new CleanupExecutor(new PathGuard(),bin,new MockCommandRunner());
        var vm = new MainViewModel(cleanupExecutor:exec, spaceSnifferRunner:new MockSpaceSnifferRunner(),autoRefreshDrives:false,auditOutputDirectory:Path.Combine(fx.RootTempDir,"audit"));
        vm.SelectedDrive = new DriveOption {DriveRoot=root,DriveLetter="C",VolumeLabel="OS",DriveTypeName="Fixed",TotalBytes=10000,FreeBytes=5000,VolumeId=vol.CompositeId,IsSystemDrive=true};
        vm.LoadReportForTest(report,env);
        vm.DeselectAll();
        if(parent) { var row=vm.CleanupCandidates.First(r=>r.Item.TargetPath==cache); row.IsSelected=true; Assert.True(row.IsSelected); }
        var a = vm.DuplicateEntries.Single(d=>d.Entry.FullPath==alpha);
        var b = vm.DuplicateEntries.Single(d=>d.Entry.FullPath==beta);
        if (changeKeep) vm.SetRetainedDuplicateCopy(b);
        var keep = changeKeep ? b : a;
        var discard = changeKeep ? a : b;
        Assert.True(keep.IsPrimaryRetainedCopy);
        if (scenario != "parent") { discard.IsSelected = true; Assert.True(discard.IsSelected); }
        log.WriteLine($"case={scenario} UI-keep={Path.GetFileName(keep.Entry.FullPath)} selected={vm.SelectedSummaryText}");
        string? frozenKeep = null;
        int callbacks = 0;
        vm.ConfirmCleanupCallback = m => {
            callbacks++;
            frozenKeep = m.Plan!.RetainedDuplicates![sha].RetainedCanonicalPath;
            log.WriteLine($"review={m.IsReadOnlyReview} plan-keep={Path.GetFileName(frozenKeep)} expanded=" + string.Join(",", m.Plan.Items.SelectMany(i=>i.ExpandedFiles).Select(f=>Path.GetFileName(f.CanonicalPath))));
            if (m.IsReadOnlyReview) m.ProceedsToExecution=true;
            else { m.ExplicitHighRiskConfirmed=true; if(scenario=="changed-retained") File.WriteAllText(beta,"changed"); }
            return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync();
        var queued=bin.Requests.SelectMany(r=>r).ToArray();
        log.WriteLine($"callbacks={callbacks} audit={vm.HasAuditReport} queue="+string.Join(",",queued.Select(p=>Path.GetFileName(p))));
        Assert.Equal(2, callbacks);
        Assert.DoesNotContain(keep.Entry.FullPath, queued, StringComparer.OrdinalIgnoreCase);
        if (scenario=="changed-retained") Assert.Empty(queued);
        if (scenario=="control") Assert.Equal(new[]{beta},queued);
        Assert.Equal(keep.Entry.FullPath, frozenKeep, ignoreCase:true);
    }
}
