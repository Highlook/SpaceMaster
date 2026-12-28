using SpaceSnifferCleaner.Core.Analyzers;
using System.IO;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;
using Xunit.Abstractions;
public sealed class CombinedRetentionTests(ITestOutputHelper log)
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
        var vol = new VolumeIdentity(root, "C", "{G-C}", "1111", "OS", "NTFS", true);
        var env = fx.CreateEnvironment(isElevated:false) with {VolumeId=vol.CompositeId};
        var cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        const int size = 12 * 1024 * 1024;
        bool parent = scenario.StartsWith("parent");
        bool changeKeep = scenario is "manual-keep" or "changed-retained";
        string outside = fx.EnsureDir(Path.Combine(root, "Scratch", "Review"));
        var (alpha,beta) = fx.CreateDuplicateLargeFiles(Path.Combine(parent ? cache : outside, "alpha.log"), Path.Combine(outside, "beta.log"), sizeBytes:size);
        var date = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(alpha,date);
        File.SetLastWriteTimeUtc(beta,date);
        string sha = Convert.ToHexString(System.Security.Cryptography.SHA256.HashData(File.ReadAllBytes(alpha)));
        var group = new DuplicateGroup(sha,size,size,[new DuplicateFileEntry(alpha,size,date,false),new DuplicateFileEntry(beta,size,date,false)]);
        var item = new ScanCandidateItem("root",TargetOrigin.CatalogRule,TargetKind.DirectoryContents,SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup,"BrowserCache","Chrome Cache",cache,null,size,parent,false,true,false,false,"Rule","Ready","browser-chrome-cache");
        ScanCandidateItem Copy(string path) => new ScanCandidateItem("dup:" + Path.GetFileName(path),TargetOrigin.ManualHeuristicCandidate,TargetKind.SingleFile,SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm,"DuplicateLargeFile",Path.GetFileName(path),path,null,size,false,true,true,false,false,"dup","Manual",DuplicateGroupId:sha);
        var session = new ScanSessionInfo("s1",1,vol,root,"Deep",1,"2.1.0",DateTime.UtcNow,false);
        var report = new ScanReport(DateTime.UtcNow,root,100000000,50000000,false,false,[],null,parent ? [item] : [],[Copy(alpha),Copy(beta)],[],[],[],null,[group],[],[],[],Session:session);
        var bin = new MockRecycleBinService((paths,_)=>new RecycleOperationResult(true,0,paths.Count,0,[],"record only"));
        var exec = new CleanupExecutor(new PathGuard(),bin,new MockCommandRunner());
        var vm = new MainViewModel(cleanupExecutor:exec, spaceSnifferRunner:new MockSpaceSnifferRunner(),autoRefreshDrives:false,auditOutputDirectory:Path.Combine(fx.RootTempDir,"audit"));
        vm.SelectedDrive = new DriveOption {DriveRoot=root,DriveLetter="C",VolumeLabel="OS",DriveTypeName="Fixed",TotalBytes=10000,FreeBytes=5000,VolumeId=vol.CompositeId,IsSystemDrive=true};
        vm.LoadReportForTest(report,env);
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
