using SpaceSnifferCleaner.Core.Analyzers;
using System.IO;
using SpaceSnifferCleaner.App.ViewModels;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;
using Xunit.Abstractions;
public sealed class WorkflowAcceptance(ITestOutputHelper log)
{
    [Theory, InlineData(true), InlineData(false)] public async Task ConfirmedFilesOnly(bool exclusionCase)
    {
        using var fx = new SyntheticWorkspaceFixture();
        var root = fx.SystemDriveRoot;
        var vol = new VolumeIdentity(root, "C", "{G-C}", "1111", "OS", "NTFS", true);
        var env = fx.CreateEnvironment(isElevated:false) with {VolumeId=vol.CompositeId};
        var cache = Path.Combine(fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        var original = fx.CreateFile(Path.Combine(cache,"reviewed.bin"),4096);
        var excluded = exclusionCase ? fx.CreateFile(Path.Combine(cache,"excluded","keep.bin"),1024) : null;
        var item = new ScanCandidateItem("root",TargetOrigin.CatalogRule,TargetKind.DirectoryContents,SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup,"BrowserCache","Chrome Cache",cache,null,5120,true,false,true,false,false,"Rule","Ready","browser-chrome-cache");
        var session = new ScanSessionInfo("s1",1,vol,root,"Deep",1,"2.0",DateTime.UtcNow,false);
        var report = new ScanReport(DateTime.UtcNow,root,10000,5000,false,false,[],null,[item],[],[],[],[],null,[],[],[],[],Session:session);
        var bin = new MockRecycleBinService((paths,_)=>new RecycleOperationResult(true,0,paths.Count,0,[],"record only"));
        var exec = new CleanupExecutor(new PathGuard(),bin,new MockCommandRunner());
        var vm = new MainViewModel(cleanupExecutor:exec, spaceSnifferRunner:new MockSpaceSnifferRunner(),autoRefreshDrives:false);
        vm.SelectedDrive = new DriveOption {DriveRoot=root,DriveLetter="C",VolumeLabel="OS",DriveTypeName="Fixed",TotalBytes=10000,FreeBytes=5000,VolumeId=vol.CompositeId,IsSystemDrive=true};
        vm.LoadReportForTest(report,env);
        if(excluded!=null) vm.ExcludePath(Path.GetDirectoryName(excluded));
        log.WriteLine($"excluded={vm.ExcludedPathsList.Count} {vm.SelectedSummaryText}");
        vm.ConfirmCleanupCallback=m=>{
            log.WriteLine($"review={m.IsReadOnlyReview} bytes={m.Plan!.PlannedRecycleBytes} files="+string.Join(",",m.Plan.Items.SelectMany(i=>i.ExpandedFiles).Select(f=>Path.GetFileName(f.CanonicalPath))));
            if(m.IsReadOnlyReview) m.ProceedsToExecution=true;
            else if(!exclusionCase) fx.CreateFile(Path.Combine(cache,"late.bin"),2048);
            return m;
        };
        await vm.OpenReadOnlyPlanReviewAsync();
        var queued=bin.Requests.SelectMany(r=>r).Select(p=>Path.GetFileName(p)).OrderBy(p=>p).ToArray();
        log.WriteLine($"queue={string.Join(",",queued)} audit={vm.HasAuditReport} report={vm.HasReport} tab={vm.SelectedTabIndex}");
        Assert.Equal(new[]{"reviewed.bin"},queued);
    }
    [Fact] public async Task RetainedCopyChanged()
    {
        using var fx = new SyntheticWorkspaceFixture();
        var root = fx.SystemDriveRoot;
        var vol = new VolumeIdentity(root, "C", "{G-C}", "1111", "OS", "NTFS", true);
        var env = fx.CreateEnvironment(isElevated:false) with {VolumeId=vol.CompositeId};
        const int twelveMiB = 12 * 1024 * 1024;
        string scratch = fx.EnsureDir(Path.Combine(fx.SystemDriveRoot, "Scratch", "DupRetain"));
        (string alpha, string beta) = fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "alpha.log"),
            Path.Combine(scratch, "beta.log"),
            sizeBytes: twelveMiB);
        DateTime oldUtc = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(alpha, oldUtc);
        File.SetLastWriteTimeUtc(beta, oldUtc);

        var dupGroup = new DuplicateGroup(
            Sha256: "ABCDEF0123456789ABCDEF0123456789",
            FileSizeBytes: twelveMiB,
            WastedBytes: twelveMiB,
            Files:
            [
                new DuplicateFileEntry(alpha, twelveMiB, oldUtc, false),
                new DuplicateFileEntry(beta, twelveMiB, oldUtc, false)
            ]);

        var candDupBeta = new ScanCandidateItem(
            "dup:beta", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "beta.log", beta, null, twelveMiB,
            false, true, true, false, false, "dup", "Manual", DuplicateGroupId: dupGroup.Sha256);
        var bin = new MockRecycleBinService((paths,_)=>new RecycleOperationResult(true,0,paths.Count,0,[],"record only"));
        var exec = new CleanupExecutor(new PathGuard(),bin,new MockCommandRunner());
        var mode = DeletionMode.MoveToRecycleBin;
        var plan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(env,[candDupBeta],[],mode,mode,true,duplicateGroups:[dupGroup]);
        Assert.Equal(twelveMiB,plan.ExecutableUniqueBytes);
        File.WriteAllText(alpha,"changed");
        var result = await exec.ExecuteAsync(new CleanupExecutionRequest(env,[candDupBeta],[],mode,mode,false,true,false, AuditOutputDirectory:Path.Combine(fx.RootTempDir,"audit"), ApprovedPlan:plan,DuplicateGroups:[dupGroup]));
        log.WriteLine($"retained-size={new FileInfo(alpha).Length} queued={bin.Requests.Sum(b=>b.Count)} status={result.Items[0].Status}");
        Assert.Empty(bin.Requests);
    }
    [Fact] public void SnapshotScopeChanged() {
        using var fx = new SyntheticWorkspaceFixture();
        var full = new VolumeSnapshot("2.0", DateTime.UtcNow, "same", fx.SecondaryDriveRoot, "Deep", "2.0", false, 0, new Dictionary<string,long>{{Path.Combine(fx.SecondaryDriveRoot,"logs"),104857600}},new Dictionary<string,long>());
        var quick = full with { ProfileName="Quick", DirectoryBytesByPath=new Dictionary<string,long>() };
        var diff=new SnapshotDiffService().Compare(full,quick);
        log.WriteLine("comparable="+diff.IsComparable);
        Assert.False(diff.IsComparable);
    }
    [Theory,InlineData("data.vhdx"),InlineData("model.safetensors"),InlineData("video.part")]
    public async Task AssetReadOnly(string name){
        using var _fx = new SyntheticWorkspaceFixture();
        var root=_fx.SecondaryDriveRoot;
        var path=Path.Combine(root,"Assets",name);
        var provider=new SyntheticMetadataProvider();
        provider.AddDir(root,[Path.GetDirectoryName(path)!],[]);
        provider.AddDir(Path.GetDirectoryName(path)!,[],[path]);
        provider.AddFile(path,600L<<20,600L<<20,DateTime.UtcNow);
        var env=_fx.CreateEnvironment(root,includeSpaceSniffer:false,includeDuplicates:false,includeDeadFiles:false,includeDism:false) with {Profile=ScanProfile.CreateDeep()};
        var report=await CreateCoordinatorWithProvider(provider).ScanAsync(env);
        var candidate=Assert.Single(report.LargeSuspiciousItems.Where(i=>i.TargetPath==path));
        log.WriteLine($"asset={name} category={candidate.Category} selectable={candidate.IsDeletable} default={candidate.IsSelectedByDefault}");
        Assert.False(candidate.IsDeletable);
    }
    [Fact] public void DifferingSubfoldersAreNotIdentical(){
        using var fx = new SyntheticWorkspaceFixture();
        var a=Path.Combine(fx.SecondaryDriveRoot,"first");
        var b=Path.Combine(fx.SecondaryDriveRoot,"second");
        var (x,y)=fx.CreateDuplicateLargeFiles(Path.Combine(a,"same.bin"),Path.Combine(b,"same.bin"),sizeBytes:512*1024);
        fx.CreateFile(Path.Combine(a,"sub","unique.bin"),100);
        var group=new DuplicateGroup("00",524288,524288,[new DuplicateFileEntry(x,524288,DateTime.UtcNow,false),new DuplicateFileEntry(y,524288,DateTime.UtcNow,false)]);
        var pair=Assert.Single(new DuplicateDirectoryAnalyzer().DetectDuplicateDirectories([group],1,1));
        log.WriteLine($"exact={pair.IsExactMatch}");
        Assert.False(pair.IsExactMatch);
    }
    [Fact] public async Task IndexedResultsSearch301(){
        using var _fx = new SyntheticWorkspaceFixture();
        var provider = new SyntheticMetadataProvider();
        string root = _fx.SecondaryDriveRoot;
        string bigDir = Path.Combine(root, "LargeAssets");
        provider.AddDir(root, [bigDir], []);

        var files = new List<string>();
        for (int i = 1; i <= 350; i++)
        {
            string name = i == 301 ? "UNIQUE_TARGET_301.pak" : $"asset_{i:D3}.pak";
            string full = Path.Combine(bigDir, name);
            files.Add(full);
            provider.AddFile(full, 600L * 1024 * 1024, 600L * 1024 * 1024, DateTime.UtcNow.AddDays(-20));
        }
        provider.AddDir(bigDir, [], files);

        ScanEnvironmentContext env = _fx.CreateEnvironment(
            targetDriveRoot: root,
            includeSpaceSniffer: false,
            includeDuplicates: false,
            includeDeadFiles: false,
            includeDism: false) with
        {
            Profile = ScanProfile.CreateDeep()
        };

        var coordinator = CreateCoordinatorWithProvider(provider);
        ScanReport report = await coordinator.ScanAsync(env);

        var indexedFiles = (report.IndexedEntries ?? []).Where(e => !e.IsDirectory).ToList();
        Assert.Equal(350, indexedFiles.Count);
        Assert.Contains(indexedFiles, e => e.Name == "UNIQUE_TARGET_301.pak");
        var vm=new MainViewModel(autoRefreshDrives:false,spaceSnifferRunner:new MockSpaceSnifferRunner());
        vm.SelectedDrive=new DriveOption{DriveRoot=root,DriveLetter="D",VolumeLabel="Synthetic",DriveTypeName="Fixed",TotalBytes=1L<<40,FreeBytes=1L<<39,VolumeId=report.Session!.Volume.CompositeId};
        vm.LoadReportForTest(report,env);
        Assert.Equal(100,vm.PagedIndexedEntries.Count);
        vm.SearchQuery="UNIQUE_TARGET_301";
        Assert.Equal("UNIQUE_TARGET_301.pak",Assert.Single(vm.PagedIndexedEntries).Entry.Name);
        Assert.False(vm.HasAnySelected);
    }
    private LocalScanCoordinator CreateCoordinatorWithProvider(IFileMetadataProvider provider, ISpaceSnifferRunner? ssRunner = null)
    {
        return new LocalScanCoordinator(
            spaceSnifferRunner: ssRunner ?? new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null),
            inventoryEngine: new VolumeInventoryEngine(provider));
    }

    private sealed class SyntheticMetadataProvider : IFileMetadataProvider
    {
        private readonly Dictionary<string, (List<string> Dirs, List<string> Files)> _tree = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, FileMetadataSnapshot> _meta = new(StringComparer.OrdinalIgnoreCase);
        private readonly Dictionary<string, Exception> _enumThrows = new(StringComparer.OrdinalIgnoreCase);

        public void AddDir(string dir, IEnumerable<string> subDirs, IEnumerable<string> files)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(dir);
            _tree[norm] = (subDirs.ToList(), files.ToList());
            _meta.TryAdd(norm, new FileMetadataSnapshot(norm, 0, 0, false, DateTime.UtcNow, DateTime.UtcNow,
                FileAttributes.Directory, ReparsePointState.Normal, null, null, 1, false, false, false, IsDirectory: true));
        }

        public void AddDirMeta(string dir, ReparsePointState state)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(dir);
            _meta[norm] = new FileMetadataSnapshot(norm, 0, 0, false, DateTime.UtcNow, DateTime.UtcNow,
                FileAttributes.Directory, state, null, null, 1, false, false, false, IsDirectory: true);
        }

        public void AddFile(string path, long logical, long allocated, DateTime lastWriteUtc,
            string? volSerial = null, string? fileIndex = null, int linkCount = 1, bool isSparse = false, bool isCloud = false)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(path);
            _meta[norm] = new FileMetadataSnapshot(norm, logical, allocated, true, lastWriteUtc, lastWriteUtc,
                isSparse ? FileAttributes.SparseFile : FileAttributes.Normal, ReparsePointState.Normal,
                volSerial, fileIndex, linkCount, isCloud, isSparse, false, IsDirectory: false);
        }

        public void SetThrowOnEnumerate(string dir, Exception ex)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(dir);
            _enumThrows[norm] = ex;
            _meta.TryAdd(norm, new FileMetadataSnapshot(norm, 0, 0, false, DateTime.UtcNow, DateTime.UtcNow,
                FileAttributes.Directory, ReparsePointState.Normal, null, null, 1, false, false, false, IsDirectory: true));
        }

        public IEnumerable<string> EnumerateDirectories(string directoryPath)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(directoryPath);
            if (_enumThrows.TryGetValue(norm, out Exception? ex)) throw ex;
            return _tree.TryGetValue(norm, out var entry) ? entry.Dirs : [];
        }

        public IEnumerable<string> EnumerateFiles(string directoryPath)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(directoryPath);
            if (_enumThrows.TryGetValue(norm, out Exception? ex)) throw ex;
            return _tree.TryGetValue(norm, out var entry) ? entry.Files : [];
        }

        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(path);
            return _meta.TryGetValue(norm, out FileMetadataSnapshot? snap) ? snap : null;
        }
    }
}
