using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class TechnicianScanEngineTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Fact]
    public async Task T01_350LargeFilesOnDriveD_No50Or300Truncation_AndNotConvertedToDeletable()
    {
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
        Assert.Contains(report.LargeSuspiciousItems, i => i.TargetPath.EndsWith("UNIQUE_TARGET_301.pak", StringComparison.OrdinalIgnoreCase));

        // Large directory MUST be L0_ReadOnly and NOT selected by default
        Assert.Contains(report.LargeSuspiciousItems, i => i.Kind == TargetKind.DirectoryContents && !i.IsDeletable && i.Tier == RiskTier.L0_ReadOnly);
        Assert.DoesNotContain(report.LargeSuspiciousItems, i => i.IsSelectedByDefault);
        Assert.DoesNotContain(report.CleanupCandidates, c => c.IsSelectedByDefault && c.TargetPath.Contains("LargeAssets", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task T02_SmallFileCluster_4x1024x32KiB_AggregatesTo4096And128MiB_Plus2048x1KiBByCount()
    {
        var provider = new SyntheticMetadataProvider();
        string root = _fx.SecondaryDriveRoot;
        string cacheRoot = Path.Combine(root, "CustomAppCache");
        string tinyRoot = Path.Combine(root, "TinyLogs");

        var subDirs = new List<string>();
        for (int s = 1; s <= 4; s++)
        {
            string sub = Path.Combine(cacheRoot, $"shard_{s}");
            subDirs.Add(sub);
            var subFiles = new List<string>();
            for (int f = 1; f <= 1024; f++)
            {
                string fp = Path.Combine(sub, $"c_{s}_{f}.dat");
                subFiles.Add(fp);
                provider.AddFile(fp, 32 * 1024, 32 * 1024, DateTime.UtcNow.AddDays(-15));
            }
            provider.AddDir(sub, [], subFiles);
        }
        provider.AddDir(cacheRoot, subDirs, []);

        var tinyFiles = new List<string>();
        for (int t = 1; t <= 2048; t++)
        {
            string fp = Path.Combine(tinyRoot, $"l_{t}.log");
            tinyFiles.Add(fp);
            provider.AddFile(fp, 1024, 4096, DateTime.UtcNow.AddDays(-40));
        }
        provider.AddDir(tinyRoot, [], tinyFiles);
        provider.AddDir(root, [cacheRoot, tinyRoot], []);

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

        var clusters = report.SmallFileClusters ?? [];
        // Parent CustomAppCache should be a single cluster of 4,096 files / 128 MiB (no double count!)
        SmallFileCluster? mainCluster = clusters.FirstOrDefault(c => string.Equals(c.RootPath, cacheRoot, StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(mainCluster);
        Assert.Equal(4096, mainCluster!.FileCount);
        Assert.Equal(4096L * 32 * 1024, mainCluster.LogicalBytes);
        // Must NOT also include child shards as overlapping clusters
        Assert.DoesNotContain(clusters, c => c.RootPath.StartsWith(cacheRoot + "\\shard_", StringComparison.OrdinalIgnoreCase));

        // 2,048 x 1 KiB (only 2 MiB!) MUST still be detected because count >= 2,000
        SmallFileCluster? tinyCluster = clusters.FirstOrDefault(c => string.Equals(c.RootPath, tinyRoot, StringComparison.OrdinalIgnoreCase));
        Assert.NotNull(tinyCluster);
        Assert.Equal(2048, tinyCluster!.FileCount);
    }

    [Fact]
    public void T03_RelocatedCacheAttribution_VerifiedStructureVsPersonalProjectCache()
    {
        var discovery = new RelocatedAppDiscoveryAnalyzer();
        string dRoot = _fx.SecondaryDriveRoot;
        ScanEnvironmentContext envD = _fx.CreateEnvironment(targetDriveRoot: dRoot);

        string verifiedNvidiaCache = Path.Combine(dRoot, "NVIDIA", "DXCache");
        string projectCache = Path.Combine(dRoot, "Projects", "MyApp", "Cache");

        AppAttributionResult good = discovery.AttributePath(verifiedNvidiaCache, envD, [], new HashSet<string>(StringComparer.OrdinalIgnoreCase));
        AppAttributionResult bad = discovery.AttributePath(projectCache, envD, [], new HashSet<string>(StringComparer.OrdinalIgnoreCase));

        Assert.Contains("NVIDIA", good.OwnerApp, StringComparison.OrdinalIgnoreCase);
        Assert.True(good.IsVerifiedCachePath);
        Assert.True(good.IsRelocatedOrCustom);

        Assert.Equal("来源未确认", bad.OwnerApp);
        Assert.False(bad.IsVerifiedCachePath);
    }

    [Fact]
    public async Task T04_P1_07_SpaceSnifferTimeout_KeepsBuiltInInventoryAndMarksStageTimedOut()
    {
        string dRoot = _fx.SecondaryDriveRoot;
        string payloadDir = Path.Combine(dRoot, "BuiltInTest");
        string payloadFile = Path.Combine(payloadDir, "movie_200m.bin");

        var provider = new SyntheticMetadataProvider();
        provider.AddDir(dRoot, [payloadDir], []);
        provider.AddDir(payloadDir, [], [payloadFile]);
        provider.AddFile(payloadFile, 200L * 1024 * 1024, 200L * 1024 * 1024, DateTime.UtcNow.AddDays(-5));

        var ssMock = new MockSpaceSnifferRunner
        {
            NextResult = new SpaceSnifferRunResult(false, TimedOut: true, "SpaceSniffer timed out after 120s", [], null)
        };

        var coordinator = CreateCoordinatorWithProvider(provider, ssMock);
        ScanEnvironmentContext env = _fx.CreateEnvironment(
            targetDriveRoot: dRoot,
            includeSpaceSniffer: true,
            includeDuplicates: false,
            includeDeadFiles: false,
            includeDism: false) with
        {
            Profile = ScanProfile.CreateDeep()
        };

        ScanReport report = await coordinator.ScanAsync(env);

        StageStatusInfo? ssStage = (report.StageStatuses ?? []).FirstOrDefault(s => s.StageId == "SpaceSniffer");
        Assert.NotNull(ssStage);
        Assert.Equal(ScanStageState.TimedOut, ssStage!.State);
        Assert.True(ssStage.CanRetry);
        Assert.True(report.SpaceSnifferFallbackUsed);

        // Built-in inventory still found the 200 MiB file despite SpaceSniffer timeout!
        Assert.Contains(report.IndexedEntries ?? [], e => e.Name == "movie_200m.bin");
        Assert.Contains(report.LargeSuspiciousItems, i => i.TargetPath.EndsWith("movie_200m.bin", StringComparison.OrdinalIgnoreCase));

        // Retry only SpaceSniffer without losing built-in inventory
        ssMock.NextResult = new SpaceSnifferRunResult(true, false, null,
            [new SpaceSnifferEntry(payloadFile, 200L * 1024 * 1024, false, payloadDir)],
            new SpaceSnifferSummary(200L * 1024 * 1024, 1, 1));
        ScanReport retried = await coordinator.RetrySpaceSnifferOnlyAsync(report, env);
        StageStatusInfo? retriedStage = (retried.StageStatuses ?? []).FirstOrDefault(s => s.StageId == "SpaceSniffer");
        Assert.Equal(ScanStageState.Completed, retriedStage!.State);
        Assert.Contains(retried.IndexedEntries ?? [], e => e.Name == "movie_200m.bin");
    }

    [Fact]
    public async Task T05_DeepVsExhaustiveDuplicates_512KiBAndMiddleByteMismatch()
    {
        string scratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "T05"));
        (string d1, string d2) = _fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "dup_512k_1.bin"),
            Path.Combine(scratch, "dup_512k_2.bin"),
            sizeBytes: 512 * 1024);

        byte[] sameEdges = new byte[300 * 1024];
        new Random(99).NextBytes(sameEdges);
        string m1 = Path.Combine(scratch, "edge1.bin");
        string m2 = Path.Combine(scratch, "edge2.bin");
        File.WriteAllBytes(m1, sameEdges);
        sameEdges[150 * 1024] ^= 0xAA;
        File.WriteAllBytes(m2, sameEdges);

        var deepProfile = ScanProfile.CreateDeep();
        var exProfile = ScanProfile.CreateExhaustive();

        var coordinator = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        // Deep (default 2 MiB dup min): does NOT group 512 KiB
        ScanReport deepReport = await coordinator.ScanAsync(_fx.CreateEnvironment(
            includeSpaceSniffer: false, includeDuplicates: true, includeDeadFiles: false, includeDism: false,
            duplicateMinBytes: deepProfile.DuplicateMinBytes) with
        { Profile = deepProfile });
        Assert.Empty(deepReport.DuplicateGroups);

        // Exhaustive (256 KiB dup min): groups 512 KiB, rejects middle-mismatch edge1/edge2
        ScanReport exReport = await coordinator.ScanAsync(_fx.CreateEnvironment(
            includeSpaceSniffer: false, includeDuplicates: true, includeDeadFiles: false, includeDism: false,
            duplicateMinBytes: exProfile.DuplicateMinBytes) with
        { Profile = exProfile });

        Assert.Single(exReport.DuplicateGroups);
        Assert.Contains(exReport.DuplicateGroups[0].Files, f => string.Equals(f.FullPath, d1, StringComparison.OrdinalIgnoreCase));
        Assert.Contains(exReport.DuplicateGroups[0].Files, f => string.Equals(f.FullPath, d2, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public void T06_HardLinksDeduplicated_AndSparseFileShowsBothSizesReadOnly()
    {
        var provider = new SyntheticMetadataProvider();
        string root = _fx.SecondaryDriveRoot;
        string dir = Path.Combine(root, "SpecialFiles");
        string hl1 = Path.Combine(dir, "model_a.gguf");
        string hl2 = Path.Combine(dir, "model_b.gguf");
        string sparse = Path.Combine(dir, "disk.vhdx");

        provider.AddDir(root, [dir], []);
        provider.AddDir(dir, [], [hl1, hl2, sparse]);
        provider.AddFile(hl1, 1024L * 1024 * 1024, 1024L * 1024 * 1024, DateTime.UtcNow.AddDays(-10),
            volSerial: "VOL1", fileIndex: "IDX_SHARED", linkCount: 2);
        provider.AddFile(hl2, 1024L * 1024 * 1024, 1024L * 1024 * 1024, DateTime.UtcNow.AddDays(-10),
            volSerial: "VOL1", fileIndex: "IDX_SHARED", linkCount: 2);
        provider.AddFile(sparse, 20L * 1024 * 1024 * 1024, 1L * 1024 * 1024 * 1024, DateTime.UtcNow.AddDays(-10),
            isSparse: true);

        var engine = new VolumeInventoryEngine(provider);
        ScanEnvironmentContext env = _fx.CreateEnvironment(targetDriveRoot: root);
        VolumeInventoryResult res = engine.BuildInventory(env, [], 100L * 1024 * 1024 * 1024, 90L * 1024 * 1024 * 1024, ScanProfile.CreateDeep());

        // Unique allocated bytes MUST count hard link ONCE (1 GiB) + sparse allocated (1 GiB) = 2 GiB
        Assert.Equal(2L * 1024 * 1024 * 1024, res.SpaceAccounting.ExplainedUniqueAllocatedBytes);
        Assert.Equal(1L * 1024 * 1024 * 1024, res.SpaceAccounting.HardLinkDeduplicatedBytes);
        Assert.Equal(19L * 1024 * 1024 * 1024, res.SpaceAccounting.SparseSavingsBytes);

        IndexedVolumeEntry sparseEntry = res.IndexedEntries.First(e => e.Name == "disk.vhdx");
        Assert.True(sparseEntry.IsSparse);
        Assert.Equal(20L * 1024 * 1024 * 1024, sparseEntry.LogicalBytes);
        Assert.Equal(1L * 1024 * 1024 * 1024, sparseEntry.AllocatedBytes);
    }

    [Fact]
    public void T07_AccessDenied_ReparseLoop_CrossVolume_UnknownAttrs_AndCloudPlaceholder_HandledGracefully()
    {
        var provider = new SyntheticMetadataProvider();
        string root = _fx.SecondaryDriveRoot;
        string goodDir = Path.Combine(root, "Good");
        string goodFile = Path.Combine(goodDir, "ok.bin");
        string deniedDir = Path.Combine(root, "Denied");
        string loopDir = Path.Combine(root, "LoopJunction");
        string unknownDir = Path.Combine(root, "UnknownAttrs");
        string cloudDir = Path.Combine(root, "CloudOnly");
        string cloudFile = Path.Combine(cloudDir, "remote.zip");

        provider.AddDir(root, [goodDir, deniedDir, loopDir, unknownDir, cloudDir, @"Z:\CrossVol"], []);
        provider.AddDir(goodDir, [], [goodFile]);
        provider.AddFile(goodFile, 200L * 1024 * 1024, 200L * 1024 * 1024, DateTime.UtcNow.AddDays(-5));
        provider.SetThrowOnEnumerate(deniedDir, new UnauthorizedAccessException("Access denied"));
        provider.AddDirMeta(loopDir, ReparsePointState.ReparsePoint);
        provider.AddDirMeta(unknownDir, ReparsePointState.Unknown);
        provider.AddDir(cloudDir, [], [cloudFile]);
        provider.AddFile(cloudFile, 500L * 1024 * 1024, 0L, DateTime.UtcNow.AddDays(-5), isCloud: true);

        var engine = new VolumeInventoryEngine(provider);
        ScanEnvironmentContext env = _fx.CreateEnvironment(targetDriveRoot: root);
        VolumeInventoryResult res = engine.BuildInventory(env, [], 10L * 1024 * 1024 * 1024, 5L * 1024 * 1024 * 1024, ScanProfile.CreateDeep());

        // Good directory still indexed
        Assert.Contains(res.IndexedEntries, e => e.Name == "ok.bin");
        // Cloud placeholder NOT added to heuristics (never read/downloaded!)
        Assert.DoesNotContain(res.EligibleFilesForHeuristics, f => f.CanonicalPath.EndsWith("remote.zip", StringComparison.OrdinalIgnoreCase));
        Assert.Equal(500L * 1024 * 1024, res.SpaceAccounting.CloudPlaceholderLogicalBytes);

        // Skipped regions recorded accurately
        Assert.Contains(res.Summary.SkippedRegions, r => r.Reason == "CrossVolumeBlocked");
        Assert.Contains(res.Summary.SkippedRegions, r => r.Reason == "ReparsePointSkipped");
        Assert.Contains(res.Summary.SkippedRegions, r => r.Reason == "AttributeReadFailed");
        Assert.Contains(res.Summary.SkippedRegions, r => r.Reason == "AccessDenied");
    }

    [Fact]
    public async Task T12_QuickVsDeepVsExhaustive_WithoutExternalTools_ExhaustiveNeverAddsDefaultPermanentDeletes()
    {
        string dRoot = _fx.SecondaryDriveRoot;
        string scratch = _fx.EnsureDir(Path.Combine(dRoot, "ProfileCompare"));
        _fx.CreateDuplicateLargeFiles(Path.Combine(scratch, "a.bin"), Path.Combine(scratch, "b.bin"), sizeBytes: 512 * 1024);

        var coordinator = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner { ExecutablePath = null },
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        var quick = ScanProfile.CreateQuick();
        var deep = ScanProfile.CreateDeep();
        var exhaustive = ScanProfile.CreateExhaustive();

        ScanReport rQuick = await coordinator.ScanAsync(_fx.CreateEnvironment(dRoot, includeSpaceSniffer: false, includeDuplicates: false, includeDeadFiles: false, includeDism: false) with { Profile = quick });
        ScanReport rDeep = await coordinator.ScanAsync(_fx.CreateEnvironment(dRoot, includeSpaceSniffer: false, includeDuplicates: true, includeDeadFiles: true, includeDism: false, duplicateMinBytes: deep.DuplicateMinBytes) with { Profile = deep });
        ScanReport rEx = await coordinator.ScanAsync(_fx.CreateEnvironment(dRoot, includeSpaceSniffer: false, includeDuplicates: true, includeDeadFiles: true, includeDism: false, duplicateMinBytes: exhaustive.DuplicateMinBytes) with { Profile = exhaustive });

        Assert.Equal(ScanStageState.NotEnabled, rQuick.StageStatuses!.First(s => s.StageId == "VolumeInventory").State);
        Assert.Empty(rQuick.DuplicateGroups);
        Assert.Empty(rDeep.DuplicateGroups);
        Assert.Single(rEx.DuplicateGroups);

        // Exhaustive MUST NOT increase default-selected items
        int deepDefault = rDeep.CleanupCandidates.Count(c => c.IsSelectedByDefault);
        int exDefault = rEx.CleanupCandidates.Count(c => c.IsSelectedByDefault);
        Assert.Equal(deepDefault, exDefault);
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
