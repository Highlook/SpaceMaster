using SpaceSnifferCleaner.Core.Analyzers;
using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;
using SpaceSnifferCleaner.Cli;
using SpaceSnifferCleaner.Tests.Fixtures;
using Xunit;

namespace SpaceSnifferCleaner.Tests;

public sealed class AcceptanceGapClosureTests : IDisposable
{
    private readonly SyntheticWorkspaceFixture _fx = new();

    public void Dispose() => _fx.Dispose();

    [Fact]
    public async Task SameSizeSameTimestampTamper_BlocksCandidateAndRetainedCopy()
    {
        const int size = 12 * 1024 * 1024;
        string scratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "SameSizeTamper"));
        (string alpha, string beta) = _fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "alpha.log"), Path.Combine(scratch, "beta.log"), sizeBytes: size);
        DateTime fixedUtc = DateTime.UtcNow.AddDays(-200);
        File.SetLastWriteTimeUtc(alpha, fixedUtc);
        File.SetLastWriteTimeUtc(beta, fixedUtc);

        string sha = FileManifestExpander.ComputeFullSha256Sync(alpha)!;
        var grp = new DuplicateGroup(sha, size, size, [
            new DuplicateFileEntry(alpha, size, fixedUtc, false),
            new DuplicateFileEntry(beta, size, fixedUtc, false)
        ]);
        var cand = new ScanCandidateItem("dup:beta", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile,
            SpecialHandlerKind.None, RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "beta.log", beta, null,
            size, false, true, true, false, false, "dup", "Manual", DuplicateGroupId: sha);

        ScanEnvironmentContext env = _fx.CreateEnvironment();
        CleanupPlan plan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [cand], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true, duplicateGroups: [grp]);

        // Overwrite retained copy alpha with SAME size & SAME timestamp, flipping 1 byte in the middle!
        byte[] alphaBytes = File.ReadAllBytes(alpha);
        alphaBytes[size / 2] ^= 0xFF;
        File.WriteAllBytes(alpha, alphaBytes);
        File.SetLastWriteTimeUtc(alpha, fixedUtc);

        var recycle = new MockRecycleBinService();
        var exec = new CleanupExecutor(new PathGuard(), recycle, new MockCommandRunner());
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [cand], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, true, false, Path.Combine(_fx.RootTempDir, "TamperAudit"),
            ApprovedPlan: plan, DuplicateGroups: [grp]));

        Assert.Empty(recycle.Requests);
        Assert.Equal("SkippedRetainedCopyChanged", audit.Items[0].Status);
    }

    [Fact]
    public async Task LiveVolumeSwapWithoutRefreshingUi_ExecutorBlocksMismatch()
    {
        string tempDir = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Temp");
        _fx.CreateStaleDeadFile(Path.Combine(tempDir, "old.tmp"), ageDays: 10, sizeBytes: 4096);

        var initialVol = new VolumeIdentity(_fx.SystemDriveRoot, "C", "{GUID-OLD}", "AAAA1111", "OS", "NTFS", true);
        var swappedVol = new VolumeIdentity(_fx.SystemDriveRoot, "C", "{GUID-NEW}", "BBBB2222", "USB", "NTFS", true);
        var session = new ScanSessionInfo("s1", 1, initialVol, _fx.SystemDriveRoot, "Deep", 1, "2.0", DateTime.UtcNow, true);
        var cand = new ScanCandidateItem("t1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "Temp", "Temp", tempDir, null, 4096, true, false, true, false, false, "Rule", "Ready", CleanupRuleCatalog.UserTempRuleId);

        var mockVolProvider = new MutableVolumeProvider(swappedVol);
        var recycle = new MockRecycleBinService();
        var exec = new CleanupExecutor(new PathGuard(), recycle, new MockCommandRunner(), volumeIdentityProvider: mockVolProvider);

        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            _fx.CreateEnvironment() with { VolumeId = initialVol.CompositeId },
            [cand], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, false, false, Path.Combine(_fx.RootTempDir, "VolSwapAudit"),
            Session: session, ActiveTargetDriveRoot: _fx.SystemDriveRoot, ActiveVolumeId: initialVol.CompositeId));

        Assert.Empty(recycle.Requests);
        Assert.Equal("BlockedDriveMismatch", audit.Items[0].Status);
    }

    [Fact]
    public async Task PermanentDeleteVerifiedRebuildableOnly_IsolatesPerFileMode()
    {
        string chromeCache = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string scratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "PerFileMode"));
        string l1File = _fx.CreateFile(Path.Combine(chromeCache, "f_000001"), 4096);
        string l2File = _fx.CreateFile(Path.Combine(scratch, "manual_review.bin"), 8192);

        var l1Item = new ScanCandidateItem("l1", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome Cache", chromeCache, null, 4096, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var l2Item = new ScanCandidateItem("l2", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "DeadFile", "Manual", l2File, null, 8192, false, true, true, false, false, "Old", "Confirm");

        ScanEnvironmentContext env = _fx.CreateEnvironment();
        CleanupPlan basePlan = new CleanupPlanBuilder(new PathGuard()).BuildPlan(
            env, [l1Item, l2Item], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: false);
        CleanupPlan plan = new CleanupPlanBuilder(new PathGuard()).ApplyConfirmedPolicyToFrozenPlan(
            basePlan, env, [l1Item, l2Item], [], DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true, permanentVerifiedRebuildableOnly: true);

        var recycle = new MockRecycleBinService();
        var exec = new CleanupExecutor(new PathGuard(), recycle, new MockCommandRunner());
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [l1Item, l2Item], [], DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin,
            AllowPermanentFallbackForLongPaths: false, ExplicitHighRiskConfirmed: true, IsDryRun: false,
            AuditOutputDirectory: Path.Combine(_fx.RootTempDir, "PerFileAudit"),
            ApprovedPlan: plan, PermanentDeleteVerifiedRebuildableOnly: true));

        // L1 verified cache permanently deleted; L2 manual file STILL went to Recycle Bin!
        Assert.Equal(4096L, audit.ActualPermanentDeletedBytes);
        Assert.Equal(8192L, audit.ActualRecycledBytes);
        Assert.False(File.Exists(l1File));
        Assert.Contains(recycle.Requests.SelectMany(r => r), p => string.Equals(p, l2File, StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task T11_Exact500MiBRecycle_100MiBPermanent_80MiBDriveDelta_ReportedSeparately()
    {
        const long mib = 1024L * 1024L;
        string chromeCache = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Google", "Chrome", "User Data", "Default", "Cache");
        string edgeCache = Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Microsoft", "Edge", "User Data", "Default", "Cache");
        _fx.CreateFile(Path.Combine(chromeCache, "f_000001"), 1024);
        _fx.CreateFile(Path.Combine(edgeCache, "r.bin"), 2048);

        int readCall = 0;
        var exec = new CleanupExecutor(
            new PathGuard(),
            new MockRecycleBinService((paths, _) => new RecycleOperationResult(true, 0, paths.Count, 0, [], "ok")),
            new MockCommandRunner(),
            driveSpaceReader: _ => (100_000 * mib, Interlocked.Increment(ref readCall) == 1 ? 10_000 * mib : 10_080 * mib));

        var permItem = new ScanCandidateItem("p", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L1_SafeCleanup, "BrowserCache", "Chrome", chromeCache, null, 100 * mib, true, false, true, false, false, "Rule", "Ready", "browser-chrome-cache");
        var recItem = new ScanCandidateItem("r", TargetOrigin.CatalogRule, TargetKind.DirectoryContents, SpecialHandlerKind.None,
            RiskTier.L2_SystemOrConfirm, "BrowserCache", "Edge", edgeCache, null, 500 * mib, false, false, true, false, false, "Rule", "Ready", "browser-edge-cache");

        var env = _fx.CreateEnvironment();
        var builder = new CleanupPlanBuilder(new PathGuard());
        var preview = builder.BuildPlan(env, [permItem, recItem], [], DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: false);
        var approved = builder.ApplyConfirmedPolicyToFrozenPlan(preview, env, [permItem, recItem], [], DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin, explicitHighRiskConfirmed: false, permanentVerifiedRebuildableOnly: false);

        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [permItem, recItem], [],
            DeletionMode.PermanentDelete, DeletionMode.MoveToRecycleBin,
            false, false, false, Path.Combine(_fx.RootTempDir, "T11Exact"),
            ApprovedPlan: approved));

        Assert.Equal(80 * mib, audit.ActualDriveDeltaBytes);
        Assert.Equal(1024L, audit.ActualPermanentDeletedBytes);
        Assert.Equal(2048L, audit.ActualRecycledBytes);
        Assert.NotEqual(audit.ActualDriveDeltaBytes, audit.ActualPermanentDeletedBytes + audit.ActualRecycledBytes);
    }

    [Fact]
    public async Task T04_AllFourSpaceSnifferFailures_KeepBuiltInInventory()
    {
        string dRoot = _fx.SecondaryDriveRoot;
        string dir = Path.Combine(dRoot, "BuiltIn");
        string f = Path.Combine(dir, "big_200m.bin");
        var provider = new SimpleMetaProvider(dRoot, dir, f, 200L * 1024 * 1024);

        var cases = new SpaceSnifferRunResult[]
        {
            new(false, TimedOut: true, "timeout", [], null),
            new(false, TimedOut: false, "SpaceSniffer.exe not found", [], null),
            new(false, TimedOut: false, "invalid export text", [], null),
            new(true, TimedOut: false, null, [new SpaceSnifferEntry(dir, 200L * 1024 * 1024, true, dRoot)], new SpaceSnifferSummary(200L * 1024 * 1024, 1, 0))
        };

        foreach (var ssRes in cases)
        {
            var coord = new LocalScanCoordinator(
                spaceSnifferRunner: new MockSpaceSnifferRunner { NextResult = ssRes },
                softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
                commandRunner: new MockCommandRunner(),
                externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null),
                inventoryEngine: new VolumeInventoryEngine(provider));

            ScanReport r = await coord.ScanAsync(_fx.CreateEnvironment(dRoot, includeSpaceSniffer: true, includeDuplicates: false, includeDeadFiles: false, includeDism: false) with
            { Profile = ScanProfile.CreateDeep() });

            Assert.Contains(r.IndexedEntries ?? [], e => e.Name == "big_200m.bin");
            var ssStage = (r.StageStatuses ?? []).First(s => s.StageId == "SpaceSniffer");
            Assert.NotEqual(ScanStageState.Completed, ssStage.State);
        }
    }

    [Fact]
    public void TechnicalJsonReport_RedactsByDefault_AndCliSupportsIncludeFullPaths()
    {
        var report = new ScanReport(DateTime.UtcNow, @"C:\", 1000, 500, false, false, [], null, [], [], [], [], [], null, [], [], [], [],
            AppBreakdowns: [new AppSpaceBreakdown(@"C:\Users\LiSi\Documents\Private.docx", 1024, 1024, 1, "Personal", [], false)]);

        string redactedJson = DiagnosticReportExporter.ExportTechnicalJson(report);
        Assert.DoesNotContain("LiSi", redactedJson, StringComparison.OrdinalIgnoreCase);
        Assert.DoesNotContain("Private.docx", redactedJson, StringComparison.OrdinalIgnoreCase);

        string fullJson = DiagnosticReportExporter.ExportTechnicalJson(report, redactPersonalInfo: false);
        Assert.Contains("LiSi", fullJson, StringComparison.OrdinalIgnoreCase);

        Assert.True(Program.TryParseArgs(["--scan", "--drive", "C", "--include-full-paths", "--large-file-mib", "64"], out var opts, out _));
        Assert.True(opts!.IncludeFullPaths);
        Assert.Equal(64, opts.LargeFileMiB);
    }

    [Fact]
    public async Task T03_EndToEndDriveDScan_NeverLeaksDriveC_AndDistinguishesVerifiedVsProjectCache()
    {
        // Put decoy files on DriveC that must NEVER leak into a DriveD scan
        string cDecoy = _fx.CreateFile(Path.Combine(_fx.SystemDriveRoot, "Scratch", "DriveCDecoy", "leak_check.bin"), 4096);
        string cTempDecoy = _fx.CreateFile(Path.Combine(_fx.PrimaryUserProfile, "AppData", "Local", "Temp", "c_only.tmp"), 4096);

        // Put real relocated GPU cache and an unconfirmed custom project "Cache" folder on DriveD
        string dNvidiaCache = _fx.CreateFile(Path.Combine(_fx.SecondaryDriveRoot, "NVIDIA", "DXCache", "shader01.bin"), 8192);
        string dProjectCache = _fx.CreateFile(Path.Combine(_fx.SecondaryDriveRoot, "Projects", "MyApp", "Cache", "data.bin"), 8192);

        var coord = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        ScanEnvironmentContext env = _fx.CreateEnvironment(
            targetDriveRoot: _fx.SecondaryDriveRoot,
            includeSpaceSniffer: false,
            includeDuplicates: false,
            includeDeadFiles: false,
            includeDism: false) with
        {
            Profile = ScanProfile.CreateDeep() with
            {
                IncludeSpaceSnifferByDefault = false,
                IncludeDuplicatesByDefault = false,
                IncludeDeadFilesByDefault = false,
                IncludeDismByDefault = false,
                LargeFileMinBytes = 4096,
                LargeDirectoryMinBytes = 4096
            }
        };

        ScanReport report = await coord.ScanAsync(env);

        string cPrefix = ProtectedPathCatalog.CanonicalizePath(_fx.SystemDriveRoot);
        Assert.DoesNotContain(report.IndexedEntries ?? [], e => ProtectedPathCatalog.IsEqualOrDescendant(e.CanonicalPath, cPrefix));
        Assert.DoesNotContain(report.CleanupCandidates, c => ProtectedPathCatalog.IsEqualOrDescendant(c.TargetPath, cPrefix));
        Assert.DoesNotContain(report.LargeSuspiciousItems, c => ProtectedPathCatalog.IsEqualOrDescendant(c.TargetPath, cPrefix));
        Assert.DoesNotContain(report.IndexedEntries ?? [], e =>
            string.Equals(e.CanonicalPath, cDecoy, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(e.CanonicalPath, cTempDecoy, StringComparison.OrdinalIgnoreCase));

        IndexedVolumeEntry nvidiaEntry = Assert.Single(report.IndexedEntries ?? [],
            e => string.Equals(e.CanonicalPath, dNvidiaCache, StringComparison.OrdinalIgnoreCase));
        Assert.Contains("NVIDIA", nvidiaEntry.OwnerApp ?? string.Empty, StringComparison.OrdinalIgnoreCase);

        IndexedVolumeEntry projectEntry = Assert.Single(report.IndexedEntries ?? [],
            e => string.Equals(e.CanonicalPath, dProjectCache, StringComparison.OrdinalIgnoreCase));
        Assert.Equal("来源未确认", projectEntry.OwnerApp);
        Assert.DoesNotContain(report.CleanupCandidates, c =>
            c.IsSelectedByDefault &&
            ProtectedPathCatalog.IsEqualOrDescendant(c.TargetPath, Path.GetDirectoryName(dProjectCache)!));
    }

    [Fact]
    public async Task T05_DeepMode_DoesNotOpen512KiBFiles_ForHashing()
    {
        string scratch = _fx.EnsureDir(Path.Combine(_fx.SecondaryDriveRoot, "DeepSkip512K"));
        (string f1, string f2) = _fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "copyA.bin"),
            Path.Combine(scratch, "copyB.bin"),
            sizeBytes: 512 * 1024);

        using FileStream lock1 = _fx.LockFile(f1);
        using FileStream lock2 = _fx.LockFile(f2);

        var coord = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        ScanProfile deep = ScanProfile.CreateDeep() with
        {
            IncludeSpaceSnifferByDefault = false,
            IncludeDuplicatesByDefault = true,
            IncludeDeadFilesByDefault = false,
            IncludeDismByDefault = false
        };
        ScanEnvironmentContext env = _fx.CreateEnvironment(
            targetDriveRoot: _fx.SecondaryDriveRoot,
            includeSpaceSniffer: false,
            includeDuplicates: true,
            includeDeadFiles: false,
            includeDism: false,
            duplicateMinBytes: deep.DuplicateMinBytes) with
        {
            Profile = deep
        };

        ScanReport report = await coord.ScanAsync(env);

        Assert.Empty(report.DuplicateGroups);
        Assert.DoesNotContain(report.Warnings, w =>
            w.Contains("copyA.bin", StringComparison.OrdinalIgnoreCase) ||
            w.Contains("copyB.bin", StringComparison.OrdinalIgnoreCase));
    }

    [Fact]
    public async Task T06_HardLinkAliasCannotServeAsBackup_AndUnknownAllocatedReportedHonestly()
    {
        // Part A: Unknown allocated bytes on 2,050 small files must propagate IsAllocatedKnown = false
        string dRoot = _fx.SecondaryDriveRoot;
        string clusterDir = Path.Combine(dRoot, "UnknownAllocCluster");
        var unknownProvider = new UnknownAllocatedClusterProvider(dRoot, clusterDir, fileCount: 2_050, fileSize: 40 * 1024);
        var inventoryEngine = new VolumeInventoryEngine(unknownProvider);
        VolumeInventoryResult inv = inventoryEngine.BuildInventory(
            _fx.CreateEnvironment(dRoot, includeSpaceSniffer: false, includeDuplicates: false, includeDeadFiles: false, includeDism: false),
            [],
            driveTotalBytes: 100L * 1024 * 1024 * 1024,
            driveFreeBytes: 50L * 1024 * 1024 * 1024,
            profile: ScanProfile.CreateDeep());

        SmallFileCluster cluster = Assert.Single(inv.SmallFileClusters, c =>
            string.Equals(ProtectedPathCatalog.CanonicalizePath(c.RootPath), ProtectedPathCatalog.CanonicalizePath(clusterDir), StringComparison.OrdinalIgnoreCase));
        Assert.False(cluster.IsAllocatedKnown);

        // Part B: Hard-link alias (same PhysicalFileId for retained copy and candidate) cannot serve as backup
        const int dupSize = 12 * 1024 * 1024;
        string scratch = _fx.EnsureDir(Path.Combine(_fx.SystemDriveRoot, "Scratch", "HardLinkAlias"));
        (string alpha, string beta) = _fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "alpha.bin"), Path.Combine(scratch, "beta.bin"), sizeBytes: dupSize);

        string sha = FileManifestExpander.ComputeFullSha256Sync(alpha)!;
        var grp = new DuplicateGroup(sha, dupSize, dupSize, [
            new DuplicateFileEntry(alpha, dupSize, File.GetLastWriteTimeUtc(alpha), false, PhysicalFileId: "VOL1:IDX999"),
            new DuplicateFileEntry(beta, dupSize, File.GetLastWriteTimeUtc(beta), false, PhysicalFileId: "VOL1:IDX999")
        ]);
        var cand = new ScanCandidateItem("dup:beta-hl", TargetOrigin.ManualHeuristicCandidate, TargetKind.SingleFile,
            SpecialHandlerKind.None, RiskTier.L2_SystemOrConfirm, "DuplicateLargeFile", "beta.bin", beta, null,
            dupSize, false, true, true, false, false, "dup", "Manual", DuplicateGroupId: sha);

        var env = _fx.CreateEnvironment();
        var samePhysProvider = new FixedPhysicalIdProvider("VOL1", "IDX999");
        var hlPlan = new CleanupPlanBuilder(new PathGuard(), samePhysProvider).BuildPlan(
            env, [cand], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            explicitHighRiskConfirmed: true, duplicateGroups: [grp]);
        var recycle = new MockRecycleBinService();
        var exec = new CleanupExecutor(new PathGuard(), recycle, new MockCommandRunner(), fileMetadataProvider: samePhysProvider);
        CleanupAuditReport audit = await exec.ExecuteAsync(new CleanupExecutionRequest(
            env, [cand], [], DeletionMode.MoveToRecycleBin, DeletionMode.MoveToRecycleBin,
            false, true, false, Path.Combine(_fx.RootTempDir, "HardLinkAudit"),
            ApprovedPlan: hlPlan, DuplicateGroups: [grp]));

        Assert.Empty(recycle.Requests);
        Assert.Equal("SkippedRetainedCopyChanged", audit.Items[0].Status);
    }

    [Fact]
    public async Task T12_Exhaustive_IsStrictSupersetOfDeepVisibleClues()
    {
        string dRoot = _fx.SecondaryDriveRoot;
        string scratch = _fx.EnsureDir(Path.Combine(dRoot, "SupersetCheck"));
        _fx.CreateFile(Path.Combine(scratch, "medium_40m.bin"), 40L * 1024 * 1024);
        _fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "dup3m_a.bin"), Path.Combine(scratch, "dup3m_b.bin"), sizeBytes: 3 * 1024 * 1024);
        _fx.CreateDuplicateLargeFiles(
            Path.Combine(scratch, "dup512k_a.bin"), Path.Combine(scratch, "dup512k_b.bin"), sizeBytes: 512 * 1024);

        string smallDir = _fx.EnsureDir(Path.Combine(scratch, "TinyFiles"));
        for (int i = 0; i < 600; i++)
        {
            _fx.CreateFile(Path.Combine(smallDir, $"t_{i:D4}.dat"), 1024);
        }

        var coord = new LocalScanCoordinator(
            spaceSnifferRunner: new MockSpaceSnifferRunner(),
            softwareInventory: new SoftwareInventoryService(new MockRegistryReader()),
            commandRunner: new MockCommandRunner(),
            externalToolDetector: new ExternalToolDetector(new MockRegistryReader(), _ => false, _ => false, () => null));

        ScanProfile deep = ScanProfile.CreateDeep() with { IncludeSpaceSnifferByDefault = false, IncludeDismByDefault = false };
        ScanProfile exhaustive = ScanProfile.CreateExhaustive() with { IncludeSpaceSnifferByDefault = false, IncludeDismByDefault = false };

        ScanReport deepReport = await coord.ScanAsync(_fx.CreateEnvironment(
            dRoot, includeSpaceSniffer: false, includeDuplicates: true, includeDeadFiles: true, includeDism: false,
            duplicateMinBytes: deep.DuplicateMinBytes) with { Profile = deep });

        ScanReport exReport = await coord.ScanAsync(_fx.CreateEnvironment(
            dRoot, includeSpaceSniffer: false, includeDuplicates: true, includeDeadFiles: true, includeDism: false,
            duplicateMinBytes: exhaustive.DuplicateMinBytes) with { Profile = exhaustive });

        var exIndexedPaths = new HashSet<string>(
            (exReport.IndexedEntries ?? []).Select(e => e.CanonicalPath),
            StringComparer.OrdinalIgnoreCase);
        Assert.All(deepReport.IndexedEntries ?? [], e => Assert.Contains(e.CanonicalPath, exIndexedPaths));

        var exDupHashes = new HashSet<string>(
            exReport.DuplicateGroups.Select(g => g.Sha256),
            StringComparer.OrdinalIgnoreCase);
        Assert.All(deepReport.DuplicateGroups, g => Assert.Contains(g.Sha256, exDupHashes));
        Assert.True(exReport.DuplicateGroups.Count > deepReport.DuplicateGroups.Count);

        int deepDefaultSelected = deepReport.CleanupCandidates.Count(c => c.IsSelectedByDefault);
        int exDefaultSelected = exReport.CleanupCandidates.Count(c => c.IsSelectedByDefault);
        Assert.True(exDefaultSelected <= deepDefaultSelected);
    }

    private sealed class MutableVolumeProvider(VolumeIdentity id) : IVolumeIdentityProvider
    {
        public VolumeIdentity GetVolumeIdentity(string pathOrDriveRoot) => id;
    }

    private sealed class FixedPhysicalIdProvider(string volumeSerial, string fileIndex) : IFileMetadataProvider
    {
        public IEnumerable<string> EnumerateDirectories(string directoryPath) => [];
        public IEnumerable<string> EnumerateFiles(string directoryPath) => [];
        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(path);
            var fi = new FileInfo(ProtectedPathCatalog.ToLongIoPath(norm));
            return new FileMetadataSnapshot(norm, fi.Exists ? fi.Length : 0, fi.Exists ? fi.Length : 0, fi.Exists,
                fi.Exists ? fi.LastWriteTimeUtc : DateTime.UtcNow, fi.Exists ? fi.LastAccessTimeUtc : DateTime.UtcNow,
                fi.Exists ? fi.Attributes : FileAttributes.Normal, ReparsePointState.Normal,
                volumeSerial, fileIndex, LinkCount: 2, false, false, false, isDirectory);
        }
    }

    private sealed class UnknownAllocatedClusterProvider(string root, string clusterDir, int fileCount, long fileSize) : IFileMetadataProvider
    {
        private readonly string[] _files = Enumerable.Range(0, fileCount)
            .Select(i => Path.Combine(clusterDir, $"s_{i:D5}.tmp"))
            .ToArray();

        public IEnumerable<string> EnumerateDirectories(string directoryPath) =>
            string.Equals(ProtectedPathCatalog.CanonicalizePath(directoryPath), ProtectedPathCatalog.CanonicalizePath(root), StringComparison.OrdinalIgnoreCase)
                ? [clusterDir]
                : [];

        public IEnumerable<string> EnumerateFiles(string directoryPath) =>
            string.Equals(ProtectedPathCatalog.CanonicalizePath(directoryPath), ProtectedPathCatalog.CanonicalizePath(clusterDir), StringComparison.OrdinalIgnoreCase)
                ? _files
                : [];

        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(path);
            return isDirectory
                ? new FileMetadataSnapshot(norm, 0, 0, false, DateTime.UtcNow, DateTime.UtcNow, FileAttributes.Directory, ReparsePointState.Normal, null, null, 1, false, false, false, true)
                : new FileMetadataSnapshot(norm, fileSize, 0, IsAllocatedKnown: false, DateTime.UtcNow, DateTime.UtcNow, FileAttributes.Normal, ReparsePointState.Normal, null, null, 1, false, false, false, false);
        }
    }

    private sealed class SimpleMetaProvider(string root, string dir, string file, long size) : IFileMetadataProvider
    {
        public IEnumerable<string> EnumerateDirectories(string directoryPath) =>
            string.Equals(ProtectedPathCatalog.CanonicalizePath(directoryPath), ProtectedPathCatalog.CanonicalizePath(root), StringComparison.OrdinalIgnoreCase) ? [dir] : [];

        public IEnumerable<string> EnumerateFiles(string directoryPath) =>
            string.Equals(ProtectedPathCatalog.CanonicalizePath(directoryPath), ProtectedPathCatalog.CanonicalizePath(dir), StringComparison.OrdinalIgnoreCase) ? [file] : [];

        public FileMetadataSnapshot? GetFileMetadata(string path, bool isDirectory)
        {
            string norm = ProtectedPathCatalog.CanonicalizePath(path);
            return isDirectory
                ? new FileMetadataSnapshot(norm, 0, 0, false, DateTime.UtcNow, DateTime.UtcNow, FileAttributes.Directory, ReparsePointState.Normal, null, null, 1, false, false, false, true)
                : new FileMetadataSnapshot(norm, size, size, true, DateTime.UtcNow, DateTime.UtcNow, FileAttributes.Normal, ReparsePointState.Normal, null, null, 1, false, false, false, false);
        }
    }
}
