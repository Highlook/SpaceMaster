using System.Security.Cryptography;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Analyzers;

public sealed record DuplicateAndDeadAnalysisResult(
    IReadOnlyList<DuplicateGroup> DuplicateGroups,
    IReadOnlyList<DeadFileCandidate> DeadFileCandidates,
    IReadOnlyList<ScanCandidateItem> UnknownPlugins,
    IReadOnlyList<string> Warnings
);

public sealed class DuplicateAndDeadFileAnalyzer
{
    private const int PartialChunkBytes = 64 * 1024;
    private const long OrphanInstallerMinBytes = 50L * 1024 * 1024;

    private static readonly HashSet<string> TempDumpLogExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tmp",
        ".dmp",
        ".log"
    };

    private static readonly HashSet<string> InstallerArchiveExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".msi",
        ".exe",
        ".iso"
    };

    private static readonly HashSet<string> IgnoredTopLevelSystemFolders = new(StringComparer.OrdinalIgnoreCase)
    {
        "$RECYCLE.BIN",
        "System Volume Information",
        "Recovery",
        "Config.Msi",
        "PerfLogs"
    };

    public async Task<DuplicateAndDeadAnalysisResult> AnalyzeFromSnapshotsAsync(
        IReadOnlyList<FileMetadataSnapshot> eligibleFiles,
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        DateTime? utcNowOverride = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(env);
        IReadOnlyList<InstalledSoftwareEntry> apps = installedApps ?? [];
        DateTime nowUtc = utcNowOverride ?? DateTime.UtcNow;
        DateTime staleCutoffUtc = nowUtc.AddDays(-Math.Max(1, env.DeadFileMinAgeDays));

        var warnings = new List<string>();
        var sizeBuckets = new Dictionary<long, List<(string Path, DateTime LastWriteUtc, bool IsPersonal, string? PhysicalFileId, int LinkCount)>>();
        var hardLinkAliasesByPhysId = new Dictionary<string, List<string>>(StringComparer.OrdinalIgnoreCase);
        var deadCandidates = new List<DeadFileCandidate>();

        bool scanDuplicates = env.IncludeDuplicates;
        bool scanDead = env.IncludeDeadFiles;

        foreach (FileMetadataSnapshot snap in eligibleFiles)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (snap.IsDirectory || snap.IsCloudPlaceholder || snap.ReparseState != ReparsePointState.Normal)
            {
                continue;
            }

            bool isPersonal = ProtectedPathCatalog.IsPersonalPath(snap.CanonicalPath, env);
            if (!string.IsNullOrEmpty(snap.PhysicalFileId))
            {
                if (!hardLinkAliasesByPhysId.TryGetValue(snap.PhysicalFileId, out List<string>? aliases))
                {
                    aliases = [];
                    hardLinkAliasesByPhysId[snap.PhysicalFileId] = aliases;
                }
                aliases.Add(snap.CanonicalPath);
            }

            if (scanDuplicates && snap.LogicalBytes >= env.DuplicateMinBytes && (!isPersonal || env.AllowPersonalContentHashing))
            {
                if (!sizeBuckets.TryGetValue(snap.LogicalBytes, out var list))
                {
                    list = [];
                    sizeBuckets[snap.LogicalBytes] = list;
                }

                // Deduplicate hard links referencing the SAME physical file so aliases are NOT treated as duplicate copies
                bool alreadySamePhysical = !string.IsNullOrEmpty(snap.PhysicalFileId) &&
                                           list.Any(x => string.Equals(x.PhysicalFileId, snap.PhysicalFileId, StringComparison.OrdinalIgnoreCase));
                if (!alreadySamePhysical)
                {
                    list.Add((snap.CanonicalPath, snap.LastWriteTimeUtc, isPersonal, snap.PhysicalFileId, snap.LinkCount));
                }
            }

            if (scanDead)
            {
                TryClassifyDeadFile(
                    snap.CanonicalPath,
                    snap.LogicalBytes,
                    snap.LastWriteTimeUtc,
                    snap.LastAccessTimeUtc,
                    staleCutoffUtc,
                    env.LastBootUpTimeUtc,
                    env.ProgramDataRoot,
                    isPersonal,
                    deadCandidates,
                    snap.PhysicalFileId);
            }
        }

        IReadOnlyList<DuplicateGroup> duplicateGroups = scanDuplicates
            ? await BuildDuplicateGroupsFromPhysAwareBucketsAsync(sizeBuckets, hardLinkAliasesByPhysId, warnings, cancellationToken).ConfigureAwait(false)
            : [];

        IReadOnlyList<ScanCandidateItem> unknownPlugins = DetectUnknownPlugins(env, apps, cancellationToken);

        return new DuplicateAndDeadAnalysisResult(
            DuplicateGroups: duplicateGroups,
            DeadFileCandidates: deadCandidates
                .OrderByDescending(d => d.SizeBytes)
                .ThenBy(d => d.FullPath, StringComparer.OrdinalIgnoreCase)
                .ToArray(),
            UnknownPlugins: unknownPlugins,
            Warnings: warnings);
    }

    private static async Task<IReadOnlyList<DuplicateGroup>> BuildDuplicateGroupsFromPhysAwareBucketsAsync(
        Dictionary<long, List<(string Path, DateTime LastWriteUtc, bool IsPersonal, string? PhysicalFileId, int LinkCount)>> sizeBuckets,
        Dictionary<string, List<string>> hardLinkAliasesByPhysId,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        var groups = new List<DuplicateGroup>();
        int lockedCount = 0;

        foreach ((long size, var candidates) in sizeBuckets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (candidates.Count < 2) continue;

            var partialBuckets = new Dictionary<string, List<(string Path, DateTime LastWriteUtc, bool IsPersonal, string? PhysicalFileId, int LinkCount)>>(StringComparer.Ordinal);
            foreach (var item in candidates)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string? partial = await ComputePartialHashAsync(item.Path, size, cancellationToken).ConfigureAwait(false);
                if (partial == null) { lockedCount++; continue; }
                if (!partialBuckets.TryGetValue(partial, out var b)) { b = []; partialBuckets[partial] = b; }
                b.Add(item);
            }

            foreach (var pBucket in partialBuckets.Values)
            {
                if (pBucket.Count < 2) continue;
                var shaBuckets = new Dictionary<string, List<(string Path, DateTime LastWriteUtc, bool IsPersonal, string? PhysicalFileId, int LinkCount)>>(StringComparer.Ordinal);
                foreach (var item in pBucket)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string? sha = await ComputeFullSha256Async(item.Path, cancellationToken).ConfigureAwait(false);
                    if (sha == null) { lockedCount++; continue; }
                    if (!shaBuckets.TryGetValue(sha, out var b)) { b = []; shaBuckets[sha] = b; }
                    b.Add(item);
                }

                foreach ((string sha256, var matched) in shaBuckets)
                {
                    if (matched.Count < 2) continue;
                    var files = matched
                        .OrderBy(m => m.IsPersonal ? 0 : 1)
                        .ThenBy(m => m.LastWriteUtc)
                        .ThenBy(m => m.Path, StringComparer.OrdinalIgnoreCase)
                        .Select(m =>
                        {
                            IReadOnlyList<string>? aliases = (!string.IsNullOrEmpty(m.PhysicalFileId) &&
                                                              hardLinkAliasesByPhysId.TryGetValue(m.PhysicalFileId, out var a) &&
                                                              a.Count > 1)
                                ? a.Where(p => !string.Equals(p, m.Path, StringComparison.OrdinalIgnoreCase)).ToArray()
                                : null;
                            return new DuplicateFileEntry(m.Path, size, m.LastWriteUtc, m.IsPersonal, m.PhysicalFileId, m.LinkCount, aliases);
                        })
                        .ToArray();

                    long wastedBytes = size * (files.Length - 1);
                    groups.Add(new DuplicateGroup(sha256, size, wastedBytes, files));
                }
            }
        }

        if (lockedCount > 0)
        {
            warnings.Add($"Skipped {lockedCount} locked or unreadable files during duplicate hashing.");
        }

        return groups
            .OrderByDescending(g => g.WastedBytes)
            .ThenByDescending(g => g.FileSizeBytes)
            .ToArray();
    }

    public async Task<DuplicateAndDeadAnalysisResult> AnalyzeAsync(
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        DateTime? utcNowOverride = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(env);
        IReadOnlyList<InstalledSoftwareEntry> apps = installedApps ?? [];
        DateTime nowUtc = utcNowOverride ?? DateTime.UtcNow;

        var warnings = new List<string>();
        var sizeBuckets = new Dictionary<long, List<(string Path, DateTime LastWriteUtc, bool IsPersonal)>>();
        var deadCandidates = new List<DeadFileCandidate>();

        bool scanDuplicates = env.IncludeDuplicates;
        bool scanDead = env.IncludeDeadFiles;

        if (scanDuplicates || scanDead)
        {
            await Task.Run(() =>
            {
                TraverseDriveForFiles(
                    env,
                    apps,
                    nowUtc,
                    scanDuplicates,
                    scanDead,
                    sizeBuckets,
                    deadCandidates,
                    warnings,
                    cancellationToken);
            }, cancellationToken).ConfigureAwait(false);
        }

        IReadOnlyList<DuplicateGroup> duplicateGroups = scanDuplicates
            ? await BuildDuplicateGroupsAsync(sizeBuckets, warnings, cancellationToken).ConfigureAwait(false)
            : [];

        IReadOnlyList<ScanCandidateItem> unknownPlugins = DetectUnknownPlugins(env, apps, cancellationToken);

        return new DuplicateAndDeadAnalysisResult(
            DuplicateGroups: duplicateGroups,
            DeadFileCandidates: deadCandidates
                .OrderByDescending(d => d.SizeBytes)
                .ThenBy(d => d.FullPath, StringComparer.OrdinalIgnoreCase)
                .ToArray(),
            UnknownPlugins: unknownPlugins,
            Warnings: warnings);
    }

    private static void TraverseDriveForFiles(
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> apps,
        DateTime nowUtc,
        bool scanDuplicates,
        bool scanDead,
        Dictionary<long, List<(string Path, DateTime LastWriteUtc, bool IsPersonal)>> sizeBuckets,
        List<DeadFileCandidate> deadCandidates,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        string targetRoot = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot);
        if (string.IsNullOrEmpty(targetRoot))
        {
            return;
        }

        ProtectedPathSet protectedSet = ProtectedPathCatalog.Build(env, apps);
        DateTime staleCutoffUtc = nowUtc.AddDays(-Math.Max(1, env.DeadFileMinAgeDays));
        int accessDeniedCount = 0;

        var stack = new Stack<string>();
        stack.Push(targetRoot);

        while (stack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string currentDir = stack.Pop();
            string longDir = ProtectedPathCatalog.ToLongIoPath(currentDir);

            IEnumerable<string> subDirs;
            try
            {
                subDirs = Directory.EnumerateDirectories(longDir);
            }
            catch (UnauthorizedAccessException)
            {
                accessDeniedCount++;
                continue;
            }
            catch (Exception)
            {
                continue;
            }

            foreach (string rawSubDir in subDirs)
            {
                cancellationToken.ThrowIfCancellationRequested();

                string subDir = ProtectedPathCatalog.CanonicalizePath(rawSubDir);
                if (string.IsNullOrEmpty(subDir))
                {
                    continue;
                }

                if (IsReparsePointSafe(rawSubDir))
                {
                    continue;
                }

                string folderName = Path.GetFileName(subDir);
                if (string.Equals(currentDir, targetRoot, StringComparison.OrdinalIgnoreCase) &&
                    IgnoredTopLevelSystemFolders.Contains(folderName))
                {
                    continue;
                }

                if (ShouldSkipSubtreeForFileHeuristics(subDir, env, apps, protectedSet))
                {
                    continue;
                }

                stack.Push(subDir);
            }

            IEnumerable<string> files;
            try
            {
                files = Directory.EnumerateFiles(longDir);
            }
            catch (UnauthorizedAccessException)
            {
                accessDeniedCount++;
                continue;
            }
            catch (Exception)
            {
                continue;
            }

            foreach (string rawFile in files)
            {
                cancellationToken.ThrowIfCancellationRequested();

                if (IsReparsePointSafe(rawFile))
                {
                    continue;
                }

                string canonicalFile = ProtectedPathCatalog.CanonicalizePath(rawFile);
                if (string.IsNullOrEmpty(canonicalFile))
                {
                    continue;
                }

                FileInfo info;
                long length;
                DateTime lastWriteUtc;
                DateTime lastAccessUtc;
                try
                {
                    info = new FileInfo(rawFile);
                    length = info.Length;
                    lastWriteUtc = info.LastWriteTimeUtc;
                    lastAccessUtc = info.LastAccessTimeUtc;
                }
                catch
                {
                    continue;
                }

                bool isPersonal = ProtectedPathCatalog.IsPersonalPath(canonicalFile, env);

                if (scanDuplicates && length >= env.DuplicateMinBytes)
                {
                    if (!sizeBuckets.TryGetValue(length, out var list))
                    {
                        list = new List<(string, DateTime, bool)>();
                        sizeBuckets[length] = list;
                    }

                    list.Add((canonicalFile, lastWriteUtc, isPersonal));
                }

                if (scanDead)
                {
                    TryClassifyDeadFile(
                        canonicalFile,
                        length,
                        lastWriteUtc,
                        lastAccessUtc,
                        staleCutoffUtc,
                        env.LastBootUpTimeUtc,
                        env.ProgramDataRoot,
                        isPersonal,
                        deadCandidates);
                }
            }
        }

        if (accessDeniedCount > 0)
        {
            warnings.Add($"Skipped {accessDeniedCount} inaccessible directories while scanning for duplicate/dead files.");
        }
    }

    private static bool ShouldSkipSubtreeForFileHeuristics(
        string normalizedDir,
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> apps,
        ProtectedPathSet protectedSet)
    {
        if (ProtectedPathCatalog.IsProtectedBrowserStatePath(normalizedDir) ||
            ProtectedPathCatalog.IsProtectedIdeDynamicCachePath(normalizedDir, env))
        {
            return true;
        }

        // Skip OS critical, Program Files, Package Cache, Defender, and registered InstallLocations,
        // while allowing personal paths to be inspected read-only (non-deletable) unless excluded elsewhere.
        string targetDrive = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot);
        string sysDrive = ProtectedPathCatalog.CanonicalizePath(env.SystemDriveRoot);

        if (ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, env.WindowsRoot))
        {
            return true;
        }

        foreach (string drive in new[] { sysDrive, targetDrive }.Where(d => !string.IsNullOrEmpty(d)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            if (ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, Path.Combine(drive, "Windows")) ||
                ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, Path.Combine(drive, "Program Files")) ||
                ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, Path.Combine(drive, "Program Files (x86)")) ||
                ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, Path.Combine(drive, "AMD")) ||
                ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, Path.Combine(drive, "leidian")))
            {
                return true;
            }
        }

        string progData = ProtectedPathCatalog.CanonicalizePath(env.ProgramDataRoot);
        if (!string.IsNullOrEmpty(progData))
        {
            if (ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, Path.Combine(progData, "Package Cache")) ||
                ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, Path.Combine(progData, "Microsoft", "Windows Defender")) ||
                ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, Path.Combine(progData, "Kaspersky Lab")) ||
                ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, Path.Combine(progData, "LGHUB", "depots")))
            {
                return true;
            }
        }

        if (ProtectedPathCatalog.IsProtectedInstallLocation(normalizedDir, apps, env, out _))
        {
            return true;
        }

        // Skip known non-personal recursive subtrees (such as pnpm\store, office6\backup, etc.)
        foreach (string subtree in protectedSet.RecursiveProtectedSubtrees)
        {
            if (!ProtectedPathCatalog.IsPersonalPath(subtree, env) &&
                ProtectedPathCatalog.IsEqualOrDescendant(normalizedDir, subtree))
            {
                return true;
            }
        }

        return false;
    }

    private static void TryClassifyDeadFile(
        string canonicalFile,
        long length,
        DateTime lastWriteUtc,
        DateTime lastAccessUtc,
        DateTime staleCutoffUtc,
        DateTime lastBootUtc,
        string programDataRoot,
        bool isPersonal,
        List<DeadFileCandidate> deadCandidates,
        string? physicalFileId = null)
    {
        string ext = Path.GetExtension(canonicalFile);
        bool isReadOnlyAsset = ReadOnlyAssetPolicy.IsProtectedReadOnlyAssetFile(canonicalFile, length);
        bool isDeletable = !isPersonal && !isReadOnlyAsset;

        string boostRoot = ProtectedPathCatalog.CanonicalizePath(Path.Combine(programDataRoot, "boost_interprocess"));
        if (!string.IsNullOrEmpty(boostRoot) &&
            ProtectedPathCatalog.IsEqualOrDescendant(canonicalFile, boostRoot) &&
            lastWriteUtc < lastBootUtc)
        {
            deadCandidates.Add(new DeadFileCandidate(
                FullPath: canonicalFile,
                SizeBytes: length,
                LastWriteTimeUtc: lastWriteUtc,
                LastAccessTimeUtc: lastAccessUtc,
                Reason: "boost_interprocess file older than OS LastBootUpTime",
                IsDeletable: isDeletable,
                PhysicalFileId: physicalFileId));
            return;
        }

        if (TempDumpLogExtensions.Contains(ext) && lastWriteUtc <= staleCutoffUtc)
        {
            deadCandidates.Add(new DeadFileCandidate(
                FullPath: canonicalFile,
                SizeBytes: length,
                LastWriteTimeUtc: lastWriteUtc,
                LastAccessTimeUtc: lastAccessUtc,
                Reason: $"Stale {ext.ToLowerInvariant()} file untouched since {lastWriteUtc:yyyy-MM-dd}",
                IsDeletable: isDeletable,
                PhysicalFileId: physicalFileId));
            return;
        }

        if (InstallerArchiveExtensions.Contains(ext) &&
            length > OrphanInstallerMinBytes &&
            lastWriteUtc <= staleCutoffUtc)
        {
            deadCandidates.Add(new DeadFileCandidate(
                FullPath: canonicalFile,
                SizeBytes: length,
                LastWriteTimeUtc: lastWriteUtc,
                LastAccessTimeUtc: lastAccessUtc,
                Reason: $"Large orphaned {ext.ToLowerInvariant()} (>50 MB) untouched since {lastWriteUtc:yyyy-MM-dd}",
                IsDeletable: isDeletable,
                CategoryTag: "OrphanInstaller",
                PhysicalFileId: physicalFileId));
            return;
        }

        if (ext is ".crdownload" or ".part" or ".download" or ".!ut" or ".aria2")
        {
            bool isActive = lastWriteUtc > nowUtcSafe(lastWriteUtc).AddDays(-2);
            deadCandidates.Add(new DeadFileCandidate(
                FullPath: canonicalFile,
                SizeBytes: length,
                LastWriteTimeUtc: lastWriteUtc,
                LastAccessTimeUtc: lastAccessUtc,
                Reason: isActive ? $"未完成下载分片（近期活跃，正在写入或暂停中）" : $"孤立未完成下载分片 ({ext.ToLowerInvariant()})，最后修改 {lastWriteUtc:yyyy-MM-dd}",
                IsDeletable: false, // Read-only until technician verifies download manager state
                IsActiveOrGrowing: isActive,
                CategoryTag: "PartialDownload",
                PhysicalFileId: physicalFileId));
        }
    }

    private static DateTime nowUtcSafe(DateTime fallback) => DateTime.UtcNow > fallback ? DateTime.UtcNow : fallback;

    private static async Task<IReadOnlyList<DuplicateGroup>> BuildDuplicateGroupsAsync(
        Dictionary<long, List<(string Path, DateTime LastWriteUtc, bool IsPersonal)>> sizeBuckets,
        List<string> warnings,
        CancellationToken cancellationToken)
    {
        var groups = new List<DuplicateGroup>();
        int lockedCount = 0;

        foreach ((long size, List<(string Path, DateTime LastWriteUtc, bool IsPersonal)> candidates) in sizeBuckets)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (candidates.Count < 2)
            {
                continue;
            }

            // Stage 2: 64 KB head + 64 KB tail partial hash
            var partialBuckets = new Dictionary<string, List<(string Path, DateTime LastWriteUtc, bool IsPersonal)>>(StringComparer.Ordinal);
            foreach (var item in candidates)
            {
                cancellationToken.ThrowIfCancellationRequested();
                string? partialHash = await ComputePartialHashAsync(item.Path, size, cancellationToken).ConfigureAwait(false);
                if (partialHash == null)
                {
                    lockedCount++;
                    continue;
                }

                if (!partialBuckets.TryGetValue(partialHash, out var bucket))
                {
                    bucket = new List<(string, DateTime, bool)>();
                    partialBuckets[partialHash] = bucket;
                }

                bucket.Add(item);
            }

            // Stage 3: Full SHA256
            foreach (var partialBucket in partialBuckets.Values)
            {
                if (partialBucket.Count < 2)
                {
                    continue;
                }

                var shaBuckets = new Dictionary<string, List<(string Path, DateTime LastWriteUtc, bool IsPersonal)>>(StringComparer.Ordinal);
                foreach (var item in partialBucket)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string? fullHash = await ComputeFullSha256Async(item.Path, cancellationToken).ConfigureAwait(false);
                    if (fullHash == null)
                    {
                        lockedCount++;
                        continue;
                    }

                    if (!shaBuckets.TryGetValue(fullHash, out var bucket))
                    {
                        bucket = new List<(string, DateTime, bool)>();
                        shaBuckets[fullHash] = bucket;
                    }

                    bucket.Add(item);
                }

                foreach ((string sha256, var matched) in shaBuckets)
                {
                    if (matched.Count < 2)
                    {
                        continue;
                    }

                    var files = matched
                        .OrderBy(m => m.IsPersonal ? 0 : 1) // Keep personal or oldest first as reference
                        .ThenBy(m => m.LastWriteUtc)
                        .ThenBy(m => m.Path, StringComparer.OrdinalIgnoreCase)
                        .Select(m => new DuplicateFileEntry(m.Path, size, m.LastWriteUtc, m.IsPersonal))
                        .ToArray();

                    long wastedBytes = size * (files.Length - 1);
                    groups.Add(new DuplicateGroup(sha256, size, wastedBytes, files));
                }
            }
        }

        if (lockedCount > 0)
        {
            warnings.Add($"Skipped {lockedCount} locked or unreadable files during duplicate hashing.");
        }

        return groups
            .OrderByDescending(g => g.WastedBytes)
            .ThenByDescending(g => g.FileSizeBytes)
            .ToArray();
    }

    public static async Task<string?> ComputePartialHashAsync(
        string filePath,
        long fileSize,
        CancellationToken cancellationToken)
    {
        try
        {
            string longPath = ProtectedPathCatalog.ToLongIoPath(filePath);
            await using var fs = new FileStream(
                longPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: PartialChunkBytes,
                useAsync: true);

            using var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA256);
            byte[] buffer = new byte[PartialChunkBytes];

            if (fileSize <= PartialChunkBytes * 3L)
            {
                int read;
                while ((read = await fs.ReadAsync(buffer.AsMemory(0, buffer.Length), cancellationToken).ConfigureAwait(false)) > 0)
                {
                    sha.AppendData(buffer, 0, read);
                }
            }
            else
            {
                // 3-point sample: head 64 KiB + middle 64 KiB + tail 64 KiB
                int headRemaining = PartialChunkBytes;
                while (headRemaining > 0)
                {
                    int read = await fs.ReadAsync(buffer.AsMemory(0, headRemaining), cancellationToken).ConfigureAwait(false);
                    if (read == 0) break;
                    sha.AppendData(buffer, 0, read);
                    headRemaining -= read;
                }

                long midOffset = Math.Max(0L, (fileSize - PartialChunkBytes) / 2L);
                fs.Seek(midOffset, SeekOrigin.Begin);
                int midRemaining = PartialChunkBytes;
                while (midRemaining > 0)
                {
                    int read = await fs.ReadAsync(buffer.AsMemory(0, midRemaining), cancellationToken).ConfigureAwait(false);
                    if (read == 0) break;
                    sha.AppendData(buffer, 0, read);
                    midRemaining -= read;
                }

                fs.Seek(-PartialChunkBytes, SeekOrigin.End);
                int tailRemaining = PartialChunkBytes;
                while (tailRemaining > 0)
                {
                    int read = await fs.ReadAsync(buffer.AsMemory(0, tailRemaining), cancellationToken).ConfigureAwait(false);
                    if (read == 0) break;
                    sha.AppendData(buffer, 0, read);
                    tailRemaining -= read;
                }
            }

            return Convert.ToHexString(sha.GetHashAndReset());
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    public static async Task<string?> ComputeFullSha256Async(string filePath, CancellationToken cancellationToken)
    {
        try
        {
            string longPath = ProtectedPathCatalog.ToLongIoPath(filePath);
            await using var fs = new FileStream(
                longPath,
                FileMode.Open,
                FileAccess.Read,
                FileShare.ReadWrite | FileShare.Delete,
                bufferSize: 128 * 1024,
                useAsync: true);

            byte[] hash = await SHA256.HashDataAsync(fs, cancellationToken).ConfigureAwait(false);
            return Convert.ToHexString(hash);
        }
        catch (OperationCanceledException)
        {
            throw;
        }
        catch
        {
            return null;
        }
    }

    public IReadOnlyList<ScanCandidateItem> DetectUnknownPlugins(
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        CancellationToken cancellationToken = default)
    {
        var results = new List<ScanCandidateItem>();
        var seen = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        string targetDrive = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot);

        foreach (string profile in env.UserProfileRoots)
        {
            cancellationToken.ThrowIfCancellationRequested();

            string normProfile = ProtectedPathCatalog.CanonicalizePath(profile);
            if (string.IsNullOrEmpty(normProfile) ||
                !ProtectedPathCatalog.IsEqualOrDescendant(normProfile, targetDrive))
            {
                continue;
            }

            // 1. AppData\Roaming\*\Plugins & AppData\Local\*\Plugins
            foreach (string appSub in new[] { "Roaming", "Local" })
            {
                string root = Path.Combine(normProfile, "AppData", appSub);
                ScanVendorSubfoldersForNamedDir(root, "Plugins", env, installedApps, seen, results, cancellationToken);
                ScanVendorSubfoldersForNamedDir(root, "Extensions", env, installedApps, seen, results, cancellationToken);
            }

            // 2. xwechat\xplugin\Plugins\* (not covered by FinderLive/XFilesOfficeReader version rules)
            string xpluginDir = ProtectedPathCatalog.CanonicalizePath(
                Path.Combine(normProfile, "AppData", "Roaming", "Tencent", "xwechat", "xplugin", "Plugins"));
            ScanDirectChildrenAsUnknownPlugins(xpluginDir, env, installedApps, seen, results, cancellationToken);

            // 3. Adobe\UXP (and Adobe\UXP\Plugins)
            string adobeUxp = ProtectedPathCatalog.CanonicalizePath(
                Path.Combine(normProfile, "AppData", "Roaming", "Adobe", "UXP"));
            TryAddUnknownPluginCandidate(adobeUxp, "Adobe UXP 插件目录", env, installedApps, seen, results);
        }

        return results
            .OrderByDescending(r => r.EstimatedBytes)
            .ThenBy(r => r.TargetPath, StringComparer.OrdinalIgnoreCase)
            .ToArray();
    }

    private static void ScanVendorSubfoldersForNamedDir(
        string appDataRoot,
        string targetChildName,
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> apps,
        HashSet<string> seen,
        List<ScanCandidateItem> results,
        CancellationToken cancellationToken)
    {
        string longRoot = ProtectedPathCatalog.ToLongIoPath(appDataRoot);
        if (!Directory.Exists(longRoot))
        {
            return;
        }

        IEnumerable<string> vendorDirs;
        try
        {
            vendorDirs = Directory.EnumerateDirectories(longRoot);
        }
        catch
        {
            return;
        }

        foreach (string vendorDir in vendorDirs)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (IsReparsePointSafe(vendorDir))
            {
                continue;
            }

            string candidate = ProtectedPathCatalog.CanonicalizePath(Path.Combine(vendorDir, targetChildName));
            if (string.IsNullOrEmpty(candidate))
            {
                continue;
            }

            string vendorName = Path.GetFileName(ProtectedPathCatalog.CanonicalizePath(vendorDir));
            TryAddUnknownPluginCandidate(
                candidate,
                $"未识别插件目录 ({vendorName}\\{targetChildName})",
                env,
                apps,
                seen,
                results);
        }
    }

    private static void ScanDirectChildrenAsUnknownPlugins(
        string pluginsRoot,
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> apps,
        HashSet<string> seen,
        List<ScanCandidateItem> results,
        CancellationToken cancellationToken)
    {
        string longRoot = ProtectedPathCatalog.ToLongIoPath(pluginsRoot);
        if (!Directory.Exists(longRoot))
        {
            return;
        }

        IEnumerable<string> children;
        try
        {
            children = Directory.EnumerateDirectories(longRoot);
        }
        catch
        {
            return;
        }

        foreach (string child in children)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (IsReparsePointSafe(child))
            {
                continue;
            }

            string normChild = ProtectedPathCatalog.CanonicalizePath(child);
            string pluginName = Path.GetFileName(normChild);

            // Skip plugins that already have explicit versioned rules under xwechat\xplugin\Plugins
            if (string.Equals(pluginName, "FinderLive", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(pluginName, "XFilesOfficeReader", StringComparison.OrdinalIgnoreCase))
            {
                continue;
            }

            TryAddUnknownPluginCandidate(
                normChild,
                $"未知 xplugin 插件 ({pluginName})",
                env,
                apps,
                seen,
                results);
        }
    }

    private static void TryAddUnknownPluginCandidate(
        string candidatePath,
        string displayName,
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> apps,
        HashSet<string> seen,
        List<ScanCandidateItem> results)
    {
        string norm = ProtectedPathCatalog.CanonicalizePath(candidatePath);
        if (string.IsNullOrEmpty(norm) || !seen.Add(norm))
        {
            return;
        }

        string longPath = ProtectedPathCatalog.ToLongIoPath(norm);
        if (!Directory.Exists(longPath) || IsReparsePointSafe(longPath))
        {
            return;
        }

        if (CleanupRuleCatalog.FindMatchingRule(norm, env) != null)
        {
            return;
        }

        if (ProtectedPathCatalog.IsPersonalPath(norm, env) ||
            ProtectedPathCatalog.IsProtectedBrowserStatePath(norm) ||
            ProtectedPathCatalog.IsProtectedIdeDynamicCachePath(norm, env) ||
            ProtectedPathCatalog.IsSecurityOrCoreSoftware(Path.GetFileName(norm), null, norm) ||
            ProtectedPathCatalog.IsProtectedInstallLocation(norm, apps, env, out _))
        {
            return;
        }

        long bytes = ComputeDirectorySizeSafe(norm);
        if (bytes <= 0)
        {
            return;
        }

        results.Add(new ScanCandidateItem(
            Id: $"unknown-plugin:{norm.ToLowerInvariant()}",
            Origin: TargetOrigin.ManualHeuristicCandidate,
            Kind: TargetKind.DirectoryContents,
            SpecialHandler: SpecialHandlerKind.None,
            Tier: RiskTier.L2_SystemOrConfirm,
            Category: "UnknownPlugin",
            DisplayName: displayName,
            TargetPath: norm,
            FilePattern: null,
            EstimatedBytes: bytes,
            IsSelectedByDefault: false,
            RequiresExplicitSelection: true,
            IsDeletable: true,
            RequiresElevation: false,
            RemoveContainerIfEmpty: false,
            Evidence: "Heuristic plugin/extension folder not covered by built-in safe/versioned catalog rules",
            StatusNote: "需人工确认（默认不勾选，建议移至回收站）"));
    }

    internal static long ComputeDirectorySizeSafe(string directoryPath)
    {
        long total = 0L;
        var stack = new Stack<string>();
        stack.Push(ProtectedPathCatalog.CanonicalizePath(directoryPath));

        while (stack.Count > 0)
        {
            string dir = stack.Pop();
            if (string.IsNullOrEmpty(dir))
            {
                continue;
            }

            string longDir = ProtectedPathCatalog.ToLongIoPath(dir);
            if (IsReparsePointSafe(longDir))
            {
                continue;
            }

            try
            {
                foreach (string file in Directory.EnumerateFiles(longDir))
                {
                    if (IsReparsePointSafe(file))
                    {
                        continue;
                    }

                    try
                    {
                        total += new FileInfo(file).Length;
                    }
                    catch
                    {
                        // Skip inaccessible file
                    }
                }

                foreach (string sub in Directory.EnumerateDirectories(longDir))
                {
                    if (!IsReparsePointSafe(sub))
                    {
                        stack.Push(ProtectedPathCatalog.CanonicalizePath(sub));
                    }
                }
            }
            catch
            {
                // Skip inaccessible directory
            }
        }

        return total;
    }

    internal static bool IsReparsePointSafe(string path)
    {
        try
        {
            return (File.GetAttributes(path) & FileAttributes.ReparsePoint) != 0;
        }
        catch
        {
            return false;
        }
    }
}
