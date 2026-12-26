using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Rules;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Execution;

public sealed record FileManifestExpansionResult(
    IReadOnlyList<PlannedFileEntry> Files,
    IReadOnlyList<string> PrunedProtectedPaths,
    int SkippedRecentCount,
    int SkippedUnknownOrReparseCount,
    int SkippedInaccessibleCount,
    IReadOnlyList<string> Notes
);

public static class FileManifestExpander
{
    public static FileManifestExpansionResult ExpandAuthorizedFiles(
        ScanCandidateItem item,
        string normalizedTarget,
        DeletionMode effectiveMode,
        CleanupRule? catalogRule,
        IPathGuard pathGuard,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        ScanEnvironmentContext env,
        DateTime nowUtc,
        CancellationToken cancellationToken = default)
    {
        var files = new List<PlannedFileEntry>();
        var pruned = new List<string>();
        var notes = new List<string>();
        int skippedRecent = 0;
        int skippedReparse = 0;
        int skippedInaccessible = 0;

        int minRetentionDays = Math.Max(item.MinimumRetentionDays, catalogRule?.MinRetentionDays ?? 0);
        DateTime? retentionCutoffUtc = minRetentionDays > 0
            ? nowUtc.AddDays(-minRetentionDays)
            : null;
        bool isLogCategory = item.Category.Contains("Log", StringComparison.OrdinalIgnoreCase);
        bool isVerifiedRebuildableCache =
            item.Origin == TargetOrigin.CatalogRule &&
            catalogRule != null &&
            catalogRule.Tier == RiskTier.L1_SafeCleanup &&
            catalogRule.IsRebuildable &&
            !catalogRule.RequiresExplicitSelection;
        var metadataProvider = new WindowsFileMetadataProvider();

        if (item.Kind == TargetKind.SingleFile)
        {
            string longFile = ProtectedPathCatalog.ToLongIoPath(normalizedTarget);
            ReparsePointState rs = PathGuard.GetReparsePointState(longFile);
            if (rs != ReparsePointState.Normal)
            {
                skippedReparse++;
                pruned.Add($"{normalizedTarget} ({rs})");
                return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes);
            }

            if (!File.Exists(longFile))
            {
                return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes);
            }

            // B04: Enforce centralized read-only asset policy at single-file expansion entry
            var roClass = ReadOnlyAssetPolicy.Classify(normalizedTarget, item.EstimatedBytes, isDirectory: false);
            if (roClass.IsReadOnly)
            {
                pruned.Add($"{normalizedTarget} (ReadOnlyAsset:{roClass.Category})");
                return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes);
            }

            try
            {
                var fi = new FileInfo(longFile);
                if (retentionCutoffUtc.HasValue && fi.LastWriteTimeUtc > retentionCutoffUtc.Value)
                {
                    skippedRecent++;
                    notes.Add($"保留期内文件已跳过 (<= {minRetentionDays} 天): {normalizedTarget}");
                    return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes);
                }

                FileMetadataSnapshot? snap = metadataProvider.GetFileMetadata(normalizedTarget, isDirectory: false);
                if (snap?.IsSparse == true || snap?.IsCloudPlaceholder == true)
                {
                    pruned.Add($"{normalizedTarget} (ReadOnlySpecialAttr)");
                    return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes);
                }

                string? partialHash = ComputePartialHashSync(normalizedTarget, fi.Length);
                long allocBytes = snap?.IsAllocatedKnown == true ? snap.AllocatedBytes : fi.Length;

                files.Add(new PlannedFileEntry(
                    CanonicalPath: normalizedTarget,
                    SizeBytes: fi.Length,
                    AllocatedBytes: allocBytes,
                    LastWriteTimeUtc: fi.LastWriteTimeUtc,
                    PhysicalFileId: snap?.PhysicalFileId,
                    LinkCount: snap?.LinkCount ?? 1,
                    RuleId: item.RuleId,
                    OwnerItemId: item.Id,
                    EffectiveMode: effectiveMode,
                    DuplicateGroupId: item.DuplicateGroupId,
                    PartialContentHash: partialHash,
                    IsVerifiedRebuildableCache: isVerifiedRebuildableCache));
            }
            catch (UnauthorizedAccessException)
            {
                skippedInaccessible++;
            }
            catch (IOException)
            {
                skippedInaccessible++;
            }

            return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes);
        }

        string longRoot = ProtectedPathCatalog.ToLongIoPath(normalizedTarget);
        if (!Directory.Exists(longRoot))
        {
            return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes);
        }

        ProtectedPathSet protectedSet = ProtectedPathCatalog.Build(env, installedApps);
        bool isExplicitSubException = catalogRule?.IsExplicitSubException == true &&
                                      ProtectedPathCatalog.MatchesExplicitSubException(normalizedTarget, env);
        bool isBoostInterprocess = string.Equals(item.RuleId, CleanupRuleCatalog.BoostInterprocessRuleId, StringComparison.OrdinalIgnoreCase);

        var rawMatchedFiles = new List<(string CanonicalPath, long SizeBytes, DateTime LastWriteUtc)>();
        var stack = new Stack<string>();
        stack.Push(normalizedTarget);

        while (stack.Count > 0)
        {
            cancellationToken.ThrowIfCancellationRequested();
            string currDir = stack.Pop();
            string longCurrDir = ProtectedPathCatalog.ToLongIoPath(currDir);

            ReparsePointState dirReparse = PathGuard.GetReparsePointState(longCurrDir);
            if (dirReparse != ReparsePointState.Normal)
            {
                skippedReparse++;
                pruned.Add($"{currDir} ({dirReparse})");
                continue;
            }

            if (IsExcludedOrProtectedForPruning(currDir, isExplicitSubException, env, installedApps, protectedSet, out string? pruneReason))
            {
                pruned.Add($"{currDir} ({pruneReason})");
                continue;
            }

            // Enumerate subdirectories with MoveNext-safe exception handling
            try
            {
                using IEnumerator<string> dirEnum = Directory.EnumerateDirectories(longCurrDir).GetEnumerator();
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string rawSub;
                    try
                    {
                        if (!dirEnum.MoveNext()) break;
                        rawSub = dirEnum.Current;
                    }
                    catch (OperationCanceledException) { throw; }
                    catch (UnauthorizedAccessException)
                    {
                        skippedInaccessible++;
                        break;
                    }
                    catch (IOException)
                    {
                        skippedInaccessible++;
                        break;
                    }

                    string normSub = ProtectedPathCatalog.CanonicalizePath(rawSub);
                    if (string.IsNullOrEmpty(normSub)) continue;

                    ReparsePointState subReparse = PathGuard.GetReparsePointState(rawSub);
                    if (subReparse != ReparsePointState.Normal)
                    {
                        skippedReparse++;
                        pruned.Add($"{normSub} ({subReparse})");
                        continue;
                    }

                    if (isBoostInterprocess && string.Equals(currDir, normalizedTarget, StringComparison.OrdinalIgnoreCase))
                    {
                        try
                        {
                            if (Directory.GetLastWriteTimeUtc(rawSub) >= env.LastBootUpTimeUtc)
                            {
                                skippedRecent++;
                                continue;
                            }
                        }
                        catch
                        {
                            skippedInaccessible++;
                            continue;
                        }
                    }

                    if (IsExcludedOrProtectedForPruning(normSub, isExplicitSubException, env, installedApps, protectedSet, out string? subPruneReason))
                    {
                        pruned.Add($"{normSub} ({subPruneReason})");
                        continue;
                    }

                    stack.Push(normSub);
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (UnauthorizedAccessException) { skippedInaccessible++; }
            catch (IOException) { skippedInaccessible++; }

            // Enumerate files in current authorized directory
            try
            {
                IEnumerable<string> enumSrc = string.IsNullOrWhiteSpace(item.FilePattern)
                    ? Directory.EnumerateFiles(longCurrDir)
                    : Directory.EnumerateFiles(longCurrDir, item.FilePattern);

                using IEnumerator<string> fileEnum = enumSrc.GetEnumerator();
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    string rawFile;
                    try
                    {
                        if (!fileEnum.MoveNext()) break;
                        rawFile = fileEnum.Current;
                    }
                    catch (OperationCanceledException) { throw; }
                    catch (UnauthorizedAccessException)
                    {
                        skippedInaccessible++;
                        break;
                    }
                    catch (IOException)
                    {
                        skippedInaccessible++;
                        break;
                    }

                    string normFile = ProtectedPathCatalog.CanonicalizePath(rawFile);
                    if (string.IsNullOrEmpty(normFile)) continue;

                    ReparsePointState fileReparse = PathGuard.GetReparsePointState(rawFile);
                    if (fileReparse != ReparsePointState.Normal)
                    {
                        skippedReparse++;
                        pruned.Add($"{normFile} ({fileReparse})");
                        continue;
                    }

                    if (IsExcludedOrProtectedForPruning(normFile, isExplicitSubException, env, installedApps, protectedSet, out string? filePruneReason))
                    {
                        pruned.Add($"{normFile} ({filePruneReason})");
                        continue;
                    }

                    try
                    {
                        var fi = new FileInfo(rawFile);
                        if (isBoostInterprocess &&
                            string.Equals(currDir, normalizedTarget, StringComparison.OrdinalIgnoreCase) &&
                            fi.LastWriteTimeUtc >= env.LastBootUpTimeUtc)
                        {
                            skippedRecent++;
                            continue;
                        }

                        rawMatchedFiles.Add((normFile, fi.Length, fi.LastWriteTimeUtc));
                    }
                    catch (UnauthorizedAccessException)
                    {
                        skippedInaccessible++;
                    }
                    catch (IOException)
                    {
                        skippedInaccessible++;
                    }
                }
            }
            catch (OperationCanceledException) { throw; }
            catch (UnauthorizedAccessException) { skippedInaccessible++; }
            catch (IOException) { skippedInaccessible++; }
        }

        // For log categories, always retain the 2 most recently modified log files.
        HashSet<string>? keptRecentLogs = null;
        if (isLogCategory && rawMatchedFiles.Count > 0)
        {
            keptRecentLogs = rawMatchedFiles
                .OrderByDescending(f => f.LastWriteUtc)
                .Take(2)
                .Select(f => f.CanonicalPath)
                .ToHashSet(StringComparer.OrdinalIgnoreCase);
        }

        foreach ((string canonicalPath, long sizeBytes, DateTime lastWriteUtc) in rawMatchedFiles)
        {
            if (keptRecentLogs != null && keptRecentLogs.Contains(canonicalPath))
            {
                skippedRecent++;
                continue;
            }

            if (retentionCutoffUtc.HasValue && lastWriteUtc > retentionCutoffUtc.Value)
            {
                skippedRecent++;
                continue;
            }

            // Secondary fail-closed drive, exclusion, and read-only asset check
            string normTargetDrive = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot);
            if (!ProtectedPathCatalog.IsEqualOrDescendant(canonicalPath, normTargetDrive))
            {
                pruned.Add($"{canonicalPath} (WrongDrive)");
                continue;
            }

            var fileRo = ReadOnlyAssetPolicy.Classify(canonicalPath, sizeBytes, isDirectory: false);
            if (fileRo.IsReadOnly)
            {
                pruned.Add($"{canonicalPath} (ReadOnlyAsset:{fileRo.Category})");
                continue;
            }

            FileMetadataSnapshot? snap = metadataProvider.GetFileMetadata(canonicalPath, isDirectory: false);
            if (snap?.IsCloudPlaceholder == true || snap?.IsSparse == true)
            {
                pruned.Add($"{canonicalPath} (ReadOnlySpecialAttr)");
                continue;
            }

            string? partialHash = ComputePartialHashSync(canonicalPath, sizeBytes);
            long allocBytes = snap?.IsAllocatedKnown == true ? snap.AllocatedBytes : sizeBytes;

            files.Add(new PlannedFileEntry(
                CanonicalPath: canonicalPath,
                SizeBytes: sizeBytes,
                AllocatedBytes: allocBytes,
                LastWriteTimeUtc: lastWriteUtc,
                PhysicalFileId: snap?.PhysicalFileId,
                LinkCount: snap?.LinkCount ?? 1,
                RuleId: item.RuleId,
                OwnerItemId: item.Id,
                EffectiveMode: effectiveMode,
                DuplicateGroupId: item.DuplicateGroupId,
                PartialContentHash: partialHash,
                IsVerifiedRebuildableCache: isVerifiedRebuildableCache));
        }

        if (pruned.Count > 0)
        {
            notes.Add($"已剪枝 {pruned.Count} 个受保护/重解析/排除子项，未进入操作队列。");
        }

        if (skippedRecent > 0)
        {
            notes.Add($"已跳过 {skippedRecent} 个保留期内或最新轮转文件。");
        }

        return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes);
    }

    public static string? ComputePartialHashSync(string canonicalPath, long fileSize)
    {
        try
        {
            return Analyzers.DuplicateAndDeadFileAnalyzer
                .ComputePartialHashAsync(canonicalPath, fileSize, CancellationToken.None)
                .GetAwaiter().GetResult();
        }
        catch
        {
            return null;
        }
    }

    public static string? ComputeFullSha256Sync(string canonicalPath)
    {
        try
        {
            return Analyzers.DuplicateAndDeadFileAnalyzer
                .ComputeFullSha256Async(canonicalPath, CancellationToken.None)
                .GetAwaiter().GetResult();
        }
        catch
        {
            return null;
        }
    }

    public static bool IsExcludedOrProtectedForPruning(
        string normalizedPath,
        bool isExplicitSubException,
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> apps,
        ProtectedPathSet protectedSet,
        out string? reason)
    {
        reason = null;
        if (string.IsNullOrEmpty(normalizedPath))
        {
            reason = "InvalidPath";
            return true;
        }

        // User exclusions always win
        if (env.ExcludedPaths != null)
        {
            foreach (string rawEx in env.ExcludedPaths)
            {
                string ex = ProtectedPathCatalog.CanonicalizePath(rawEx);
                if (!string.IsNullOrEmpty(ex) && ProtectedPathCatalog.IsEqualOrDescendant(normalizedPath, ex))
                {
                    reason = "ExcludedByUser";
                    return true;
                }
            }
        }

        if (ProtectedPathCatalog.IsPersonalPath(normalizedPath, env))
        {
            reason = "ProtectedPersonalPath";
            return true;
        }

        if (ProtectedPathCatalog.IsProtectedBrowserStatePath(normalizedPath))
        {
            reason = "ProtectedBrowserState";
            return true;
        }

        if (ProtectedPathCatalog.IsProtectedIdeDynamicCachePath(normalizedPath, env))
        {
            reason = "ProtectedIdeCache";
            return true;
        }

        foreach (string subtree in protectedSet.RecursiveProtectedSubtrees)
        {
            if (isExplicitSubException &&
                (subtree.EndsWith(@"\pnpm\store", StringComparison.OrdinalIgnoreCase) ||
                 subtree.EndsWith(@"\Doubao\User Data\sandbox_runtime", StringComparison.OrdinalIgnoreCase) ||
                 subtree.EndsWith(@"\Doubao\User Data\pip_runtime", StringComparison.OrdinalIgnoreCase)))
            {
                continue;
            }

            if (ProtectedPathCatalog.IsEqualOrDescendant(normalizedPath, subtree))
            {
                reason = "ProtectedSubtree";
                return true;
            }
        }

        if (!isExplicitSubException && ProtectedPathCatalog.IsProtectedInstallLocation(normalizedPath, apps, env, out string? appName))
        {
            reason = $"InstallLocation:{appName}";
            return true;
        }

        return false;
    }
}

public sealed record UnifiedSelectionSummary(
    int SelectedCandidateCount,
    int UniqueFileEntityCount,
    long UniqueLogicalBytes,
    int RecommendedCount,
    int ManualConfirmCount,
    int BlockedByRetainedCopyCount,
    int ExcludedCount
);

public sealed class UnifiedSelectionStore
{
    private readonly HashSet<string> _selectedEntityKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _excludedPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<string>> _dupGroupEntityKeys = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _dupGroupRetainedEntity = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _candidateToEntityKey = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, long> _entityLogicalBytes = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _entityPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _entityToDupGroup = new(StringComparer.OrdinalIgnoreCase);
    private readonly HashSet<string> _hardLinkDuplicateAliases = new(StringComparer.OrdinalIgnoreCase);

    public ScanSessionInfo? ActiveSession { get; private set; }
    public string? LastInvalidationReason { get; private set; }
    public IReadOnlyCollection<string> ExcludedPaths => _excludedPaths;

    public void BindSession(ScanSessionInfo session, IReadOnlyList<ScanCandidateItem> candidates, IReadOnlyList<DuplicateGroup>? duplicateGroups = null)
    {
        ArgumentNullException.ThrowIfNull(session);
        ClearAllState();
        ActiveSession = session;
        LastInvalidationReason = null;

        // Register duplicate groups first so physical-file identity & retained copy are locked across all views
        if (duplicateGroups != null)
        {
            foreach (DuplicateGroup group in duplicateGroups)
            {
                string groupKey = group.Sha256;
                var uniquePhysicalKeys = new List<string>();
                var seenPhysical = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (DuplicateFileEntry file in group.Files)
                {
                    string normPath = ProtectedPathCatalog.CanonicalizePath(file.FullPath);
                    string entityKey = ResolveEntityKey(normPath, file.PhysicalFileId);
                    _entityLogicalBytes[entityKey] = Math.Max(0L, file.SizeBytes);
                    _entityPath.TryAdd(entityKey, normPath);
                    _entityToDupGroup[entityKey] = groupKey;

                    if (!seenPhysical.Add(entityKey))
                    {
                        _hardLinkDuplicateAliases.Add(normPath);
                        continue;
                    }

                    uniquePhysicalKeys.Add(entityKey);
                }

                if (uniquePhysicalKeys.Count > 0)
                {
                    _dupGroupEntityKeys[groupKey] = uniquePhysicalKeys;
                    // Default retain first entry (personal/oldest sorted by analyzer)
                    _dupGroupRetainedEntity[groupKey] = uniquePhysicalKeys[0];
                }
            }
        }

        foreach (ScanCandidateItem c in candidates)
        {
            string normPath = ProtectedPathCatalog.CanonicalizePath(c.TargetPath);
            string entityKey = !string.IsNullOrWhiteSpace(c.InventoryKey)
                ? c.InventoryKey!
                : ResolveEntityKey(normPath, null);

            _candidateToEntityKey[c.Id] = entityKey;
            if (!_entityLogicalBytes.ContainsKey(entityKey))
            {
                _entityLogicalBytes[entityKey] = Math.Max(0L, c.EstimatedBytes);
            }
            _entityPath.TryAdd(entityKey, normPath);

            if (c.IsDeletable && c.IsSelectedByDefault && !c.RequiresExplicitSelection && !IsExcluded(normPath) && !IsRetainedEntity(entityKey))
            {
                _selectedEntityKeys.Add(entityKey);
            }
        }
    }

    public void Invalidate(string reason)
    {
        ClearAllState();
        ActiveSession = null;
        LastInvalidationReason = reason;
    }

    public bool IsExcluded(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string norm = ProtectedPathCatalog.CanonicalizePath(path);
        foreach (string ex in _excludedPaths)
        {
            if (ProtectedPathCatalog.IsEqualOrDescendant(norm, ex))
            {
                return true;
            }
        }
        return false;
    }

    public void AddExclusion(string path)
    {
        string norm = ProtectedPathCatalog.CanonicalizePath(path);
        if (string.IsNullOrEmpty(norm)) return;
        _excludedPaths.Add(norm);

        // Deselect any currently selected entities covered by this exclusion
        var toRemove = _selectedEntityKeys
            .Where(k => _entityPath.TryGetValue(k, out string? p) && ProtectedPathCatalog.IsEqualOrDescendant(p, norm))
            .ToArray();
        foreach (string key in toRemove)
        {
            _selectedEntityKeys.Remove(key);
        }
    }

    public void RemoveExclusion(string path)
    {
        string norm = ProtectedPathCatalog.CanonicalizePath(path);
        _excludedPaths.Remove(norm);
    }

    public void ClearExclusions() => _excludedPaths.Clear();

    public string GetEntityKey(ScanCandidateItem item)
    {
        if (_candidateToEntityKey.TryGetValue(item.Id, out string? mapped))
        {
            return mapped;
        }

        string normPath = ProtectedPathCatalog.CanonicalizePath(item.TargetPath);
        string key = !string.IsNullOrWhiteSpace(item.InventoryKey) ? item.InventoryKey! : ResolveEntityKey(normPath, null);
        _candidateToEntityKey[item.Id] = key;
        _entityLogicalBytes.TryAdd(key, Math.Max(0L, item.EstimatedBytes));
        _entityPath.TryAdd(key, normPath);
        return key;
    }

    public bool IsRetainedEntity(string entityKey)
    {
        return _entityToDupGroup.TryGetValue(entityKey, out string? groupId) &&
               _dupGroupRetainedEntity.TryGetValue(groupId, out string? retained) &&
               string.Equals(retained, entityKey, StringComparison.OrdinalIgnoreCase);
    }

    public bool IsRetainedCandidate(ScanCandidateItem item) => IsRetainedEntity(GetEntityKey(item));

    public bool TrySetRetainedCopy(string groupId, string newRetainedPath)
    {
        if (!_dupGroupEntityKeys.TryGetValue(groupId, out List<string>? keys))
        {
            return false;
        }

        string norm = ProtectedPathCatalog.CanonicalizePath(newRetainedPath);
        string? targetKey = keys.FirstOrDefault(k =>
            _entityPath.TryGetValue(k, out string? p) && string.Equals(p, norm, StringComparison.OrdinalIgnoreCase));
        if (targetKey == null)
        {
            return false;
        }

        _dupGroupRetainedEntity[groupId] = targetKey;
        _selectedEntityKeys.Remove(targetKey);
        return true;
    }

    public string? GetRetainedPathForGroup(string groupId)
    {
        if (_dupGroupRetainedEntity.TryGetValue(groupId, out string? key) &&
            _entityPath.TryGetValue(key, out string? path))
        {
            return path;
        }

        return null;
    }

    public bool IsSelected(ScanCandidateItem item)
    {
        string key = GetEntityKey(item);
        return _selectedEntityKeys.Contains(key);
    }

    public bool IsEntitySelected(string entityKey) => _selectedEntityKeys.Contains(entityKey);

    public bool TrySetSelected(ScanCandidateItem item, bool selected, out string? blockReason)
    {
        blockReason = null;
        string key = GetEntityKey(item);
        string normPath = ProtectedPathCatalog.CanonicalizePath(item.TargetPath);

        if (!selected)
        {
            _selectedEntityKeys.Remove(key);
            return true;
        }

        if (!item.IsDeletable || item.Tier is RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden)
        {
            blockReason = "ReadOnlyOrProtected";
            return false;
        }

        if (IsExcluded(normPath))
        {
            blockReason = "ExcludedByUser";
            return false;
        }

        if (_hardLinkDuplicateAliases.Contains(normPath))
        {
            blockReason = "HardLinkAlias";
            return false;
        }

        if (IsRetainedEntity(key))
        {
            blockReason = "RetainedDuplicateCopy";
            return false;
        }

        // Enforce P0-03: never permit selecting ALL physical copies of a duplicate group
        if (_entityToDupGroup.TryGetValue(key, out string? groupId) &&
            _dupGroupEntityKeys.TryGetValue(groupId, out List<string>? groupKeys))
        {
            int alreadySelectedInGroup = groupKeys.Count(k => !string.Equals(k, key, StringComparison.OrdinalIgnoreCase) && _selectedEntityKeys.Contains(k));
            if (alreadySelectedInGroup >= groupKeys.Count - 1)
            {
                blockReason = "MustRetainAtLeastOneCopy";
                return false;
            }
        }

        _selectedEntityKeys.Add(key);
        return true;
    }

    public bool TrySetEntitySelectedByPath(string path, bool selected, out string? blockReason)
    {
        blockReason = null;
        string norm = ProtectedPathCatalog.CanonicalizePath(path);
        string? entityKey = _entityPath.FirstOrDefault(kv => string.Equals(kv.Value, norm, StringComparison.OrdinalIgnoreCase)).Key;
        if (string.IsNullOrEmpty(entityKey))
        {
            entityKey = ResolveEntityKey(norm, null);
            _entityPath[entityKey] = norm;
        }

        if (!selected)
        {
            _selectedEntityKeys.Remove(entityKey);
            return true;
        }

        if (IsExcluded(norm))
        {
            blockReason = "ExcludedByUser";
            return false;
        }

        if (IsRetainedEntity(entityKey))
        {
            blockReason = "RetainedDuplicateCopy";
            return false;
        }

        if (_entityToDupGroup.TryGetValue(entityKey, out string? groupId) &&
            _dupGroupEntityKeys.TryGetValue(groupId, out List<string>? groupKeys))
        {
            int alreadySelectedInGroup = groupKeys.Count(k => !string.Equals(k, entityKey, StringComparison.OrdinalIgnoreCase) && _selectedEntityKeys.Contains(k));
            if (alreadySelectedInGroup >= groupKeys.Count - 1)
            {
                blockReason = "MustRetainAtLeastOneCopy";
                return false;
            }
        }

        _selectedEntityKeys.Add(entityKey);
        return true;
    }

    public void SelectRecommendedOnly(IEnumerable<ScanCandidateItem> allCandidates)
    {
        _selectedEntityKeys.Clear();
        AppendRecommended(allCandidates);
    }

    public void AppendRecommended(IEnumerable<ScanCandidateItem> allCandidates)
    {
        foreach (ScanCandidateItem c in allCandidates)
        {
            if (c.IsDeletable &&
                c.Tier == RiskTier.L1_SafeCleanup &&
                !c.RequiresExplicitSelection &&
                c.IsSelectedByDefault)
            {
                TrySetSelected(c, true, out _);
            }
        }
    }

    public void DeselectAll() => _selectedEntityKeys.Clear();

    public IReadOnlyList<ScanCandidateItem> GetUniqueSelectedCandidates(IEnumerable<ScanCandidateItem> allCandidates)
    {
        var seenEntities = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var result = new List<ScanCandidateItem>();

        foreach (ScanCandidateItem c in allCandidates)
        {
            if (!c.IsDeletable || c.Tier is RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden)
            {
                continue;
            }

            string entityKey = GetEntityKey(c);
            if (!_selectedEntityKeys.Contains(entityKey))
            {
                continue;
            }

            if (IsRetainedEntity(entityKey) || IsExcluded(c.TargetPath))
            {
                continue;
            }

            if (seenEntities.Add(entityKey))
            {
                result.Add(c);
            }
        }

        return result;
    }

    public UnifiedSelectionSummary ComputeSummary(IEnumerable<ScanCandidateItem> allCandidates)
    {
        IReadOnlyList<ScanCandidateItem> uniqueSelected = GetUniqueSelectedCandidates(allCandidates);
        long uniqueBytes = 0L;
        int rec = 0;
        int manual = 0;

        foreach (ScanCandidateItem c in uniqueSelected)
        {
            string key = GetEntityKey(c);
            long b = _entityLogicalBytes.TryGetValue(key, out long known) ? known : Math.Max(0L, c.EstimatedBytes);
            uniqueBytes += Math.Max(0L, b);
            if (c.Tier == RiskTier.L1_SafeCleanup && !c.RequiresExplicitSelection)
                rec++;
            else
                manual++;
        }

        return new UnifiedSelectionSummary(
            SelectedCandidateCount: uniqueSelected.Count,
            UniqueFileEntityCount: _selectedEntityKeys.Count,
            UniqueLogicalBytes: uniqueBytes,
            RecommendedCount: rec,
            ManualConfirmCount: manual,
            BlockedByRetainedCopyCount: _dupGroupRetainedEntity.Count,
            ExcludedCount: _excludedPaths.Count);
    }

    public static string ResolveEntityKey(string canonicalPath, string? physicalFileId)
    {
        if (!string.IsNullOrWhiteSpace(physicalFileId))
        {
            return $"PHY:{physicalFileId.ToUpperInvariant()}";
        }

        return $"PATH:{ProtectedPathCatalog.CanonicalizePath(canonicalPath).ToUpperInvariant()}";
    }

    private void ClearAllState()
    {
        _selectedEntityKeys.Clear();
        _dupGroupEntityKeys.Clear();
        _dupGroupRetainedEntity.Clear();
        _candidateToEntityKey.Clear();
        _entityLogicalBytes.Clear();
        _entityPath.Clear();
        _entityToDupGroup.Clear();
        _hardLinkDuplicateAliases.Clear();
    }
}

public sealed class CleanupPlanBuilder
{
    private readonly IPathGuard _pathGuard;

    public CleanupPlanBuilder(IPathGuard? pathGuard = null)
    {
        _pathGuard = pathGuard ?? new PathGuard();
    }

    public CleanupPlan BuildPlan(
        ScanEnvironmentContext env,
        IReadOnlyList<ScanCandidateItem> selectedItems,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        DeletionMode l1DeletionMode,
        DeletionMode l2DeletionMode,
        bool explicitHighRiskConfirmed,
        ScanSessionInfo? session = null,
        string? activeTargetDriveRoot = null,
        string? activeVolumeId = null,
        IReadOnlyList<DuplicateGroup>? duplicateGroups = null,
        DateTime? utcNowOverride = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(env);
        DateTime nowUtc = utcNowOverride ?? DateTime.UtcNow;
        var warnings = new List<string>();

        string envRoot = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot);
        string effectiveActiveRoot = string.IsNullOrWhiteSpace(activeTargetDriveRoot)
            ? envRoot
            : ProtectedPathCatalog.CanonicalizePath(activeTargetDriveRoot);
        string? effectiveActiveVolume = !string.IsNullOrWhiteSpace(activeVolumeId) ? activeVolumeId : env.VolumeId;

        // P0-01: Drive / Session / Volume mismatch gate
        if (!string.Equals(envRoot, effectiveActiveRoot, StringComparison.OrdinalIgnoreCase))
        {
            return InvalidPlan("SessionOrDriveMismatch",
                $"目标盘符已变更（报告目标: {envRoot}，当前选中: {effectiveActiveRoot}），旧计划已失效，请重新扫描。",
                hasConflict: false, effectiveActiveRoot, effectiveActiveVolume, session);
        }

        if (session != null)
        {
            if (!string.Equals(ProtectedPathCatalog.CanonicalizePath(session.CanonicalRoot), effectiveActiveRoot, StringComparison.OrdinalIgnoreCase))
            {
                return InvalidPlan("SessionOrDriveMismatch",
                    $"扫描会话目标 ({session.CanonicalRoot}) 与当前盘符 ({effectiveActiveRoot}) 不一致，已拒绝执行旧计划。",
                    hasConflict: false, effectiveActiveRoot, effectiveActiveVolume, session);
            }

            if (!string.IsNullOrWhiteSpace(effectiveActiveVolume) &&
                !string.Equals(session.Volume.CompositeId, effectiveActiveVolume, StringComparison.OrdinalIgnoreCase))
            {
                return InvalidPlan("VolumeIdentityMismatch",
                    $"检测到卷标识已变化（可能同盘符更换了移动磁盘），已拒绝执行旧计划。",
                    hasConflict: false, effectiveActiveRoot, effectiveActiveVolume, session);
            }
        }

        IReadOnlyList<ScanCandidateItem> items = selectedItems ?? [];

        // P0-04: Reject mixed MoveToRecycleBin + Empty Recycle Bin on same drive
        bool hasRecycleBinEmpty = items.Any(i => i.SpecialHandler == SpecialHandlerKind.RecycleBin);
        bool hasMoveToRecycle = items.Any(i =>
            i.SpecialHandler == SpecialHandlerKind.None &&
            i.IsDeletable &&
            i.Tier is not (RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden) &&
            ResolveEffectiveMode(i, l1DeletionMode, l2DeletionMode) == DeletionMode.MoveToRecycleBin);

        if (hasRecycleBinEmpty && hasMoveToRecycle)
        {
            return InvalidPlan("RecycleAndEmptyConflict",
                "同一批次不能同时包含“移至回收站”和“清空回收站”。请取消其中一项，单独核实后再分步执行。",
                hasConflict: true, effectiveActiveRoot, effectiveActiveVolume, session);
        }

        // Build duplicate group lookup to guard against selecting all copies (P0-03) and capture retained snapshots (B03)
        var dupMap = BuildDuplicateLookup(duplicateGroups);
        var retainedSnapshots = BuildRetainedDuplicateSnapshots(duplicateGroups, retainedCopyOverrides: null);
        var plannedDupSelectionsByGroup = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);

        var plannedItems = new List<PlannedItemSummary>(items.Count);
        var seenUniqueFiles = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenSpecialKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        long rawSelectedUniqueBytes = 0L;
        long executableUniqueBytes = 0L;
        int pendingCount = 0;
        long pendingBytes = 0L;
        int elevCount = 0;
        long elevBytes = 0L;
        int blockedCount = 0;
        long blockedBytes = 0L;
        long plannedRecycleBytes = 0L;
        long plannedImmediateBytes = 0L;
        long uncertainBytes = 0L;
        int totalPruned = 0;
        int totalSkippedRecent = 0;

        var seenRawItemPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (ScanCandidateItem item in items)
        {
            cancellationToken.ThrowIfCancellationRequested();
            DeletionMode effectiveMode = ResolveEffectiveMode(item, l1DeletionMode, l2DeletionMode);
            string normPath = ProtectedPathCatalog.CanonicalizePath(item.TargetPath);
            string rawDedupKey = item.SpecialHandler != SpecialHandlerKind.None
                ? $"SPEC:{item.SpecialHandler}:{normPath}"
                : $"PATH:{normPath}";
            long rawBytes = Math.Max(0L, item.EstimatedBytes);
            if (seenRawItemPaths.Add(rawDedupKey))
            {
                rawSelectedUniqueBytes += rawBytes;
            }

            if (!item.IsDeletable || item.Tier is RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden ||
                (item.SpecialHandler == SpecialHandlerKind.None &&
                 ReadOnlyAssetPolicy.Classify(normPath, rawBytes, item.Kind is TargetKind.DirectoryContents or TargetKind.SupersededDirectory && item.Origin != TargetOrigin.CatalogRule).IsReadOnly))
            {
                blockedCount++;
                blockedBytes += rawBytes;
                plannedItems.Add(new PlannedItemSummary(
                    item.Id, item.DisplayName, item.Category, normPath, item.Tier, effectiveMode,
                    PlannedItemDisposition.Blocked, rawBytes, 0L, 0, 0, 0,
                    $"该项为只读或受保护项（{item.Tier}），不可执行清理。", [], []));
                continue;
            }

            if (item.RequiresExplicitSelection && !explicitHighRiskConfirmed)
            {
                // B01: Freeze per-file manifest EVEN for pending-confirmation items so confirming later NEVER re-expands directories!
                IReadOnlyList<PlannedFileEntry> frozenPendingFiles = [];
                IReadOnlyList<string> pendingPruned = [];
                int pendingSkippedRecent = 0;
                if (item.SpecialHandler == SpecialHandlerKind.None)
                {
                    CleanupRule? pRule = null;
                    if (!string.IsNullOrWhiteSpace(item.RuleId))
                        CleanupRuleCatalog.TryGetRule(item.RuleId, out pRule);
                    PathGuardResult pGuard = _pathGuard.EvaluateTarget(
                        new PathGuardRequest(item.TargetPath, item.Origin, pRule, ExplicitUserConfirmed: true),
                        installedApps, env);
                    if (pGuard.Decision == PathGuardDecision.Allowed)
                    {
                        var pExp = FileManifestExpander.ExpandAuthorizedFiles(
                            item, pGuard.NormalizedPath, effectiveMode, pRule, _pathGuard, installedApps, env, nowUtc, cancellationToken);
                        frozenPendingFiles = pExp.Files;
                        pendingPruned = pExp.PrunedProtectedPaths;
                        pendingSkippedRecent = pExp.SkippedRecentCount;
                    }
                }

                pendingCount++;
                pendingBytes += rawBytes;
                plannedItems.Add(new PlannedItemSummary(
                    item.Id, item.DisplayName, item.Category, normPath, item.Tier, effectiveMode,
                    PlannedItemDisposition.PendingConfirmation, rawBytes, 0L,
                    frozenPendingFiles.Count, pendingPruned.Count, pendingSkippedRecent,
                    "需要本人明确确认后方可纳入执行（已冻结当前文件清单）。", frozenPendingFiles, pendingPruned));
                continue;
            }

            if (item.RequiresElevation && !env.IsElevated)
            {
                elevCount++;
                elevBytes += rawBytes;
                plannedItems.Add(new PlannedItemSummary(
                    item.Id, item.DisplayName, item.Category, normPath, item.Tier, effectiveMode,
                    PlannedItemDisposition.ElevationRequired, rawBytes, 0L, 0, 0, 0,
                    "需要管理员权限。", [], []));
                continue;
            }

            // P0-03: Check duplicate group retention invariant
            if (dupMap.TryGetValue(normPath, out (string GroupId, List<string> GroupUniquePaths, string RetainedPath) dupInfo))
            {
                if (!plannedDupSelectionsByGroup.TryGetValue(dupInfo.GroupId, out HashSet<string>? groupSelected))
                {
                    groupSelected = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    plannedDupSelectionsByGroup[dupInfo.GroupId] = groupSelected;
                }

                // Same path appearing from another category/tab is deduplicated, NOT treated as a second copy
                if (!groupSelected.Contains(normPath) && groupSelected.Count >= dupInfo.GroupUniquePaths.Count - 1)
                {
                    blockedCount++;
                    blockedBytes += rawBytes;
                    plannedItems.Add(new PlannedItemSummary(
                        item.Id, item.DisplayName, item.Category, normPath, item.Tier, effectiveMode,
                        PlannedItemDisposition.Blocked, rawBytes, 0L, 0, 0, 0,
                        "重复组至少必须保留一份可用副本，此项已拦截。", [], []));
                    continue;
                }

                groupSelected.Add(normPath);
            }

            CleanupRule? catalogRule = null;
            if (!string.IsNullOrWhiteSpace(item.RuleId))
            {
                CleanupRuleCatalog.TryGetRule(item.RuleId, out catalogRule);
            }

            bool explicitConfirmed = explicitHighRiskConfirmed || item.Origin == TargetOrigin.CatalogRule;
            PathGuardResult guard = _pathGuard.EvaluateTarget(
                new PathGuardRequest(item.TargetPath, item.Origin, catalogRule, explicitConfirmed),
                installedApps,
                env);

            if (guard.Decision != PathGuardDecision.Allowed)
            {
                blockedCount++;
                blockedBytes += rawBytes;
                plannedItems.Add(new PlannedItemSummary(
                    item.Id, item.DisplayName, item.Category, normPath, item.Tier, effectiveMode,
                    PlannedItemDisposition.Blocked, rawBytes, 0L, 0, 0, 0,
                    $"安全护栏拦截 ({guard.Decision}): {guard.Reason}", [], []));
                continue;
            }

            if (item.SpecialHandler != SpecialHandlerKind.None)
            {
                string specKey = $"SPEC:{item.SpecialHandler}:{guard.NormalizedPath}";
                long execBytes = seenSpecialKeys.Add(specKey) ? rawBytes : 0L;
                executableUniqueBytes += execBytes;
                if (item.SpecialHandler is SpecialHandlerKind.WindowsOld or SpecialHandlerKind.DismComponentStore or SpecialHandlerKind.VssShadowStorage)
                {
                    uncertainBytes += execBytes;
                }
                else
                {
                    plannedImmediateBytes += execBytes;
                }

                plannedItems.Add(new PlannedItemSummary(
                    item.Id, item.DisplayName, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                    PlannedItemDisposition.ReadyToExecute, rawBytes, execBytes, 0, 0, 0,
                    item.SpecialHandler == SpecialHandlerKind.WindowsOld
                        ? "仅引导系统工具，不直接删除。"
                        : "特殊系统维护任务。", [], []));
                continue;
            }

            FileManifestExpansionResult expansion = FileManifestExpander.ExpandAuthorizedFiles(
                item, guard.NormalizedPath, effectiveMode, catalogRule, _pathGuard, installedApps, env, nowUtc, cancellationToken);

            totalPruned += expansion.PrunedProtectedPaths.Count;
            totalSkippedRecent += expansion.SkippedRecentCount;
            warnings.AddRange(expansion.Notes);

            // Deduplicate files across items / overlapping directories
            var uniqueExpandedForThisItem = new List<PlannedFileEntry>(expansion.Files.Count);
            long itemExecBytes = 0L;
            foreach (PlannedFileEntry f in expansion.Files)
            {
                string uniqueFileKey = !string.IsNullOrEmpty(f.PhysicalFileId)
                    ? $"PHY:{f.PhysicalFileId}"
                    : $"PATH:{f.CanonicalPath.ToUpperInvariant()}";

                if (!seenUniqueFiles.Add(uniqueFileKey))
                {
                    continue;
                }

                // Also protect duplicate group retention if a directory rule reached inside a duplicate group
                if (dupMap.TryGetValue(f.CanonicalPath, out var fDupInfo))
                {
                    if (!plannedDupSelectionsByGroup.TryGetValue(fDupInfo.GroupId, out HashSet<string>? gSet))
                    {
                        gSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                        plannedDupSelectionsByGroup[fDupInfo.GroupId] = gSet;
                    }

                    // Note: f.CanonicalPath is already added by item-level check when selected as SingleFile
                    if (!gSet.Contains(f.CanonicalPath) && gSet.Count >= fDupInfo.GroupUniquePaths.Count - 1)
                    {
                        totalPruned++;
                        continue;
                    }

                    gSet.Add(f.CanonicalPath);
                }

                uniqueExpandedForThisItem.Add(f);
                itemExecBytes += Math.Max(0L, f.SizeBytes);

                if (effectiveMode == DeletionMode.MoveToRecycleBin)
                {
                    plannedRecycleBytes += Math.Max(0L, f.SizeBytes);
                }
                else if (f.LinkCount <= 1)
                {
                    plannedImmediateBytes += Math.Max(0L, f.AllocatedBytes);
                }
                else
                {
                    uncertainBytes += Math.Max(0L, f.SizeBytes);
                }
            }

            executableUniqueBytes += itemExecBytes;

            PlannedItemDisposition disposition =
                uniqueExpandedForThisItem.Count == 0 && expansion.SkippedRecentCount > 0
                    ? PlannedItemDisposition.SkippedRetention
                    : uniqueExpandedForThisItem.Count == 0 && expansion.PrunedProtectedPaths.Count > 0
                        ? PlannedItemDisposition.SkippedProtectedSubtree
                        : PlannedItemDisposition.ReadyToExecute;

            string msg = disposition switch
            {
                PlannedItemDisposition.SkippedRetention => $"所有文件均在保留期内（跳过 {expansion.SkippedRecentCount} 个近期文件）。",
                PlannedItemDisposition.SkippedProtectedSubtree => $"所有子项均受保护或为重解析点（剪枝 {expansion.PrunedProtectedPaths.Count} 项）。",
                _ => $"已展开 {uniqueExpandedForThisItem.Count} 个可处理文件" +
                     (expansion.PrunedProtectedPaths.Count > 0 ? $"，已剪枝保护项 {expansion.PrunedProtectedPaths.Count}" : string.Empty) +
                     (expansion.SkippedRecentCount > 0 ? $"，跳过保留期内 {expansion.SkippedRecentCount}" : string.Empty)
            };

            plannedItems.Add(new PlannedItemSummary(
                item.Id, item.DisplayName, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                disposition, rawBytes, itemExecBytes, uniqueExpandedForThisItem.Count,
                expansion.PrunedProtectedPaths.Count, expansion.SkippedRecentCount,
                msg, uniqueExpandedForThisItem, expansion.PrunedProtectedPaths));
        }

        return new CleanupPlan(
            IsValid: true,
            RejectionCode: null,
            RejectionMessage: null,
            HasRecycleAndEmptyConflict: false,
            TargetDriveRoot: effectiveActiveRoot,
            VolumeId: effectiveActiveVolume,
            SessionId: session?.SessionId,
            Generation: session?.Generation ?? 0,
            CreatedUtc: nowUtc,
            Items: plannedItems,
            RawSelectedUniqueBytes: rawSelectedUniqueBytes,
            ExecutableUniqueBytes: executableUniqueBytes,
            PendingConfirmationCount: pendingCount,
            PendingConfirmationBytes: pendingBytes,
            ElevationRequiredCount: elevCount,
            ElevationRequiredBytes: elevBytes,
            BlockedCount: blockedCount,
            BlockedBytes: blockedBytes,
            PlannedRecycleBytes: plannedRecycleBytes,
            PlannedImmediateReleaseBytes: plannedImmediateBytes,
            UncertainReleaseBytes: uncertainBytes,
            TotalPrunedProtectedFiles: totalPruned,
            TotalSkippedRecentFiles: totalSkippedRecent,
            Warnings: warnings.Distinct(StringComparer.Ordinal).ToArray(),
            PlanId: Guid.NewGuid().ToString("N"),
            PlanRevision: 1,
            RetainedDuplicates: retainedSnapshots);
    }

    /// <summary>
    /// B01 + B02 + Risk 2: Applies user-confirmed options to an ALREADY FROZEN plan.
    /// NEVER re-enumerates directories — only shrinks/filters by latest exclusions and
    /// applies per-file verified-rebuildable permanent-delete flag.
    /// </summary>
    public CleanupPlan ApplyConfirmedPolicyToFrozenPlan(
        CleanupPlan frozenPlan,
        ScanEnvironmentContext latestEnv,
        IReadOnlyList<ScanCandidateItem> selectedItems,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        DeletionMode l1Mode,
        DeletionMode l2Mode,
        bool explicitHighRiskConfirmed,
        bool permanentVerifiedRebuildableOnly,
        IReadOnlyList<DuplicateGroup>? duplicateGroups = null)
    {
        ArgumentNullException.ThrowIfNull(frozenPlan);
        ArgumentNullException.ThrowIfNull(latestEnv);

        if (!frozenPlan.IsValid)
        {
            return frozenPlan;
        }

        ProtectedPathSet protectedSet = ProtectedPathCatalog.Build(latestEnv, installedApps);
        var itemMap = selectedItems.ToDictionary(i => i.Id, StringComparer.OrdinalIgnoreCase);

        bool hasEmptyRecycleBin = frozenPlan.Items.Any(p =>
            itemMap.TryGetValue(p.ItemId, out var c) && c.SpecialHandler == SpecialHandlerKind.RecycleBin);

        var updatedItems = new List<PlannedItemSummary>(frozenPlan.Items.Count);
        long execTotal = 0L;
        long recycleTotal = 0L;
        long immediateTotal = 0L;
        long uncertainTotal = 0L;
        int pendingCount = 0;
        long pendingBytes = 0L;
        int blockedCount = 0;
        long blockedBytes = 0L;
        int elevCount = 0;
        long elevBytes = 0L;
        int prunedTotal = frozenPlan.TotalPrunedProtectedFiles;
        bool anyMoveToRecycle = false;

        foreach (PlannedItemSummary p in frozenPlan.Items)
        {
            itemMap.TryGetValue(p.ItemId, out ScanCandidateItem? cand);
            if (cand == null)
            {
                blockedCount++;
                blockedBytes += p.RawBytes;
                updatedItems.Add(p with { Disposition = PlannedItemDisposition.Blocked, ExecutableBytes = 0, ExpandedFiles = [] });
                continue;
            }

            if (p.Disposition == PlannedItemDisposition.Blocked)
            {
                blockedCount++;
                blockedBytes += p.RawBytes;
                updatedItems.Add(p);
                continue;
            }

            if (p.Disposition == PlannedItemDisposition.ElevationRequired || (cand.RequiresElevation && !latestEnv.IsElevated))
            {
                elevCount++;
                elevBytes += p.RawBytes;
                updatedItems.Add(p with { Disposition = PlannedItemDisposition.ElevationRequired, ExecutableBytes = 0 });
                continue;
            }

            if (cand.RequiresExplicitSelection && !explicitHighRiskConfirmed)
            {
                pendingCount++;
                pendingBytes += p.RawBytes;
                updatedItems.Add(p with { Disposition = PlannedItemDisposition.PendingConfirmation, ExecutableBytes = 0 });
                continue;
            }

            if (cand.SpecialHandler != SpecialHandlerKind.None)
            {
                execTotal += p.RawBytes;
                if (cand.SpecialHandler is SpecialHandlerKind.WindowsOld or SpecialHandlerKind.DismComponentStore or SpecialHandlerKind.VssShadowStorage)
                    uncertainTotal += p.RawBytes;
                else
                    immediateTotal += p.RawBytes;

                updatedItems.Add(p with { Disposition = PlannedItemDisposition.ReadyToExecute, ExecutableBytes = p.RawBytes, EffectiveMode = DeletionMode.PermanentDelete });
                continue;
            }

            CleanupRule? rule = null;
            if (!string.IsNullOrWhiteSpace(cand.RuleId))
                CleanupRuleCatalog.TryGetRule(cand.RuleId, out rule);
            bool isExplicitSubEx = rule?.IsExplicitSubException == true &&
                                   ProtectedPathCatalog.MatchesExplicitSubException(p.TargetPath, latestEnv);

            var keptFiles = new List<PlannedFileEntry>(p.ExpandedFiles.Count);
            var newlyPruned = new List<string>(p.PrunedProtectedPaths);
            long itemExecBytes = 0L;

            foreach (PlannedFileEntry f in p.ExpandedFiles)
            {
                // Re-apply LATEST user exclusions and protection rules (B02)
                if (FileManifestExpander.IsExcludedOrProtectedForPruning(
                    f.CanonicalPath, isExplicitSubEx, latestEnv, installedApps, protectedSet, out string? pruneReason))
                {
                    newlyPruned.Add($"{f.CanonicalPath} ({pruneReason})");
                    prunedTotal++;
                    continue;
                }

                // Risk 2: permanentDelete ONLY applies per-file to verified rebuildable L1 cache items
                DeletionMode fileMode;
                if (permanentVerifiedRebuildableOnly)
                {
                    fileMode = f.IsVerifiedRebuildableCache ? DeletionMode.PermanentDelete : DeletionMode.MoveToRecycleBin;
                }
                else
                {
                    DeletionMode requested = cand.Tier == RiskTier.L1_SafeCleanup ? l1Mode : l2Mode;
                    fileMode = (requested == DeletionMode.PermanentDelete && !f.IsVerifiedRebuildableCache && cand.Tier == RiskTier.L1_SafeCleanup)
                        ? DeletionMode.MoveToRecycleBin
                        : requested;
                }

                if (fileMode == DeletionMode.MoveToRecycleBin)
                {
                    anyMoveToRecycle = true;
                    recycleTotal += Math.Max(0L, f.SizeBytes);
                }
                else if (f.LinkCount <= 1)
                {
                    immediateTotal += Math.Max(0L, f.AllocatedBytes);
                }
                else
                {
                    uncertainTotal += Math.Max(0L, f.SizeBytes);
                }

                keptFiles.Add(f with { EffectiveMode = fileMode });
                itemExecBytes += Math.Max(0L, f.SizeBytes);
            }

            execTotal += itemExecBytes;
            DeletionMode summaryMode = keptFiles.Any(f => f.EffectiveMode == DeletionMode.MoveToRecycleBin)
                ? DeletionMode.MoveToRecycleBin
                : (keptFiles.Count > 0 ? DeletionMode.PermanentDelete : p.EffectiveMode);

            updatedItems.Add(p with
            {
                Disposition = keptFiles.Count > 0 ? PlannedItemDisposition.ReadyToExecute : PlannedItemDisposition.SkippedProtectedSubtree,
                EffectiveMode = summaryMode,
                ExecutableBytes = itemExecBytes,
                FileCount = keptFiles.Count,
                PrunedProtectedCount = newlyPruned.Count,
                ExpandedFiles = keptFiles,
                PrunedProtectedPaths = newlyPruned
            });
        }

        // Re-check P0-04 after final per-file mode assignment
        if (hasEmptyRecycleBin && anyMoveToRecycle)
        {
            return InvalidPlan("RecycleAndEmptyConflict",
                "同一批次不能同时包含“移至回收站”和“清空回收站”。请取消其中一项，单独核实后再分步执行。",
                hasConflict: true, frozenPlan.TargetDriveRoot, frozenPlan.VolumeId, null);
        }

        return frozenPlan with
        {
            PlanRevision = frozenPlan.PlanRevision + 1,
            Items = updatedItems,
            ExecutableUniqueBytes = execTotal,
            PendingConfirmationCount = pendingCount,
            PendingConfirmationBytes = pendingBytes,
            ElevationRequiredCount = elevCount,
            ElevationRequiredBytes = elevBytes,
            BlockedCount = blockedCount,
            BlockedBytes = blockedBytes,
            PlannedRecycleBytes = recycleTotal,
            PlannedImmediateReleaseBytes = immediateTotal,
            UncertainReleaseBytes = uncertainTotal,
            TotalPrunedProtectedFiles = prunedTotal
        };
    }

    public static IReadOnlyDictionary<string, RetainedDuplicateSnapshot> BuildRetainedDuplicateSnapshots(
        IReadOnlyList<DuplicateGroup>? duplicateGroups,
        IReadOnlyDictionary<string, string>? retainedCopyOverrides)
    {
        var result = new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);
        if (duplicateGroups == null || duplicateGroups.Count == 0)
        {
            return result;
        }

        var metadata = new WindowsFileMetadataProvider();
        foreach (DuplicateGroup grp in duplicateGroups)
        {
            if (grp.Files.Count == 0) continue;

            string retainedPath = ProtectedPathCatalog.CanonicalizePath(grp.Files[0].FullPath);
            if (retainedCopyOverrides != null &&
                retainedCopyOverrides.TryGetValue(grp.Sha256, out string? overridePath) &&
                !string.IsNullOrWhiteSpace(overridePath))
            {
                retainedPath = ProtectedPathCatalog.CanonicalizePath(overridePath);
            }

            long expectedSize = grp.FileSizeBytes;
            DateTime expectedWrite = grp.Files[0].LastWriteTimeUtc;
            string? physId = grp.Files[0].PhysicalFileId;
            string? partialHash = null;
            string? fullSha = grp.Sha256;

            string longPath = ProtectedPathCatalog.ToLongIoPath(retainedPath);
            if (File.Exists(longPath))
            {
                try
                {
                    var fi = new FileInfo(longPath);
                    expectedSize = fi.Length;
                    expectedWrite = fi.LastWriteTimeUtc;
                    FileMetadataSnapshot? snap = metadata.GetFileMetadata(retainedPath, isDirectory: false);
                    physId = snap?.PhysicalFileId ?? physId;
                    partialHash = FileManifestExpander.ComputePartialHashSync(retainedPath, fi.Length);
                    // Capture actual SHA-256 of the retained copy at plan time so any tampering/change is detected (B03)!
                    fullSha = FileManifestExpander.ComputeFullSha256Sync(retainedPath) ?? fullSha;
                }
                catch { }
            }

            result[grp.Sha256] = new RetainedDuplicateSnapshot(
                GroupId: grp.Sha256,
                RetainedCanonicalPath: retainedPath,
                ExpectedSizeBytes: expectedSize,
                ExpectedLastWriteTimeUtc: expectedWrite,
                PhysicalFileId: physId,
                ExpectedPartialHash: partialHash,
                ExpectedFullSha256: fullSha);
        }

        return result;
    }

    public static DeletionMode ResolveEffectiveMode(ScanCandidateItem item, DeletionMode l1Mode, DeletionMode l2Mode)
    {
        if (item.SpecialHandler != SpecialHandlerKind.None)
        {
            return DeletionMode.PermanentDelete;
        }

        return item.Tier == RiskTier.L1_SafeCleanup ? l1Mode : l2Mode;
    }

    private static Dictionary<string, (string GroupId, List<string> GroupUniquePaths, string RetainedPath)> BuildDuplicateLookup(
        IReadOnlyList<DuplicateGroup>? duplicateGroups)
    {
        var map = new Dictionary<string, (string, List<string>, string)>(StringComparer.OrdinalIgnoreCase);
        if (duplicateGroups == null || duplicateGroups.Count == 0)
        {
            return map;
        }

        foreach (DuplicateGroup grp in duplicateGroups)
        {
            var uniquePaths = new List<string>();
            var seenPhysical = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            foreach (DuplicateFileEntry file in grp.Files)
            {
                string norm = ProtectedPathCatalog.CanonicalizePath(file.FullPath);
                string key = !string.IsNullOrEmpty(file.PhysicalFileId) ? file.PhysicalFileId! : norm;
                if (seenPhysical.Add(key))
                {
                    uniquePaths.Add(norm);
                }
            }

            if (uniquePaths.Count < 2)
            {
                continue;
            }

            string retained = uniquePaths[0];
            foreach (DuplicateFileEntry file in grp.Files)
            {
                string norm = ProtectedPathCatalog.CanonicalizePath(file.FullPath);
                map[norm] = (grp.Sha256, uniquePaths, retained);
            }
        }

        return map;
    }

    private static CleanupPlan InvalidPlan(
        string code,
        string message,
        bool hasConflict,
        string targetDriveRoot,
        string? volumeId,
        ScanSessionInfo? session) =>
        new(
            IsValid: false,
            RejectionCode: code,
            RejectionMessage: message,
            HasRecycleAndEmptyConflict: hasConflict,
            TargetDriveRoot: targetDriveRoot,
            VolumeId: volumeId,
            SessionId: session?.SessionId,
            Generation: session?.Generation ?? 0,
            CreatedUtc: DateTime.UtcNow,
            Items: [],
            RawSelectedUniqueBytes: 0L,
            ExecutableUniqueBytes: 0L,
            PendingConfirmationCount: 0,
            PendingConfirmationBytes: 0L,
            ElevationRequiredCount: 0,
            ElevationRequiredBytes: 0L,
            BlockedCount: 0,
            BlockedBytes: 0L,
            PlannedRecycleBytes: 0L,
            PlannedImmediateReleaseBytes: 0L,
            UncertainReleaseBytes: 0L,
            TotalPrunedProtectedFiles: 0,
            TotalSkippedRecentFiles: 0,
            Warnings: [message]);
}
