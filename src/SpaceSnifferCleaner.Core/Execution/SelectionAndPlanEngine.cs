using System.Text.RegularExpressions;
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
    IReadOnlyList<string> Notes,
    IReadOnlyList<string>? AuthorizedSubdirectories = null
);

public static class FileManifestExpander
{
    private const long FullHashThresholdBytes = 4L * 1024L * 1024L;
    private const long PartialCoversWholeFileMaxBytes = 3L * 64L * 1024L;

    private static readonly HashSet<string> NonRebuildableDocumentExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".docx", ".doc", ".docm", ".dotx", ".xlsx", ".xls", ".xlsm", ".xlsb", ".pptx", ".ppt", ".pptm",
        ".pdf", ".txt", ".md", ".rtf", ".csv", ".wps", ".wpt", ".et", ".ett", ".dps", ".dpt",
        ".odt", ".ods", ".odp", ".psd", ".ai", ".dwg", ".zip", ".rar", ".7z", ".tar", ".sqlite", ".db",
        ".key", ".pem", ".pfx", ".kdbx", ".wbk", ".asd", ".bak", ".old", ".save", ".saved", ".recover", ".recovery"
    };

    private static readonly HashSet<string> PositiveGpuCacheExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".nvph", ".nvch", ".dxbc", ".cso", ".toc"
    };

    private static readonly HashSet<string> PositiveBrowserCacheExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".v8cache", ".crx", ".pak", ".wasm", ".idx", ".toc"
    };

    private static readonly HashSet<string> PositiveDevCacheExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tgz", ".whl", ".nupkg", ".idx"
    };

    private static readonly string[] RecoveryOrWorkingCopyKeywords =
    [
        "autorecover", "autosave", "recovery", "backup", "workingcopy", "draft", "orig", "unsaved", "conflict"
    ];

    private static readonly string[] LocalizedRecoveryOrWorkingCopyKeywords =
    [
        "备份", "副本", "恢复", "草稿", "暂存", "未保存", "原件", "归档"
    ];

    private static readonly HashSet<string> GenericCacheOuterExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".tmp", ".bin", ".dat", ".cache"
    };

    private static readonly string[] KnownEngineCompoundSuffixes =
    [
        ".js.codecache", ".v8.cache"
    ];

    private static bool ContainsNonAscii(string text)
    {
        foreach (char c in text)
        {
            if (c > 127)
            {
                return true;
            }
        }

        return false;
    }

    private static bool HasCompoundDocumentOrSuspiciousOuterExtension(string fileName, out string reason)
    {
        string[] segments = fileName.Split('.', StringSplitOptions.RemoveEmptyEntries);
        if (segments.Length >= 2)
        {
            // Check every dot-separated extension segment from index 1 onward (e.g. contract.docx.tmp, 预算表.xlsx.tmp, report.pdf.cache)
            for (int i = 1; i < segments.Length; i++)
            {
                string candidateExt = "." + segments[i];
                if (NonRebuildableDocumentExtensions.Contains(candidateExt))
                {
                    reason = $"检测到复合文档/备份/归档扩展名特征 ({candidateExt})，禁止永久删除，保持移入回收站。";
                    return true;
                }
            }
        }

        if (segments.Length >= 3)
        {
            string outerExt = "." + segments[^1];
            bool knownCompound = KnownEngineCompoundSuffixes.Any(sfx =>
                fileName.EndsWith(sfx, StringComparison.OrdinalIgnoreCase));
            if (GenericCacheOuterExtensions.Contains(outerExt) && !knownCompound)
            {
                reason = $"检测到多段复合扩展名与通用缓存后缀 ({outerExt})，缺乏正向可重建证据，保持移入回收站。";
                return true;
            }
        }

        reason = string.Empty;
        return false;
    }

    private static bool HasLocalizedOrEnglishWorkingCopyMarker(string fileName) =>
        fileName.StartsWith("~$", StringComparison.Ordinal) ||
        fileName.StartsWith("~", StringComparison.Ordinal) ||
        fileName.StartsWith(".~", StringComparison.Ordinal) ||
        RecoveryOrWorkingCopyKeywords.Any(k => fileName.Contains(k, StringComparison.OrdinalIgnoreCase)) ||
        LocalizedRecoveryOrWorkingCopyKeywords.Any(k => fileName.Contains(k, StringComparison.OrdinalIgnoreCase));

    private static readonly string[] VerifiedBrowserCacheRuleLeafNames =
    [
        "Cache", "Code Cache", "GPUCache", "CefCache", "webviewcache", "webview2cache",
        "gecko_cache", "htmlcache", "component_crx_cache", "extensions_crx_cache", "LunaCacheV2", "CachedData"
    ];

    private static readonly Regex ExplorerThumbCacheRegex = new(
        @"^(thumbcache|iconcache)_[^\\/]+\.db$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex ChromiumCacheObjectRegex = new(
        @"^(f_[0-9a-f]{6}|data_[0-9]+|index|the-real-index|[0-9a-f]{16}_[0-9]+)$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex PureHexHashObjectRegex = new(
        @"^[0-9a-f]{16,128}$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static bool IsNonRebuildableCategory(string? category)
    {
        if (string.IsNullOrWhiteSpace(category)) return true;
        return category.Contains("Temp", StringComparison.OrdinalIgnoreCase) ||
               category.Contains("Log", StringComparison.OrdinalIgnoreCase) ||
               category.Contains("CrashDump", StringComparison.OrdinalIgnoreCase) ||
               category.Contains("Updater", StringComparison.OrdinalIgnoreCase) ||
               category.Contains("Installer", StringComparison.OrdinalIgnoreCase) ||
               category.Contains("SystemCache", StringComparison.OrdinalIgnoreCase) ||
               category.Contains("WindowsUpdate", StringComparison.OrdinalIgnoreCase) ||
               category.Contains("Superseded", StringComparison.OrdinalIgnoreCase);
    }

    private static bool IsKnownDedicatedBrowserOrWebViewCacheRule(CleanupRule rule)
    {
        if (rule.Category is "BrowserCache" or "WeChatWebCache" or "WeChatDevCache" or "CrxCache")
        {
            return true;
        }

        if (rule.Category == "AppCache")
        {
            string trimmed = rule.PathTemplate.TrimEnd('\\', '/');
            string leaf = Path.GetFileName(trimmed);
            return VerifiedBrowserCacheRuleLeafNames.Any(allowed =>
                string.Equals(leaf, allowed, StringComparison.OrdinalIgnoreCase));
        }

        return false;
    }

    public static (bool IsVerified, string Evidence) EvaluateVerifiedRebuildableEvidence(
        ScanCandidateItem item,
        CleanupRule? catalogRule,
        string canonicalPath)
    {
        if (item.Origin != TargetOrigin.CatalogRule || catalogRule == null)
        {
            return (false, "非白名单目录规则，无正向可重建证据，保持移入回收站。");
        }

        if (catalogRule.Tier != RiskTier.L1_SafeCleanup ||
            !catalogRule.IsRebuildable ||
            catalogRule.SpecialHandler != SpecialHandlerKind.None ||
            catalogRule.RequiresExplicitSelection)
        {
            return (false, "规则类别不具备可重建永久删除资格，保持移入回收站。");
        }

        if (IsNonRebuildableCategory(catalogRule.Category) || IsNonRebuildableCategory(item.Category))
        {
            return (false, "规则类别属于临时/日志/转储/更新或系统数据，保持移入回收站。");
        }

        string fileName = Path.GetFileName(canonicalPath);
        string ext = Path.GetExtension(fileName);

        // Positive rule-family check for ExplorerCache (thumbcache_*.db / iconcache_*.db) must precede generic .db rejection
        if (catalogRule.Category == "ExplorerCache")
        {
            if (!HasLocalizedOrEnglishWorkingCopyMarker(fileName) &&
                !ContainsNonAscii(fileName) &&
                ExplorerThumbCacheRegex.IsMatch(fileName))
            {
                return (true, "正向证据：Windows 资源管理器缩略图缓存文件 (thumbcache_/iconcache_*.db)。");
            }

            return (false, "不符合缩略图缓存文件命名白名单，保持移入回收站。");
        }

        // Hard reject office lock / recovery / working-copy / backup markers (English & CJK) even inside cache folders
        if (HasLocalizedOrEnglishWorkingCopyMarker(fileName))
        {
            return (false, "检测到文档锁、备份、草稿或恢复副本特征，禁止永久删除，保持移入回收站。");
        }

        // Reject compound document/archive extensions (e.g. contract.docx.tmp, 预算表.xlsx.tmp) and suspicious multi-dot generic cache suffixes
        if (HasCompoundDocumentOrSuspiciousOuterExtension(fileName, out string compoundReason))
        {
            return (false, compoundReason);
        }

        // Non-ASCII filenames with generic extensions (.tmp/.bin/.dat/.cache) lack positive engine-native rebuildable evidence
        if (!string.IsNullOrEmpty(ext) &&
            GenericCacheOuterExtensions.Contains(ext) &&
            ContainsNonAscii(fileName))
        {
            return (false, $"非 ASCII 通用后缀文件 ({ext}) 缺乏正向可重建证据，保持移入回收站。");
        }

        if (!string.IsNullOrEmpty(ext) && NonRebuildableDocumentExtensions.Contains(ext))
        {
            return (false, "检测到文档、备份或恢复副本特征，禁止永久删除，保持移入回收站。");
        }

        // Positive rule-family whitelists (default DENY!)
        if (catalogRule.Category == "GPUCache")
        {
            if (string.IsNullOrEmpty(ext) && PureHexHashObjectRegex.IsMatch(fileName))
            {
                return (true, "正向证据：GPU 着色器哈希缓存产物。");
            }

            if (!string.IsNullOrEmpty(ext) && PositiveGpuCacheExtensions.Contains(ext))
            {
                return (true, $"正向证据：GPU 着色器缓存产物 ({ext})。");
            }

            return (false, "未知 GPU 缓存文件格式，未获永久删除资格，保持移入回收站。");
        }

        if (IsKnownDedicatedBrowserOrWebViewCacheRule(catalogRule))
        {
            if (ChromiumCacheObjectRegex.IsMatch(fileName) ||
                (string.IsNullOrEmpty(ext) && PureHexHashObjectRegex.IsMatch(fileName)))
            {
                return (true, "正向证据：浏览器/WebView 专用缓存对象命名。");
            }

            bool knownEngineCompound = KnownEngineCompoundSuffixes.Any(sfx =>
                fileName.EndsWith(sfx, StringComparison.OrdinalIgnoreCase));
            if (knownEngineCompound && !ContainsNonAscii(fileName))
            {
                return (true, "正向证据：浏览器/WebView 引擎专用复合缓存产物。");
            }

            if (!string.IsNullOrEmpty(ext) &&
                !ContainsNonAscii(fileName) &&
                PositiveBrowserCacheExtensions.Contains(ext))
            {
                return (true, $"正向证据：浏览器/WebView 专属缓存格式 ({ext})。");
            }

            return (false, "缺少引擎专属命名或格式证据（通用后缀不足以证明可重建），保持移入回收站。");
        }

        if (catalogRule.Category == "DevCache")
        {
            if (!string.IsNullOrEmpty(ext) && PositiveDevCacheExtensions.Contains(ext))
            {
                return (true, $"正向证据：开发包缓存格式白名单 ({ext})。");
            }

            bool inContentAddressedCache =
                canonicalPath.Contains(@"\_cacache\", StringComparison.OrdinalIgnoreCase) ||
                canonicalPath.Contains(@"\http\", StringComparison.OrdinalIgnoreCase);
            if (inContentAddressedCache && string.IsNullOrEmpty(ext) && PureHexHashObjectRegex.IsMatch(fileName))
            {
                return (true, "正向证据：开发包内容寻址缓存对象。");
            }

            return (false, "未知开发缓存文件格式，未获永久删除资格，保持移入回收站。");
        }

        return (false, "无正向可重建文件格式证据，保持移入回收站。");
    }

    public static bool IsEligibleVerifiedRebuildableFile(
        ScanCandidateItem item,
        CleanupRule? catalogRule,
        string canonicalPath) =>
        EvaluateVerifiedRebuildableEvidence(item, catalogRule, canonicalPath).IsVerified;

    public static FileManifestExpansionResult ExpandAuthorizedFiles(
        ScanCandidateItem item,
        string normalizedTarget,
        DeletionMode effectiveMode,
        CleanupRule? catalogRule,
        IPathGuard pathGuard,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        ScanEnvironmentContext env,
        DateTime nowUtc,
        CancellationToken cancellationToken = default,
        IFileMetadataProvider? metadataProvider = null,
        Action<int>? onFileProcessed = null)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var files = new List<PlannedFileEntry>();
        var pruned = new List<string>();
        var notes = new List<string>();
        var authorizedSubdirs = new List<string>();
        int skippedRecent = 0;
        int skippedReparse = 0;
        int skippedInaccessible = 0;

        int minRetentionDays = Math.Max(item.MinimumRetentionDays, catalogRule?.MinRetentionDays ?? 0);
        DateTime? retentionCutoffUtc = minRetentionDays > 0
            ? nowUtc.AddDays(-minRetentionDays)
            : null;
        bool isLogCategory = item.Category.Contains("Log", StringComparison.OrdinalIgnoreCase);
        metadataProvider ??= new WindowsFileMetadataProvider();

        if (item.Kind == TargetKind.SingleFile)
        {
            string longFile = ProtectedPathCatalog.ToLongIoPath(normalizedTarget);
            ReparsePointState rs = PathGuard.GetReparsePointState(longFile);
            if (rs != ReparsePointState.Normal)
            {
                skippedReparse++;
                pruned.Add($"{normalizedTarget} ({rs})");
                return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes, authorizedSubdirs);
            }

            if (!File.Exists(longFile))
            {
                return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes, authorizedSubdirs);
            }

            // B04: Enforce centralized read-only asset policy at single-file expansion entry
            var roClass = ReadOnlyAssetPolicy.Classify(normalizedTarget, item.EstimatedBytes, isDirectory: false);
            if (roClass.IsReadOnly)
            {
                pruned.Add($"{normalizedTarget} (ReadOnlyAsset:{roClass.Category})");
                return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes, authorizedSubdirs);
            }

            try
            {
                var fi = new FileInfo(longFile);
                if (retentionCutoffUtc.HasValue && fi.LastWriteTimeUtc > retentionCutoffUtc.Value)
                {
                    skippedRecent++;
                    notes.Add($"保留期内文件已跳过 (<= {minRetentionDays} 天): {normalizedTarget}");
                    return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes, authorizedSubdirs);
                }

                cancellationToken.ThrowIfCancellationRequested();
                FileMetadataSnapshot? snap = metadataProvider.GetFileMetadata(normalizedTarget, isDirectory: false);
                cancellationToken.ThrowIfCancellationRequested();
                if (snap?.IsSparse == true || snap?.IsCloudPlaceholder == true)
                {
                    pruned.Add($"{normalizedTarget} (ReadOnlySpecialAttr)");
                    return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes, authorizedSubdirs);
                }

                (bool isVerified, string verifyEvidence) = EvaluateVerifiedRebuildableEvidence(item, catalogRule, normalizedTarget);
                string? partialHash = ComputePartialHashSync(normalizedTarget, fi.Length, cancellationToken);
                cancellationToken.ThrowIfCancellationRequested();
                bool needFullHash = fi.Length <= FullHashThresholdBytes || effectiveMode == DeletionMode.PermanentDelete || isVerified;
                string? fullHash = !needFullHash
                    ? null
                    : (fi.Length <= PartialCoversWholeFileMaxBytes && partialHash != null
                        ? partialHash
                        : ComputeFullSha256Sync(normalizedTarget, cancellationToken));
                cancellationToken.ThrowIfCancellationRequested();
                if (partialHash == null || (needFullHash && fullHash == null))
                {
                    skippedInaccessible++;
                    pruned.Add($"{normalizedTarget} (UnreadableOrLockedAtReview)");
                    notes.Add($"核对阶段无法读取校验（可能被独占锁定或权限不足），已跳过: {Path.GetFileName(normalizedTarget)}");
                    return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes, authorizedSubdirs);
                }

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
                    IsVerifiedRebuildableCache: isVerified,
                    FullContentHash: fullHash,
                    VerificationEvidence: verifyEvidence));
                onFileProcessed?.Invoke(1);
            }
            catch (OperationCanceledException)
            {
                throw;
            }
            catch (UnauthorizedAccessException)
            {
                skippedInaccessible++;
                pruned.Add($"{normalizedTarget} (AccessDeniedAtReview)");
            }
            catch (IOException)
            {
                skippedInaccessible++;
                pruned.Add($"{normalizedTarget} (LockedOrIoErrorAtReview)");
            }

            return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes, authorizedSubdirs);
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

                    authorizedSubdirs.Add(normSub);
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

        int processedFiles = 0;
        foreach ((string canonicalPath, long sizeBytes, DateTime lastWriteUtc) in rawMatchedFiles)
        {
            cancellationToken.ThrowIfCancellationRequested();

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
            cancellationToken.ThrowIfCancellationRequested();
            if (snap?.IsCloudPlaceholder == true || snap?.IsSparse == true)
            {
                pruned.Add($"{canonicalPath} (ReadOnlySpecialAttr)");
                continue;
            }

            (bool isVerified, string verifyEvidence) = EvaluateVerifiedRebuildableEvidence(item, catalogRule, canonicalPath);
            string? partialHash = ComputePartialHashSync(canonicalPath, sizeBytes, cancellationToken);
            cancellationToken.ThrowIfCancellationRequested();
            bool needFullHash = sizeBytes <= FullHashThresholdBytes || effectiveMode == DeletionMode.PermanentDelete || isVerified;
            string? fullHash = !needFullHash
                ? null
                : (sizeBytes <= PartialCoversWholeFileMaxBytes && partialHash != null
                    ? partialHash
                    : ComputeFullSha256Sync(canonicalPath, cancellationToken));
            cancellationToken.ThrowIfCancellationRequested();
            if (partialHash == null || (needFullHash && fullHash == null))
            {
                skippedInaccessible++;
                pruned.Add($"{canonicalPath} (UnreadableOrLockedAtReview)");
                continue;
            }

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
                IsVerifiedRebuildableCache: isVerified,
                FullContentHash: fullHash,
                VerificationEvidence: verifyEvidence));

            processedFiles++;
            if (onFileProcessed != null && (processedFiles == 1 || (processedFiles & 15) == 0))
            {
                onFileProcessed(processedFiles);
            }
        }
        if (onFileProcessed != null && processedFiles > 0)
        {
            onFileProcessed(processedFiles);
        }

        if (pruned.Count > 0)
        {
            notes.Add($"已剪枝 {pruned.Count} 个受保护/重解析/排除/不可读子项，未进入操作队列。");
        }

        if (skippedRecent > 0)
        {
            notes.Add($"已跳过 {skippedRecent} 个保留期内或最新轮转文件。");
        }

        // Return frozen authorized subdirectories deepest-first so empty container removal never re-traverses disk
        authorizedSubdirs.Reverse();
        return new FileManifestExpansionResult(files, pruned, skippedRecent, skippedReparse, skippedInaccessible, notes, authorizedSubdirs);
    }

    public static string? ComputePartialHashSync(string canonicalPath, long fileSize, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            return Analyzers.DuplicateAndDeadFileAnalyzer
                .ComputePartialHashAsync(canonicalPath, fileSize, cancellationToken)
                .GetAwaiter().GetResult();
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

    public static string? ComputeFullSha256Sync(string canonicalPath, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        try
        {
            return Analyzers.DuplicateAndDeadFileAnalyzer
                .ComputeFullSha256Async(canonicalPath, cancellationToken)
                .GetAwaiter().GetResult();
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
    private readonly Dictionary<string, string> _dupGroupRetainedPath = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, HashSet<string>> _dupGroupMemberPaths = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _candidateToEntityKey = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, string> _pathToEntityKey = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, HashSet<string>> _entityToPaths = new(StringComparer.OrdinalIgnoreCase);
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

        // Phase 1: Register duplicate groups first so physical-file identity, path aliases & retained copy are locked across all views
        if (duplicateGroups != null)
        {
            foreach (DuplicateGroup group in duplicateGroups)
            {
                string groupKey = group.Sha256;
                var uniquePhysicalKeys = new List<string>();
                var seenPhysical = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                var memberPaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

                foreach (DuplicateFileEntry file in group.Files)
                {
                    string normPath = ProtectedPathCatalog.CanonicalizePath(file.FullPath);
                    string entityKey = ResolveEntityKey(normPath, file.PhysicalFileId);
                    memberPaths.Add(normPath);
                    _pathToEntityKey[normPath] = entityKey;
                    AddEntityPathMapping(entityKey, normPath);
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

                _dupGroupMemberPaths[groupKey] = memberPaths;
                if (uniquePhysicalKeys.Count > 0)
                {
                    _dupGroupEntityKeys[groupKey] = uniquePhysicalKeys;
                    // Default retain first entry (personal/oldest sorted by analyzer)
                    _dupGroupRetainedEntity[groupKey] = uniquePhysicalKeys[0];
                    _dupGroupRetainedPath[groupKey] = ProtectedPathCatalog.CanonicalizePath(group.Files[0].FullPath);
                }
            }
        }

        // Phase 2: Register candidates; PHY:-keyed candidates first, always reusing _pathToEntityKey when already bound
        foreach (ScanCandidateItem c in candidates.OrderByDescending(x =>
                     !string.IsNullOrWhiteSpace(x.InventoryKey) && x.InventoryKey.StartsWith("PHY:", StringComparison.OrdinalIgnoreCase)))
        {
            string normPath = ProtectedPathCatalog.CanonicalizePath(c.TargetPath);
            string entityKey;
            if (_pathToEntityKey.TryGetValue(normPath, out string? existingKey))
            {
                entityKey = existingKey;
            }
            else
            {
                entityKey = !string.IsNullOrWhiteSpace(c.InventoryKey)
                    ? c.InventoryKey!
                    : ResolveEntityKey(normPath, null);
                _pathToEntityKey[normPath] = entityKey;
                AddEntityPathMapping(entityKey, normPath);
            }

            _candidateToEntityKey[c.Id] = entityKey;
            if (!_entityLogicalBytes.ContainsKey(entityKey))
            {
                _entityLogicalBytes[entityKey] = Math.Max(0L, c.EstimatedBytes);
            }
            _entityPath.TryAdd(entityKey, normPath);

            if (c.IsDeletable && c.IsSelectedByDefault && !c.RequiresExplicitSelection &&
                c.SpecialHandler == SpecialHandlerKind.None &&
                !IsExcluded(normPath) && !IsRetainedPath(normPath) && !IsRetainedEntity(entityKey))
            {
                _selectedEntityKeys.Add(entityKey);
            }
        }
    }

    public void RegisterCandidate(ScanCandidateItem c)
    {
        ArgumentNullException.ThrowIfNull(c);
        string normPath = ProtectedPathCatalog.CanonicalizePath(c.TargetPath);
        string entityKey;
        if (_pathToEntityKey.TryGetValue(normPath, out string? existingKey))
        {
            entityKey = existingKey;
        }
        else
        {
            entityKey = !string.IsNullOrWhiteSpace(c.InventoryKey)
                ? c.InventoryKey!
                : ResolveEntityKey(normPath, null);
            _pathToEntityKey[normPath] = entityKey;
            AddEntityPathMapping(entityKey, normPath);
        }

        _candidateToEntityKey[c.Id] = entityKey;
        if (!_entityLogicalBytes.ContainsKey(entityKey))
        {
            _entityLogicalBytes[entityKey] = Math.Max(0L, c.EstimatedBytes);
        }
        _entityPath.TryAdd(entityKey, normPath);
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
            .Where(k => _entityToPaths.TryGetValue(k, out HashSet<string>? paths)
                ? paths.Any(p => ProtectedPathCatalog.IsEqualOrDescendant(p, norm))
                : (_entityPath.TryGetValue(k, out string? p) && ProtectedPathCatalog.IsEqualOrDescendant(p, norm)))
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

    public string GetEntityKeyByPath(string path)
    {
        string normPath = ProtectedPathCatalog.CanonicalizePath(path);
        if (_pathToEntityKey.TryGetValue(normPath, out string? existing))
        {
            return existing;
        }

        string fallback = ResolveEntityKey(normPath, null);
        _pathToEntityKey[normPath] = fallback;
        AddEntityPathMapping(fallback, normPath);
        _entityPath.TryAdd(fallback, normPath);
        return fallback;
    }

    public string GetEntityKey(ScanCandidateItem item)
    {
        if (_candidateToEntityKey.TryGetValue(item.Id, out string? mapped))
        {
            return mapped;
        }

        string normPath = ProtectedPathCatalog.CanonicalizePath(item.TargetPath);
        string key;
        if (_pathToEntityKey.TryGetValue(normPath, out string? existingByPath))
        {
            key = existingByPath;
        }
        else
        {
            key = !string.IsNullOrWhiteSpace(item.InventoryKey) ? item.InventoryKey! : ResolveEntityKey(normPath, null);
            _pathToEntityKey[normPath] = key;
            AddEntityPathMapping(key, normPath);
        }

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

    public bool IsRetainedPath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string norm = ProtectedPathCatalog.CanonicalizePath(path);
        if (_dupGroupRetainedPath.Values.Any(p => string.Equals(p, norm, StringComparison.OrdinalIgnoreCase)))
        {
            return true;
        }

        if (_pathToEntityKey.TryGetValue(norm, out string? key) && IsRetainedEntity(key))
        {
            return true;
        }

        return false;
    }

    public bool IsHardLinkAliasOfRetained(string? path)
    {
        if (string.IsNullOrWhiteSpace(path)) return false;
        string norm = ProtectedPathCatalog.CanonicalizePath(path);
        if (!_pathToEntityKey.TryGetValue(norm, out string? key))
        {
            return false;
        }

        if (!_entityToDupGroup.TryGetValue(key, out string? groupId) ||
            !_dupGroupRetainedEntity.TryGetValue(groupId, out string? retainedKey) ||
            !_dupGroupRetainedPath.TryGetValue(groupId, out string? retainedPath))
        {
            return false;
        }

        return string.Equals(key, retainedKey, StringComparison.OrdinalIgnoreCase) &&
               !string.Equals(norm, retainedPath, StringComparison.OrdinalIgnoreCase);
    }

    public bool IsRetainedCandidate(ScanCandidateItem item) =>
        IsRetainedPath(item.TargetPath) || IsRetainedEntity(GetEntityKey(item));

    public IReadOnlyDictionary<string, string> GetRetainedCopyMap() =>
        new Dictionary<string, string>(_dupGroupRetainedPath, StringComparer.OrdinalIgnoreCase);

    public bool TrySetRetainedCopy(string groupId, string newRetainedPath)
    {
        if (!_dupGroupEntityKeys.TryGetValue(groupId, out List<string>? keys) ||
            !_dupGroupMemberPaths.TryGetValue(groupId, out HashSet<string>? members))
        {
            return false;
        }

        string norm = ProtectedPathCatalog.CanonicalizePath(newRetainedPath);
        if (!members.Contains(norm))
        {
            return false;
        }

        string targetKey = GetEntityKeyByPath(norm);
        if (!keys.Contains(targetKey, StringComparer.OrdinalIgnoreCase))
        {
            return false;
        }

        _dupGroupRetainedEntity[groupId] = targetKey;
        _dupGroupRetainedPath[groupId] = norm;
        _selectedEntityKeys.Remove(targetKey);
        return true;
    }

    public string? GetRetainedPathForGroup(string groupId)
    {
        if (_dupGroupRetainedPath.TryGetValue(groupId, out string? retainedPath))
        {
            return retainedPath;
        }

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

    public bool IsSelectedByPath(string path) => _selectedEntityKeys.Contains(GetEntityKeyByPath(path));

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

        return TrySelectUnifiedEntity(key, normPath, out blockReason);
    }

    public bool TrySetEntitySelectedByPath(string path, bool selected, out string? blockReason)
    {
        blockReason = null;
        string norm = ProtectedPathCatalog.CanonicalizePath(path);
        string entityKey = GetEntityKeyByPath(norm);

        if (!selected)
        {
            _selectedEntityKeys.Remove(entityKey);
            return true;
        }

        return TrySelectUnifiedEntity(entityKey, norm, out blockReason);
    }

    private bool TrySelectUnifiedEntity(string entityKey, string normPath, out string? blockReason)
    {
        blockReason = null;

        if (IsExcluded(normPath))
        {
            blockReason = "ExcludedByUser";
            return false;
        }

        if (IsHardLinkAliasOfRetained(normPath))
        {
            blockReason = "HardLinkAlias";
            return false;
        }

        if (IsRetainedPath(normPath) || IsRetainedEntity(entityKey))
        {
            blockReason = "RetainedDuplicateCopy";
            return false;
        }

        // Enforce P0-03: never permit selecting ALL physical copies of a duplicate group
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
                c.SpecialHandler == SpecialHandlerKind.None &&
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

            if (IsRetainedPath(c.TargetPath) || IsRetainedEntity(entityKey) || IsHardLinkAliasOfRetained(c.TargetPath) || IsExcluded(c.TargetPath))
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

    private void AddEntityPathMapping(string entityKey, string normPath)
    {
        if (!_entityToPaths.TryGetValue(entityKey, out HashSet<string>? paths))
        {
            paths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
            _entityToPaths[entityKey] = paths;
        }
        paths.Add(normPath);
    }

    private void ClearAllState()
    {
        _selectedEntityKeys.Clear();
        _dupGroupEntityKeys.Clear();
        _dupGroupRetainedEntity.Clear();
        _dupGroupRetainedPath.Clear();
        _dupGroupMemberPaths.Clear();
        _candidateToEntityKey.Clear();
        _pathToEntityKey.Clear();
        _entityToPaths.Clear();
        _entityLogicalBytes.Clear();
        _entityPath.Clear();
        _entityToDupGroup.Clear();
        _hardLinkDuplicateAliases.Clear();
    }
}

public sealed class CleanupPlanBuilder
{
    private readonly IPathGuard _pathGuard;
    private readonly IFileMetadataProvider _metadataProvider;

    public CleanupPlanBuilder(IPathGuard? pathGuard = null, IFileMetadataProvider? metadataProvider = null)
    {
        _pathGuard = pathGuard ?? new PathGuard();
        _metadataProvider = metadataProvider ?? new WindowsFileMetadataProvider();
    }

    public static bool IsIrreversibleSpecialHandler(SpecialHandlerKind kind) =>
        kind is SpecialHandlerKind.RecycleBin
            or SpecialHandlerKind.WindowsUpdateDownload
            or SpecialHandlerKind.DeliveryOptimization
            or SpecialHandlerKind.VssShadowStorage
            or SpecialHandlerKind.DismComponentStore;

    /// <summary>
    /// Detects conflicts between user-excluded paths and system maintenance APIs that operate on a whole
    /// cache/store and cannot filter out child paths. Returns the list of conflicting canonical exclusion paths.
    /// </summary>
    public static IReadOnlyList<string> FindUnfilterableMaintenanceExclusionConflicts(
        ScanCandidateItem item,
        string normalizedTargetPath,
        ScanEnvironmentContext env)
    {
        if (item.SpecialHandler is not (
            SpecialHandlerKind.DeliveryOptimization or
            SpecialHandlerKind.RecycleBin or
            SpecialHandlerKind.DismComponentStore or
            SpecialHandlerKind.VssShadowStorage or
            SpecialHandlerKind.WindowsOld))
        {
            return [];
        }

        if (env.ExcludedPaths == null || env.ExcludedPaths.Count == 0)
        {
            return [];
        }

        string normTarget = ProtectedPathCatalog.CanonicalizePath(normalizedTargetPath);
        if (string.IsNullOrEmpty(normTarget))
        {
            return [];
        }

        var conflicts = new List<string>();
        foreach (string rawEx in env.ExcludedPaths)
        {
            string normEx = ProtectedPathCatalog.CanonicalizePath(rawEx);
            if (string.IsNullOrEmpty(normEx)) continue;

            if (ProtectedPathCatalog.IsEqualOrDescendant(normEx, normTarget) ||
                ProtectedPathCatalog.IsEqualOrDescendant(normTarget, normEx))
            {
                conflicts.Add(normEx);
            }
        }

        return conflicts.Distinct(StringComparer.OrdinalIgnoreCase).ToArray();
    }

    public static (bool IsValid, string? ErrorCode, string? Message) ValidateExecutionRequestAgainstApprovedPlan(
        CleanupPlan approvedPlan,
        CleanupExecutionRequest request)
    {
        ArgumentNullException.ThrowIfNull(approvedPlan);
        ArgumentNullException.ThrowIfNull(request);

        if (!approvedPlan.IsValid)
        {
            return (false, "BlockedPlanInvalid", approvedPlan.RejectionMessage ?? "已批准计划处于无效状态，拒绝执行。");
        }

        string approvedRoot = ProtectedPathCatalog.CanonicalizePath(approvedPlan.TargetDriveRoot);
        string requestRoot = ProtectedPathCatalog.CanonicalizePath(
            !string.IsNullOrWhiteSpace(request.ActiveTargetDriveRoot)
                ? request.ActiveTargetDriveRoot
                : request.Environment.TargetDriveRoot);
        if (!string.Equals(approvedRoot, requestRoot, StringComparison.OrdinalIgnoreCase))
        {
            return (false, "BlockedDriveMismatch",
                $"执行器拒绝：请求目标盘 ({requestRoot}) 与已批准计划盘符 ({approvedRoot}) 不一致。");
        }

        string? effectiveRequestVolume = !string.IsNullOrWhiteSpace(request.ActiveVolumeId)
            ? request.ActiveVolumeId
            : !string.IsNullOrWhiteSpace(request.Environment.VolumeId)
                ? request.Environment.VolumeId
                : request.Session?.Volume.CompositeId;
        if (!string.IsNullOrWhiteSpace(approvedPlan.VolumeId))
        {
            if (string.IsNullOrWhiteSpace(effectiveRequestVolume) ||
                !string.Equals(approvedPlan.VolumeId, effectiveRequestVolume, StringComparison.OrdinalIgnoreCase))
            {
                return (false, "BlockedDriveMismatch",
                    $"执行器拒绝：请求缺少卷标识或与已批准计划卷标识 ({approvedPlan.VolumeId}) 不一致。");
            }
        }

        if (!string.IsNullOrWhiteSpace(approvedPlan.SessionId))
        {
            if (request.Session == null ||
                !string.Equals(approvedPlan.SessionId, request.Session.SessionId, StringComparison.OrdinalIgnoreCase) ||
                approvedPlan.Generation != request.Session.Generation)
            {
                return (false, "BlockedPlanSessionMismatch",
                    "执行器拒绝：请求缺少扫描会话或会话/代次与已批准计划不一致，请重新核对。");
            }
        }

        // Elevation state change invalidates approved plan (especially ElevationRequired -> elevated)
        if (!request.IsDryRun && approvedPlan.ApprovedIsElevated != request.Environment.IsElevated)
        {
            return (false, "BlockedPlanElevationChanged",
                "执行器拒绝：当前执行权限状态与核对批准时不一致，旧计划已失效，请重新核对。");
        }

        if (!request.IsDryRun &&
            request.Environment.IsElevated &&
            approvedPlan.Items.Any(i => i.Disposition == PlannedItemDisposition.ElevationRequired))
        {
            return (false, "BlockedPlanElevationChanged",
                "执行器拒绝：计划内含核对时需提权跳过的项目，提权后须重新核对批准。");
        }

        // PendingConfirmation items cannot be promoted solely by passing ExplicitHighRiskConfirmed=true at execution time
        if (!request.IsDryRun &&
            request.ExplicitHighRiskConfirmed &&
            approvedPlan.Items.Any(i => i.Disposition == PlannedItemDisposition.PendingConfirmation))
        {
            return (false, "BlockedPlanPendingConfirmation",
                "执行器拒绝：该计划仍处于待确认预览状态，未获得最终批准，请重新完成确认流程。");
        }

        // Live execution REQUIRES a FinalApproved plan (ReadOnlyPreview must never be executed directly)
        if (!request.IsDryRun && approvedPlan.AuthorizationStage != PlanAuthorizationStage.FinalApproved)
        {
            return (false, "BlockedPlanNotApproved",
                "执行器拒绝：该计划仍处于只读预览阶段，未获得最终执行批准，请先完成执行确认。");
        }

        // Execution request must NEVER escalate approved deletion modes, permanent flags, or long-path fallback,
        // and must match the approved policy identically (no silent downgrade mismatch between audit & execution)!
        if (!request.IsDryRun)
        {
            if (request.L1DeletionMode == DeletionMode.PermanentDelete &&
                approvedPlan.ApprovedL1DeletionMode != DeletionMode.PermanentDelete)
            {
                return (false, "BlockedPlanActionEscalation",
                    "执行器拒绝：请求试图将 L1 处理模式升级为永久删除，超出已批准计划范围。");
            }

            if (request.L2DeletionMode == DeletionMode.PermanentDelete &&
                approvedPlan.ApprovedL2DeletionMode != DeletionMode.PermanentDelete)
            {
                return (false, "BlockedPlanActionEscalation",
                    "执行器拒绝：请求试图将 L2 处理模式升级为永久删除，超出已批准计划范围。");
            }

            if (request.PermanentDeleteVerifiedRebuildableOnly &&
                !approvedPlan.ApprovedPermanentDeleteVerifiedRebuildableOnly)
            {
                return (false, "BlockedPlanActionEscalation",
                    "执行器拒绝：请求试图开启“永久删除已核实缓存”标记，超出已批准计划范围。");
            }

            if (request.AllowPermanentFallbackForLongPaths &&
                !approvedPlan.ApprovedAllowPermanentFallbackForLongPaths)
            {
                return (false, "BlockedPlanActionEscalation",
                    "执行器拒绝：请求试图开启超长路径永久删除回退，超出已批准计划范围。");
            }

            if (request.L1DeletionMode != approvedPlan.ApprovedL1DeletionMode ||
                request.L2DeletionMode != approvedPlan.ApprovedL2DeletionMode ||
                request.PermanentDeleteVerifiedRebuildableOnly != approvedPlan.ApprovedPermanentDeleteVerifiedRebuildableOnly ||
                request.AllowPermanentFallbackForLongPaths != approvedPlan.ApprovedAllowPermanentFallbackForLongPaths)
            {
                return (false, "BlockedPlanPolicyMismatch",
                    "执行器拒绝：请求的处理模式/策略标记与已批准计划不一致，整批已取消（零命令），请重新核对确认。");
            }
        }

        // Exclusions may only be tightened (added), NEVER weakened (removed) after plan freeze
        if (approvedPlan.FrozenExcludedPaths != null && approvedPlan.FrozenExcludedPaths.Count > 0)
        {
            var currentExclusions = (request.Environment.ExcludedPaths ?? [])
                .Select(ProtectedPathCatalog.CanonicalizePath)
                .Where(p => !string.IsNullOrEmpty(p))
                .ToHashSet(StringComparer.OrdinalIgnoreCase);

            foreach (string frozenEx in approvedPlan.FrozenExcludedPaths)
            {
                string normFrozen = ProtectedPathCatalog.CanonicalizePath(frozenEx);
                if (!string.IsNullOrEmpty(normFrozen) && !currentExclusions.Contains(normFrozen))
                {
                    return (false, "BlockedPlanExclusionWeakened",
                        $"执行器拒绝：已冻结的排除路径 '{normFrozen}' 被移除，旧核对计划已失效。");
                }
            }
        }

        IReadOnlyList<ScanCandidateItem> reqItems = request.SelectedItems ?? [];
        var seenReqIds = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        foreach (ScanCandidateItem ri in reqItems)
        {
            if (!seenReqIds.Add(ri.Id))
            {
                return (false, "BlockedDuplicatePlanItem",
                    $"执行器拒绝：请求中包含重复条目 '{ri.Id}'，整批已取消（零命令）。");
            }
        }

        var approvedById = new Dictionary<string, PlannedItemSummary>(StringComparer.OrdinalIgnoreCase);
        foreach (PlannedItemSummary pi in approvedPlan.Items)
        {
            if (!approvedById.TryAdd(pi.ItemId, pi))
            {
                return (false, "BlockedDuplicatePlanItem",
                    $"执行器拒绝：已批准计划中存在重复条目 '{pi.ItemId}'，整批已取消（零命令）。");
            }
        }

        if (reqItems.Count != approvedPlan.Items.Count)
        {
            return (false, "BlockedPlanItemMismatch",
                $"执行器拒绝：实际请求项数 ({reqItems.Count}) 与已批准计划项数 ({approvedPlan.Items.Count}) 不一致，整批已取消（零命令）。");
        }

        foreach (ScanCandidateItem ri in reqItems)
        {
            if (!approvedById.TryGetValue(ri.Id, out PlannedItemSummary? planned))
            {
                return (false, "BlockedPlanItemMismatch",
                    $"执行器拒绝：请求项 '{ri.Id}' ({ri.DisplayName}) 不在已批准计划中，整批已取消（零命令）。");
            }

            string normReqPath = ProtectedPathCatalog.CanonicalizePath(ri.TargetPath);
            string normPlanPath = ProtectedPathCatalog.CanonicalizePath(planned.TargetPath);
            if (!string.Equals(normReqPath, normPlanPath, StringComparison.OrdinalIgnoreCase) ||
                ri.SpecialHandler != planned.SpecialHandler ||
                ri.Tier != planned.Tier ||
                !string.Equals(ri.RuleId ?? string.Empty, planned.RuleId ?? string.Empty, StringComparison.OrdinalIgnoreCase))
            {
                return (false, "BlockedPlanItemMismatch",
                    $"执行器拒绝：请求项 '{ri.Id}' 的目标/动作/风险等级/规则与已批准计划不一致，整批已取消（零命令）。");
            }
        }

        if (request.RetainedCopyOverrides != null && request.RetainedCopyOverrides.Count > 0)
        {
            IReadOnlyDictionary<string, RetainedDuplicateSnapshot>? frozenRetained = approvedPlan.RetainedDuplicates;
            foreach ((string groupId, string rawOverride) in request.RetainedCopyOverrides)
            {
                string normOverride = ProtectedPathCatalog.CanonicalizePath(rawOverride);
                if (frozenRetained == null ||
                    !frozenRetained.TryGetValue(groupId, out RetainedDuplicateSnapshot? snap) ||
                    !string.Equals(ProtectedPathCatalog.CanonicalizePath(snap.RetainedCanonicalPath), normOverride, StringComparison.OrdinalIgnoreCase))
                {
                    return (false, "BlockedRetainedPlanMismatch",
                        $"保留副本设置已变更（重复组 {groupId}），旧核对计划已失效，请重新核对。");
                }
            }
        }

        return (true, null, null);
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
        CancellationToken cancellationToken = default,
        IReadOnlyDictionary<string, string>? retainedCopyOverrides = null,
        bool allowPermanentFallbackForLongPaths = false,
        long selectionRevision = 0,
        IProgress<(int CurrentItem, int TotalItems, int FilesProcessed, string Stage)>? progress = null)
    {
        ArgumentNullException.ThrowIfNull(env);
        cancellationToken.ThrowIfCancellationRequested();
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

        // P0-04 & v2.3 batch isolation: Reject mixed MoveToRecycleBin + irreversible maintenance in same batch
        bool hasRecycleBinEmpty = items.Any(i => i.SpecialHandler == SpecialHandlerKind.RecycleBin);
        bool hasOtherIrreversibleMaintenance = items.Any(i =>
            i.SpecialHandler != SpecialHandlerKind.None &&
            i.SpecialHandler != SpecialHandlerKind.RecycleBin &&
            IsIrreversibleSpecialHandler(i.SpecialHandler) &&
            (!i.RequiresElevation || env.IsElevated));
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

        if (hasOtherIrreversibleMaintenance && hasMoveToRecycle)
        {
            return InvalidPlan("MaintenanceAndRecycleMixConflict",
                "普通回收清理与不可恢复系统维护必须分批核对和执行，请取消其中一类后分别处理。",
                hasConflict: true, effectiveActiveRoot, effectiveActiveVolume, session);
        }

        // Validate retained copy overrides belong to their respective duplicate groups
        if (retainedCopyOverrides != null && retainedCopyOverrides.Count > 0)
        {
            if (duplicateGroups == null || duplicateGroups.Count == 0)
            {
                return InvalidPlan("InvalidRetainedCopyOverride",
                    "存在保留副本覆盖设置，但当前扫描结果中未找到对应重复组。",
                    hasConflict: false, effectiveActiveRoot, effectiveActiveVolume, session);
            }

            var groupById = duplicateGroups.ToDictionary(g => g.Sha256, StringComparer.OrdinalIgnoreCase);
            foreach ((string groupId, string rawOverridePath) in retainedCopyOverrides)
            {
                if (!groupById.TryGetValue(groupId, out DuplicateGroup? grp))
                {
                    return InvalidPlan("InvalidRetainedCopyOverride",
                        $"保留副本覆盖引用了不存在的重复组 ({groupId})。",
                        hasConflict: false, effectiveActiveRoot, effectiveActiveVolume, session);
                }

                string normOverride = ProtectedPathCatalog.CanonicalizePath(rawOverridePath);
                bool belongsToGroup = grp.Files.Any(f =>
                    string.Equals(ProtectedPathCatalog.CanonicalizePath(f.FullPath), normOverride, StringComparison.OrdinalIgnoreCase));
                if (!belongsToGroup)
                {
                    return InvalidPlan("InvalidRetainedCopyOverride",
                        $"指定的保留副本 ({normOverride}) 不属于重复组 ({groupId})，已拒绝构建计划。",
                        hasConflict: false, effectiveActiveRoot, effectiveActiveVolume, session);
                }
            }
        }

        // Freeze retained copy snapshots using user-specified overrides BEFORE expanding items!
        progress?.Report((0, items.Count, 0, "正在校验重复组保留副本..."));
        IReadOnlyDictionary<string, RetainedDuplicateSnapshot> retainedSnapshots =
            BuildRetainedDuplicateSnapshots(duplicateGroups, retainedCopyOverrides, _metadataProvider, cancellationToken);

        // Phase 1: Evaluate guard/tier/elevation and freeze per-file manifests for ALL ordinary items AND WindowsUpdateDownload
        var draftItems = new List<PlannedItemSummary>(items.Count);
        int totalFrozenFiles = 0;
        int currentItemIdx = 0;

        foreach (ScanCandidateItem item in items)
        {
            cancellationToken.ThrowIfCancellationRequested();
            currentItemIdx++;
            progress?.Report((currentItemIdx, items.Count, totalFrozenFiles, $"正在核对第 {currentItemIdx}/{items.Count} 项：{item.DisplayName}"));
            DeletionMode effectiveMode = ResolveEffectiveMode(item, l1DeletionMode, l2DeletionMode);
            string normPath = ProtectedPathCatalog.CanonicalizePath(item.TargetPath);
            long rawBytes = Math.Max(0L, item.EstimatedBytes);

            if (!item.IsDeletable || item.Tier is RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden ||
                (item.SpecialHandler == SpecialHandlerKind.None &&
                 ReadOnlyAssetPolicy.Classify(normPath, rawBytes, item.Kind is TargetKind.DirectoryContents or TargetKind.SupersededDirectory && item.Origin != TargetOrigin.CatalogRule).IsReadOnly))
            {
                draftItems.Add(new PlannedItemSummary(
                    item.Id, item.DisplayName, item.Category, normPath, item.Tier, effectiveMode,
                    PlannedItemDisposition.Blocked, rawBytes, 0L, 0, 0, 0,
                    $"该项为只读或受保护项（{item.Tier}），不可执行清理。", [], [],
                    SpecialHandler: item.SpecialHandler,
                    Origin: item.Origin,
                    Kind: item.Kind,
                    RuleId: item.RuleId,
                    RequiresElevation: item.RequiresElevation,
                    RequiresExplicitSelection: item.RequiresExplicitSelection));
                continue;
            }

            if (item.RequiresElevation && !env.IsElevated)
            {
                draftItems.Add(new PlannedItemSummary(
                    item.Id, item.DisplayName, item.Category, normPath, item.Tier, effectiveMode,
                    PlannedItemDisposition.ElevationRequired, rawBytes, 0L, 0, 0, 0,
                    "需要管理员权限。", [], [],
                    SpecialHandler: item.SpecialHandler,
                    Origin: item.Origin,
                    Kind: item.Kind,
                    RuleId: item.RuleId,
                    RequiresElevation: item.RequiresElevation,
                    RequiresExplicitSelection: item.RequiresExplicitSelection));
                continue;
            }

            CleanupRule? catalogRule = null;
            if (!string.IsNullOrWhiteSpace(item.RuleId))
            {
                CleanupRuleCatalog.TryGetRule(item.RuleId, out catalogRule);
            }

            bool requiresConfirm = item.RequiresExplicitSelection || item.SpecialHandler != SpecialHandlerKind.None;
            bool explicitConfirmed = requiresConfirm
                ? true
                : (explicitHighRiskConfirmed || item.Origin == TargetOrigin.CatalogRule);
            PathGuardResult guard = _pathGuard.EvaluateTarget(
                new PathGuardRequest(item.TargetPath, item.Origin, catalogRule, explicitConfirmed),
                installedApps,
                env);

            if (guard.Decision != PathGuardDecision.Allowed)
            {
                draftItems.Add(new PlannedItemSummary(
                    item.Id, item.DisplayName, item.Category, normPath, item.Tier, effectiveMode,
                    PlannedItemDisposition.Blocked, rawBytes, 0L, 0, 0, 0,
                    $"安全护栏拦截 ({guard.Decision}): {guard.Reason}", [], [],
                    SpecialHandler: item.SpecialHandler,
                    Origin: item.Origin,
                    Kind: item.Kind,
                    RuleId: item.RuleId,
                    RequiresElevation: item.RequiresElevation,
                    RequiresExplicitSelection: item.RequiresExplicitSelection));
                continue;
            }

            bool isPending = requiresConfirm && !explicitHighRiskConfirmed;

            // API-only SpecialHandlers cannot be enumerated per-file; WindowsUpdateDownload MUST freeze per-file manifest!
            if (item.SpecialHandler != SpecialHandlerKind.None && item.SpecialHandler != SpecialHandlerKind.WindowsUpdateDownload)
            {
                IReadOnlyList<string> exConflicts = FindUnfilterableMaintenanceExclusionConflicts(item, guard.NormalizedPath, env);
                if (exConflicts.Count > 0)
                {
                    string[] prunedNotes = exConflicts
                        .Select(ex => $"整缓存维护与用户排除路径冲突（系统 API 无法按子路径过滤）: {ex}")
                        .ToArray();
                    draftItems.Add(new PlannedItemSummary(
                        item.Id, item.DisplayName, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                        PlannedItemDisposition.Blocked, rawBytes, 0L, 0, prunedNotes.Length, 0,
                        $"系统维护 API 无法按子路径过滤，与用户排除路径冲突已阻断：{string.Join("；", exConflicts)}",
                        [], prunedNotes,
                        SpecialHandler: item.SpecialHandler,
                        Origin: item.Origin,
                        Kind: item.Kind,
                        RuleId: item.RuleId,
                        RequiresElevation: item.RequiresElevation,
                        RequiresExplicitSelection: item.RequiresExplicitSelection));
                    continue;
                }

                draftItems.Add(new PlannedItemSummary(
                    item.Id, item.DisplayName, item.Category, guard.NormalizedPath, item.Tier, effectiveMode,
                    isPending ? PlannedItemDisposition.PendingConfirmation : PlannedItemDisposition.ReadyToExecute,
                    rawBytes, isPending ? 0L : rawBytes, 0, 0, 0,
                    isPending
                        ? "不可恢复的系统维护操作，需本人独立确认后方可纳入执行。"
                        : (item.SpecialHandler == SpecialHandlerKind.WindowsOld
                            ? "仅引导系统工具，不直接删除。"
                            : "特殊系统维护任务（调用系统 API，无法逐文件展开）。"),
                    [], [],
                    SpecialHandler: item.SpecialHandler,
                    Origin: item.Origin,
                    Kind: item.Kind,
                    RuleId: item.RuleId,
                    RequiresElevation: item.RequiresElevation,
                    RequiresExplicitSelection: item.RequiresExplicitSelection));
                continue;
            }

            DeletionMode expandMode = item.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload
                ? DeletionMode.PermanentDelete
                : effectiveMode;
            int baseFrozenCount = totalFrozenFiles;
            FileManifestExpansionResult expansion = FileManifestExpander.ExpandAuthorizedFiles(
                item, guard.NormalizedPath, expandMode, catalogRule, _pathGuard, installedApps, env, nowUtc, cancellationToken, _metadataProvider,
                onFileProcessed: progress == null ? null : n => progress.Report((currentItemIdx, items.Count, baseFrozenCount + n, $"正在冻结第 {currentItemIdx}/{items.Count} 项（已核对 {baseFrozenCount + n} 个文件）")));
            totalFrozenFiles += expansion.Files.Count;

            warnings.AddRange(expansion.Notes);

            PlannedItemDisposition draftDisp = isPending
                ? PlannedItemDisposition.PendingConfirmation
                : (expansion.Files.Count == 0 && expansion.SkippedRecentCount > 0 && expansion.PrunedProtectedPaths.Count == 0
                    ? PlannedItemDisposition.SkippedRetention
                    : expansion.Files.Count == 0 && expansion.PrunedProtectedPaths.Count > 0
                        ? PlannedItemDisposition.SkippedProtectedSubtree
                        : PlannedItemDisposition.ReadyToExecute);

            draftItems.Add(new PlannedItemSummary(
                item.Id, item.DisplayName, item.Category, guard.NormalizedPath, item.Tier, expandMode,
                draftDisp, rawBytes, 0L, expansion.Files.Count,
                expansion.PrunedProtectedPaths.Count, expansion.SkippedRecentCount,
                isPending ? "需要本人明确确认后方可纳入执行（已冻结当前文件清单）。" : string.Empty,
                expansion.Files, expansion.PrunedProtectedPaths,
                SpecialHandler: item.SpecialHandler,
                SkippedInaccessibleCount: expansion.SkippedInaccessibleCount,
                FrozenRemovableDirectories: expansion.AuthorizedSubdirectories ?? [],
                Origin: item.Origin,
                Kind: item.Kind,
                RuleId: item.RuleId,
                RequiresElevation: item.RequiresElevation,
                RequiresExplicitSelection: item.RequiresExplicitSelection));
        }

        string[] frozenExcludedPaths = (env.ExcludedPaths ?? [])
            .Select(ProtectedPathCatalog.CanonicalizePath)
            .Where(p => !string.IsNullOrEmpty(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        // Phase 2: Order-independent multi-source conservative convergence, retention pruning, long-path splitting & global dedup
        var draftPlan = new CleanupPlan(
            IsValid: true,
            RejectionCode: null,
            RejectionMessage: null,
            HasRecycleAndEmptyConflict: false,
            TargetDriveRoot: effectiveActiveRoot,
            VolumeId: effectiveActiveVolume,
            SessionId: session?.SessionId,
            Generation: session?.Generation ?? 0,
            CreatedUtc: nowUtc,
            Items: draftItems,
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
            TotalSkippedRecentFiles: draftItems.Sum(d => d.SkippedRecentCount),
            Warnings: warnings.Distinct(StringComparer.Ordinal).ToArray(),
            PlanId: Guid.NewGuid().ToString("N"),
            PlanRevision: 1,
            RetainedDuplicates: retainedSnapshots,
            TotalSkippedLongPathFiles: 0,
            TotalSkippedInaccessibleFiles: draftItems.Sum(d => d.SkippedInaccessibleCount),
            SelectionRevision: selectionRevision,
            FrozenExcludedPaths: frozenExcludedPaths,
            ApprovedL1DeletionMode: l1DeletionMode,
            ApprovedL2DeletionMode: l2DeletionMode,
            ApprovedPermanentDeleteVerifiedRebuildableOnly: false,
            ApprovedAllowPermanentFallbackForLongPaths: allowPermanentFallbackForLongPaths,
            ApprovedExplicitHighRiskConfirmed: explicitHighRiskConfirmed,
            ApprovedIsElevated: env.IsElevated,
            AuthorizationStage: explicitHighRiskConfirmed
                ? PlanAuthorizationStage.FinalApproved
                : PlanAuthorizationStage.ReadOnlyPreview);

        cancellationToken.ThrowIfCancellationRequested();
        progress?.Report((items.Count, items.Count, totalFrozenFiles, "正在汇总并校验最终只读计划..."));
        return NormalizeAndFinalizePlanItems(
            draftPlan,
            env,
            items,
            installedApps,
            l1DeletionMode,
            l2DeletionMode,
            explicitHighRiskConfirmed,
            permanentVerifiedRebuildableOnly: false,
            duplicateGroups: duplicateGroups,
            incrementRevision: false,
            allowPermanentFallbackForLongPaths: allowPermanentFallbackForLongPaths,
            shrinkOnly: false,
            cancellationToken: cancellationToken);
    }

    /// <summary>
    /// Computes a read-only policy preview on an ALREADY FROZEN plan for display inside the review/confirmation dialog.
    /// NEVER grants FinalApproved authorization — always stamps ReadOnlyPreview.
    /// </summary>
    public CleanupPlan PreviewPolicyOnFrozenPlan(
        CleanupPlan frozenPlan,
        ScanEnvironmentContext latestEnv,
        IReadOnlyList<ScanCandidateItem> selectedItems,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        DeletionMode l1Mode,
        DeletionMode l2Mode,
        bool explicitHighRiskConfirmed,
        bool permanentVerifiedRebuildableOnly,
        IReadOnlyList<DuplicateGroup>? duplicateGroups = null,
        bool allowPermanentFallbackForLongPaths = false)
    {
        CleanupPlan computed = ApplyConfirmedPolicyToFrozenPlan(
            frozenPlan,
            latestEnv,
            selectedItems,
            installedApps,
            l1Mode,
            l2Mode,
            explicitHighRiskConfirmed,
            permanentVerifiedRebuildableOnly,
            duplicateGroups,
            allowPermanentFallbackForLongPaths);

        if (!computed.IsValid)
        {
            return computed;
        }

        return computed with
        {
            AuthorizationStage = PlanAuthorizationStage.ReadOnlyPreview
        };
    }

    /// <summary>
    /// B01 + B02 + Risk 2: Applies user-confirmed options to an ALREADY FROZEN plan.
    /// NEVER re-enumerates directories — only shrinks/filters by latest exclusions,
    /// retained-copy invariants, multi-source conservative policy, long-path splitting,
    /// and applies per-file verified-rebuildable permanent-delete flag.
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
        IReadOnlyList<DuplicateGroup>? duplicateGroups = null,
        bool allowPermanentFallbackForLongPaths = false)
    {
        ArgumentNullException.ThrowIfNull(frozenPlan);
        ArgumentNullException.ThrowIfNull(latestEnv);

        if (!frozenPlan.IsValid)
        {
            return frozenPlan;
        }

        CleanupPlan finalized = NormalizeAndFinalizePlanItems(
            frozenPlan,
            latestEnv,
            selectedItems,
            installedApps,
            l1Mode,
            l2Mode,
            explicitHighRiskConfirmed,
            permanentVerifiedRebuildableOnly,
            duplicateGroups,
            incrementRevision: true,
            allowPermanentFallbackForLongPaths: allowPermanentFallbackForLongPaths,
            shrinkOnly: false);

        if (!finalized.IsValid)
        {
            return finalized;
        }

        return finalized with
        {
            ApprovedL1DeletionMode = l1Mode,
            ApprovedL2DeletionMode = l2Mode,
            ApprovedPermanentDeleteVerifiedRebuildableOnly = permanentVerifiedRebuildableOnly,
            ApprovedAllowPermanentFallbackForLongPaths = allowPermanentFallbackForLongPaths,
            ApprovedExplicitHighRiskConfirmed = explicitHighRiskConfirmed,
            ApprovedIsElevated = latestEnv.IsElevated,
            AuthorizationStage = PlanAuthorizationStage.FinalApproved
        };
    }

    /// <summary>
    /// Execution-time monotonic shrink: consumes ONLY the approved plan's frozen authorization
    /// fields. Latest exclusions/protections may shrink scope, NEVER re-admit skipped long paths,
    /// NEVER promote PendingConfirmation/ElevationRequired/Blocked items, and NEVER escalate
    /// MoveToRecycleBin to PermanentDelete.
    /// </summary>
    public CleanupPlan ShrinkApprovedPlanForExecution(
        CleanupPlan approvedPlan,
        ScanEnvironmentContext latestEnv,
        IReadOnlyList<ScanCandidateItem> selectedItems,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        IReadOnlyList<DuplicateGroup>? duplicateGroups = null)
    {
        ArgumentNullException.ThrowIfNull(approvedPlan);
        ArgumentNullException.ThrowIfNull(latestEnv);

        if (!approvedPlan.IsValid)
        {
            return approvedPlan;
        }

        return NormalizeAndFinalizePlanItems(
            approvedPlan,
            latestEnv,
            selectedItems,
            installedApps,
            approvedPlan.ApprovedL1DeletionMode,
            approvedPlan.ApprovedL2DeletionMode,
            approvedPlan.ApprovedExplicitHighRiskConfirmed,
            approvedPlan.ApprovedPermanentDeleteVerifiedRebuildableOnly,
            duplicateGroups,
            incrementRevision: false,
            allowPermanentFallbackForLongPaths: approvedPlan.ApprovedAllowPermanentFallbackForLongPaths,
            shrinkOnly: true);
    }

    private sealed record FileSourceHit(
        int OriginalIndex,
        ScanCandidateItem Cand,
        PlannedFileEntry Entry,
        string NormFile,
        string PhysOrPathKey,
        bool IsExplicitSubEx,
        string? MatchedGroupId,
        RetainedDuplicateSnapshot? MatchedSnap,
        int MatchedUniqueCount);

    private CleanupPlan NormalizeAndFinalizePlanItems(
        CleanupPlan sourcePlan,
        ScanEnvironmentContext env,
        IReadOnlyList<ScanCandidateItem> selectedItems,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        DeletionMode l1Mode,
        DeletionMode l2Mode,
        bool explicitHighRiskConfirmed,
        bool permanentVerifiedRebuildableOnly,
        IReadOnlyList<DuplicateGroup>? duplicateGroups,
        bool incrementRevision,
        bool allowPermanentFallbackForLongPaths,
        bool shrinkOnly = false,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        ProtectedPathSet protectedSet = ProtectedPathCatalog.Build(env, installedApps);
        var itemMap = selectedItems.ToDictionary(i => i.Id, StringComparer.OrdinalIgnoreCase);
        var retainedSnapshots = sourcePlan.RetainedDuplicates ?? new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);

        // Build unified retained & group-membership lookups (path + physical file ID)
        var retainedByPath = new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);
        var retainedByPhysId = new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);
        var memberByPath = new Dictionary<string, (string GroupId, RetainedDuplicateSnapshot Snap, int UniquePhysicalCount)>(StringComparer.OrdinalIgnoreCase);
        var memberByPhysId = new Dictionary<string, (string GroupId, RetainedDuplicateSnapshot Snap, int UniquePhysicalCount)>(StringComparer.OrdinalIgnoreCase);
        var groupUniqueCount = new Dictionary<string, int>(StringComparer.OrdinalIgnoreCase);

        foreach (RetainedDuplicateSnapshot snap in retainedSnapshots.Values)
        {
            string normRetained = ProtectedPathCatalog.CanonicalizePath(snap.RetainedCanonicalPath);
            retainedByPath[normRetained] = snap;
            if (!string.IsNullOrEmpty(snap.PhysicalFileId))
            {
                retainedByPhysId[snap.PhysicalFileId] = snap;
            }
        }

        if (duplicateGroups != null)
        {
            foreach (DuplicateGroup grp in duplicateGroups)
            {
                if (grp.Files.Count == 0) continue;

                RetainedDuplicateSnapshot snap = retainedSnapshots.TryGetValue(grp.Sha256, out RetainedDuplicateSnapshot? s)
                    ? s
                    : new RetainedDuplicateSnapshot(
                        grp.Sha256,
                        ProtectedPathCatalog.CanonicalizePath(grp.Files[0].FullPath),
                        grp.FileSizeBytes,
                        grp.Files[0].LastWriteTimeUtc,
                        grp.Files[0].PhysicalFileId,
                        null,
                        grp.Sha256,
                        IsVerified: true);

                string normRetained = ProtectedPathCatalog.CanonicalizePath(snap.RetainedCanonicalPath);
                retainedByPath.TryAdd(normRetained, snap);
                if (!string.IsNullOrEmpty(snap.PhysicalFileId))
                {
                    retainedByPhysId.TryAdd(snap.PhysicalFileId, snap);
                }

                var uniquePhysKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                foreach (DuplicateFileEntry file in grp.Files)
                {
                    string normFile = ProtectedPathCatalog.CanonicalizePath(file.FullPath);
                    string? physId = file.PhysicalFileId;
                    if (string.IsNullOrEmpty(physId) && string.Equals(normFile, normRetained, StringComparison.OrdinalIgnoreCase))
                    {
                        physId = snap.PhysicalFileId;
                    }
                    string physOrPath = !string.IsNullOrEmpty(physId)
                        ? $"PHY:{physId.ToUpperInvariant()}"
                        : $"PATH:{normFile.ToUpperInvariant()}";
                    uniquePhysKeys.Add(physOrPath);
                }

                int uniqueCount = uniquePhysKeys.Count;
                groupUniqueCount[grp.Sha256] = uniqueCount;

                foreach (DuplicateFileEntry file in grp.Files)
                {
                    string normFile = ProtectedPathCatalog.CanonicalizePath(file.FullPath);
                    memberByPath[normFile] = (grp.Sha256, snap, uniqueCount);
                    if (!string.IsNullOrEmpty(file.PhysicalFileId))
                    {
                        memberByPhysId[file.PhysicalFileId] = (grp.Sha256, snap, uniqueCount);
                    }
                }
            }
        }

        // Per-item working buffers so multi-source convergence is completely independent of checkbox/selection order
        int count = sourcePlan.Items.Count;
        var keptByItem = new List<PlannedFileEntry>[count];
        var prunedByItem = new List<string>[count];
        var longPathByItem = new List<string>[count];
        var longPathRecordsByItem = new List<SkippedLongPathFileRecord>[count];
        var retainedOrGroupPrunedCount = new int[count];
        var firstRetainedOrGroupReason = new string?[count];
        var isExplicitSubExByItem = new bool[count];
        var isEligibleExpandedItem = new bool[count];
        var isPendingByItem = new bool[count];

        for (int i = 0; i < count; i++)
        {
            keptByItem[i] = [];
            prunedByItem[i] = new List<string>(sourcePlan.Items[i].PrunedProtectedPaths);
            longPathByItem[i] = [];
            longPathRecordsByItem[i] = [];

            PlannedItemSummary p = sourcePlan.Items[i];
            if (!itemMap.TryGetValue(p.ItemId, out ScanCandidateItem? cand)) continue;
            if (p.Disposition == PlannedItemDisposition.Blocked) continue;
            if (p.Disposition == PlannedItemDisposition.ElevationRequired || (cand.RequiresElevation && !env.IsElevated)) continue;

            isPendingByItem[i] = shrinkOnly
                ? p.Disposition == PlannedItemDisposition.PendingConfirmation
                : (cand.RequiresExplicitSelection || cand.SpecialHandler != SpecialHandlerKind.None) && !explicitHighRiskConfirmed;

            if (cand.SpecialHandler != SpecialHandlerKind.None && cand.SpecialHandler != SpecialHandlerKind.WindowsUpdateDownload)
            {
                continue;
            }

            isEligibleExpandedItem[i] = true;
            CleanupRule? rule = null;
            if (!string.IsNullOrWhiteSpace(cand.RuleId))
                CleanupRuleCatalog.TryGetRule(cand.RuleId, out rule);
            isExplicitSubExByItem[i] = rule?.IsExplicitSubException == true &&
                                       ProtectedPathCatalog.MatchesExplicitSubException(p.TargetPath, env);

            // Carry forward previously split long-path skip records idempotently across recalculations
            if (p.SkippedLongPathRecords != null && p.SkippedLongPathRecords.Count > 0)
            {
                foreach (SkippedLongPathFileRecord lpRec in p.SkippedLongPathRecords)
                {
                    if (FileManifestExpander.IsExcludedOrProtectedForPruning(
                        lpRec.CanonicalPath, isExplicitSubExByItem[i], env, installedApps, protectedSet, out string? exReason))
                    {
                        prunedByItem[i].Add($"{lpRec.CanonicalPath} ({exReason})");
                    }
                    else if (!shrinkOnly &&
                             allowPermanentFallbackForLongPaths &&
                             lpRec.OriginalEntry != null &&
                             !string.IsNullOrEmpty(lpRec.OriginalEntry.FullContentHash))
                    {
                        keptByItem[i].Add(lpRec.OriginalEntry with { EffectiveMode = DeletionMode.PermanentDelete });
                    }
                    else
                    {
                        longPathRecordsByItem[i].Add(lpRec);
                        longPathByItem[i].Add(
                            $"{lpRec.CanonicalPath} ({AuditReportWriter.FormatBytes(lpRec.SizeBytes)}, {lpRec.Reason})");
                    }
                }
            }
            else if (p.SkippedLongPathEntries != null && p.SkippedLongPathEntries.Count > 0)
            {
                foreach (string existingDisplay in p.SkippedLongPathEntries)
                {
                    longPathByItem[i].Add(existingDisplay);
                }
            }
        }

        // Step A: Gather ALL hits for every unique physical file across all expanded items (ordinary + WindowsUpdateDownload)
        var hitsByKey = new Dictionary<string, List<FileSourceHit>>(StringComparer.OrdinalIgnoreCase);
        var hitOrder = new List<string>();
        var rawUniqueFileBytes = new Dictionary<string, long>(StringComparer.OrdinalIgnoreCase);
        var expandedFilePaths = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        for (int i = 0; i < count; i++)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!isEligibleExpandedItem[i]) continue;
            PlannedItemSummary p = sourcePlan.Items[i];
            ScanCandidateItem cand = itemMap[p.ItemId];

            foreach (PlannedFileEntry f in p.ExpandedFiles)
            {
                string normFile = ProtectedPathCatalog.CanonicalizePath(f.CanonicalPath);
                string physOrPathKey = !string.IsNullOrEmpty(f.PhysicalFileId)
                    ? $"PHY:{f.PhysicalFileId.ToUpperInvariant()}"
                    : $"PATH:{normFile.ToUpperInvariant()}";

                expandedFilePaths.Add(normFile);
                rawUniqueFileBytes.TryAdd(physOrPathKey, Math.Max(0L, f.SizeBytes));

                string? matchedGroupId = null;
                RetainedDuplicateSnapshot? matchedSnap = null;
                int matchedUniqueCount = 0;
                if (memberByPath.TryGetValue(normFile, out var byPath))
                    (matchedGroupId, matchedSnap, matchedUniqueCount) = byPath;
                else if (!string.IsNullOrEmpty(f.PhysicalFileId) && memberByPhysId.TryGetValue(f.PhysicalFileId, out var byPhys))
                    (matchedGroupId, matchedSnap, matchedUniqueCount) = byPhys;
                else if (!string.IsNullOrEmpty(f.DuplicateGroupId) && retainedSnapshots.TryGetValue(f.DuplicateGroupId, out var byIdSnap))
                {
                    matchedGroupId = f.DuplicateGroupId;
                    matchedSnap = byIdSnap;
                    matchedUniqueCount = groupUniqueCount.GetValueOrDefault(f.DuplicateGroupId, 2);
                }

                if (!hitsByKey.TryGetValue(physOrPathKey, out List<FileSourceHit>? list))
                {
                    list = [];
                    hitsByKey[physOrPathKey] = list;
                    hitOrder.Add(physOrPathKey);
                }

                list.Add(new FileSourceHit(i, cand, f, normFile, physOrPathKey, isExplicitSubExByItem[i],
                    matchedGroupId, matchedSnap, matchedUniqueCount));
            }
        }

        // Step B: Resolve each unique physical file using MOST CONSERVATIVE policy across all hitting sources
        var plannedDupPhysicalByGroup = new Dictionary<string, HashSet<string>>(StringComparer.OrdinalIgnoreCase);

        foreach (string physOrPathKey in hitOrder)
        {
            cancellationToken.ThrowIfCancellationRequested();
            List<FileSourceHit> hits = hitsByKey[physOrPathKey];

            // 1. If ANY hit is excluded/protected/read-only/retained/hardlink-alias/unverifiable-group -> prune from ALL hits!
            string? hardPruneTag = null;
            string? hardPruneDisplay = null;
            bool isRetainedOrGroupPrune = false;

            foreach (FileSourceHit h in hits)
            {
                if (FileManifestExpander.IsExcludedOrProtectedForPruning(
                    h.NormFile, h.IsExplicitSubEx, env, installedApps, protectedSet, out string? pruneReason))
                {
                    hardPruneTag = pruneReason;
                    break;
                }

                if (retainedByPath.ContainsKey(h.NormFile))
                {
                    hardPruneTag = "RetainedDuplicateCopy";
                    hardPruneDisplay = "已排除指定保留副本";
                    isRetainedOrGroupPrune = true;
                    break;
                }

                if (!string.IsNullOrEmpty(h.Entry.PhysicalFileId) && retainedByPhysId.ContainsKey(h.Entry.PhysicalFileId))
                {
                    hardPruneTag = "RetainedDuplicateHardLinkAlias";
                    hardPruneDisplay = "已排除保留副本的硬链接别名";
                    isRetainedOrGroupPrune = true;
                    break;
                }

                if (h.MatchedGroupId != null && h.MatchedSnap != null)
                {
                    if (!h.MatchedSnap.IsVerified)
                    {
                        hardPruneTag = $"RetainedCopyUnverifiable: {h.MatchedSnap.VerificationError}";
                        hardPruneDisplay = $"保留副本无法验证，已暂停整组 ({h.MatchedSnap.VerificationError})";
                        isRetainedOrGroupPrune = true;
                        break;
                    }

                    if (h.MatchedUniqueCount < 2)
                    {
                        hardPruneTag = "SinglePhysicalCopyOnly";
                        hardPruneDisplay = "该重复组仅存在单个物理文件（无独立备份），已暂停整组";
                        isRetainedOrGroupPrune = true;
                        break;
                    }
                }
            }

            if (hardPruneTag != null)
            {
                foreach (FileSourceHit h in hits)
                {
                    prunedByItem[h.OriginalIndex].Add($"{h.NormFile} ({hardPruneTag})");
                    if (isRetainedOrGroupPrune)
                    {
                        retainedOrGroupPrunedCount[h.OriginalIndex]++;
                        firstRetainedOrGroupReason[h.OriginalIndex] ??= hardPruneDisplay;
                    }
                }
                continue;
            }

            // 2. Duplicate group floor check (must retain at least one physical copy)
            FileSourceHit? groupHit = hits.FirstOrDefault(h => h.MatchedGroupId != null && h.MatchedSnap != null);
            if (groupHit != null)
            {
                string grpId = groupHit.MatchedGroupId!;
                if (!plannedDupPhysicalByGroup.TryGetValue(grpId, out HashSet<string>? gSet))
                {
                    gSet = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
                    plannedDupPhysicalByGroup[grpId] = gSet;
                }

                if (!gSet.Contains(physOrPathKey) && gSet.Count >= groupHit.MatchedUniqueCount - 1)
                {
                    foreach (FileSourceHit h in hits)
                    {
                        prunedByItem[h.OriginalIndex].Add($"{h.NormFile} (MustRetainAtLeastOneCopy)");
                        retainedOrGroupPrunedCount[h.OriginalIndex]++;
                        firstRetainedOrGroupReason[h.OriginalIndex] ??= "重复组至少必须保留一份可用副本，已拦截";
                    }
                    continue;
                }

                gSet.Add(physOrPathKey);
            }

            // 3. Pick the MOST CONSERVATIVE owner (L2 / explicit-confirm / duplicate-group ALWAYS wins over L1 parent!)
            FileSourceHit owner = hits
                .OrderByDescending(h => (h.Cand.RequiresExplicitSelection || h.Cand.Tier == RiskTier.L2_SystemOrConfirm || h.MatchedGroupId != null) ? 1 : 0)
                .ThenByDescending(h => h.Cand.SpecialHandler == SpecialHandlerKind.None ? 1 : 0)
                .ThenBy(h => h.OriginalIndex)
                .First();

            bool anyRequiresConfirmOrL2 = hits.Any(h =>
                h.Cand.RequiresExplicitSelection ||
                h.Cand.Tier == RiskTier.L2_SystemOrConfirm ||
                !string.IsNullOrEmpty(h.Entry.DuplicateGroupId) ||
                h.MatchedGroupId != null);

            bool allVerifiedRebuildable = !anyRequiresConfirmOrL2 &&
                hits.All(h => h.Entry.IsVerifiedRebuildableCache && h.Cand.SpecialHandler == SpecialHandlerKind.None);

            // 4. Determine final EffectiveMode strictly from converged conservative policy
            bool hasOrdinaryHit = hits.Any(h => h.Cand.SpecialHandler == SpecialHandlerKind.None);
            DeletionMode fileMode;
            if (owner.Cand.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload && !hasOrdinaryHit)
            {
                fileMode = DeletionMode.PermanentDelete;
            }
            else if (anyRequiresConfirmOrL2)
            {
                fileMode = permanentVerifiedRebuildableOnly ? DeletionMode.MoveToRecycleBin : l2Mode;
            }
            else if (permanentVerifiedRebuildableOnly)
            {
                fileMode = allVerifiedRebuildable ? DeletionMode.PermanentDelete : DeletionMode.MoveToRecycleBin;
            }
            else
            {
                fileMode = (l1Mode == DeletionMode.PermanentDelete && !allVerifiedRebuildable)
                    ? DeletionMode.MoveToRecycleBin
                    : l1Mode;
            }

            // Shrink-only monotonic guard: never escalate an already-approved RecycleBin entry to PermanentDelete!
            if (shrinkOnly &&
                owner.Entry.EffectiveMode == DeletionMode.MoveToRecycleBin &&
                fileMode == DeletionMode.PermanentDelete)
            {
                fileMode = DeletionMode.MoveToRecycleBin;
            }

            // Fail-closed: NEVER promote a file to PermanentDelete without a valid full SHA-256 credential!
            if (fileMode == DeletionMode.PermanentDelete && string.IsNullOrEmpty(owner.Entry.FullContentHash))
            {
                if (owner.Cand.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload && !hasOrdinaryHit)
                {
                    prunedByItem[owner.OriginalIndex].Add($"{owner.NormFile} (MissingFullContentCredentialForPermanentDelete)");
                    continue;
                }

                fileMode = DeletionMode.MoveToRecycleBin;
                allVerifiedRebuildable = false;
            }

            // 5. Split >259-char RecycleBin paths at PLAN stage so plan & queue agree!
            if (fileMode == DeletionMode.MoveToRecycleBin && owner.NormFile.Length > RecycleBinService.ShellMaxPath)
            {
                if (allowPermanentFallbackForLongPaths && !string.IsNullOrEmpty(owner.Entry.FullContentHash))
                {
                    fileMode = DeletionMode.PermanentDelete;
                }
                else
                {
                    const string lpReason = "超过 259 字符回收站上限，默认跳过";
                    PlannedFileEntry storedEntry = owner.Entry with
                    {
                        EffectiveMode = fileMode,
                        IsVerifiedRebuildableCache = allVerifiedRebuildable,
                        DuplicateGroupId = groupHit?.MatchedGroupId ?? owner.Entry.DuplicateGroupId
                    };
                    if (!longPathRecordsByItem[owner.OriginalIndex].Any(r =>
                        string.Equals(r.CanonicalPath, owner.NormFile, StringComparison.OrdinalIgnoreCase)))
                    {
                        longPathRecordsByItem[owner.OriginalIndex].Add(new SkippedLongPathFileRecord(
                            owner.NormFile, owner.Entry.SizeBytes, owner.Entry.AllocatedBytes, lpReason, storedEntry));
                        longPathByItem[owner.OriginalIndex].Add(
                            $"{owner.NormFile} ({AuditReportWriter.FormatBytes(owner.Entry.SizeBytes)}, {lpReason})");
                    }
                    continue;
                }
            }

            PlannedFileEntry finalEntry = owner.Entry with
            {
                EffectiveMode = fileMode,
                IsVerifiedRebuildableCache = allVerifiedRebuildable,
                DuplicateGroupId = groupHit?.MatchedGroupId ?? owner.Entry.DuplicateGroupId
            };
            keptByItem[owner.OriginalIndex].Add(finalEntry);
        }

        // Step C: Build finalized PlannedItemSummary list & recompute ALL metrics
        var finalized = new PlannedItemSummary[count];
        var seenSpecialKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var seenUnexpandedRawKeys = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        long rawSelectedUniqueBytes = rawUniqueFileBytes.Values.Sum();

        bool hasEmptyRecycleBin = false;
        bool hasOtherIrreversibleMaintenance = false;
        bool anyMoveToRecycle = false;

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
        int prunedTotal = 0;
        int skippedRecentTotal = 0;
        int skippedLongPathTotal = 0;
        int skippedInaccessibleTotal = 0;

        for (int i = 0; i < count; i++)
        {
            PlannedItemSummary p = sourcePlan.Items[i];
            itemMap.TryGetValue(p.ItemId, out ScanCandidateItem? cand);
            skippedRecentTotal += p.SkippedRecentCount;
            skippedInaccessibleTotal += p.SkippedInaccessibleCount;

            if (cand == null)
            {
                blockedCount++;
                blockedBytes += p.RawBytes;
                prunedTotal += p.PrunedProtectedPaths.Count;
                finalized[i] = p with { Disposition = PlannedItemDisposition.Blocked, ExecutableBytes = 0, FileCount = 0, ExpandedFiles = [] };
                continue;
            }

            if (p.Disposition == PlannedItemDisposition.Blocked)
            {
                blockedCount++;
                blockedBytes += p.RawBytes;
                prunedTotal += p.PrunedProtectedPaths.Count;
                if (!expandedFilePaths.Contains(ProtectedPathCatalog.CanonicalizePath(p.TargetPath)) &&
                    seenUnexpandedRawKeys.Add($"PATH:{p.TargetPath}"))
                {
                    rawSelectedUniqueBytes += p.RawBytes;
                }
                finalized[i] = p with { SpecialHandler = cand.SpecialHandler };
                continue;
            }

            if (p.Disposition == PlannedItemDisposition.ElevationRequired || (cand.RequiresElevation && !env.IsElevated))
            {
                elevCount++;
                elevBytes += p.RawBytes;
                prunedTotal += p.PrunedProtectedPaths.Count;
                if (!expandedFilePaths.Contains(ProtectedPathCatalog.CanonicalizePath(p.TargetPath)) &&
                    seenUnexpandedRawKeys.Add($"PATH:{p.TargetPath}"))
                {
                    rawSelectedUniqueBytes += p.RawBytes;
                }
                finalized[i] = p with { Disposition = PlannedItemDisposition.ElevationRequired, ExecutableBytes = 0, SpecialHandler = cand.SpecialHandler };
                continue;
            }

            bool isPending = isPendingByItem[i];

            // API-only SpecialHandlers (all except WindowsUpdateDownload)
            if (cand.SpecialHandler != SpecialHandlerKind.None && cand.SpecialHandler != SpecialHandlerKind.WindowsUpdateDownload)
            {
                IReadOnlyList<string> exConflicts = FindUnfilterableMaintenanceExclusionConflicts(cand, p.TargetPath, env);
                if (exConflicts.Count > 0)
                {
                    string[] prunedNotes = exConflicts
                        .Select(ex => $"整缓存维护与用户排除路径冲突（系统 API 无法按子路径过滤）: {ex}")
                        .ToArray();
                    blockedCount++;
                    blockedBytes += p.RawBytes;
                    prunedTotal += prunedNotes.Length;
                    string specConflictKey = $"SPEC:{cand.SpecialHandler}:{p.TargetPath}";
                    if (seenUnexpandedRawKeys.Add(specConflictKey))
                    {
                        rawSelectedUniqueBytes += p.RawBytes;
                    }
                    finalized[i] = p with
                    {
                        Disposition = PlannedItemDisposition.Blocked,
                        ExecutableBytes = 0L,
                        EffectiveMode = DeletionMode.PermanentDelete,
                        PrunedProtectedCount = prunedNotes.Length,
                        PrunedProtectedPaths = prunedNotes,
                        SpecialHandler = cand.SpecialHandler,
                        Reason = $"系统维护 API 无法按子路径过滤，与用户排除路径冲突已阻断：{string.Join("；", exConflicts)}"
                    };
                    continue;
                }

                prunedTotal += p.PrunedProtectedPaths.Count;
                string specKey = $"SPEC:{cand.SpecialHandler}:{p.TargetPath}";
                if (seenUnexpandedRawKeys.Add(specKey))
                {
                    rawSelectedUniqueBytes += p.RawBytes;
                }

                if (cand.SpecialHandler == SpecialHandlerKind.RecycleBin) hasEmptyRecycleBin = true;
                else if (IsIrreversibleSpecialHandler(cand.SpecialHandler)) hasOtherIrreversibleMaintenance = true;

                if (isPending)
                {
                    pendingCount++;
                    pendingBytes += p.RawBytes;
                    finalized[i] = p with
                    {
                        Disposition = PlannedItemDisposition.PendingConfirmation,
                        ExecutableBytes = 0,
                        EffectiveMode = DeletionMode.PermanentDelete,
                        SpecialHandler = cand.SpecialHandler,
                        Reason = "不可恢复的系统维护操作，需本人独立确认后方可纳入执行。"
                    };
                }
                else
                {
                    long execBytes = seenSpecialKeys.Add(specKey) ? p.RawBytes : 0L;
                    execTotal += execBytes;
                    if (cand.SpecialHandler is SpecialHandlerKind.WindowsOld or SpecialHandlerKind.DismComponentStore or SpecialHandlerKind.VssShadowStorage)
                        uncertainTotal += execBytes;
                    else
                        immediateTotal += execBytes;

                    finalized[i] = p with
                    {
                        Disposition = PlannedItemDisposition.ReadyToExecute,
                        ExecutableBytes = execBytes,
                        EffectiveMode = DeletionMode.PermanentDelete,
                        SpecialHandler = cand.SpecialHandler,
                        Reason = cand.SpecialHandler == SpecialHandlerKind.WindowsOld
                            ? "仅引导系统工具，不直接删除。"
                            : "特殊系统维护任务（调用系统 API，无法逐文件展开）。"
                    };
                }
                continue;
            }

            // Ordinary items AND WindowsUpdateDownload (frozen per-file manifest!)
            if (cand.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload)
            {
                hasOtherIrreversibleMaintenance = true;
            }

            List<PlannedFileEntry> keptFiles = keptByItem[i];
            List<string> prunedList = prunedByItem[i];
            List<string> longPathList = longPathByItem[i];
            List<SkippedLongPathFileRecord> longPathRecords = longPathRecordsByItem[i];
            int retainedOrGroupHere = retainedOrGroupPrunedCount[i];
            string? firstRetainedMsg = firstRetainedOrGroupReason[i];

            long itemExecBytes = keptFiles.Sum(f => Math.Max(0L, f.SizeBytes));
            long itemLongPathBytes = 0L;
            if (longPathList.Count > 0)
            {
                skippedLongPathTotal += longPathList.Count;
            }

            // Filter frozen subdirectories against LATEST exclusions & protection rules (NEVER re-enumerate disk!)
            IReadOnlyList<string> filteredFrozenDirs = (p.FrozenRemovableDirectories ?? [])
                .Where(d => !FileManifestExpander.IsExcludedOrProtectedForPruning(
                    d, isExplicitSubExByItem[i], env, installedApps, protectedSet, out _))
                .ToArray();

            prunedTotal += prunedList.Count;

            if (p.ExpandedFiles.Count == 0 &&
                !expandedFilePaths.Contains(ProtectedPathCatalog.CanonicalizePath(p.TargetPath)) &&
                seenUnexpandedRawKeys.Add($"PATH:{p.TargetPath}"))
            {
                rawSelectedUniqueBytes += p.RawBytes;
            }

            if (isPending)
            {
                if (keptFiles.Count > 0)
                {
                    pendingCount++;
                    pendingBytes += itemExecBytes;
                    finalized[i] = p with
                    {
                        Disposition = PlannedItemDisposition.PendingConfirmation,
                        EffectiveMode = cand.SpecialHandler == SpecialHandlerKind.WindowsUpdateDownload
                            ? DeletionMode.PermanentDelete
                            : (keptFiles.Any(f => f.EffectiveMode == DeletionMode.MoveToRecycleBin) ? DeletionMode.MoveToRecycleBin : DeletionMode.PermanentDelete),
                        ExecutableBytes = 0L,
                        FileCount = keptFiles.Count,
                        PrunedProtectedCount = prunedList.Count,
                        ExpandedFiles = keptFiles,
                        PrunedProtectedPaths = prunedList,
                        SpecialHandler = cand.SpecialHandler,
                        SkippedLongPathCount = longPathList.Count,
                        SkippedLongPathEntries = longPathList,
                        SkippedLongPathRecords = longPathRecords,
                        FrozenRemovableDirectories = filteredFrozenDirs,
                        Reason = retainedOrGroupHere > 0
                            ? $"需要本人明确确认后方可纳入执行（已排除保留/受保护项 {retainedOrGroupHere} 项）。"
                            : "需要本人明确确认后方可纳入执行（已冻结当前文件清单）。"
                    };
                }
                else
                {
                    bool blockedByRetained = retainedOrGroupHere > 0 || prunedList.Count > 0;
                    if (blockedByRetained)
                    {
                        blockedCount++;
                        blockedBytes += p.RawBytes;
                    }
                    finalized[i] = p with
                    {
                        Disposition = blockedByRetained ? PlannedItemDisposition.Blocked : PlannedItemDisposition.SkippedProtectedSubtree,
                        ExecutableBytes = 0L,
                        FileCount = 0,
                        PrunedProtectedCount = prunedList.Count,
                        ExpandedFiles = [],
                        PrunedProtectedPaths = prunedList,
                        SpecialHandler = cand.SpecialHandler,
                        SkippedLongPathCount = longPathList.Count,
                        SkippedLongPathEntries = longPathList,
                        SkippedLongPathRecords = longPathRecords,
                        FrozenRemovableDirectories = filteredFrozenDirs,
                        Reason = firstRetainedMsg ??
                                 (longPathList.Count > 0
                                     ? $"文件超过 259 字符回收站上限，默认跳过（{longPathList.Count} 项）。"
                                     : prunedList.Count > 0
                                         ? $"所有子项均受保护或为保留副本（剪枝 {prunedList.Count} 项），无可处理文件。"
                                         : "无可处理文件。")
                    };
                }
                continue;
            }

            foreach (PlannedFileEntry f in keptFiles)
            {
                if (f.EffectiveMode == DeletionMode.MoveToRecycleBin)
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
            }

            execTotal += itemExecBytes;
            DeletionMode summaryMode = keptFiles.Any(f => f.EffectiveMode == DeletionMode.MoveToRecycleBin)
                ? DeletionMode.MoveToRecycleBin
                : (keptFiles.Count > 0 ? DeletionMode.PermanentDelete : p.EffectiveMode);

            bool blockedAsSingleRetainedOrGroup =
                keptFiles.Count == 0 && cand.Kind == TargetKind.SingleFile && retainedOrGroupHere > 0;
            if (blockedAsSingleRetainedOrGroup)
            {
                blockedCount++;
                blockedBytes += p.RawBytes;
            }

            PlannedItemDisposition disposition =
                blockedAsSingleRetainedOrGroup
                    ? PlannedItemDisposition.Blocked
                    : keptFiles.Count == 0 && p.SkippedRecentCount > 0 && prunedList.Count == 0 && longPathList.Count == 0
                        ? PlannedItemDisposition.SkippedRetention
                        : keptFiles.Count == 0
                            ? PlannedItemDisposition.SkippedProtectedSubtree
                            : PlannedItemDisposition.ReadyToExecute;

            _ = itemLongPathBytes;
            string msg = disposition switch
            {
                PlannedItemDisposition.Blocked => firstRetainedMsg != null
                    ? $"{firstRetainedMsg}（已拦截）。"
                    : "该文件为指定保留副本或受重复组保留策略保护，已拦截。",
                PlannedItemDisposition.SkippedRetention => $"所有文件均在保留期内（跳过 {p.SkippedRecentCount} 个近期文件）。",
                PlannedItemDisposition.SkippedProtectedSubtree => longPathList.Count > 0 && prunedList.Count == 0
                    ? $"所有文件均超过 259 字符回收站上限，默认跳过（{longPathList.Count} 项）。"
                    : firstRetainedMsg != null
                        ? $"{firstRetainedMsg}（共排除 {prunedList.Count} 项），无可处理文件。"
                        : $"所有子项均受保护、为保留副本或不可读（剪枝 {prunedList.Count} 项）。",
                _ => $"已展开 {keptFiles.Count} 个可处理文件" +
                     (prunedList.Count > 0 ? $"，已剪枝保护/保留/不可读项 {prunedList.Count}" : string.Empty) +
                     (longPathList.Count > 0 ? $"，跳过超长路径 {longPathList.Count}" : string.Empty) +
                     (p.SkippedRecentCount > 0 ? $"，跳过保留期内 {p.SkippedRecentCount}" : string.Empty)
            };

            finalized[i] = p with
            {
                Disposition = disposition,
                EffectiveMode = summaryMode,
                ExecutableBytes = itemExecBytes,
                FileCount = keptFiles.Count,
                PrunedProtectedCount = prunedList.Count,
                ExpandedFiles = keptFiles,
                PrunedProtectedPaths = prunedList,
                SpecialHandler = cand.SpecialHandler,
                SkippedLongPathCount = longPathList.Count,
                SkippedLongPathEntries = longPathList,
                SkippedLongPathRecords = longPathRecords,
                FrozenRemovableDirectories = filteredFrozenDirs,
                Reason = msg
            };
        }

        // Re-check batch conflict after final per-file mode assignment
        if (hasEmptyRecycleBin && anyMoveToRecycle)
        {
            return InvalidPlan("RecycleAndEmptyConflict",
                "同一批次不能同时包含“移至回收站”和“清空回收站”。请取消其中一项，单独核实后再分步执行。",
                hasConflict: true, sourcePlan.TargetDriveRoot, sourcePlan.VolumeId, null);
        }

        if (hasOtherIrreversibleMaintenance && anyMoveToRecycle)
        {
            return InvalidPlan("MaintenanceAndRecycleMixConflict",
                "普通回收清理与不可恢复系统维护必须分批核对和执行，请取消其中一类后分别处理。",
                hasConflict: true, sourcePlan.TargetDriveRoot, sourcePlan.VolumeId, null);
        }

        return sourcePlan with
        {
            PlanRevision = incrementRevision ? sourcePlan.PlanRevision + 1 : sourcePlan.PlanRevision,
            Items = finalized,
            RawSelectedUniqueBytes = rawSelectedUniqueBytes,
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
            TotalPrunedProtectedFiles = prunedTotal,
            TotalSkippedRecentFiles = skippedRecentTotal,
            TotalSkippedLongPathFiles = skippedLongPathTotal,
            TotalSkippedInaccessibleFiles = skippedInaccessibleTotal
        };
    }

    public static IReadOnlyDictionary<string, RetainedDuplicateSnapshot> BuildRetainedDuplicateSnapshots(
        IReadOnlyList<DuplicateGroup>? duplicateGroups,
        IReadOnlyDictionary<string, string>? retainedCopyOverrides,
        IFileMetadataProvider? metadataProvider = null,
        CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        var result = new Dictionary<string, RetainedDuplicateSnapshot>(StringComparer.OrdinalIgnoreCase);
        if (duplicateGroups == null || duplicateGroups.Count == 0)
        {
            return result;
        }

        metadataProvider ??= new WindowsFileMetadataProvider();
        foreach (DuplicateGroup grp in duplicateGroups)
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (grp.Files.Count == 0) continue;

            DuplicateFileEntry chosenEntry = grp.Files[0];
            string retainedPath = ProtectedPathCatalog.CanonicalizePath(chosenEntry.FullPath);
            if (retainedCopyOverrides != null &&
                retainedCopyOverrides.TryGetValue(grp.Sha256, out string? overridePath) &&
                !string.IsNullOrWhiteSpace(overridePath))
            {
                string normOverride = ProtectedPathCatalog.CanonicalizePath(overridePath);
                DuplicateFileEntry? found = grp.Files.FirstOrDefault(f =>
                    string.Equals(ProtectedPathCatalog.CanonicalizePath(f.FullPath), normOverride, StringComparison.OrdinalIgnoreCase));
                if (found != null)
                {
                    chosenEntry = found;
                    retainedPath = normOverride;
                }
                else
                {
                    retainedPath = normOverride;
                    result[grp.Sha256] = new RetainedDuplicateSnapshot(
                        GroupId: grp.Sha256,
                        RetainedCanonicalPath: retainedPath,
                        ExpectedSizeBytes: grp.FileSizeBytes,
                        ExpectedLastWriteTimeUtc: chosenEntry.LastWriteTimeUtc,
                        PhysicalFileId: null,
                        ExpectedPartialHash: null,
                        ExpectedFullSha256: grp.Sha256,
                        IsVerified: false,
                        VerificationError: $"指定的保留副本不属于该重复组: {retainedPath}");
                    continue;
                }
            }

            long expectedSize = grp.FileSizeBytes;
            DateTime expectedWrite = chosenEntry.LastWriteTimeUtc;
            string? physId = chosenEntry.PhysicalFileId;
            string? partialHash = null;
            string? fullSha = grp.Sha256;
            bool isVerified = true;
            string? verificationError = null;

            string longPath = ProtectedPathCatalog.ToLongIoPath(retainedPath);
            if (!File.Exists(longPath))
            {
                isVerified = false;
                verificationError = $"保留副本不存在: {retainedPath}";
            }
            else if (PathGuard.GetReparsePointState(longPath) != ReparsePointState.Normal)
            {
                isVerified = false;
                verificationError = $"保留副本为重解析点或属性未知: {retainedPath}";
            }
            else
            {
                try
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    var fi = new FileInfo(longPath);
                    expectedSize = fi.Length;
                    expectedWrite = fi.LastWriteTimeUtc;
                    FileMetadataSnapshot? snap = metadataProvider.GetFileMetadata(retainedPath, isDirectory: false);
                    cancellationToken.ThrowIfCancellationRequested();
                    physId = snap?.PhysicalFileId ?? physId;
                    partialHash = FileManifestExpander.ComputePartialHashSync(retainedPath, fi.Length, cancellationToken);
                    cancellationToken.ThrowIfCancellationRequested();
                    string? liveFullSha = (fi.Length <= 3L * 64L * 1024L && partialHash != null)
                        ? partialHash
                        : FileManifestExpander.ComputeFullSha256Sync(retainedPath, cancellationToken);
                    cancellationToken.ThrowIfCancellationRequested();

                    if (partialHash == null || liveFullSha == null)
                    {
                        isVerified = false;
                        verificationError = $"保留副本无法读取校验（可能被占用或权限不足）: {retainedPath}";
                    }
                    else if (IsFullSha256Hex(grp.Sha256) &&
                             !string.Equals(liveFullSha, grp.Sha256, StringComparison.OrdinalIgnoreCase))
                    {
                        isVerified = false;
                        verificationError = $"保留副本内容已与扫描结果不一致: {retainedPath}";
                    }
                    else
                    {
                        fullSha = liveFullSha;
                    }
                }
                catch (OperationCanceledException)
                {
                    throw;
                }
                catch (Exception ex)
                {
                    isVerified = false;
                    verificationError = $"保留副本无法读取校验 ({ex.Message}): {retainedPath}";
                }
            }

            result[grp.Sha256] = new RetainedDuplicateSnapshot(
                GroupId: grp.Sha256,
                RetainedCanonicalPath: retainedPath,
                ExpectedSizeBytes: expectedSize,
                ExpectedLastWriteTimeUtc: expectedWrite,
                PhysicalFileId: physId,
                ExpectedPartialHash: partialHash,
                ExpectedFullSha256: fullSha,
                IsVerified: isVerified,
                VerificationError: verificationError);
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

    private static bool IsFullSha256Hex(string? value)
    {
        if (string.IsNullOrEmpty(value) || value.Length != 64)
        {
            return false;
        }

        foreach (char c in value)
        {
            bool isHex = (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
            if (!isHex) return false;
        }

        return true;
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
