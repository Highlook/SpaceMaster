using SpaceSnifferCleaner.Core.Execution;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Analyzers;

public sealed record SpecialAssetFinding(
    string AssetKind,
    string OwnerApp,
    string CanonicalPath,
    long LogicalBytes,
    long AllocatedBytes,
    bool IsAllocatedKnown,
    string? PhysicalFileId,
    int LinkCount,
    string OfficialManagementHint
);

/// <summary>
/// Read-only detector for virtual disks (VHDX/VMDK/WSL2/Docker), emulators,
/// and local AI model weights (Ollama/HuggingFace/LM Studio/ComfyUI).
/// Never mounts, prunes, compacts, or deletes any discovered asset.
/// </summary>
public sealed class VirtualizationAndAiDetector
{
    private static readonly HashSet<string> VirtualDiskExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".vhdx", ".vhd", ".vmdk", ".vdi", ".qcow2"
    };

    private static readonly HashSet<string> ModelExtensions = new(StringComparer.OrdinalIgnoreCase)
    {
        ".safetensors", ".gguf", ".ckpt", ".pt", ".pth", ".onnx", ".bin"
    };

    public IReadOnlyList<SpecialAssetFinding> DetectFromInventory(
        IReadOnlyList<IndexedVolumeEntry> indexedEntries,
        long minModelBytes = 100L * 1024 * 1024)
    {
        var results = new List<SpecialAssetFinding>();
        var seenPhysical = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        foreach (IndexedVolumeEntry entry in indexedEntries)
        {
            if (entry.IsDirectory) continue;

            string ext = Path.GetExtension(entry.CanonicalPath);
            string lower = entry.CanonicalPath.ToLowerInvariant();

            if (VirtualDiskExtensions.Contains(ext))
            {
                string owner;
                string hint;
                if (lower.Contains("docker", StringComparison.Ordinal))
                {
                    owner = "Docker Desktop";
                    hint = "请通过 Docker Desktop 设置或官方 CLI (docker system df) 管理，切勿直接删除 VHDX。";
                }
                else if (lower.Contains("wsl", StringComparison.Ordinal) || entry.Name.Equals("ext4.vhdx", StringComparison.OrdinalIgnoreCase))
                {
                    owner = "WSL 2";
                    hint = "请使用 wsl --list / wsl --unregister 或官方文档管理，切勿直接删除 ext4.vhdx。";
                }
                else if (lower.Contains("leidian", StringComparison.Ordinal) || lower.Contains("ldplayer", StringComparison.Ordinal) ||
                         lower.Contains("bluestacks", StringComparison.Ordinal) || lower.Contains("mumu", StringComparison.Ordinal))
                {
                    owner = "安卓模拟器";
                    hint = "请通过模拟器自带的多开器或磁盘清理功能管理。";
                }
                else
                {
                    owner = "虚拟机磁盘";
                    hint = "仅定位展示宿主分配大小与逻辑大小，请通过 Hyper-V/VMware/VirtualBox 管理。";
                }

                results.Add(new SpecialAssetFinding(
                    AssetKind: "VirtualDisk",
                    OwnerApp: owner,
                    CanonicalPath: entry.CanonicalPath,
                    LogicalBytes: entry.LogicalBytes,
                    AllocatedBytes: entry.AllocatedBytes,
                    IsAllocatedKnown: entry.IsAllocatedKnown,
                    PhysicalFileId: entry.PhysicalFileId,
                    LinkCount: entry.LinkCount,
                    OfficialManagementHint: hint));
                continue;
            }

            bool isAiPath = lower.Contains(@"\ollama\", StringComparison.Ordinal) ||
                            lower.Contains(@"\huggingface\", StringComparison.Ordinal) ||
                            lower.Contains(@"\lmstudio\", StringComparison.Ordinal) ||
                            lower.Contains(@"\comfyui\", StringComparison.Ordinal) ||
                            lower.Contains(@"\.cache\huggingface\", StringComparison.Ordinal);

            if ((isAiPath && entry.LogicalBytes >= minModelBytes) ||
                (ModelExtensions.Contains(ext) && entry.LogicalBytes >= 500L * 1024 * 1024))
            {
                // Deduplicate hard-linked model weights so they are NOT counted twice
                if (!string.IsNullOrEmpty(entry.PhysicalFileId) && !seenPhysical.Add(entry.PhysicalFileId))
                {
                    continue;
                }

                string owner = lower.Contains("ollama", StringComparison.Ordinal) ? "Ollama"
                    : lower.Contains("huggingface", StringComparison.Ordinal) ? "HuggingFace"
                    : lower.Contains("lmstudio", StringComparison.Ordinal) ? "LM Studio"
                    : lower.Contains("comfyui", StringComparison.Ordinal) ? "ComfyUI"
                    : "本地 AI 模型";

                string hint = owner == "Ollama"
                    ? "请使用 ollama list / ollama rm <model> 管理。"
                    : "模型权重仅只读定位，请使用对应工具或应用内界面管理（含硬链接去重）。";

                results.Add(new SpecialAssetFinding(
                    AssetKind: "LocalAiModel",
                    OwnerApp: owner,
                    CanonicalPath: entry.CanonicalPath,
                    LogicalBytes: entry.LogicalBytes,
                    AllocatedBytes: entry.AllocatedBytes,
                    IsAllocatedKnown: entry.IsAllocatedKnown,
                    PhysicalFileId: entry.PhysicalFileId,
                    LinkCount: entry.LinkCount,
                    OfficialManagementHint: hint));
            }
        }

        return results.OrderByDescending(r => r.AllocatedBytes).ThenByDescending(r => r.LogicalBytes).ToArray();
    }
}

public sealed class DuplicateDirectoryAnalyzer
{
    /// <summary>
    /// Aggregates duplicate file groups into suspected duplicate directories (ExactMatch vs PartialOverlap).
    /// Read-only view: never merges or deletes directories.
    /// </summary>
    public IReadOnlyList<DuplicateDirectoryGroup> DetectDuplicateDirectories(
        IReadOnlyList<DuplicateGroup> duplicateGroups,
        int minSharedFiles = 2,
        long minSharedBytes = 10L * 1024 * 1024)
    {
        if (duplicateGroups.Count == 0)
        {
            return [];
        }

        // Count shared file pairs between parent directories
        var pairStats = new Dictionary<string, (string DirA, string DirB, int Count, long Bytes, HashSet<string> SharedFilesA)>(StringComparer.OrdinalIgnoreCase);

        foreach (DuplicateGroup grp in duplicateGroups)
        {
            if (grp.Files.Count < 2) continue;
            for (int i = 0; i < grp.Files.Count; i++)
            {
                string? dirA = Path.GetDirectoryName(ProtectedPathCatalog.CanonicalizePath(grp.Files[i].FullPath));
                if (string.IsNullOrEmpty(dirA)) continue;

                for (int j = i + 1; j < grp.Files.Count; j++)
                {
                    string? dirB = Path.GetDirectoryName(ProtectedPathCatalog.CanonicalizePath(grp.Files[j].FullPath));
                    if (string.IsNullOrEmpty(dirB) || string.Equals(dirA, dirB, StringComparison.OrdinalIgnoreCase))
                        continue;

                    string left = string.Compare(dirA, dirB, StringComparison.OrdinalIgnoreCase) <= 0 ? dirA : dirB;
                    string right = ReferenceEquals(left, dirA) ? dirB : dirA;
                    string key = $"{left}||{right}";

                    if (!pairStats.TryGetValue(key, out var st))
                    {
                        st = (left, right, 0, 0L, new HashSet<string>(StringComparer.OrdinalIgnoreCase));
                    }

                    st.Count++;
                    st.Bytes += grp.FileSizeBytes;
                    st.SharedFilesA.Add(Path.GetFileName(grp.Files[i].FullPath));
                    pairStats[key] = st;
                }
            }
        }

        var results = new List<DuplicateDirectoryGroup>();
        int idx = 0;
        foreach (var st in pairStats.Values
                     .Where(s => s.Count >= minSharedFiles || s.Bytes >= minSharedBytes)
                     .OrderByDescending(s => s.Bytes)
                     .ThenByDescending(s => s.Count))
        {
            bool isExact = VerifyExactRecursiveMatch(st.DirA, st.DirB);

            idx++;
            results.Add(new DuplicateDirectoryGroup(
                GroupId: $"dupdir:{idx}",
                PrimaryPath: st.DirA,
                MatchingPaths: [st.DirB],
                IsExactMatch: isExact,
                SharedFileCount: st.Count,
                SharedBytes: st.Bytes,
                OverlapSummary: isExact
                    ? $"完全相同目录（{st.Count} 个文件，{AuditReportWriter.FormatBytes(st.Bytes)}），仅查看不自动合并"
                    : $"部分重叠目录（共同 {st.Count} 个文件，{AuditReportWriter.FormatBytes(st.Bytes)}），请人工核对"));
        }

        return results;
    }

    /// <summary>
    /// B05: Strict recursive comparison of relative subdirectories, relative file paths, sizes,
    /// and full SHA-256 content hashes. Any inaccessible/reparse/unknown branch returns false
    /// so incomplete scans are NEVER mislabeled as exact matches.
    /// </summary>
    private static bool VerifyExactRecursiveMatch(string dirA, string dirB)
    {
        if (!TryCollectRecursiveManifest(dirA, out var subDirsA, out var filesA) ||
            !TryCollectRecursiveManifest(dirB, out var subDirsB, out var filesB))
        {
            return false;
        }

        if (subDirsA.Count != subDirsB.Count || filesA.Count != filesB.Count)
        {
            return false;
        }

        if (!subDirsA.SetEquals(subDirsB))
        {
            return false;
        }

        foreach ((string relPath, (long sizeA, string fullA)) in filesA)
        {
            if (!filesB.TryGetValue(relPath, out var entryB) || entryB.Size != sizeA)
            {
                return false;
            }

            string? hashA = Execution.FileManifestExpander.ComputeFullSha256Sync(fullA);
            string? hashB = Execution.FileManifestExpander.ComputeFullSha256Sync(entryB.FullPath);
            if (hashA == null || hashB == null || !string.Equals(hashA, hashB, StringComparison.OrdinalIgnoreCase))
            {
                return false;
            }
        }

        return true;
    }

    private static bool TryCollectRecursiveManifest(
        string rootDir,
        out HashSet<string> relativeSubDirs,
        out Dictionary<string, (long Size, string FullPath)> relativeFiles)
    {
        relativeSubDirs = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        relativeFiles = new Dictionary<string, (long, string)>(StringComparer.OrdinalIgnoreCase);

        string normRoot = ProtectedPathCatalog.CanonicalizePath(rootDir);
        string longRoot = ProtectedPathCatalog.ToLongIoPath(normRoot);
        if (string.IsNullOrEmpty(normRoot) || !Directory.Exists(longRoot) ||
            Safety.PathGuard.GetReparsePointState(longRoot) != ReparsePointState.Normal)
        {
            return false;
        }

        string rootPrefix = normRoot.EndsWith('\\') ? normRoot : normRoot + "\\";
        var stack = new Stack<string>();
        stack.Push(normRoot);

        while (stack.Count > 0)
        {
            string curr = stack.Pop();
            string longCurr = ProtectedPathCatalog.ToLongIoPath(curr);

            try
            {
                using IEnumerator<string> dirEnum = Directory.EnumerateDirectories(longCurr).GetEnumerator();
                while (true)
                {
                    if (!dirEnum.MoveNext()) break;
                    string rawSub = dirEnum.Current;
                    if (Safety.PathGuard.GetReparsePointState(rawSub) != ReparsePointState.Normal)
                    {
                        return false;
                    }
                    string normSub = ProtectedPathCatalog.CanonicalizePath(rawSub);
                    if (!normSub.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                    relativeSubDirs.Add(normSub[rootPrefix.Length..]);
                    stack.Push(normSub);
                }
            }
            catch
            {
                return false;
            }

            try
            {
                using IEnumerator<string> fileEnum = Directory.EnumerateFiles(longCurr).GetEnumerator();
                while (true)
                {
                    if (!fileEnum.MoveNext()) break;
                    string rawFile = fileEnum.Current;
                    if (Safety.PathGuard.GetReparsePointState(rawFile) != ReparsePointState.Normal)
                    {
                        return false;
                    }
                    string normFile = ProtectedPathCatalog.CanonicalizePath(rawFile);
                    if (!normFile.StartsWith(rootPrefix, StringComparison.OrdinalIgnoreCase))
                    {
                        return false;
                    }
                    var fi = new FileInfo(rawFile);
                    relativeFiles[normFile[rootPrefix.Length..]] = (fi.Length, normFile);
                }
            }
            catch
            {
                return false;
            }
        }

        return true;
    }
}

public static class FindingExplanationBuilder
{
    public static FindingExplanation Build(ScanCandidateItem item)
    {
        string who = !string.IsNullOrWhiteSpace(item.OwnerApp)
            ? item.OwnerApp!
            : item.Origin == TargetOrigin.CatalogRule
                ? item.Category
                : "来源未确认";

        string why = !string.IsNullOrWhiteSpace(item.Evidence)
            ? item.Evidence
            : item.StatusNote;

        string impact;
        if (!string.IsNullOrWhiteSpace(item.ImpactSummary))
        {
            impact = item.ImpactSummary!;
        }
        else if (item.Category == "GPUCache")
        {
            impact = "着色器缓存可自动重建，但游戏或图形应用首次启动可能短暂卡顿。";
        }
        else if (item.Category is "BrowserCache" or "WeChatWebCache" or "WeChatDevCache")
        {
            impact = "可重建缓存；不影响书签、历史、Cookie、密码或聊天记录，建议先关闭对应应用。";
        }
        else if (item.Category == "CrashDump" || item.Category == "SystemLog")
        {
            impact = "诊断记录可能用于维修举证，已应用保留期并排除近期文件。";
        }
        else if (!item.IsDeletable || item.Tier == RiskTier.L0_ReadOnly)
        {
            impact = "仅定位分析，不会执行任何删除或修改操作。";
        }
        else
        {
            impact = item.IsRebuildable
                ? "预计可由应用重新生成，建议先移至回收站观察。"
                : "可重建性尚未确认，删除前请人工核实用途。";
        }

        string action;
        if (!string.IsNullOrWhiteSpace(item.SuggestedAction))
        {
            action = item.SuggestedAction!;
        }
        else if (!item.IsDeletable || item.Tier is RiskTier.L0_ReadOnly or RiskTier.L3_Forbidden)
        {
            action = "仅查看 / 排除";
        }
        else if (item.SpecialHandler == SpecialHandlerKind.WindowsOld)
        {
            action = "交给 Windows 系统工具处理";
        }
        else if (item.Tier == RiskTier.L1_SafeCleanup && !item.RequiresExplicitSelection)
        {
            action = "推荐核对（默认移至回收站）";
        }
        else
        {
            action = "加入人工核对（默认不勾选）";
        }

        return new FindingExplanation(who, why, impact, action);
    }
}
