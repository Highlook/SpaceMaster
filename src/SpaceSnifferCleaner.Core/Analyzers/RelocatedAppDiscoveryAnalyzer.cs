using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Analyzers;

public sealed record AppAttributionResult(
    string OwnerApp,
    string Evidence,
    bool IsVerifiedCachePath,
    bool IsRelocatedOrCustom,
    string SourceCategory
);

public sealed class RelocatedAppDiscoveryAnalyzer
{
    private static readonly (string MarkerFolder, string ParentExpected, string AppName, string Category, bool VerifiedCache)[] KnownSubtreeSignatures =
    [
        ("steamapps", "", "Steam 游戏库", "GameLibrary", false),
        ("shader_cache", "steamapps", "Steam 着色器缓存", "GameCache", true),
        ("shadercache", "steamapps", "Steam 着色器缓存", "GameCache", true),
        ("downloading", "steamapps", "Steam 下载暂存", "GameCache", true),
        ("Media Cache Files", "Adobe", "Adobe 媒体缓存", "CreativeCache", true),
        ("Media Cache", "Adobe", "Adobe 媒体缓存", "CreativeCache", true),
        ("Peak Files", "Adobe", "Adobe 音频波形缓存", "CreativeCache", true),
        ("Render Files", "JianyingPro", "剪映渲染缓存", "CreativeCache", true),
        ("Cache", "JianyingPro", "剪映外置缓存", "CreativeCache", true),
        ("DXCache", "NVIDIA", "NVIDIA 着色器缓存", "GPUCache", true),
        ("GLCache", "NVIDIA", "NVIDIA 着色器缓存", "GPUCache", true),
        ("DxCache", "AMD", "AMD 着色器缓存", "GPUCache", true),
        ("ShaderCache", "Intel", "Intel 着色器缓存", "GPUCache", true),
        ("webcache", "Battle.net", "Battle.net 网页缓存", "GameCache", true),
        ("webcache_4430", "EpicGamesLauncher", "Epic 网页缓存", "GameCache", true),
        ("blobs", "ollama", "Ollama 本地模型", "LocalAI", false),
        ("hub", "huggingface", "HuggingFace 模型缓存", "LocalAI", false),
        ("models", "lmstudio", "LM Studio 本地模型", "LocalAI", false)
    ];

    public AppAttributionResult AttributePath(
        string canonicalPath,
        ScanEnvironmentContext env,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        IReadOnlySet<string> knownDirectoryNames)
    {
        if (string.IsNullOrEmpty(canonicalPath))
        {
            return new AppAttributionResult("来源未确认", "路径为空", false, false, "Unknown");
        }

        string targetDrive = ProtectedPathCatalog.CanonicalizePath(env.TargetDriveRoot);
        string sysDrive = ProtectedPathCatalog.CanonicalizePath(env.SystemDriveRoot);
        bool isSecondaryDrive = !string.Equals(targetDrive, sysDrive, StringComparison.OrdinalIgnoreCase);

        // 1. Registered InstallLocation match on this drive
        foreach (InstalledSoftwareEntry app in installedApps)
        {
            foreach (string? rawLoc in new[] { app.InstallLocation, app.FallbackInstallDir })
            {
                string normLoc = ProtectedPathCatalog.CanonicalizeInstallPath(rawLoc);
                if (string.IsNullOrEmpty(normLoc) || ProtectedPathCatalog.IsOverlyBroadContainer(normLoc, env))
                {
                    continue;
                }

                if (!ProtectedPathCatalog.IsEqualOrDescendant(normLoc, targetDrive))
                {
                    continue;
                }

                if (ProtectedPathCatalog.IsEqualOrDescendant(canonicalPath, normLoc))
                {
                    bool isInstallRoot = string.Equals(canonicalPath, normLoc, StringComparison.OrdinalIgnoreCase);
                    return new AppAttributionResult(
                        OwnerApp: app.DisplayName,
                        Evidence: isInstallRoot
                            ? $"注册表 InstallLocation ({app.RegistrySource})"
                            : $"位于已安装软件目录内 ({app.DisplayName})",
                        IsVerifiedCachePath: false, // Never recommend deleting inside InstallLocation
                        IsRelocatedOrCustom: isSecondaryDrive,
                        SourceCategory: app.IsSecurityOrCoreSystem ? "SecurityCore" : "InstalledApp");
                }
            }
        }

        // 2. Structural signature match (must match parent + target structure, NOT just bare "Cache" name!)
        string[] segments = canonicalPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        for (int i = segments.Length - 1; i >= 0; i--)
        {
            string seg = segments[i];
            foreach (var sig in KnownSubtreeSignatures)
            {
                if (!string.Equals(seg, sig.MarkerFolder, StringComparison.OrdinalIgnoreCase))
                {
                    continue;
                }

                bool parentMatches = string.IsNullOrEmpty(sig.ParentExpected);
                if (!parentMatches && i > 0)
                {
                    for (int p = i - 1; p >= Math.Max(0, i - 3); p--)
                    {
                        if (string.Equals(segments[p], sig.ParentExpected, StringComparison.OrdinalIgnoreCase))
                        {
                            parentMatches = true;
                            break;
                        }
                    }
                }

                if (!parentMatches)
                {
                    continue;
                }

                return new AppAttributionResult(
                    OwnerApp: sig.AppName,
                    Evidence: $"结构证据: {sig.ParentExpected}\\{sig.MarkerFolder}".TrimStart('\\'),
                    IsVerifiedCachePath: sig.VerifiedCache && i == segments.Length - 1,
                    IsRelocatedOrCustom: isSecondaryDrive,
                    SourceCategory: sig.Category);
            }
        }

        // 3. Verified sibling app-structure check for generic "Cache"/"Temp" folders
        //    Only attribute if path contains a verified app marker (e.g., sibling version/bin/.vdf/manifest)
        //    Personal projects or plain "D:\Projects\MyApp\Cache" MUST stay "来源未确认" and NEVER recommended.
        string leaf = Path.GetFileName(canonicalPath);
        if (string.Equals(leaf, "Cache", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(leaf, "Code Cache", StringComparison.OrdinalIgnoreCase) ||
            string.Equals(leaf, "GPUCache", StringComparison.OrdinalIgnoreCase))
        {
            string? parent = Path.GetDirectoryName(canonicalPath);
            if (!string.IsNullOrEmpty(parent))
            {
                bool looksLikePersonalProject = segments.Any(s =>
                    string.Equals(s, "Projects", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(s, "Repos", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(s, "Source", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(s, "Code", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(s, "Workspace", StringComparison.OrdinalIgnoreCase) ||
                    string.Equals(s, "Work", StringComparison.OrdinalIgnoreCase));

                if (!looksLikePersonalProject &&
                    (knownDirectoryNames.Contains(Path.Combine(parent, "User Data")) ||
                     knownDirectoryNames.Contains(Path.Combine(parent, "EBWebView")) ||
                     segments.Any(s => string.Equals(s, "User Data", StringComparison.OrdinalIgnoreCase))))
                {
                    string appGuess = segments.Length >= 3 ? segments[^3] : Path.GetFileName(parent);
                    return new AppAttributionResult(
                        OwnerApp: $"{appGuess} (迁徙/自定义应用缓存)",
                        Evidence: $"检测到应用容器结构 (User Data/EBWebView) 下的 {leaf}",
                        IsVerifiedCachePath: false, // Still require manual review on non-standard root
                        IsRelocatedOrCustom: true,
                        SourceCategory: "RelocatedCache");
                }
            }

            return new AppAttributionResult(
                OwnerApp: "来源未确认",
                Evidence: $"仅目录名匹配 \"{leaf}\"，缺少已验证的应用结构证据，不予推荐清理",
                IsVerifiedCachePath: false,
                IsRelocatedOrCustom: false,
                SourceCategory: "Unverified");
        }

        // 4. Known Windows/System labels
        if (ProtectedPathCatalog.IsPersonalPath(canonicalPath, env))
        {
            return new AppAttributionResult("个人目录", "受保护个人数据", false, isSecondaryDrive, "Personal");
        }

        if (ProtectedPathCatalog.IsEqualOrDescendant(canonicalPath, env.WindowsRoot))
        {
            return new AppAttributionResult("Windows 系统", "系统目录", false, false, "System");
        }

        return new AppAttributionResult("来源未确认", "未匹配已知应用或注册表安装位置", false, false, "Unknown");
    }

    public IReadOnlyList<AppSpaceBreakdown> BuildBreakdowns(
        IReadOnlyList<IndexedVolumeEntry> entries,
        long minBreakdownBytes = 10L * 1024 * 1024)
    {
        var agg = new Dictionary<string, (long Logical, long Allocated, int Count, string Category, HashSet<string> Roots, bool Relocated)>(StringComparer.OrdinalIgnoreCase);

        foreach (IndexedVolumeEntry entry in entries)
        {
            if (entry.IsDirectory) continue;
            string app = string.IsNullOrWhiteSpace(entry.OwnerApp) ? "来源未确认" : entry.OwnerApp;
            string cat = entry.Tags.FirstOrDefault() ?? "General";
            bool relocated = entry.Tags.Contains("Relocated", StringComparer.OrdinalIgnoreCase);

            if (!agg.TryGetValue(app, out var current))
            {
                current = (0L, 0L, 0, cat, new HashSet<string>(StringComparer.OrdinalIgnoreCase), relocated);
            }

            current.Logical += Math.Max(0L, entry.LogicalBytes);
            current.Allocated += Math.Max(0L, entry.AllocatedBytes);
            current.Count++;
            if (!string.IsNullOrEmpty(entry.ParentPath) && current.Roots.Count < 8)
            {
                current.Roots.Add(entry.ParentPath);
            }
            if (relocated) current.Relocated = true;
            agg[app] = current;
        }

        return agg
            .Where(kv => kv.Value.Logical >= minBreakdownBytes || kv.Value.Count >= 500)
            .OrderByDescending(kv => kv.Value.Allocated)
            .ThenByDescending(kv => kv.Value.Logical)
            .Select(kv => new AppSpaceBreakdown(
                AppName: kv.Key,
                LogicalBytes: kv.Value.Logical,
                AllocatedBytes: kv.Value.Allocated,
                ItemCount: kv.Value.Count,
                SourceCategory: kv.Value.Category,
                Roots: kv.Value.Roots.OrderBy(r => r, StringComparer.OrdinalIgnoreCase).ToArray(),
                IsRelocatedOrCustom: kv.Value.Relocated))
            .ToArray();
    }
}
