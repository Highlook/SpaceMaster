using System.Text.RegularExpressions;
using SpaceSnifferCleaner.Core.Models;

namespace SpaceSnifferCleaner.Core.Safety;

public sealed record ProtectedPathSet(
    IReadOnlyList<string> ExactProtectedContainers,
    IReadOnlyList<string> RecursiveProtectedSubtrees,
    IReadOnlyList<string> ExplicitSubExceptionPatterns,
    IReadOnlyList<string> ProtectedSegmentNames,
    IReadOnlyList<string> ProtectedBrowserStateNames
);

public static class ProtectedPathCatalog
{
    private static readonly string[] ChatAndPersonalSegmentNames =
    [
        "WeChat Files",
        "xwechat_files",
        "Tencent Files"
    ];

    private static readonly string[] BrowserStateNames =
    [
        "Login Data",
        "Login Data For Account",
        "Cookies",
        "History",
        "Bookmarks",
        "Extensions",
        "IndexedDB",
        "Local Storage",
        "Session Storage",
        "Sync Data",
        "Web Data"
    ];

    private static readonly string[] SecurityOrCoreSubstrings =
    [
        "antivirus", "anti-virus", "defender", "kaspersky", "huorong", "火绒",
        "360安全", "360杀毒", "电脑管家", "pc manager", "pcmanager", "qqpcmgr",
        "eset", "bitdefender", "norton", "mcafee", "avast", "malwarebytes",
        "crowdstrike", "sentinelone", "sophos", "trend micro", "symantec",
        "endpoint protection", "security", "杀毒", "安全防护", "终端防护",
        "firewall", "防火墙", "wireguard", "openvpn", "anyconnect",
        "forticlient", "globalprotect", "tailscale", "zerotier",
        "bitlocker", "veracrypt", "acronis", "macrium", "veeam", "aomei",
        "傲梅", "backup", "备份", "recovery",
        "teamviewer", "anydesk", "rustdesk", "todesk", "sunlogin", "向日葵",
        "yubikey", "authenticator", "bitwarden", "1password", "keepass",
        "chipset", "芯片组", "驱动", "driver", "advanced micro devices",
        "nvidia", "intel", "realtek", "qualcomm", "broadcom", "mediatek",
        "bluetooth", "vulkan", "physx", "cuda", "directx",
        "visual c++", "redistributable", "vcredist", ".net runtime", ".net desktop",
        "windowsdesktop", "asp.net core", "webview2", "windows sdk",
        "windows update", "lenovo", "armoury crate", "msi center",
        "legion", "thinkpad", "lghub", "logitech", "razer", "corsair",
        "thunderbolt", "firmware", "rapid storage", "magician"
    ];

    private static readonly Regex SecurityWordRegex = new(
        @"\b(amd|vpn|edr|avg|hp|rog|dell|asus|uefi|bios|msi|wsl)\b",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    public static string CanonicalizePath(string? path)
    {
        if (string.IsNullOrWhiteSpace(path))
        {
            return string.Empty;
        }

        string trimmed = path.Trim();
        if (trimmed.StartsWith(@"\\?\UNC\", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = @"\\" + trimmed.Substring(8);
        }
        else if (trimmed.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
        {
            trimmed = trimmed.Substring(4);
        }

        // Normalize bare drive like "C:" -> "C:\"
        if (trimmed.Length == 2 && char.IsLetter(trimmed[0]) && trimmed[1] == ':')
        {
            trimmed += "\\";
        }

        string full;
        try
        {
            full = Path.GetFullPath(trimmed);
        }
        catch
        {
            return string.Empty;
        }

        // Preserve drive root "X:\" and UNC share root "\\server\share"
        string? root = Path.GetPathRoot(full);
        if (!string.IsNullOrEmpty(root) && string.Equals(full.TrimEnd('\\'), root.TrimEnd('\\'), StringComparison.OrdinalIgnoreCase))
        {
            return root.EndsWith('\\') ? root : root + "\\";
        }

        return full.TrimEnd('\\');
    }

    public static string CanonicalizeInstallPath(string? rawPath)
    {
        if (string.IsNullOrWhiteSpace(rawPath))
        {
            return string.Empty;
        }

        string unquoted = rawPath.Trim().Trim('"', '\'').Trim();
        return CanonicalizePath(unquoted);
    }

    public static string ToLongIoPath(string path)
    {
        string canonical = CanonicalizePath(path);
        if (string.IsNullOrEmpty(canonical))
        {
            return string.Empty;
        }

        if (canonical.StartsWith(@"\\?\", StringComparison.OrdinalIgnoreCase))
        {
            return canonical;
        }

        if (canonical.StartsWith(@"\\", StringComparison.Ordinal))
        {
            return @"\\?\UNC\" + canonical.Substring(2);
        }

        return @"\\?\" + canonical;
    }

    public static bool IsEqualOrDescendant(string candidateNormalized, string rootNormalized)
    {
        if (string.IsNullOrEmpty(candidateNormalized) || string.IsNullOrEmpty(rootNormalized))
        {
            return false;
        }

        if (string.Equals(candidateNormalized, rootNormalized, StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        string prefix = rootNormalized.EndsWith('\\') ? rootNormalized : rootNormalized + "\\";
        return candidateNormalized.StartsWith(prefix, StringComparison.OrdinalIgnoreCase);
    }

    public static string GetDriveRoot(string normalizedPath)
    {
        if (string.IsNullOrEmpty(normalizedPath))
        {
            return string.Empty;
        }

        string? root = Path.GetPathRoot(normalizedPath);
        if (string.IsNullOrEmpty(root))
        {
            return string.Empty;
        }

        return root.EndsWith('\\') ? root : root + "\\";
    }

    public static bool IsSecurityOrCoreSoftware(string? displayName, string? publisher, string? installLocation)
    {
        string combined = $"{displayName} {publisher}".Trim();
        if (string.IsNullOrEmpty(combined))
        {
            return false;
        }

        foreach (string kw in SecurityOrCoreSubstrings)
        {
            if (combined.Contains(kw, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        if (SecurityWordRegex.IsMatch(combined))
        {
            return true;
        }

        if (!string.IsNullOrWhiteSpace(installLocation))
        {
            string normLoc = CanonicalizeInstallPath(installLocation);
            if (!string.IsNullOrEmpty(normLoc))
            {
                string drive = GetDriveRoot(normLoc);
                if (!string.IsNullOrEmpty(drive))
                {
                    if (string.Equals(normLoc, Path.Combine(drive, "AMD"), StringComparison.OrdinalIgnoreCase) ||
                        IsEqualOrDescendant(normLoc, Path.Combine(drive, "Program Files", "Windows Defender")) ||
                        IsEqualOrDescendant(normLoc, Path.Combine(drive, "ProgramData", "Microsoft", "Windows Defender")))
                    {
                        return true;
                    }
                }
            }
        }

        return false;
    }

    public static bool IsPersonalProtectedFolderName(string segmentName)
    {
        foreach (string name in ChatAndPersonalSegmentNames)
        {
            if (string.Equals(segmentName, name, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool HasProtectedPersonalSegment(string normalizedPath)
    {
        if (string.IsNullOrEmpty(normalizedPath))
        {
            return false;
        }

        string[] segments = normalizedPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        foreach (string seg in segments)
        {
            if (IsPersonalProtectedFolderName(seg))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsProtectedBrowserStatePath(string normalizedPath)
    {
        if (string.IsNullOrEmpty(normalizedPath))
        {
            return false;
        }

        string[] segments = normalizedPath.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        int userDataIdx = -1;
        for (int i = 0; i < segments.Length; i++)
        {
            if (string.Equals(segments[i], "User Data", StringComparison.OrdinalIgnoreCase) ||
                string.Equals(segments[i], "kept-edge", StringComparison.OrdinalIgnoreCase))
            {
                userDataIdx = i;
                break;
            }
        }

        if (userDataIdx < 0)
        {
            return false;
        }

        for (int i = userDataIdx + 1; i < segments.Length; i++)
        {
            foreach (string stateName in BrowserStateNames)
            {
                if (string.Equals(segments[i], stateName, StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }
        }

        return false;
    }

    public static bool IsProtectedIdeDynamicCachePath(string normalizedPath, ScanEnvironmentContext env)
    {
        foreach (string profile in env.UserProfileRoots)
        {
            string normProfile = CanonicalizePath(profile);
            if (string.IsNullOrEmpty(normProfile))
            {
                continue;
            }

            // AndroidStudio*\caches
            string googleDir = CanonicalizePath(Path.Combine(normProfile, "AppData", "Local", "Google"));
            if (IsWildcardSecondLevelMatch(normalizedPath, googleDir, "AndroidStudio", "caches"))
            {
                return true;
            }

            // JetBrains\IdeaIC*\caches, PyCharm*\caches, or any JetBrains\*\caches
            string jetBrainsDir = CanonicalizePath(Path.Combine(normProfile, "AppData", "Local", "JetBrains"));
            if (IsWildcardSecondLevelMatch(normalizedPath, jetBrainsDir, string.Empty, "caches"))
            {
                return true;
            }
        }

        return false;
    }

    private static bool IsWildcardSecondLevelMatch(string normalizedPath, string parentDir, string firstPrefix, string secondSegment)
    {
        if (string.IsNullOrEmpty(parentDir))
        {
            return false;
        }

        string prefix = parentDir.EndsWith('\\') ? parentDir : parentDir + "\\";
        if (!normalizedPath.StartsWith(prefix, StringComparison.OrdinalIgnoreCase))
        {
            return false;
        }

        string remainder = normalizedPath.Substring(prefix.Length);
        string[] parts = remainder.Split('\\', StringSplitOptions.RemoveEmptyEntries);
        if (parts.Length < 2)
        {
            return false;
        }

        bool firstMatches = string.IsNullOrEmpty(firstPrefix) ||
                            parts[0].StartsWith(firstPrefix, StringComparison.OrdinalIgnoreCase);
        bool secondMatches = string.Equals(parts[1], secondSegment, StringComparison.OrdinalIgnoreCase);
        return firstMatches && secondMatches;
    }

    public static bool MatchesExplicitSubException(string normalizedPath, ScanEnvironmentContext env)
    {
        if (string.IsNullOrEmpty(normalizedPath))
        {
            return false;
        }

        foreach (string profile in env.UserProfileRoots)
        {
            string normProfile = CanonicalizePath(profile);
            if (string.IsNullOrEmpty(normProfile))
            {
                continue;
            }

            // 1. pnpm\store\*\tmp
            string pnpmStorePrefix = CanonicalizePath(Path.Combine(normProfile, "AppData", "Local", "pnpm", "store")) + "\\";
            if (normalizedPath.StartsWith(pnpmStorePrefix, StringComparison.OrdinalIgnoreCase))
            {
                string rest = normalizedPath.Substring(pnpmStorePrefix.Length);
                string[] parts = rest.Split('\\', StringSplitOptions.RemoveEmptyEntries);
                if (parts.Length == 2 && !string.IsNullOrWhiteSpace(parts[0]) &&
                    string.Equals(parts[1], "tmp", StringComparison.OrdinalIgnoreCase))
                {
                    return true;
                }
            }

            // 2. Doubao\User Data\sandbox_runtime\downloads and .cache
            string doubaoDownloads = CanonicalizePath(Path.Combine(normProfile, "AppData", "Local", "Doubao", "User Data", "sandbox_runtime", "downloads"));
            string doubaoDotCache = CanonicalizePath(Path.Combine(normProfile, "AppData", "Local", "Doubao", "User Data", "sandbox_runtime", ".cache"));
            string doubaoPipCache = CanonicalizePath(Path.Combine(normProfile, "AppData", "Local", "Doubao", "User Data", "pip_runtime", "cache"));

            if (string.Equals(normalizedPath, doubaoDownloads, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(normalizedPath, doubaoDotCache, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(normalizedPath, doubaoPipCache, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static ProtectedPathSet Build(ScanEnvironmentContext env, IReadOnlyList<InstalledSoftwareEntry> installedApps)
    {
        var exact = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        var recursive = new HashSet<string>(StringComparer.OrdinalIgnoreCase);

        void AddExact(string? p)
        {
            string c = CanonicalizePath(p);
            if (!string.IsNullOrEmpty(c)) exact.Add(c);
        }

        void AddRecursive(string? p)
        {
            string c = CanonicalizePath(p);
            if (!string.IsNullOrEmpty(c)) recursive.Add(c);
        }

        string targetDrive = CanonicalizePath(env.TargetDriveRoot);
        string sysDrive = CanonicalizePath(env.SystemDriveRoot);
        string winRoot = CanonicalizePath(env.WindowsRoot);
        string progData = CanonicalizePath(env.ProgramDataRoot);

        // Exact-only container roots
        AddExact(targetDrive);
        AddExact(sysDrive);
        AddExact(winRoot);
        AddExact(progData);
        if (!string.IsNullOrEmpty(progData))
        {
            AddExact(Path.Combine(progData, "MySQL"));
        }

        if (!string.IsNullOrEmpty(sysDrive))
        {
            AddExact(Path.Combine(sysDrive, "Users"));
        }

        if (!string.IsNullOrEmpty(targetDrive))
        {
            AddExact(Path.Combine(targetDrive, "Users"));
        }

        // System critical recursive subtrees (on WindowsRoot, SystemDriveRoot, and TargetDriveRoot)
        if (!string.IsNullOrEmpty(winRoot))
        {
            AddRecursive(Path.Combine(winRoot, "System32"));
            AddRecursive(Path.Combine(winRoot, "SysWOW64"));
            AddRecursive(Path.Combine(winRoot, "WinSxS"));
            AddRecursive(Path.Combine(winRoot, "Installer"));
            AddRecursive(Path.Combine(winRoot, "Boot"));
            AddExact(Path.Combine(winRoot, "LiveKernelReports"));
        }

        foreach (string drive in new[] { sysDrive, targetDrive }.Where(d => !string.IsNullOrEmpty(d)).Distinct(StringComparer.OrdinalIgnoreCase))
        {
            AddRecursive(Path.Combine(drive, "Windows", "System32"));
            AddRecursive(Path.Combine(drive, "Windows", "SysWOW64"));
            AddRecursive(Path.Combine(drive, "Windows", "WinSxS"));
            AddRecursive(Path.Combine(drive, "Windows", "Installer"));
            AddRecursive(Path.Combine(drive, "Windows", "Boot"));
            AddRecursive(Path.Combine(drive, "Program Files"));
            AddRecursive(Path.Combine(drive, "Program Files (x86)"));
            AddRecursive(Path.Combine(drive, "System Volume Information"));
            AddRecursive(Path.Combine(drive, "Recovery"));
            AddRecursive(Path.Combine(drive, "pagefile.sys"));
            AddRecursive(Path.Combine(drive, "hiberfil.sys"));
            AddRecursive(Path.Combine(drive, "swapfile.sys"));
            AddRecursive(Path.Combine(drive, "bootmgr"));
            AddRecursive(Path.Combine(drive, "BCD"));

            // Explicit security/core hardware/emulator directories
            AddRecursive(Path.Combine(drive, "AMD"));
            AddRecursive(Path.Combine(drive, "leidian"));

            // Chat personal roots on any drive
            foreach (string seg in ChatAndPersonalSegmentNames)
            {
                AddRecursive(Path.Combine(drive, seg));
            }
        }

        if (!string.IsNullOrEmpty(progData))
        {
            AddRecursive(Path.Combine(progData, "Package Cache"));
            AddRecursive(Path.Combine(progData, "Kaspersky Lab"));
            AddRecursive(Path.Combine(progData, "Microsoft", "Windows Defender"));
            AddRecursive(Path.Combine(progData, "Blackmagic Design"));
            AddRecursive(Path.Combine(progData, "LGHUB", "depots"));
        }

        if (!string.IsNullOrEmpty(sysDrive))
        {
            AddRecursive(Path.Combine(sysDrive, "Program Files", "Windows Defender"));
        }

        // Dynamic security / core system software from InstalledSoftwareEntry
        foreach (InstalledSoftwareEntry app in installedApps)
        {
            bool isCore = app.IsSecurityOrCoreSystem ||
                          IsSecurityOrCoreSoftware(app.DisplayName, app.Publisher, app.InstallLocation ?? app.FallbackInstallDir);
            if (!isCore)
            {
                continue;
            }

            string normInstallLoc = CanonicalizeInstallPath(app.InstallLocation);
            if (!string.IsNullOrEmpty(normInstallLoc) && !IsOverlyBroadContainer(normInstallLoc, env))
            {
                AddRecursive(normInstallLoc);
            }

            string normFallbackDir = CanonicalizeInstallPath(app.FallbackInstallDir);
            if (!string.IsNullOrEmpty(normFallbackDir) && !IsOverlyBroadContainer(normFallbackDir, env))
            {
                AddRecursive(normFallbackDir);
            }
        }

        // Personal protected roots from environment (Known Folders / relocated paths / chat folders)
        foreach (string personalRoot in env.PersonalProtectedRoots)
        {
            AddRecursive(personalRoot);
        }

        // Per-user containers and protected app/IDE/user-state paths
        foreach (string profile in env.UserProfileRoots)
        {
            string normProfile = CanonicalizePath(profile);
            if (string.IsNullOrEmpty(normProfile))
            {
                continue;
            }

            AddExact(normProfile);
            string appData = Path.Combine(normProfile, "AppData");
            string local = Path.Combine(appData, "Local");
            string roaming = Path.Combine(appData, "Roaming");
            string localLow = Path.Combine(appData, "LocalLow");

            AddExact(appData);
            AddExact(local);
            AddExact(roaming);
            AddExact(localLow);
            AddExact(Path.Combine(local, "Microsoft"));
            AddExact(Path.Combine(local, "Microsoft", "Windows"));
            AddExact(Path.Combine(local, "Microsoft", "Windows", "Explorer"));

            // Standard personal subfolders per profile
            foreach (string folder in new[] { "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music", "Favorites", "OneDrive" })
            {
                AddRecursive(Path.Combine(normProfile, folder));
            }

            foreach (string seg in ChatAndPersonalSegmentNames)
            {
                AddRecursive(Path.Combine(normProfile, seg));
                AddRecursive(Path.Combine(normProfile, "Documents", seg));
            }

            // Protected App & Dev stores
            AddRecursive(Path.Combine(local, "JianyingPro", "User Data", "Projects"));
            AddRecursive(Path.Combine(local, "JianyingPro", "User Data", "ComponentStore"));
            AddRecursive(Path.Combine(local, "JianyingPro", "User Data", "Download"));
            AddRecursive(Path.Combine(roaming, "SodaMusic", "offline"));
            AddRecursive(Path.Combine(roaming, "Wmpvp", "demo"));
            AddRecursive(Path.Combine(roaming, "5E对战平台", "maps"));
            AddRecursive(Path.Combine(local, "Quark", "User Data", "Default", "Extensions"));
            AddRecursive(Path.Combine(roaming, "kingsoft", "office6", "backup"));
            AddRecursive(Path.Combine(local, "pnpm", "store"));
            AddRecursive(Path.Combine(local, "Doubao", "User Data", "sandbox_runtime"));
            AddRecursive(Path.Combine(local, "Doubao", "User Data", "pip_runtime"));
            AddRecursive(Path.Combine(roaming, "Antigravity", "Cache"));
            AddRecursive(Path.Combine(roaming, "Antigravity", "Code Cache"));
        }

        return new ProtectedPathSet(
            ExactProtectedContainers: exact.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray(),
            RecursiveProtectedSubtrees: recursive.OrderBy(p => p, StringComparer.OrdinalIgnoreCase).ToArray(),
            ExplicitSubExceptionPatterns:
            [
                @"AppData\Local\pnpm\store\*\tmp",
                @"AppData\Local\Doubao\User Data\sandbox_runtime\downloads",
                @"AppData\Local\Doubao\User Data\sandbox_runtime\.cache",
                @"AppData\Local\Doubao\User Data\pip_runtime\cache"
            ],
            ProtectedSegmentNames: ChatAndPersonalSegmentNames,
            ProtectedBrowserStateNames: BrowserStateNames);
    }

    public static bool IsOverlyBroadContainer(string path, ScanEnvironmentContext env)
    {
        string c = CanonicalizePath(path);
        if (string.IsNullOrEmpty(c))
        {
            return true;
        }

        if (c.Length <= 3) // Drive root like C:\
        {
            return true;
        }

        string winRoot = CanonicalizePath(env.WindowsRoot);
        string progData = CanonicalizePath(env.ProgramDataRoot);
        string sysDrive = CanonicalizePath(env.SystemDriveRoot);
        string targetDrive = CanonicalizePath(env.TargetDriveRoot);

        if (string.Equals(c, winRoot, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(c, progData, StringComparison.OrdinalIgnoreCase) ||
            string.Equals(c, Path.Combine(sysDrive, "Users"), StringComparison.OrdinalIgnoreCase) ||
            string.Equals(c, Path.Combine(sysDrive, "Program Files"), StringComparison.OrdinalIgnoreCase) ||
            string.Equals(c, Path.Combine(sysDrive, "Program Files (x86)"), StringComparison.OrdinalIgnoreCase) ||
            string.Equals(c, Path.Combine(targetDrive, "Program Files"), StringComparison.OrdinalIgnoreCase) ||
            string.Equals(c, Path.Combine(targetDrive, "Program Files (x86)"), StringComparison.OrdinalIgnoreCase))
        {
            return true;
        }

        foreach (string profile in env.UserProfileRoots)
        {
            string p = CanonicalizePath(profile);
            if (string.Equals(c, p, StringComparison.OrdinalIgnoreCase) ||
                string.Equals(c, Path.Combine(p, "AppData"), StringComparison.OrdinalIgnoreCase) ||
                string.Equals(c, Path.Combine(p, "AppData", "Local"), StringComparison.OrdinalIgnoreCase) ||
                string.Equals(c, Path.Combine(p, "AppData", "Roaming"), StringComparison.OrdinalIgnoreCase) ||
                string.Equals(c, Path.Combine(p, "AppData", "LocalLow"), StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
        }

        return false;
    }

    public static bool IsProtectedInstallLocation(
        string normalizedPath,
        IReadOnlyList<InstalledSoftwareEntry> installedApps,
        ScanEnvironmentContext env,
        out string? matchedAppName)
    {
        matchedAppName = null;
        if (string.IsNullOrEmpty(normalizedPath))
        {
            return false;
        }

        foreach (InstalledSoftwareEntry app in installedApps)
        {
            foreach (string? rawLoc in new[] { app.InstallLocation, app.FallbackInstallDir })
            {
                string normLoc = CanonicalizeInstallPath(rawLoc);
                if (string.IsNullOrEmpty(normLoc) || IsOverlyBroadContainer(normLoc, env))
                {
                    continue;
                }

                // Block if candidate is inside InstallLocation OR candidate is an ancestor of InstallLocation
                if (IsEqualOrDescendant(normalizedPath, normLoc) || IsEqualOrDescendant(normLoc, normalizedPath))
                {
                    matchedAppName = app.DisplayName;
                    return true;
                }
            }
        }

        return false;
    }

    public static bool IsPersonalPath(string path, ScanEnvironmentContext env)
    {
        string normalized = CanonicalizePath(path);
        if (string.IsNullOrEmpty(normalized))
        {
            return false;
        }

        if (HasProtectedPersonalSegment(normalized))
        {
            return true;
        }

        foreach (string personalRoot in env.PersonalProtectedRoots)
        {
            string normRoot = CanonicalizePath(personalRoot);
            if (!string.IsNullOrEmpty(normRoot) && IsEqualOrDescendant(normalized, normRoot))
            {
                return true;
            }
        }

        foreach (string profile in env.UserProfileRoots)
        {
            string normProfile = CanonicalizePath(profile);
            if (string.IsNullOrEmpty(normProfile))
            {
                continue;
            }

            foreach (string folder in new[] { "Desktop", "Documents", "Downloads", "Pictures", "Videos", "Music", "Favorites", "OneDrive" })
            {
                string root = CanonicalizePath(Path.Combine(normProfile, folder));
                if (IsEqualOrDescendant(normalized, root))
                {
                    return true;
                }
            }
        }

        return false;
    }
}
