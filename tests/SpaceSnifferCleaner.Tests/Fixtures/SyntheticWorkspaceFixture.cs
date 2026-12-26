using System.Diagnostics;
using System.IO;
using System.Security.Cryptography;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Tests.Fixtures;

public sealed class SyntheticWorkspaceFixture : IDisposable
{
    private readonly List<FileStream> _openLocks = new();
    private readonly List<string> _junctionPaths = new();

    public string RootTempDir { get; }
    public string SystemDriveRoot { get; }
    public string SecondaryDriveRoot { get; }
    public string WindowsRoot { get; }
    public string ProgramDataRoot { get; }
    public string PrimaryUserProfile { get; }
    public string SecondaryUserProfile { get; }
    public DateTime LastBootUpTimeUtc { get; }

    public SyntheticWorkspaceFixture()
    {
        RootTempDir = Path.Combine(
            Path.GetTempPath(),
            $"SpaceSnifferCleanerTests_{Guid.NewGuid():N}");

        SystemDriveRoot = Path.Combine(RootTempDir, "DriveC");
        SecondaryDriveRoot = Path.Combine(RootTempDir, "DriveD");
        WindowsRoot = Path.Combine(SystemDriveRoot, "Windows");
        ProgramDataRoot = Path.Combine(SystemDriveRoot, "ProgramData");
        PrimaryUserProfile = Path.Combine(SystemDriveRoot, "Users", "TestUser");
        SecondaryUserProfile = Path.Combine(SystemDriveRoot, "Users", "SecondUser");
        LastBootUpTimeUtc = DateTime.UtcNow.AddHours(-6);

        CreateBaselineTree();
    }

    public ScanEnvironmentContext CreateEnvironment(
        string? targetDriveRoot = null,
        bool isElevated = true,
        IReadOnlyList<string>? userProfiles = null,
        IReadOnlyList<string>? personalProtectedRoots = null,
        bool includeSpaceSniffer = false,
        bool includeDuplicates = true,
        bool includeDeadFiles = true,
        bool includeDism = true,
        long duplicateMinBytes = 10L * 1024 * 1024,
        int deadFileMinAgeDays = 180)
    {
        string target = ProtectedPathCatalog.CanonicalizePath(targetDriveRoot ?? SystemDriveRoot);
        IReadOnlyList<string> profiles = userProfiles ?? [PrimaryUserProfile];
        IReadOnlyList<string> personal = personalProtectedRoots ?? BuildDefaultPersonalRoots();

        return new ScanEnvironmentContext(
            TargetDriveRoot: target,
            SystemDriveRoot: SystemDriveRoot,
            WindowsRoot: WindowsRoot,
            ProgramDataRoot: ProgramDataRoot,
            UserProfileRoots: profiles,
            PersonalProtectedRoots: personal,
            LastBootUpTimeUtc: LastBootUpTimeUtc,
            IsElevated: isElevated,
            IncludeSpaceSniffer: includeSpaceSniffer,
            IncludeDuplicates: includeDuplicates,
            IncludeDeadFiles: includeDeadFiles,
            IncludeDism: includeDism,
            DuplicateMinBytes: duplicateMinBytes,
            DeadFileMinAgeDays: deadFileMinAgeDays);
    }

    public IReadOnlyList<string> BuildDefaultPersonalRoots() =>
    [
        Path.Combine(PrimaryUserProfile, "Desktop"),
        Path.Combine(PrimaryUserProfile, "Documents"),
        Path.Combine(PrimaryUserProfile, "Downloads"),
        Path.Combine(PrimaryUserProfile, "Pictures"),
        Path.Combine(PrimaryUserProfile, "Videos"),
        Path.Combine(PrimaryUserProfile, "Music"),
        Path.Combine(PrimaryUserProfile, "OneDrive"),
        Path.Combine(PrimaryUserProfile, "Documents", "WeChat Files"),
        Path.Combine(PrimaryUserProfile, "Documents", "xwechat_files"),
        Path.Combine(SecondaryDriveRoot, "Documents"),
        Path.Combine(SecondaryDriveRoot, "WeChat Files"),
        Path.Combine(SecondaryDriveRoot, "xwechat_files")
    ];

    private void CreateBaselineTree()
    {
        // System critical directories
        EnsureDir(Path.Combine(WindowsRoot, "System32"));
        EnsureDir(Path.Combine(WindowsRoot, "SysWOW64"));
        EnsureDir(Path.Combine(WindowsRoot, "WinSxS"));
        EnsureDir(Path.Combine(WindowsRoot, "Installer"));
        EnsureDir(Path.Combine(WindowsRoot, "Boot"));
        EnsureDir(Path.Combine(WindowsRoot, "Temp"));
        EnsureDir(Path.Combine(WindowsRoot, "SystemTemp"));
        EnsureDir(Path.Combine(WindowsRoot, "Logs"));
        EnsureDir(Path.Combine(WindowsRoot, "Minidump"));
        EnsureDir(Path.Combine(WindowsRoot, "LiveKernelReports"));
        EnsureDir(Path.Combine(WindowsRoot, "SoftwareDistribution", "Download"));
        EnsureDir(Path.Combine(WindowsRoot, "ServiceProfiles", "NetworkService", "AppData", "Local", "Microsoft", "Windows", "DeliveryOptimization"));

        EnsureDir(Path.Combine(SystemDriveRoot, "Program Files"));
        EnsureDir(Path.Combine(SystemDriveRoot, "Program Files (x86)"));
        EnsureDir(Path.Combine(SystemDriveRoot, "System Volume Information"));
        EnsureDir(Path.Combine(SystemDriveRoot, "Recovery"));
        EnsureDir(Path.Combine(SystemDriveRoot, "AMD", "Chipset_Software"));
        EnsureDir(Path.Combine(SystemDriveRoot, "leidian", "LDPlayer9"));

        EnsureDir(Path.Combine(ProgramDataRoot, "Package Cache", "{1234-ABCD}"));
        EnsureDir(Path.Combine(ProgramDataRoot, "Kaspersky Lab", "AVP"));
        EnsureDir(Path.Combine(ProgramDataRoot, "Microsoft", "Windows Defender"));
        EnsureDir(Path.Combine(ProgramDataRoot, "Microsoft", "Windows", "WER"));
        EnsureDir(Path.Combine(ProgramDataRoot, "LGHUB", "depots"));
        EnsureDir(Path.Combine(ProgramDataRoot, "LGHUB", "cache"));
        EnsureDir(Path.Combine(ProgramDataRoot, "boost_interprocess"));
        EnsureDir(Path.Combine(ProgramDataRoot, "MySQL", "MySQL Installer for Windows", "Product Cache"));
        EnsureDir(Path.Combine(ProgramDataRoot, "NVIDIA Corporation", "NVIDIA App", "UpdateFramework", "ota-artifacts"));

        // Built-in profile dirs (must be ignored when enumerating real user profiles)
        EnsureDir(Path.Combine(SystemDriveRoot, "Users", "Public"));
        EnsureDir(Path.Combine(SystemDriveRoot, "Users", "Default"));

        // Primary user personal folders & chat roots
        EnsureDir(Path.Combine(PrimaryUserProfile, "Desktop"));
        EnsureDir(Path.Combine(PrimaryUserProfile, "Documents", "WeChat Files", "wxid_123"));
        EnsureDir(Path.Combine(PrimaryUserProfile, "Documents", "xwechat_files", "wxid_123"));
        EnsureDir(Path.Combine(PrimaryUserProfile, "Downloads"));
        EnsureDir(Path.Combine(PrimaryUserProfile, "Pictures"));
        EnsureDir(Path.Combine(PrimaryUserProfile, "Videos"));
        EnsureDir(Path.Combine(PrimaryUserProfile, "Music"));
        EnsureDir(Path.Combine(PrimaryUserProfile, "OneDrive"));

        // Secondary drive relocated personal folders & chat roots
        EnsureDir(Path.Combine(SecondaryDriveRoot, "Documents"));
        EnsureDir(Path.Combine(SecondaryDriveRoot, "WeChat Files", "wxid_456"));
        EnsureDir(Path.Combine(SecondaryDriveRoot, "xwechat_files", "wxid_456"));
        EnsureDir(Path.Combine(SecondaryDriveRoot, "$RECYCLE.BIN"));

        // AppData cleanable & protected stores
        string local = Path.Combine(PrimaryUserProfile, "AppData", "Local");
        string roaming = Path.Combine(PrimaryUserProfile, "AppData", "Roaming");

        EnsureDir(Path.Combine(local, "Temp"));
        EnsureDir(Path.Combine(local, "Microsoft", "Windows", "Explorer"));

        // Antigravity protected IDE caches
        EnsureDir(Path.Combine(roaming, "Antigravity", "Cache"));
        EnsureDir(Path.Combine(roaming, "Antigravity", "Code Cache"));

        // Android Studio & JetBrains protected dynamic caches
        EnsureDir(Path.Combine(local, "Google", "AndroidStudio2024.1", "caches"));
        EnsureDir(Path.Combine(local, "JetBrains", "IdeaIC2024.2", "caches"));
        EnsureDir(Path.Combine(local, "JetBrains", "PyCharm2024.1", "caches"));

        // Browser profiles & protected vs cleanable subdirectories
        foreach (string profile in new[] { "Default", "Profile 1" })
        {
            string chromeProfile = Path.Combine(local, "Google", "Chrome", "User Data", profile);
            EnsureDir(Path.Combine(chromeProfile, "Cache"));
            EnsureDir(Path.Combine(chromeProfile, "Code Cache"));
            EnsureDir(Path.Combine(chromeProfile, "GPUCache"));
            CreateFile(Path.Combine(chromeProfile, "Login Data"), 128);
            CreateFile(Path.Combine(chromeProfile, "Cookies"), 128);
            CreateFile(Path.Combine(chromeProfile, "History"), 128);
            CreateFile(Path.Combine(chromeProfile, "Bookmarks"), 128);
            EnsureDir(Path.Combine(chromeProfile, "Extensions", "ext1"));
            EnsureDir(Path.Combine(chromeProfile, "IndexedDB"));
            EnsureDir(Path.Combine(chromeProfile, "Local Storage"));
        }
        EnsureDir(Path.Combine(local, "Google", "Chrome", "User Data", "component_crx_cache"));

        string quarkDefault = Path.Combine(local, "Quark", "User Data", "Default");
        EnsureDir(Path.Combine(quarkDefault, "Cache"));
        EnsureDir(Path.Combine(quarkDefault, "Extensions", "qext"));

        // Doubao sandbox_runtime & pip_runtime sub-exceptions
        EnsureDir(Path.Combine(local, "Doubao", "User Data", "sandbox_runtime", "downloads"));
        EnsureDir(Path.Combine(local, "Doubao", "User Data", "sandbox_runtime", ".cache"));
        EnsureDir(Path.Combine(local, "Doubao", "User Data", "sandbox_runtime", "rootfs"));
        EnsureDir(Path.Combine(local, "Doubao", "User Data", "pip_runtime", "cache"));
        EnsureDir(Path.Combine(local, "Doubao", "User Data", "pip_runtime", "venv"));

        // pnpm store sub-exception
        EnsureDir(Path.Combine(local, "pnpm", "store", "v11", "tmp"));
        EnsureDir(Path.Combine(local, "pnpm", "store", "v11", "files"));

        // WPS Office backup (protected) vs cache/log (cleanable) & versioned folders
        EnsureDir(Path.Combine(roaming, "kingsoft", "office6", "backup"));
        EnsureDir(Path.Combine(roaming, "kingsoft", "office6", "cache"));
        EnsureDir(Path.Combine(roaming, "kingsoft", "office6", "log"));
        EnsureDir(Path.Combine(local, "Kingsoft", "WPS Office", "12.1.0.30310"));
        EnsureDir(Path.Combine(local, "Kingsoft", "WPS Office", "12.1.0.30321"));

        // xwechat & FinderLive / XFilesOfficeReader versioned plugin folders
        EnsureDir(Path.Combine(roaming, "Tencent", "xwechat", "log"));
        EnsureDir(Path.Combine(roaming, "Tencent", "xwechat", "xplugin", "Plugins", "FinderLive", "8116"));
        EnsureDir(Path.Combine(roaming, "Tencent", "xwechat", "xplugin", "Plugins", "FinderLive", "8172"));
        EnsureDir(Path.Combine(roaming, "Tencent", "xwechat", "xplugin", "Plugins", "XFilesOfficeReader", "100"));
        EnsureDir(Path.Combine(roaming, "Tencent", "xwechat", "xplugin", "Plugins", "XFilesOfficeReader", "120"));
        EnsureDir(Path.Combine(roaming, "Tencent", "WeChat", "XPlugin", "Plugins", "Radium"));

        // JianyingPro, SodaMusic, Wmpvp, 5E
        EnsureDir(Path.Combine(local, "JianyingPro", "User Data", "Cache"));
        EnsureDir(Path.Combine(local, "JianyingPro", "User Data", "Projects"));
        EnsureDir(Path.Combine(local, "JianyingPro", "User Data", "ComponentStore"));
        EnsureDir(Path.Combine(local, "JianyingPro", "User Data", "Download"));
        EnsureDir(Path.Combine(roaming, "SodaMusic", "Cache"));
        EnsureDir(Path.Combine(roaming, "SodaMusic", "offline"));
        EnsureDir(Path.Combine(roaming, "Wmpvp", "cache"));
        EnsureDir(Path.Combine(roaming, "Wmpvp", "demo"));
        EnsureDir(Path.Combine(roaming, "5E对战平台", "Cache"));
        EnsureDir(Path.Combine(roaming, "5E对战平台", "maps"));

        // Updaters (including a security-named updater that should be ignored)
        EnsureDir(Path.Combine(local, "acmeapp-updater"));
        EnsureDir(Path.Combine(local, "huorong-updater"));
    }

    public string EnsureDir(string path)
    {
        string longPath = ProtectedPathCatalog.ToLongIoPath(path);
        Directory.CreateDirectory(longPath);
        return ProtectedPathCatalog.CanonicalizePath(path);
    }

    public string CreateFile(string path, long sizeBytes = 64, bool readOnly = false)
    {
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir))
        {
            Directory.CreateDirectory(ProtectedPathCatalog.ToLongIoPath(dir));
        }

        string longPath = ProtectedPathCatalog.ToLongIoPath(path);
        using (var fs = new FileStream(longPath, FileMode.Create, FileAccess.Write, FileShare.None))
        {
            if (sizeBytes > 0)
            {
                byte[] buffer = new byte[Math.Min(sizeBytes, 8192)];
                RandomNumberGenerator.Fill(buffer);
                long remaining = sizeBytes;
                while (remaining > 0)
                {
                    int toWrite = (int)Math.Min(remaining, buffer.Length);
                    fs.Write(buffer, 0, toWrite);
                    remaining -= toWrite;
                }
            }
        }

        if (readOnly)
        {
            File.SetAttributes(longPath, File.GetAttributes(longPath) | FileAttributes.ReadOnly);
        }

        return ProtectedPathCatalog.CanonicalizePath(path);
    }

    public string CreateLongPathFile(string baseDir, string fileName = "deep_payload.tmp", int targetTotalLength = 290, long sizeBytes = 64)
    {
        string current = ProtectedPathCatalog.CanonicalizePath(baseDir);
        while (current.Length + fileName.Length + 2 < targetTotalLength)
        {
            current = Path.Combine(current, "nested_long_segment_0123456789");
        }

        Directory.CreateDirectory(ProtectedPathCatalog.ToLongIoPath(current));
        return CreateFile(Path.Combine(current, fileName), sizeBytes);
    }

    public string CreateJunction(string linkPath, string targetPath)
    {
        string normLink = ProtectedPathCatalog.CanonicalizePath(linkPath);
        string normTarget = ProtectedPathCatalog.CanonicalizePath(targetPath);
        EnsureDir(normTarget);
        string? parent = Path.GetDirectoryName(normLink);
        if (!string.IsNullOrEmpty(parent))
        {
            EnsureDir(parent);
        }

        if (Directory.Exists(normLink))
        {
            Directory.Delete(normLink, recursive: true);
        }

        var psi = new ProcessStartInfo
        {
            FileName = "cmd.exe",
            Arguments = $"/c mklink /J \"{normLink}\" \"{normTarget}\"",
            CreateNoWindow = true,
            UseShellExecute = false,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };

        using Process proc = Process.Start(psi)
            ?? throw new InvalidOperationException("Failed to start cmd.exe for mklink /J.");
        proc.WaitForExit(10_000);
        if (proc.ExitCode != 0)
        {
            string err = proc.StandardError.ReadToEnd();
            string stdout = proc.StandardOutput.ReadToEnd();
            throw new InvalidOperationException($"mklink /J failed ({proc.ExitCode}): {stdout} {err}");
        }

        _junctionPaths.Add(normLink);
        return normLink;
    }

    public FileStream LockFile(string path)
    {
        if (!File.Exists(ProtectedPathCatalog.ToLongIoPath(path)))
        {
            CreateFile(path, 128);
        }

        var stream = new FileStream(
            ProtectedPathCatalog.ToLongIoPath(path),
            FileMode.Open,
            FileAccess.ReadWrite,
            FileShare.None);
        _openLocks.Add(stream);
        return stream;
    }

    public (string FirstPath, string SecondPath) CreateDuplicateLargeFiles(
        string firstPath,
        string secondPath,
        int sizeBytes = 1024 * 1024)
    {
        byte[] content = new byte[sizeBytes];
        RandomNumberGenerator.Fill(content);

        foreach (string p in new[] { firstPath, secondPath })
        {
            string? dir = Path.GetDirectoryName(p);
            if (!string.IsNullOrEmpty(dir))
            {
                Directory.CreateDirectory(ProtectedPathCatalog.ToLongIoPath(dir));
            }
            File.WriteAllBytes(ProtectedPathCatalog.ToLongIoPath(p), content);
        }

        return (ProtectedPathCatalog.CanonicalizePath(firstPath), ProtectedPathCatalog.CanonicalizePath(secondPath));
    }

    public string CreateStaleDeadFile(string path, int ageDays = 200, long sizeBytes = 128)
    {
        string created = CreateFile(path, sizeBytes);
        string longPath = ProtectedPathCatalog.ToLongIoPath(created);
        DateTime oldUtc = DateTime.UtcNow.AddDays(-ageDays);
        File.SetCreationTimeUtc(longPath, oldUtc);
        File.SetLastWriteTimeUtc(longPath, oldUtc);
        File.SetLastAccessTimeUtc(longPath, oldUtc);
        return created;
    }

    public void Dispose()
    {
        foreach (FileStream fs in _openLocks)
        {
            try
            {
                fs.Dispose();
            }
            catch
            {
                // Best effort cleanup
            }
        }
        _openLocks.Clear();

        foreach (string junction in _junctionPaths.AsEnumerable().Reverse())
        {
            try
            {
                if (Directory.Exists(junction))
                {
                    Directory.Delete(junction, recursive: false);
                }
            }
            catch
            {
                // Best effort cleanup
            }
        }

        if (Directory.Exists(ProtectedPathCatalog.ToLongIoPath(RootTempDir)))
        {
            ClearReadOnlyAttributes(RootTempDir);
            try
            {
                Directory.Delete(ProtectedPathCatalog.ToLongIoPath(RootTempDir), recursive: true);
            }
            catch
            {
                // Best effort temp cleanup
            }
        }
    }

    private static void ClearReadOnlyAttributes(string directory)
    {
        string longDir = ProtectedPathCatalog.ToLongIoPath(directory);
        try
        {
            foreach (string file in Directory.EnumerateFiles(longDir, "*", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    FileAttributes attrs = File.GetAttributes(file);
                    if ((attrs & FileAttributes.ReadOnly) != 0)
                    {
                        File.SetAttributes(file, attrs & ~FileAttributes.ReadOnly);
                    }
                }
                catch
                {
                }
            }

            foreach (string subDir in Directory.EnumerateDirectories(longDir, "*", SearchOption.TopDirectoryOnly))
            {
                try
                {
                    FileAttributes attrs = File.GetAttributes(subDir);
                    if ((attrs & FileAttributes.ReparsePoint) != 0)
                    {
                        Directory.Delete(subDir, recursive: false);
                        continue;
                    }

                    ClearReadOnlyAttributes(subDir);
                }
                catch
                {
                }
            }
        }
        catch
        {
        }
    }
}

public sealed class MockRegistryReader : IRegistryReader
{
    private readonly List<InstalledSoftwareEntry> _apps = new();
    private readonly Dictionary<string, string?> _stringValues = new(StringComparer.OrdinalIgnoreCase);
    private readonly Dictionary<string, List<string>> _subKeys = new(StringComparer.OrdinalIgnoreCase);

    public MockRegistryReader AddInstalledApp(InstalledSoftwareEntry app)
    {
        _apps.Add(app);
        return this;
    }

    public MockRegistryReader SetStringValue(string hiveAndSubKey, string valueName, string? value)
    {
        _stringValues[$"{hiveAndSubKey}||{valueName}"] = value;
        return this;
    }

    public MockRegistryReader SetSubKeyNames(string hiveAndSubKey, params string[] names)
    {
        _subKeys[hiveAndSubKey] = names.ToList();
        return this;
    }

    public IReadOnlyList<InstalledSoftwareEntry> ReadInstalledSoftware() => _apps.AsReadOnly();

    public string? ReadStringValue(string hiveAndSubKey, string valueName)
    {
        return _stringValues.TryGetValue($"{hiveAndSubKey}||{valueName}", out string? val) ? val : null;
    }

    public IReadOnlyList<string> EnumerateSubKeyNames(string hiveAndSubKey)
    {
        return _subKeys.TryGetValue(hiveAndSubKey, out List<string>? names)
            ? names
            : Array.Empty<string>();
    }
}

public sealed class MockCommandRunner : ICommandRunner
{
    private readonly Func<string, string, TimeSpan, CancellationToken, CommandExecutionResult> _handler;

    public List<(string FileName, string Arguments, TimeSpan Timeout)> Invocations { get; } = new();

    public MockCommandRunner(Func<string, string, TimeSpan, CancellationToken, CommandExecutionResult>? handler = null)
    {
        _handler = handler ?? ((_, _, _, _) => new CommandExecutionResult(0, string.Empty, string.Empty, false));
    }

    public Task<CommandExecutionResult> RunAsync(
        string fileName,
        string arguments,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        Invocations.Add((fileName, arguments, timeout));
        return Task.FromResult(_handler(fileName, arguments, timeout, cancellationToken));
    }
}

public sealed class MockRecycleBinService : IRecycleBinService
{
    private readonly Func<IReadOnlyList<string>, CancellationToken, RecycleOperationResult>? _handler;

    public List<IReadOnlyList<string>> Requests { get; } = new();

    public MockRecycleBinService(Func<IReadOnlyList<string>, CancellationToken, RecycleOperationResult>? handler = null)
    {
        _handler = handler;
    }

    public RecycleOperationResult MoveFilesToRecycleBin(
        IReadOnlyList<string> filePaths,
        CancellationToken cancellationToken = default)
    {
        Requests.Add(filePaths.ToArray());
        if (_handler != null)
        {
            return _handler(filePaths, cancellationToken);
        }

        int moved = 0;
        var failed = new List<string>();
        foreach (string path in filePaths)
        {
            string longPath = ProtectedPathCatalog.ToLongIoPath(path);
            try
            {
                if (File.Exists(longPath))
                {
                    File.Delete(longPath);
                    moved++;
                }
                else if (Directory.Exists(longPath))
                {
                    Directory.Delete(longPath, recursive: true);
                    moved++;
                }
                else
                {
                    failed.Add(path);
                }
            }
            catch
            {
                failed.Add(path);
            }
        }

        return new RecycleOperationResult(
            failed.Count == 0,
            failed.Count == 0 ? 0 : unchecked((int)0x80070005),
            moved,
            failed.Count,
            failed,
            failed.Count == 0 ? "Mock recycled successfully." : "Some paths failed in mock recycle.");
    }
}

public sealed class MockSpaceSnifferRunner : ISpaceSnifferRunner
{
    public string? ExecutablePath { get; set; } = @"D:\gz\SpaceSniffer.exe";
    public SpaceSnifferRunResult NextResult { get; set; } = new(
        Succeeded: true,
        TimedOut: false,
        ErrorMessage: null,
        Entries: Array.Empty<SpaceSnifferEntry>(),
        Summary: new SpaceSnifferSummary(0, 0, 0));

    public List<(string TargetPath, string? FilterExpression, string ExportConfigName, string OutputFilePath)> ExportCalls { get; } = new();
    public List<(string TargetPath, string? FilterExpression)> InteractiveCalls { get; } = new();

    public string? ResolveExecutablePath(string? preferredPath = null) => preferredPath ?? ExecutablePath;

    public Task<SpaceSnifferRunResult> RunExportAsync(
        string targetPath,
        string? filterExpression,
        string exportConfigName,
        string outputFilePath,
        TimeSpan timeout,
        CancellationToken cancellationToken = default)
    {
        ExportCalls.Add((targetPath, filterExpression, exportConfigName, outputFilePath));
        return Task.FromResult(NextResult);
    }

    public bool LaunchInteractive(string targetPath, string? filterExpression = null)
    {
        InteractiveCalls.Add((targetPath, filterExpression));
        return ExecutablePath != null;
    }
}
