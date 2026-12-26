using System.Reflection;

namespace SpaceSnifferCleaner.Core.SpaceSniffer;

public static class SpaceSnifferLocator
{
    public const string EmbeddedResourceSuffix = "SpaceSniffer.exe";

    private static readonly string[] DevFallbackPaths =
    [
        @"D:\gz\SpaceSniffer.exe",
        @"D:\图吧工具箱202601\tools\硬盘工具\SpaceSniffer\SpaceSniffer.exe"
    ];

    public static string? Resolve(string? preferredPath = null)
    {
        if (!string.IsNullOrWhiteSpace(preferredPath))
        {
            try
            {
                string fullPreferred = Path.GetFullPath(preferredPath.Trim());
                if (File.Exists(fullPreferred))
                {
                    return fullPreferred;
                }
            }
            catch
            {
                // Ignore invalid preferred path and continue fallback search
            }
        }

        string baseDir = AppContext.BaseDirectory;
        string[] localCandidates =
        [
            Path.Combine(baseDir, "tools", "SpaceSniffer.exe"),
            Path.Combine(baseDir, "SpaceSniffer.exe")
        ];

        foreach (string candidate in localCandidates)
        {
            try
            {
                if (File.Exists(candidate))
                {
                    return Path.GetFullPath(candidate);
                }
            }
            catch
            {
                // Ignore inaccessible candidate paths
            }
        }

        // Single-file portable mode: extract embedded SpaceSniffer.exe before searching dev/parent paths
        string? extracted = TryExtractEmbedded();
        if (!string.IsNullOrEmpty(extracted))
        {
            return extracted;
        }

        var fallbackCandidates = new List<string>();

        // Check up to 5 parent directories for portable/repo tools\SpaceSniffer.exe during development
        string? dir = baseDir.TrimEnd('\\');
        for (int i = 0; i < 5 && !string.IsNullOrEmpty(dir); i++)
        {
            string parent = Path.GetDirectoryName(dir) ?? string.Empty;
            if (string.IsNullOrEmpty(parent))
            {
                break;
            }

            fallbackCandidates.Add(Path.Combine(parent, "tools", "SpaceSniffer.exe"));
            fallbackCandidates.Add(Path.Combine(parent, "dist", "SpaceSnifferCleaner-win-x64", "tools", "SpaceSniffer.exe"));
            dir = parent;
        }

        fallbackCandidates.AddRange(DevFallbackPaths);

        foreach (string candidate in fallbackCandidates)
        {
            try
            {
                if (File.Exists(candidate))
                {
                    return Path.GetFullPath(candidate);
                }
            }
            catch
            {
                // Ignore inaccessible candidate paths
            }
        }

        return null;
    }

    public static string? TryExtractEmbedded(string? extractRootOverride = null)
    {
        Assembly?[] assemblies =
        [
            Assembly.GetEntryAssembly(),
            Assembly.GetExecutingAssembly()
        ];

        foreach (Assembly? asm in assemblies)
        {
            if (asm == null)
            {
                continue;
            }

            string[] resourceNames;
            try
            {
                resourceNames = asm.GetManifestResourceNames();
            }
            catch
            {
                continue;
            }

            string? resName = resourceNames.FirstOrDefault(n =>
                n.EndsWith(EmbeddedResourceSuffix, StringComparison.OrdinalIgnoreCase));
            if (string.IsNullOrEmpty(resName))
            {
                continue;
            }

            using Stream? stream = asm.GetManifestResourceStream(resName);
            if (stream == null)
            {
                continue;
            }

            string? extractedPath = ExtractStreamToCache(stream, extractRootOverride);
            if (!string.IsNullOrEmpty(extractedPath))
            {
                return extractedPath;
            }
        }

        return null;
    }

    private static string? ExtractStreamToCache(Stream resourceStream, string? extractRootOverride)
    {
        var candidateRoots = new List<string>();
        if (!string.IsNullOrWhiteSpace(extractRootOverride))
        {
            candidateRoots.Add(extractRootOverride);
        }
        else
        {
            string localAppData = Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData);
            if (!string.IsNullOrWhiteSpace(localAppData))
            {
                candidateRoots.Add(Path.Combine(localAppData, "SpaceSnifferCleaner", "tools"));
            }

            string tempDir = Path.GetTempPath();
            if (!string.IsNullOrWhiteSpace(tempDir))
            {
                candidateRoots.Add(Path.Combine(tempDir, "SpaceSnifferCleaner", "tools"));
            }
        }

        long expectedLength = resourceStream.CanSeek ? resourceStream.Length : -1L;

        foreach (string root in candidateRoots)
        {
            try
            {
                Directory.CreateDirectory(root);
                string targetPath = Path.Combine(root, "SpaceSniffer.exe");

                if (File.Exists(targetPath) && expectedLength > 0)
                {
                    var fi = new FileInfo(targetPath);
                    if (fi.Length == expectedLength)
                    {
                        return Path.GetFullPath(targetPath);
                    }
                }

                string tempPath = Path.Combine(root, $"SpaceSniffer.exe.tmp.{Guid.NewGuid():N}");
                if (resourceStream.CanSeek)
                {
                    resourceStream.Position = 0;
                }

                using (var fs = new FileStream(tempPath, FileMode.Create, FileAccess.Write, FileShare.None))
                {
                    resourceStream.CopyTo(fs);
                }

                try
                {
                    File.Move(tempPath, targetPath, overwrite: true);
                }
                catch when (File.Exists(targetPath))
                {
                    // Another instance may hold or have already extracted the file
                    try { File.Delete(tempPath); } catch { }
                    if (expectedLength > 0 && new FileInfo(targetPath).Length == expectedLength)
                    {
                        return Path.GetFullPath(targetPath);
                    }
                    continue;
                }

                return Path.GetFullPath(targetPath);
            }
            catch
            {
                // Try next fallback root
            }
        }

        return null;
    }
}
