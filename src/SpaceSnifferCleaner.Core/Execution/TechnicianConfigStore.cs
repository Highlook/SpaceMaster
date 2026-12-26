using System.Security.Cryptography;
using System.Text;
using System.Text.Json;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.Execution;

public sealed record TechnicianProfileConfig(
    string ConfigVersion,
    string RulesVersion,
    string DefaultProfileKind,
    int LargeFileThresholdMiB,
    int DuplicateMinKiB,
    int DeadFileAgeDays,
    bool DefaultIncludeSpaceSniffer,
    bool DefaultIncludeDism
)
{
    public static TechnicianProfileConfig CreateDefault() => new(
        ConfigVersion: "2.0",
        RulesVersion: "2.0",
        DefaultProfileKind: "Deep",
        LargeFileThresholdMiB: 128,
        DuplicateMinKiB: 2048,
        DeadFileAgeDays: 180,
        DefaultIncludeSpaceSniffer: true,
        DefaultIncludeDism: false);
}

public sealed record CustomerExclusionFile(
    string CustomerId,
    string VolumeId,
    DateTime UpdatedUtc,
    IReadOnlyList<string> ExcludedPaths
);

public sealed class TechnicianConfigStore
{
    private static readonly JsonSerializerOptions JsonOptions = new() { WriteIndented = true };
    private readonly string _baseDirectory;

    public TechnicianConfigStore(string? baseDirectory = null)
    {
        _baseDirectory = string.IsNullOrWhiteSpace(baseDirectory)
            ? Path.Combine(
                Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData),
                "SpaceSnifferCleaner",
                "Config")
            : Path.GetFullPath(baseDirectory);
    }

    public TechnicianProfileConfig LoadProfile()
    {
        string path = Path.Combine(_baseDirectory, "technician_profile.json");
        if (!File.Exists(path)) return TechnicianProfileConfig.CreateDefault();
        try
        {
            return JsonSerializer.Deserialize<TechnicianProfileConfig>(File.ReadAllText(path, Encoding.UTF8), JsonOptions)
                ?? TechnicianProfileConfig.CreateDefault();
        }
        catch
        {
            return TechnicianProfileConfig.CreateDefault();
        }
    }

    public void SaveProfile(TechnicianProfileConfig config)
    {
        ArgumentNullException.ThrowIfNull(config);
        Directory.CreateDirectory(_baseDirectory);
        string path = Path.Combine(_baseDirectory, "technician_profile.json");
        File.WriteAllText(path, JsonSerializer.Serialize(config, JsonOptions), new UTF8Encoding(false));
    }

    public IReadOnlyList<string> LoadExclusions(string customerId, string volumeId)
    {
        string path = GetExclusionFilePath(customerId, volumeId);
        if (!File.Exists(path)) return [];
        try
        {
            var data = JsonSerializer.Deserialize<CustomerExclusionFile>(File.ReadAllText(path, Encoding.UTF8), JsonOptions);
            if (data == null) return [];
            if (!string.Equals(data.CustomerId, customerId, StringComparison.OrdinalIgnoreCase) ||
                !string.Equals(data.VolumeId, volumeId, StringComparison.OrdinalIgnoreCase))
            {
                return [];
            }
            return data.ExcludedPaths ?? [];
        }
        catch
        {
            return [];
        }
    }

    public void SaveExclusions(string customerId, string volumeId, IReadOnlyList<string> excludedPaths)
    {
        ArgumentNullException.ThrowIfNull(excludedPaths);
        string path = GetExclusionFilePath(customerId, volumeId);
        string? dir = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(dir)) Directory.CreateDirectory(dir);

        var normalized = excludedPaths
            .Select(ProtectedPathCatalog.CanonicalizePath)
            .Where(p => !string.IsNullOrEmpty(p))
            .Distinct(StringComparer.OrdinalIgnoreCase)
            .OrderBy(p => p, StringComparer.OrdinalIgnoreCase)
            .ToArray();

        var data = new CustomerExclusionFile(customerId, volumeId, DateTime.UtcNow, normalized);
        File.WriteAllText(path, JsonSerializer.Serialize(data, JsonOptions), new UTF8Encoding(false));
    }

    private string GetExclusionFilePath(string customerId, string volumeId)
    {
        string cHash = ShortHash(customerId);
        string vHash = ShortHash(volumeId);
        return Path.Combine(_baseDirectory, "exclusions", $"excl_{cHash}_{vHash}.json");
    }

    private static string ShortHash(string value)
    {
        byte[] bytes = SHA256.HashData(Encoding.UTF8.GetBytes((value ?? string.Empty).ToUpperInvariant()));
        return Convert.ToHexString(bytes)[..12].ToLowerInvariant();
    }
}
