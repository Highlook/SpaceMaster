using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using SpaceSnifferCleaner.Core.Models;
using SpaceSnifferCleaner.Core.Safety;

namespace SpaceSnifferCleaner.Core.SpaceSniffer;

public static class SpaceSnifferExportParser
{
    public const string ConfigGroupedByFolder = "Grouped by folder";
    public const string ConfigFirstLevelFolders = "First level folders";
    public const string ConfigSimpleFileList = "Simple file list";
    public const string ConfigSummary = "Summary";

    private static readonly Regex FolderHeaderRegex = new(
        @"^(?<path>(?:[A-Za-z]:\\|\\\\)[^\r\n]*?)\s+\[(?<size>[^\]]+)\]\s*$",
        RegexOptions.Compiled);

    private static readonly Regex IndentedChildRegex = new(
        @"^\s+\[(?<size>[^\]]+)\]\s+(?<name>.+?)\s*$",
        RegexOptions.Compiled);

    private static readonly Regex SizeValueRegex = new(
        @"^\s*(?<num>[0-9][0-9.,]*)\s*(?<unit>bytes?|b|kb|mb|gb|tb)\s*$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex PlainDecimalRegex = new(@"^\d+(?:\.\d+)?$", RegexOptions.Compiled);
    private static readonly Regex UsThousandsRegex = new(@"^[1-9]\d{0,2}(?:,\d{3})+(?:\.\d+)?$", RegexOptions.Compiled);
    private static readonly Regex EuThousandsRegex = new(@"^[1-9]\d{0,2}(?:\.\d{3})+(?:,\d+)?$", RegexOptions.Compiled);
    private static readonly Regex UsIntThousandsRegex = new(@"^[1-9]\d{0,2}(?:,\d{3})+$", RegexOptions.Compiled);
    private static readonly Regex EuDecimalCommaRegex = new(@"^(?:0,\d+|\d+,\d{1,2})$", RegexOptions.Compiled);

    private static readonly Regex SummaryTotalSizeRegex = new(
        @"^\s*Total\s+size\s*:\s*(?<size>.+?)\s*$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex SummaryFoldersRegex = new(
        @"^\s*Folders\s*:\s*(?<count>[\d,]+)\s*$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    private static readonly Regex SummaryFilesRegex = new(
        @"^\s*Files\s*:\s*(?<count>[\d,]+)\s*$",
        RegexOptions.IgnoreCase | RegexOptions.Compiled);

    static SpaceSnifferExportParser()
    {
        Encoding.RegisterProvider(CodePagesEncodingProvider.Instance);
    }

    public static string ReadTextWithUtf8Fallback(string filePath)
    {
        string longPath = ProtectedPathCatalog.ToLongIoPath(filePath);
        byte[] bytes = File.ReadAllBytes(longPath);
        return DecodeBytesWithUtf8Fallback(bytes);
    }

    public static string DecodeBytesWithUtf8Fallback(byte[] bytes)
    {
        if (bytes.Length == 0)
        {
            return string.Empty;
        }

        // UTF-8 BOM
        if (bytes.Length >= 3 && bytes[0] == 0xEF && bytes[1] == 0xBB && bytes[2] == 0xBF)
        {
            return Encoding.UTF8.GetString(bytes, 3, bytes.Length - 3);
        }

        // UTF-16 LE / BE BOM
        if (bytes.Length >= 2 && bytes[0] == 0xFF && bytes[1] == 0xFE)
        {
            return Encoding.Unicode.GetString(bytes, 2, bytes.Length - 2);
        }

        if (bytes.Length >= 2 && bytes[0] == 0xFE && bytes[1] == 0xFF)
        {
            return Encoding.BigEndianUnicode.GetString(bytes, 2, bytes.Length - 2);
        }

        // Strict UTF-8 (without BOM) first
        try
        {
            var strictUtf8 = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
            return strictUtf8.GetString(bytes);
        }
        catch (DecoderFallbackException)
        {
            // Fallback to GB18030 / CP936 or system OEM codepage
            try
            {
                return Encoding.GetEncoding(54936).GetString(bytes);
            }
            catch
            {
                try
                {
                    return Encoding.GetEncoding(936).GetString(bytes);
                }
                catch
                {
                    return Encoding.Default.GetString(bytes);
                }
            }
        }
    }

    public static bool TryParseSizeBytes(string? text, out long bytes)
    {
        bytes = 0L;
        if (string.IsNullOrWhiteSpace(text))
        {
            return false;
        }

        Match m = SizeValueRegex.Match(text.Trim());
        if (!m.Success)
        {
            return false;
        }

        string rawNum = m.Groups["num"].Value;
        string normalizedNum;
        bool hasComma = rawNum.Contains(',', StringComparison.Ordinal);
        bool hasDot = rawNum.Contains('.', StringComparison.Ordinal);
        if (!hasComma)
        {
            if (!PlainDecimalRegex.IsMatch(rawNum))
            {
                return false;
            }
            normalizedNum = rawNum;
        }
        else if (hasComma && hasDot)
        {
            if (UsThousandsRegex.IsMatch(rawNum))
            {
                normalizedNum = rawNum.Replace(",", string.Empty, StringComparison.Ordinal);
            }
            else if (EuThousandsRegex.IsMatch(rawNum))
            {
                normalizedNum = rawNum.Replace(".", string.Empty, StringComparison.Ordinal).Replace(',', '.');
            }
            else
            {
                return false;
            }
        }
        else
        {
            if (UsIntThousandsRegex.IsMatch(rawNum))
            {
                normalizedNum = rawNum.Replace(",", string.Empty, StringComparison.Ordinal);
            }
            else if (EuDecimalCommaRegex.IsMatch(rawNum))
            {
                normalizedNum = rawNum.Replace(',', '.');
            }
            else
            {
                return false;
            }
        }

        if (!double.TryParse(normalizedNum, NumberStyles.Float, CultureInfo.InvariantCulture, out double value) || value < 0)
        {
            return false;
        }

        string unit = m.Groups["unit"].Value.ToUpperInvariant();
        double multiplier = unit switch
        {
            "B" or "BYTE" or "BYTES" => 1d,
            "KB" => 1024d,
            "MB" => 1024d * 1024d,
            "GB" => 1024d * 1024d * 1024d,
            "TB" => 1024d * 1024d * 1024d * 1024d,
            _ => 1d
        };

        double rawBytes = value * multiplier;
        bytes = rawBytes >= long.MaxValue
            ? long.MaxValue
            : (long)Math.Round(rawBytes, MidpointRounding.AwayFromZero);
        return true;
    }

    public static long ParseSizeBytes(string? text) =>
        TryParseSizeBytes(text, out long bytes) ? bytes : 0L;

    public static IReadOnlyList<SpaceSnifferEntry> ParseGroupedByFolder(string content)
    {
        var entries = new List<SpaceSnifferEntry>();
        if (string.IsNullOrWhiteSpace(content))
        {
            return entries;
        }

        string? currentFolder = null;
        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            Match headerMatch = FolderHeaderRegex.Match(line);
            if (headerMatch.Success)
            {
                string rawFolder = headerMatch.Groups["path"].Value.Trim();
                string normalizedFolder = NormalizeExportPath(rawFolder);
                long folderSize = ParseSizeBytes(headerMatch.Groups["size"].Value);
                currentFolder = normalizedFolder;

                string? parent = GetParentSafe(normalizedFolder);
                entries.Add(new SpaceSnifferEntry(
                    Path: normalizedFolder,
                    DiskSizeBytes: folderSize,
                    IsDirectory: true,
                    ParentPath: parent));
                continue;
            }

            Match childMatch = IndentedChildRegex.Match(line);
            if (childMatch.Success && !string.IsNullOrEmpty(currentFolder))
            {
                string name = childMatch.Groups["name"].Value.Trim();
                long fileSize = ParseSizeBytes(childMatch.Groups["size"].Value);
                string combined = CombineLongSafe(currentFolder, name);

                entries.Add(new SpaceSnifferEntry(
                    Path: combined,
                    DiskSizeBytes: fileSize,
                    IsDirectory: false,
                    ParentPath: currentFolder));
            }
        }

        return entries;
    }

    public static IReadOnlyList<SpaceSnifferEntry> ParseFirstLevelFolders(string content)
    {
        var entries = new List<SpaceSnifferEntry>();
        if (string.IsNullOrWhiteSpace(content))
        {
            return entries;
        }

        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            if (string.IsNullOrWhiteSpace(line))
            {
                continue;
            }

            Match m = FolderHeaderRegex.Match(line);
            if (!m.Success)
            {
                continue;
            }

            string normalized = NormalizeExportPath(m.Groups["path"].Value.Trim());
            long size = ParseSizeBytes(m.Groups["size"].Value);
            entries.Add(new SpaceSnifferEntry(
                Path: normalized,
                DiskSizeBytes: size,
                IsDirectory: true,
                ParentPath: GetParentSafe(normalized)));
        }

        return entries;
    }

    public static IReadOnlyList<SpaceSnifferEntry> ParseSimpleFileList(string content)
    {
        var entries = new List<SpaceSnifferEntry>();
        if (string.IsNullOrWhiteSpace(content))
        {
            return entries;
        }

        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            string trimmed = line.Trim();
            if (string.IsNullOrEmpty(trimmed))
            {
                continue;
            }

            string normalized = NormalizeExportPath(trimmed);
            if (string.IsNullOrEmpty(normalized))
            {
                continue;
            }

            entries.Add(new SpaceSnifferEntry(
                Path: normalized,
                DiskSizeBytes: 0L,
                IsDirectory: false,
                ParentPath: GetParentSafe(normalized)));
        }

        return entries;
    }

    public static SpaceSnifferSummary? ParseSummary(string content)
    {
        if (string.IsNullOrWhiteSpace(content))
        {
            return null;
        }

        long? totalSize = null;
        int? folders = null;
        int? files = null;

        using var reader = new StringReader(content);
        string? line;
        while ((line = reader.ReadLine()) != null)
        {
            Match sizeMatch = SummaryTotalSizeRegex.Match(line);
            if (sizeMatch.Success)
            {
                totalSize = ParseSizeBytes(sizeMatch.Groups["size"].Value);
                continue;
            }

            Match foldersMatch = SummaryFoldersRegex.Match(line);
            if (foldersMatch.Success &&
                int.TryParse(foldersMatch.Groups["count"].Value.Replace(",", string.Empty, StringComparison.Ordinal), NumberStyles.Integer, CultureInfo.InvariantCulture, out int folderVal))
            {
                folders = folderVal;
                continue;
            }

            Match filesMatch = SummaryFilesRegex.Match(line);
            if (filesMatch.Success &&
                int.TryParse(filesMatch.Groups["count"].Value.Replace(",", string.Empty, StringComparison.Ordinal), NumberStyles.Integer, CultureInfo.InvariantCulture, out int fileVal))
            {
                files = fileVal;
            }
        }

        if (totalSize == null && folders == null && files == null)
        {
            return null;
        }

        return new SpaceSnifferSummary(
            TotalSizeBytes: totalSize ?? 0L,
            FolderCount: folders ?? 0,
            FileCount: files ?? 0);
    }

    public static SpaceSnifferSummary ComputeSummaryFromEntries(IReadOnlyList<SpaceSnifferEntry> entries)
    {
        if (entries.Count == 0)
        {
            return new SpaceSnifferSummary(0L, 0, 0);
        }

        int folderCount = 0;
        int fileCount = 0;
        long fileSum = 0L;
        long maxDirSize = 0L;

        foreach (SpaceSnifferEntry entry in entries)
        {
            if (entry.IsDirectory)
            {
                folderCount++;
                if (entry.DiskSizeBytes > maxDirSize)
                {
                    maxDirSize = entry.DiskSizeBytes;
                }
            }
            else
            {
                fileCount++;
                fileSum += entry.DiskSizeBytes;
            }
        }

        long totalBytes = fileSum > 0 ? fileSum : maxDirSize;
        return new SpaceSnifferSummary(totalBytes, folderCount, fileCount);
    }

    public static (IReadOnlyList<SpaceSnifferEntry> Entries, SpaceSnifferSummary? Summary) ParseByConfigName(
        string exportConfigName,
        string content)
    {
        if (string.Equals(exportConfigName, ConfigSummary, StringComparison.OrdinalIgnoreCase))
        {
            return ([], ParseSummary(content));
        }

        if (string.Equals(exportConfigName, ConfigFirstLevelFolders, StringComparison.OrdinalIgnoreCase))
        {
            IReadOnlyList<SpaceSnifferEntry> firstLevel = ParseFirstLevelFolders(content);
            return (firstLevel, ComputeSummaryFromEntries(firstLevel));
        }

        if (string.Equals(exportConfigName, ConfigSimpleFileList, StringComparison.OrdinalIgnoreCase))
        {
            IReadOnlyList<SpaceSnifferEntry> simple = ParseSimpleFileList(content);
            return (simple, ComputeSummaryFromEntries(simple));
        }

        IReadOnlyList<SpaceSnifferEntry> grouped = ParseGroupedByFolder(content);
        return (grouped, ComputeSummaryFromEntries(grouped));
    }

    private static string NormalizeExportPath(string rawPath)
    {
        string normalized = ProtectedPathCatalog.CanonicalizePath(rawPath);
        if (!string.IsNullOrEmpty(normalized))
        {
            return normalized;
        }

        // Fallback if Path.GetFullPath fails on exotic characters
        return rawPath.Trim().TrimEnd('\\');
    }

    private static string CombineLongSafe(string folder, string childName)
    {
        string cleanFolder = folder.EndsWith('\\') ? folder : folder + "\\";
        string combined = cleanFolder + childName.TrimStart('\\');
        string canonical = ProtectedPathCatalog.CanonicalizePath(combined);
        return string.IsNullOrEmpty(canonical) ? combined : canonical;
    }

    private static string? GetParentSafe(string normalizedPath)
    {
        if (string.IsNullOrEmpty(normalizedPath) || normalizedPath.Length <= 3)
        {
            return null;
        }

        int lastSep = normalizedPath.LastIndexOf('\\');
        if (lastSep <= 0)
        {
            return null;
        }

        if (lastSep == 2 && normalizedPath[1] == ':')
        {
            return normalizedPath.Substring(0, 3);
        }

        return normalizedPath.Substring(0, lastSep);
    }
}
